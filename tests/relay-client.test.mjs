// Tests for the Muse Desk blind relay + Muse-side client.
// Run from the repo root:  node --test tests/relay-client.test.mjs
//
// A simulated desktop agent (in-process) speaks the exact wire protocol:
// it decrypts pair_hello, answers pair_accept, then decrypts commands and
// returns encrypted responses. The client is exercised through its real CLI.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { createRelayServer, MAX_BODY_BYTES, waitWithRecheck } from '../relay/relay.mjs';
import {
  base32Encode,
  base32Decode,
  derivePairing,
  deriveSession,
  deriveSessionV2,
  deriveSharedSecret,
  encryptEnvelope,
  decryptEnvelope,
  generateX25519KeyPair,
  seqNonce,
  postEnvelope,
  pollOnce,
  pollWaitCapSeconds,
  isDeepnoteRelay,
  isTransientRelayError,
  withStateLock,
  stateLockIsStale,
  parseStateLock,
  isPidAlive,
  normalizeCommandId,
  normalizeRelay,
  whoamiSummary,
  credentialType,
  withSession,
  callMethod,
  MAX_CALL_TIMEOUT_SEC,
  STATE_LOCK_STALE_MS,
  pair,
  uploadFile,
  downloadFile,
  migrateLegacyState,
  defaultStatePath,
  epochKey,
  v2EpochForSeq,
  exitCodeForError,
  formatErrorJson,
  parseArgs,
  formatChatPoll,
  RpcError,
  V2_C2A_AAD,
  V2_A2C_AAD,
  CHUNK_SIZE,
} from '../client/musedesk-client.mjs';

const CLIENT_PATH = fileURLToPath(new URL('../client/musedesk-client.mjs', import.meta.url));
const PAIR_AAD = '2bdesk-pair-v1';
const C2A_AAD = '2bdesk/v1/c2a';
const A2C_AAD = '2bdesk/v1/a2c';

async function startRelay(options = {}) {
  const server = createRelayServer(options);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    server,
    url: `http://127.0.0.1:${port}`,
    async close() {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

function runCli(args, statePath, extraEnv = {}, input = undefined) {
  return new Promise((resolve) => {
    const env = { ...process.env, MUSEDESK_CLIENT_STATE: statePath, ...extraEnv };
    if (!('2BDESK_CLIENT_STATE' in extraEnv)) delete env['2BDESK_CLIENT_STATE'];
    // spawn + stdin.end: execFile's `input` option does not reliably
    // close the child's stdin (chat reply --text - would hang).
    const child = spawn(process.execPath, [CLIENT_PATH, ...args], { env });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('error', (error) => resolve({ code: error.code ?? 1, stdout, stderr }));
    child.on('close', (code) => resolve({ code: code ?? 1, stdout, stderr }));
    child.stdin.end(input);
  });
}

// ------------------------------------------------------------- unit: crypto

test('base32: RFC 4648 vectors, grouping, lenient decode', () => {
  // RFC 4648 test vectors without padding ("f"->MY, "fo"->MZXQ, ...).
  const vectors = [
    ['', ''],
    ['f', 'MY'],
    ['fo', 'MZXQ'],
    ['foo', 'MZXW6'],
    ['foob', 'MZXW6YQ'],
    ['fooba', 'MZXW6YTB'],
    ['foobar', 'MZXW6YTBOI'],
  ];
  for (const [plain, encoded] of vectors) {
    if (plain === '') continue; // empty code is rejected by the decoder
    assert.equal(base32Encode(Buffer.from(plain)).replaceAll('-', ''), encoded);
    assert.equal(base32Decode(encoded).toString(), plain);
  }
  // 16-byte pairing secret: 26 chars, grouped in 4s, decode normalizes.
  const secret = crypto.randomBytes(16);
  const code = base32Encode(secret);
  assert.match(code, /^([A-Z2-7]{4}-){6}[A-Z2-7]{2}$/);
  assert.deepEqual(base32Decode(code), secret);
  assert.deepEqual(base32Decode(code.toLowerCase().replaceAll('-', ' ')), secret);
  assert.throws(() => base32Decode('not!base32'), /invalid character/);
});

test('x25519: RFC 7748 test vector through client helpers', () => {
  // RFC 7748 §6.1: Alice/Bob keypairs and shared secret.
  const alicePriv = Buffer.from(
    '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a',
    'hex',
  );
  const bobPub = Buffer.from(
    'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f',
    'hex',
  );
  const pkcs8 = Buffer.concat([
    Buffer.from('302e020100300506032b656e04220420', 'hex'),
    alicePriv,
  ]);
  const privateKey = crypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
  assert.equal(
    deriveSharedSecret(privateKey, bobPub).toString('hex'),
    '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742',
  );
});

// Independent HKDF-SHA256 (RFC 5869) built from HMAC, to cross-check the
// client's hkdfSync-based derivations rather than trusting them blindly.
function hkdfManual(ikm, salt, info, length) {
  const effectiveSalt = salt.length === 0 ? Buffer.alloc(32) : salt;
  const prk = crypto.createHmac('sha256', effectiveSalt).update(ikm).digest();
  const blocks = [];
  let previous = Buffer.alloc(0);
  for (let i = 1; Buffer.concat(blocks).length < length; i += 1) {
    previous = crypto
      .createHmac('sha256', prk)
      .update(Buffer.concat([previous, Buffer.from(info, 'utf8'), Buffer.from([i])]))
      .digest();
    blocks.push(previous);
  }
  return Buffer.concat(blocks).subarray(0, length);
}

test('pairing/session derivation matches independent HKDF + sha256', () => {
  const secret = Buffer.from('0123456789abcdef', 'utf8'); // 16 bytes, test only
  const { mailbox, key } = derivePairing(secret);
  const expectedMailbox = crypto
    .createHash('sha256')
    .update(Buffer.concat([Buffer.from('2bdesk/pair-mailbox/v1', 'utf8'), secret]))
    .digest('hex');
  assert.equal(mailbox, expectedMailbox);
  assert.deepEqual(key, hkdfManual(secret, Buffer.alloc(0), '2bdesk/pair-key/v1', 32));

  const shared = crypto.randomBytes(32);
  const clientPub = crypto.randomBytes(32);
  const devicePub = crypto.randomBytes(32);
  const clientNonce = crypto.randomBytes(16);
  const deviceNonce = crypto.randomBytes(16);
  const session = deriveSession(shared, clientPub, devicePub, clientNonce, deviceNonce);
  const transcript = crypto
    .createHash('sha256')
    .update(Buffer.concat([clientPub, devicePub, clientNonce, deviceNonce]))
    .digest();
  assert.deepEqual(session.transcript, transcript);
  assert.deepEqual(session.kC2A, hkdfManual(shared, transcript, '2bdesk/c2a/v1', 32));
  assert.deepEqual(session.kA2C, hkdfManual(shared, transcript, '2bdesk/a2c/v1', 32));
  assert.equal(
    session.mailboxAgent,
    hkdfManual(shared, transcript, '2bdesk/mailbox/agent', 32).toString('hex'),
  );
  assert.equal(
    session.mailboxClient,
    hkdfManual(shared, transcript, '2bdesk/mailbox/client', 32).toString('hex'),
  );
  assert.notEqual(session.mailboxAgent, session.mailboxClient);
});

test('envelope: ct is ChaCha20-Poly1305 ciphertext||tag, tamper rejected', () => {
  const key = crypto.randomBytes(32);
  const nonce = seqNonce(7);
  assert.equal(nonce.toString('hex'), '000000000000000000000007');
  const envelope = encryptEnvelope(
    key,
    C2A_AAD,
    { type: 'command', id: 'abc', seq: 7 },
    { seq: 7, from: 'client', nonce },
  );
  assert.equal(envelope.v, 1);
  assert.equal(envelope.from, 'client');

  // Decrypt with raw node crypto, independent of decryptEnvelope.
  const ct = Buffer.from(envelope.ct, 'base64');
  const decipher = crypto.createDecipheriv('chacha20-poly1305', key, nonce, {
    authTagLength: 16,
  });
  decipher.setAAD(Buffer.from(C2A_AAD, 'utf8'));
  decipher.setAuthTag(ct.subarray(ct.length - 16));
  const plain = Buffer.concat([
    decipher.update(ct.subarray(0, ct.length - 16)),
    decipher.final(),
  ]);
  assert.deepEqual(JSON.parse(plain.toString('utf8')), { type: 'command', id: 'abc', seq: 7 });

  assert.deepEqual(decryptEnvelope(key, C2A_AAD, envelope), {
    type: 'command',
    id: 'abc',
    seq: 7,
  });
  const tampered = { ...envelope, ct: Buffer.from(ct).fill(0, 0, 1).toString('base64') };
  assert.throws(() => decryptEnvelope(key, C2A_AAD, tampered));
  assert.throws(() => decryptEnvelope(key, A2C_AAD, envelope)); // wrong AAD
});

// ------------------------------------------------------------------- relay

test('relay: healthz, token auth, size cap, mailbox roundtrip, long-poll', async (t) => {
  const relay = await startRelay({ token: 'test-relay-token' });
  t.after(() => relay.close());
  const mailbox = 'a'.repeat(64);
  const auth = { authorization: 'Bearer test-relay-token' };

  // healthz needs no token.
  let res = await fetch(`${relay.url}/healthz`);
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), {
    ok: true,
    service: 'musedesk-relay',
    version: '0.3.2',
  });

  // Mailbox routes require the token.
  res = await fetch(`${relay.url}/v1/mailbox/${mailbox}/messages`);
  assert.equal(res.status, 401);
  res = await fetch(`${relay.url}/v1/mailbox/${mailbox}/messages`, {
    headers: { authorization: 'Bearer wrong' },
  });
  assert.equal(res.status, 401);

  // Invalid mailbox id and unknown route.
  res = await fetch(`${relay.url}/v1/mailbox/not-hex/messages`, { headers: auth });
  assert.equal(res.status, 400);
  res = await fetch(`${relay.url}/nope`, { headers: auth });
  assert.equal(res.status, 404);

  // Oversized envelope -> 413.
  res = await fetch(`${relay.url}/v1/mailbox/${mailbox}/messages`, {
    method: 'POST',
    headers: { ...auth, 'content-type': 'application/json' },
    body: JSON.stringify({ v: 1, ct: 'A'.repeat(MAX_BODY_BYTES) }),
  });
  assert.equal(res.status, 413);

  // Post two envelopes; cursor filters what a poll returns.
  const post = async (envelope) => {
    const r = await fetch(`${relay.url}/v1/mailbox/${mailbox}/messages`, {
      method: 'POST',
      headers: { ...auth, 'content-type': 'application/json' },
      body: JSON.stringify(envelope),
    });
    assert.equal(r.status, 202);
    return r.json();
  };
  const first = await post({ v: 1, seq: 1, from: 'client', nonce: 'AA==', ct: 'AA==' });
  const second = await post({ v: 1, seq: 2, from: 'client', nonce: 'AA==', ct: 'AA==' });
  assert.ok(second.cursor > first.cursor);

  res = await fetch(`${relay.url}/v1/mailbox/${mailbox}/messages?after=${first.cursor}`, {
    headers: auth,
  });
  let page = await res.json();
  assert.equal(page.messages.length, 1);
  assert.equal(page.messages[0].envelope.seq, 2);
  assert.equal(page.cursor, second.cursor);

  // Long-poll wakes as soon as a message lands.
  const started = Date.now();
  const polling = fetch(
    `${relay.url}/v1/mailbox/${mailbox}/messages?wait=10&after=${second.cursor}`,
    { headers: auth },
  );
  await new Promise((resolve) => setTimeout(resolve, 100));
  await post({ v: 1, seq: 3, from: 'agent', nonce: 'AA==', ct: 'AA==' });
  page = await (await polling).json();
  assert.equal(page.messages.length, 1);
  assert.equal(page.messages[0].envelope.seq, 3);
  assert.ok(Date.now() - started < 5000, 'long-poll should wake on POST, not time out');
});

// ------------------------------------------------------- simulated agent

class FakeAgent {
  constructor(relayUrl, token, secret, { reject = false, v2 = false } = {}) {
    this.relay = relayUrl;
    this.token = token;
    this.secret = secret;
    this.reject = reject;
    this.v2Enabled = v2;
    this.v2 = null;
    this.v2EpochCache = { c2a: { epoch: 0, key: null }, a2c: { epoch: 0, key: null } };
    this.files = new Map(); // remote path -> Buffer
    this.envelopeVersions = [];
    this.methods = [];
    this.chatCalls = []; // {method, params} for chat.* commands
    this.stopped = false;
    this.error = null;
    this.seqOut = 0; // last response seq used
    this.seqIn = 0; // last command seq seen
  }

  keyForV2(direction, seq) {
    return epochKey(this.v2.root, this.v2.transcript, direction, v2EpochForSeq(seq));
  }

  start() {
    this.done = this.run().catch((err) => {
      if (!this.stopped) this.error = err;
    });
  }

  stop() {
    this.stopped = true;
  }

  async run() {
    const { mailbox, key } = derivePairing(this.secret);
    // --- pairing phase
    let cursor = 0;
    let hello = null;
    while (!this.stopped && !hello) {
      const page = await pollOnce(this.relay, mailbox, cursor, 2, this.token);
      for (const message of page.messages) {
        cursor = message.cursor;
        if (message.envelope.from !== 'client') continue;
        try {
          const msg = decryptEnvelope(key, PAIR_AAD, message.envelope);
          if (msg.type === 'pair_hello') hello = msg;
        } catch {
          /* not decryptable: skip */
        }
      }
    }
    if (this.stopped) return;

    if (this.reject) {
      await postEnvelope(
        this.relay,
        mailbox,
        encryptEnvelope(
          key,
          PAIR_AAD,
          { type: 'pair_reject', reason: 'user declined' },
          { seq: 0, from: 'agent', nonce: crypto.randomBytes(12) },
        ),
        this.token,
      );
      return;
    }

    const keyPair = generateX25519KeyPair();
    const deviceNonce = crypto.randomBytes(16);
    const clientPubRaw = Buffer.from(hello.client_pub, 'base64');
    const clientNonce = Buffer.from(hello.nonce, 'base64');
    const shared = deriveSharedSecret(keyPair.privateKey, clientPubRaw);
    this.shared = shared;
    this.clientPubRaw = clientPubRaw;
    this.devicePubRaw = keyPair.publicRaw;
    this.clientNonce = clientNonce;
    this.deviceNonce = deviceNonce;
    this.session = deriveSession(
      shared,
      clientPubRaw,
      keyPair.publicRaw,
      clientNonce,
      deviceNonce,
    );
    await postEnvelope(
      this.relay,
      mailbox,
      encryptEnvelope(
        key,
        PAIR_AAD,
        {
          type: 'pair_accept',
          device_pub: keyPair.publicRaw.toString('base64'),
          device_name: 'Fake Windows PC',
          nonce: deviceNonce.toString('base64'),
        },
        { seq: 0, from: 'agent', nonce: crypto.randomBytes(12) },
      ),
      this.token,
    );

    // --- command phase: poll v1 mailbox and (once established) the
    // v2 session mailbox, mirroring the real agent.
    let cursorV1 = 0;
    let cursorV2 = 0;
    while (!this.stopped) {
      const boxes = [{ mailbox: this.session.mailboxAgent, cursor: cursorV1, v2: false }];
      if (this.v2) boxes.push({ mailbox: this.v2.mailboxAgent, cursor: cursorV2, v2: true });
      for (const box of boxes) {
        const page = await pollOnce(this.relay, box.mailbox, box.cursor, this.v2 ? 1 : 2, this.token);
        for (const message of page.messages) {
          if (box.v2) cursorV2 = message.cursor;
          else cursorV1 = message.cursor;
          if (message.envelope.from !== 'client') continue;
          this.envelopeVersions.push(message.envelope.v);
          let command;
          try {
            if (message.envelope.v === 2) {
              if (!this.v2) continue;
              command = decryptEnvelope(
                this.keyForV2('c2a', message.envelope.seq),
                V2_C2A_AAD,
                message.envelope,
                { sessionSeqNonce: true },
              );
            } else {
              command = decryptEnvelope(this.session.kC2A, C2A_AAD, message.envelope, {
                sessionSeqNonce: true,
              });
            }
          } catch {
            continue;
          }
          if (command.seq <= this.seqIn) continue;
          this.seqIn = command.seq;
          if (command.type === 'hello') {
            await this.handleHello(command);
            continue;
          }
          this.methods.push(command.method);
          if (command.type !== 'command') continue;
          await this.handle(command, message.envelope.v === 2);
        }
      }
    }
  }

  async handleHello(hello) {
    const seq = ++this.seqOut;
    let msg;
    if (!this.v2Enabled || hello.proto !== 2) {
      msg = {
        type: 'hello_reject',
        reason: 'unsupported proto',
        hello_seq: hello.seq,
        client_nonce: hello.nonce,
        seq,
      };
    } else {
      const ephemeral = generateX25519KeyPair();
      const agentNonce = crypto.randomBytes(16);
      const clientEphemeralPubRaw = Buffer.from(hello.eph_pub, 'base64');
      const ephemeralShared = deriveSharedSecret(ephemeral.privateKey, clientEphemeralPubRaw);
      this.v2 = deriveSessionV2({
        staticShared: this.shared,
        ephemeralShared,
        clientPubRaw: this.clientPubRaw,
        devicePubRaw: this.devicePubRaw,
        clientEphemeralPubRaw,
        agentEphemeralPubRaw: ephemeral.publicRaw,
        clientNonce: Buffer.from(hello.nonce, 'base64'),
        agentNonce,
      });
      msg = {
        type: 'hello_ack',
        proto: 2,
        eph_pub: ephemeral.publicRaw.toString('base64'),
        nonce: agentNonce.toString('base64'),
        version: '0.2.0',
        epoch_messages: 100,
        session_max_age_s: 3600,
        hello_seq: hello.seq,
        client_nonce: hello.nonce,
        seq,
      };
    }
    await postEnvelope(
      this.relay,
      this.session.mailboxClient,
      encryptEnvelope(this.session.kA2C, A2C_AAD, msg, {
        seq,
        from: 'agent',
        nonce: seqNonce(seq),
      }),
      this.token,
    );
  }

  async sendResponse(command, ok, payload, seqOverride, viaV2 = false, extra = {}) {
    const seq = seqOverride ?? ++this.seqOut;
    const msg = ok
      ? { type: 'response', id: command.id, seq, ok: true, result: payload, ...extra }
      : { type: 'response', id: command.id, seq, ok: false, error: payload, ...extra };
    const envelope =
      this.v2 && viaV2
        ? encryptEnvelope(this.keyForV2('a2c', seq), V2_A2C_AAD, msg, {
            seq,
            from: 'agent',
            nonce: seqNonce(seq),
            version: 2,
          })
        : encryptEnvelope(this.session.kA2C, A2C_AAD, msg, {
            seq,
            from: 'agent',
            nonce: seqNonce(seq),
          });
    await postEnvelope(
      this.relay,
      this.v2 && viaV2 ? this.v2.mailboxClient : this.session.mailboxClient,
      envelope,
      this.token,
    );
  }

  async handle(command, viaV2 = false) {
    const respond = (ok, payload, seqOverride) =>
      this.sendResponse(command, ok, payload, seqOverride, viaV2);
    switch (command.method) {
      case 'echo':
        return respond(true, {
          method: command.method,
          params: command.params,
        });
      case 'shell.exec':
        return respond(true, {
          stdout: `ran: ${command.params.command}\n`,
          stderr: '',
          exit_code: 0,
        });
      case 'system.info':
        return respond(true, {
          device_name: 'Fake Windows PC',
          os: 'fake-windows',
        });
      case 'dup.test': {
        // Replay/stale response first: correct id, but seq already seen by
        // the client. The client must skip it and wait for the real one.
        await respond(true, { stale: true }, this.seqOut);
        return respond(true, { stale: false });
      }
      case 'fail.test':
        return respond(false, { code: 'boom', message: 'it broke' });
      case 'cached.test':
        // Agent-side dedup: cached response to a duplicate command id,
        // under a fresh response seq, flagged duplicate/cached.
        return this.sendResponse(command, true, { cached_result: true }, undefined, viaV2, {
          duplicate: true,
          cached: true,
        });
      case 'never.test':
        return undefined; // executes (maybe) but never responds: client timeout
      case 'correction.test':
        return respond(false, {
          code: 'correction_requested',
          message: 'correction requested',
          feedback: 'Use the Documents folder, not Desktop.',
        });
      case 'denied.test':
        return respond(false, {
          code: 'denied_by_user',
          message: 'the user denied this request',
        });
      case 'file.write_chunk': {
        const { path: remotePath, offset, data_b64: dataB64, truncate } = command.params;
        const data = Buffer.from(dataB64, 'base64');
        let buf = truncate ? Buffer.alloc(0) : (this.files.get(remotePath) ?? Buffer.alloc(0));
        if (buf.length < offset + data.length) {
          const grown = Buffer.alloc(offset + data.length);
          buf.copy(grown);
          buf = grown;
        }
        data.copy(buf, offset);
        this.files.set(remotePath, buf);
        return respond(true, { written: data.length, size: buf.length });
      }
      case 'file.read_chunk': {
        const { path: remotePath, offset, length } = command.params;
        const buf = this.files.get(remotePath);
        if (!buf) {
          return respond(false, { code: 'not_found', message: remotePath });
        }
        const slice = buf.subarray(offset, offset + length);
        return respond(true, {
          data_b64: slice.toString('base64'),
          next_offset: offset + slice.length,
          eof: offset + slice.length >= buf.length,
          size: buf.length,
        });
      }
      case 'file.hash': {
        const buf = this.files.get(command.params.path);
        if (!buf) {
          return respond(false, {
            code: 'not_found',
            message: command.params.path,
          });
        }
        return respond(true, {
          sha256: crypto.createHash('sha256').update(buf).digest('hex'),
          size: buf.length,
        });
      }
      case 'screen.monitors':
        return respond(true, {
          monitors: [
            { index: 0, name: 'Primary', width: 1920, height: 1080, primary: true },
            { index: 1, name: 'Second', width: 1280, height: 720, primary: false },
          ],
        });
      case 'screen.capture':
        return respond(true, {
          format: 'bmp',
          width: 4,
          height: 2,
          monitor: command.params.monitor ?? 0,
          data_b64: Buffer.from('fake-bmp-bytes').toString('base64'),
        });
      case 'update.check':
        return respond(true, {
          current_version: '0.2.0',
          latest_version: '0.2.0',
          update_available: false,
        });
      case 'update.apply':
        return respond(true, { applied: false, reason: 'already current' });
      case 'chat.poll':
        this.chatCalls.push({ method: command.method, params: command.params });
        return respond(true, {
          messages: [
            {
              conv_id: 'conv-1',
              title: 'Greeting',
              text: 'Hello from the user',
              ts: 1767225600000, // 2026-01-01T00:00:00.000Z
            },
            { conv_id: 'conv-2', text: 'Second message', ts: 1767225660 }, // unix seconds
          ],
        });
      case 'chat.list':
        this.chatCalls.push({ method: command.method, params: command.params });
        return respond(true, {
          conversations: [
            { id: 'conv-1', title: 'Greeting', updated_at: 1767225600000 },
            { id: 'conv-2', title: 'Second', updated_at: 1767225660000 },
          ],
        });
      case 'chat.reply':
        this.chatCalls.push({ method: command.method, params: command.params });
        return respond(true, { ok: true, conv_id: command.params.conv_id });
      default:
        return respond(false, {
          code: 'unknown_method',
          message: `unknown method ${command.method}`,
        });
    }
  }
}

// -------------------------------------------------------------- end to end

test('end to end: CLI pair, call, shell, status, stale-seq rejection, whoami', async (t) => {
  const token = 'e2e-relay-token';
  const relay = await startRelay({ token });
  const secret = crypto.randomBytes(16);
  const agent = new FakeAgent(relay.url, token, secret);
  agent.start();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), '2bdesk-test-'));
  const statePath = path.join(tmpDir, 'client.json');
  t.after(async () => {
    agent.stop();
    await relay.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // Pair through the real CLI.
  let run = await runCli(
    [
      'pair',
      '--relay',
      relay.url,
      '--code',
      base32Encode(secret).toLowerCase(), // normalization: lowercase + dashes
      '--name',
      'Muse',
      '--relay-token',
      token,
      '--timeout',
      '15',
    ],
    statePath,
  );
  assert.equal(run.code, 0, run.stderr);
  const pairOut = JSON.parse(run.stdout);
  assert.equal(pairOut.ok, true);
  assert.equal(pairOut.device_name, 'Fake Windows PC');
  assert.equal(pairOut.client_priv, undefined);

  // State file: mode 0600, holds no shared secret.
  if (process.platform !== 'win32') {
    assert.equal(fs.statSync(statePath).mode & 0o777, 0o600);
  }
  const state = JSON.parse(fs.readFileSync(statePath, 'utf8'));
  assert.equal(state.shared, undefined);
  assert.ok(state.client_priv);
  assert.equal(state.seq_out, 0);
  assert.equal(state.seq_in, 0);

  // call with params.
  run = await runCli(['call', 'echo', '{"x":1}', '--timeout', '15'], statePath);
  assert.equal(run.code, 0, run.stderr);
  assert.deepEqual(JSON.parse(run.stdout), { method: 'echo', params: { x: 1 } });

  // shell -> shell.exec {command}.
  run = await runCli(['shell', 'echo hello', '--timeout', '15'], statePath);
  assert.equal(run.code, 0, run.stderr);
  assert.equal(JSON.parse(run.stdout).stdout, 'ran: echo hello\n');

  // status -> system.info.
  run = await runCli(['status', '--timeout', '15'], statePath);
  assert.equal(run.code, 0, run.stderr);
  assert.equal(JSON.parse(run.stdout).os, 'fake-windows');

  // Stale/duplicate response seq is skipped; the fresh response wins.
  run = await runCli(['call', 'dup.test', '--timeout', '15'], statePath);
  assert.equal(run.code, 0, run.stderr);
  assert.deepEqual(JSON.parse(run.stdout), { stale: false });

  // Agent error -> non-zero exit, JSON error with the agent's code.
  run = await runCli(['call', 'fail.test', '--timeout', '15'], statePath);
  assert.notEqual(run.code, 0);
  assert.equal(JSON.parse(run.stderr).error.code, 'boom');

  // whoami leaks neither the private key nor the relay token.
  run = await runCli(['whoami'], statePath);
  assert.equal(run.code, 0, run.stderr);
  assert.ok(!run.stdout.includes('client_priv'));
  assert.ok(!run.stdout.includes(state.client_priv));
  assert.ok(!run.stdout.includes(token));
  const whoami = JSON.parse(run.stdout);
  assert.equal(whoami.device_name, 'Fake Windows PC');
  assert.equal(whoami.seq_out, 10);
  assert.equal(whoami.seq_in, 10);
  assert.equal(whoami.last_protocol, 1); // v1 agent: hello fell back
  assert.equal(whoami.client_version, '0.3.2');

  assert.equal(agent.error, null);
});

test('pairing: pair_reject and timeout surface as errors', async (t) => {
  const relay = await startRelay({ token: null });
  const secret = crypto.randomBytes(16);
  const agent = new FakeAgent(relay.url, undefined, secret, { reject: true });
  agent.start();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), '2bdesk-test-'));
  t.after(async () => {
    agent.stop();
    await relay.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await assert.rejects(
    pair({
      relay: relay.url,
      code: base32Encode(secret),
      timeoutSec: 15,
      statePath: path.join(tmpDir, 'reject.json'),
    }),
    /pairing rejected.*user declined/,
  );

  // Nobody answers this code: short timeout.
  await assert.rejects(
    pair({
      relay: relay.url,
      code: base32Encode(crypto.randomBytes(16)),
      timeoutSec: 1,
      statePath: path.join(tmpDir, 'timeout.json'),
    }),
    /pairing timed out/,
  );
});

test('relay: global mailbox/message capacity is bounded', async (t) => {
  const relay = await startRelay({ token: null, maxMailboxes: 2, maxTotalMessages: 3 });
  t.after(() => relay.close());
  const post = (mailbox) =>
    fetch(`${relay.url}/v1/mailbox/${mailbox}/messages`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ v: 1, seq: 1, from: 'client', nonce: 'AA==', ct: 'AA==' }),
    });
  assert.equal((await post('a'.repeat(64))).status, 202);
  assert.equal((await post('b'.repeat(64))).status, 202);
  // Third distinct mailbox exceeds the mailbox cap.
  assert.equal((await post('c'.repeat(64))).status, 507);
  assert.equal((await post('a'.repeat(64))).status, 202);
  // Fourth stored message exceeds the total-message cap.
  assert.equal((await post('a'.repeat(64))).status, 507);
});

test('client: plaintext relay on the internet and seq/nonce mismatch rejected', async () => {
  await assert.rejects(
    pair({ relay: 'http://relay.example.com', code: base32Encode(crypto.randomBytes(16)) }),
    /must be HTTPS/,
  );
  const key = crypto.randomBytes(32);
  const envelope = encryptEnvelope(
    key,
    A2C_AAD,
    { type: 'response', id: 'x', seq: 3, ok: true },
    { seq: 3, from: 'agent', nonce: seqNonce(3) },
  );
  assert.equal(decryptEnvelope(key, A2C_AAD, envelope, { sessionSeqNonce: true }).seq, 3);
  // Relay replay with a bumped envelope seq must not decrypt as valid.
  assert.throws(
    () => decryptEnvelope(key, A2C_AAD, { ...envelope, seq: 999 }, { sessionSeqNonce: true }),
    /nonce does not match seq/,
  );
});


test('normalizeRelay: path URLs (API-key /k/<id>) preserved, junk rejected', () => {
  const keyId = 'a'.repeat(32);
  // Dedicated API-key URL: path kept, mailbox suffix appends cleanly.
  assert.equal(
    normalizeRelay(`https://relay.example.com/k/${keyId}`),
    `https://relay.example.com/k/${keyId}`,
  );
  assert.equal(
    normalizeRelay(`https://relay.example.com/k/${keyId}/`),
    `https://relay.example.com/k/${keyId}`,
  );
  assert.equal(normalizeRelay('https://relay.example.com/'), 'https://relay.example.com');
  assert.equal(normalizeRelay('https://relay.example.com'), 'https://relay.example.com');
  assert.equal(
    normalizeRelay(`http://127.0.0.1:8787/k/${keyId}`),
    `http://127.0.0.1:8787/k/${keyId}`,
  );
  // Path does not weaken the other rules.
  assert.throws(() => normalizeRelay(`http://relay.example.com/k/${keyId}`), /must be HTTPS/);
  assert.throws(
    () => normalizeRelay(`https://user:pass@relay.example.com/k/${keyId}`),
    /credentials, query or fragment/,
  );
  assert.throws(
    () => normalizeRelay(`https://relay.example.com/k/${keyId}?x=1`),
    /credentials, query or fragment/,
  );
  assert.throws(
    () => normalizeRelay(`https://relay.example.com/k/${keyId}#frag`),
    /credentials, query or fragment/,
  );
  assert.throws(() => normalizeRelay('ftp://relay.example.com/k/x'), /must be http\(s\)/);
});

test('whoami: credential type reported, value never leaked', () => {
  const apiKey = `mdk1.${'a'.repeat(32)}.${'b'.repeat(64)}`;
  const legacy = `mdr1.${'c'.repeat(32)}.${'d'.repeat(64)}`;
  assert.equal(credentialType(apiKey), 'api-key');
  assert.equal(credentialType(legacy), 'token');
  assert.equal(credentialType('plain-old-token'), 'token');
  assert.equal(credentialType(undefined), null);
  assert.equal(credentialType(''), null);
  const base = {
    relay: 'https://relay.example.com/k/' + 'a'.repeat(32),
    client_pub: 'pub',
    device_pub: 'dev',
  };
  const summary = whoamiSummary({ ...base, relay_token: apiKey });
  assert.equal(summary.credential, 'api-key');
  assert.ok(!JSON.stringify(summary).includes(apiKey));
  assert.equal(whoamiSummary({ ...base, relay_token: legacy }).credential, 'token');
  assert.equal(whoamiSummary(base).credential, null);
});

test('cli pair --api-key: preferred alias, stored as relay_token, whoami type only', async (t) => {
  const apiKey = `mdk1.${'a'.repeat(32)}.${'b'.repeat(64)}`;
  const relay = await startRelay({ token: apiKey });
  const secret = crypto.randomBytes(16);
  const agent = new FakeAgent(relay.url, apiKey, secret);
  agent.start();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'musedesk-apikey-'));
  const statePath = path.join(tmpDir, 'client.json');
  t.after(async () => {
    agent.stop();
    await relay.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
  // Both flags given: --api-key must win over the (wrong) legacy token.
  let run = await runCli(
    [
      'pair',
      '--relay', relay.url,
      '--code', base32Encode(secret),
      '--relay-token', 'wrong-legacy-token',
      '--api-key', apiKey,
      '--timeout', '15',
    ],
    statePath,
  );
  assert.equal(run.code, 0, run.stderr);
  assert.equal(JSON.parse(run.stdout).credential, 'api-key');
  assert.ok(!run.stdout.includes(apiKey));
  // No state migration: the credential still lives in relay_token.
  const state = JSON.parse(fs.readFileSync(statePath, 'utf8'));
  assert.equal(state.relay_token, apiKey);
  run = await runCli(['whoami'], statePath);
  assert.equal(run.code, 0, run.stderr);
  assert.equal(JSON.parse(run.stdout).credential, 'api-key');
  assert.ok(!run.stdout.includes(apiKey));
  assert.equal(agent.error, null);
});

// ---------------------------------------------------------- v0.2.0 additions

async function pairedSetup(t, { v2 = false } = {}) {
  const token = 'setup-relay-token';
  const relay = await startRelay({ token });
  const secret = crypto.randomBytes(16);
  const agent = new FakeAgent(relay.url, token, secret, { v2 });
  agent.start();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'musedesk-test-'));
  const statePath = path.join(tmpDir, 'client.json');
  t.after(async () => {
    agent.stop();
    await relay.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
  await pair({
    relay: relay.url,
    code: base32Encode(secret),
    relayToken: token,
    timeoutSec: 15,
    statePath,
  });
  return { relay, agent, tmpDir, statePath, token };
}

test('v2 derivation matches independent HKDF; ratchet epochs differ', () => {
  const staticShared = crypto.randomBytes(32);
  const ephemeralShared = crypto.randomBytes(32);
  const parts = {
    staticShared,
    ephemeralShared,
    clientPubRaw: crypto.randomBytes(32),
    devicePubRaw: crypto.randomBytes(32),
    clientEphemeralPubRaw: crypto.randomBytes(32),
    agentEphemeralPubRaw: crypto.randomBytes(32),
    clientNonce: crypto.randomBytes(16),
    agentNonce: crypto.randomBytes(16),
  };
  const v2 = deriveSessionV2(parts);
  const transcript = crypto
    .createHash('sha256')
    .update(
      Buffer.concat([
        Buffer.from('musedesk/transcript/v2', 'utf8'),
        parts.clientPubRaw,
        parts.devicePubRaw,
        parts.clientEphemeralPubRaw,
        parts.agentEphemeralPubRaw,
        parts.clientNonce,
        parts.agentNonce,
      ]),
    )
    .digest();
  assert.deepEqual(v2.transcript, transcript);
  const ikm = Buffer.concat([staticShared, ephemeralShared]);
  const root = hkdfManual(ikm, transcript, 'musedesk/session-root/v2', 32);
  assert.deepEqual(v2.root, root);
  assert.equal(
    v2.mailboxAgent,
    hkdfManual(root, transcript, 'musedesk/mailbox/agent/v2', 32).toString('hex'),
  );
  assert.equal(
    v2.mailboxClient,
    hkdfManual(root, transcript, 'musedesk/mailbox/client/v2', 32).toString('hex'),
  );
  const c2a0 = epochKey(v2.root, transcript, 'c2a', 0);
  assert.deepEqual(c2a0, hkdfManual(root, transcript, 'musedesk/c2a/v2/epoch/0', 32));
  assert.notDeepEqual(c2a0, epochKey(v2.root, transcript, 'a2c', 0));
  assert.notDeepEqual(c2a0, epochKey(v2.root, transcript, 'c2a', 1));
  assert.equal(v2EpochForSeq(1), 0);
  assert.equal(v2EpochForSeq(100), 0);
  assert.equal(v2EpochForSeq(101), 1); // rekey every 100 messages
});

test('state migration copies legacy state, never deletes it; env precedence', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'musedesk-migrate-'));
  try {
    const oldPath = path.join(tmpDir, '2bdesk', 'client.json');
    const newPath = path.join(tmpDir, 'musedesk', 'client.json');
    fs.mkdirSync(path.dirname(oldPath), { recursive: true });
    fs.writeFileSync(oldPath, '{"legacy":true}\n', { mode: 0o600 });

    assert.equal(migrateLegacyState(newPath, oldPath), true);
    assert.equal(fs.readFileSync(newPath, 'utf8'), '{"legacy":true}\n');
    assert.equal(fs.readFileSync(oldPath, 'utf8'), '{"legacy":true}\n'); // untouched
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(newPath).mode & 0o777, 0o600);
    }
    // Second run must not overwrite the new state.
    fs.writeFileSync(newPath, '{"new":true}\n');
    assert.equal(migrateLegacyState(newPath, oldPath), false);
    assert.equal(fs.readFileSync(newPath, 'utf8'), '{"new":true}\n');

    // Env: MUSEDESK_* wins, legacy 2BDESK_* still honored.
    const saved = { ...process.env };
    try {
      process.env.MUSEDESK_CLIENT_STATE = '/tmp/new-state.json';
      process.env['2BDESK_CLIENT_STATE'] = '/tmp/old-state.json';
      assert.equal(defaultStatePath(), '/tmp/new-state.json');
      delete process.env.MUSEDESK_CLIENT_STATE;
      assert.equal(defaultStatePath(), '/tmp/old-state.json');
    } finally {
      process.env = saved;
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('correction/denied: exit codes, verbatim feedback, JSON preserved', async (t) => {
  // Unit level.
  const correction = new RpcError('correction_requested', 'correction requested', {
    feedback: 'Use the Documents folder, not Desktop.',
  });
  assert.equal(exitCodeForError(correction), 3);
  assert.equal(exitCodeForError(new RpcError('denied_by_user', 'no')), 4);
  assert.equal(exitCodeForError(new RpcError('boom', 'x')), 1);
  assert.equal(formatErrorJson(correction).error.feedback, correction.feedback);

  const { statePath } = await pairedSetup(t, { v2: false });

  let run = await runCli(['call', 'correction.test', '--timeout', '15'], statePath);
  assert.equal(run.code, 3, run.stderr);
  assert.match(run.stderr, /CORRECTION REQUESTED BY USER/);
  assert.ok(run.stderr.includes('Use the Documents folder, not Desktop.'));
  assert.match(run.stderr, /resend/);
  const parsed = JSON.parse(run.stderr.slice(run.stderr.indexOf('{')));
  assert.equal(parsed.error.code, 'correction_requested');
  assert.equal(parsed.error.feedback, 'Use the Documents folder, not Desktop.');
  assert.equal(parsed.error.correction_requested, true);

  // --json: stderr is pure JSON, feedback still verbatim.
  run = await runCli(['call', 'correction.test', '--timeout', '15', '--json'], statePath);
  assert.equal(run.code, 3, run.stderr);
  assert.equal(JSON.parse(run.stderr).error.feedback, 'Use the Documents folder, not Desktop.');

  run = await runCli(['call', 'denied.test', '--timeout', '15'], statePath);
  assert.equal(run.code, 4, run.stderr);
  assert.match(run.stderr, /DENIED BY USER/);
  assert.equal(
    JSON.parse(run.stderr.slice(run.stderr.indexOf('{'))).error.code,
    'denied_by_user',
  );
});

test('v2 hello fallback: v1 agent still works, session stays v1', async (t) => {
  const { agent, statePath } = await pairedSetup(t, { v2: false });
  const run = await runCli(['call', 'echo', '{"x":2}', '--timeout', '15'], statePath);
  assert.equal(run.code, 0, run.stderr);
  assert.deepEqual(JSON.parse(run.stdout), { method: 'echo', params: { x: 2 } });
  assert.deepEqual(agent.methods, ['echo']);
  assert.ok(agent.envelopeVersions.every((v) => v === 1));
  assert.equal(JSON.parse(fs.readFileSync(statePath, 'utf8')).last_protocol, 1);
});

test('v2 hello: stale ack/reject from relay backlog are skipped', async (t) => {
  // Regression: while the agent was unreachable (e.g. VPN blocking the
  // relay), client hellos queued in the relay. On reconnect the agent
  // answered every queued hello, so stale hello_ack/hello_reject
  // envelopes sat in the client mailbox ahead of the ack for the
  // current hello. The client accepted the first ack it saw, derived a
  // session from the wrong ephemeral keys, and sent the command to a
  // mailbox nobody polls -> timeout, once per queued ack.
  const { agent, statePath } = await pairedSetup(t, { v2: true });
  const staleAckSeq = ++agent.seqOut;
  const staleEph = generateX25519KeyPair();
  await postEnvelope(
    agent.relay,
    agent.session.mailboxClient,
    encryptEnvelope(
      agent.session.kA2C,
      A2C_AAD,
      {
        type: 'hello_ack',
        proto: 2,
        eph_pub: staleEph.publicRaw.toString('base64'),
        nonce: crypto.randomBytes(16).toString('base64'),
        hello_seq: 1,
        client_nonce: Buffer.alloc(16, 7).toString('base64'),
        seq: staleAckSeq,
      },
      { seq: staleAckSeq, from: 'agent', nonce: seqNonce(staleAckSeq) },
    ),
    agent.token,
  );
  const staleRejectSeq = ++agent.seqOut;
  await postEnvelope(
    agent.relay,
    agent.session.mailboxClient,
    encryptEnvelope(
      agent.session.kA2C,
      A2C_AAD,
      {
        type: 'hello_reject',
        reason: 'stale hello',
        hello_seq: 2,
        client_nonce: Buffer.alloc(16, 9).toString('base64'),
        seq: staleRejectSeq,
      },
      { seq: staleRejectSeq, from: 'agent', nonce: seqNonce(staleRejectSeq) },
    ),
    agent.token,
  );

  const run = await runCli(['call', 'echo', '{"x":3}', '--timeout', '15'], statePath);
  assert.equal(run.code, 0, run.stderr);
  assert.deepEqual(JSON.parse(run.stdout), { method: 'echo', params: { x: 3 } });
  assert.deepEqual(agent.methods, ['echo']);
  assert.equal(JSON.parse(fs.readFileSync(statePath, 'utf8')).last_protocol, 2);
});

test('chunk upload/download roundtrip over v2, resume, truncate restart', async (t) => {
  const { agent, tmpDir, statePath } = await pairedSetup(t, { v2: true });
  assert.equal(CHUNK_SIZE, 512 * 1024);

  // >2 chunks at the real 512KiB chunk size.
  const payload = crypto.randomBytes(CHUNK_SIZE * 2 + 12345);
  const localPath = path.join(tmpDir, 'payload.bin');
  fs.writeFileSync(localPath, payload);
  const payloadSha = crypto.createHash('sha256').update(payload).digest('hex');

  let run = await runCli(['upload', localPath, 'remote/payload.bin', '--timeout', '30'], statePath);
  assert.equal(run.code, 0, run.stderr);
  const uploadOut = JSON.parse(run.stdout);
  assert.equal(uploadOut.verified, true);
  assert.equal(uploadOut.sha256, payloadSha);
  assert.equal(uploadOut.chunks, 3);
  assert.equal(uploadOut.protocol, 2);
  assert.match(run.stderr, /upload: \d+\/\d+ bytes/);
  assert.deepEqual(agent.files.get('remote/payload.bin'), payload);
  assert.ok(agent.envelopeVersions.includes(2), 'commands after hello use v2 envelopes');
  assert.equal(JSON.parse(fs.readFileSync(statePath, 'utf8')).last_protocol, 2);

  // Download with resume from a partial local file.
  const downloadPath = path.join(tmpDir, 'downloaded.bin');
  fs.writeFileSync(downloadPath, payload.subarray(0, 100_000));
  run = await runCli(
    ['download', 'remote/payload.bin', downloadPath, '--resume', '--timeout', '30'],
    statePath,
  );
  assert.equal(run.code, 0, run.stderr);
  const downloadOut = JSON.parse(run.stdout);
  assert.equal(downloadOut.verified, true);
  assert.equal(downloadOut.resumed_from, 100_000);
  assert.match(run.stderr, /download: \d+\/\d+ bytes/);
  assert.deepEqual(fs.readFileSync(downloadPath), payload);

  // Upload restarts cleanly: a longer stale remote is truncated, not appended.
  const small = Buffer.from('small replacement\n');
  const smallPath = path.join(tmpDir, 'small.txt');
  fs.writeFileSync(smallPath, small);
  run = await runCli(['upload', smallPath, 'remote/payload.bin', '--timeout', '30'], statePath);
  assert.equal(run.code, 0, run.stderr);
  assert.deepEqual(agent.files.get('remote/payload.bin'), small);

  // Empty file roundtrip.
  const emptyPath = path.join(tmpDir, 'empty.bin');
  fs.writeFileSync(emptyPath, Buffer.alloc(0));
  run = await runCli(['upload', emptyPath, 'remote/empty.bin', '--timeout', '30'], statePath);
  assert.equal(run.code, 0, run.stderr);
  assert.equal(agent.files.get('remote/empty.bin').length, 0);
  const emptyDownload = path.join(tmpDir, 'empty-downloaded.bin');
  run = await runCli(['download', 'remote/empty.bin', emptyDownload, '--timeout', '30'], statePath);
  assert.equal(run.code, 0, run.stderr);
  assert.equal(fs.statSync(emptyDownload).size, 0);
});

test('ratchet: >100 messages in one session rekeys and still decrypts', async (t) => {
  const { agent, tmpDir, statePath } = await pairedSetup(t, { v2: true });
  const payload = crypto.randomBytes(110_000);
  const localPath = path.join(tmpDir, 'many-chunks.bin');
  fs.writeFileSync(localPath, payload);
  // 1KiB chunks -> ~108 write_chunk calls in one session, crossing the
  // 100-message ratchet boundary in both directions.
  const result = await uploadFile({
    statePath,
    localPath,
    remotePath: 'remote/many.bin',
    timeoutSec: 30,
    chunkSize: 1024,
  });
  assert.equal(result.verified, true);
  assert.ok(result.chunks > 100);
  assert.deepEqual(agent.files.get('remote/many.bin'), payload);

  const downloadPath = path.join(tmpDir, 'many-downloaded.bin');
  fs.writeFileSync(downloadPath, payload.subarray(0, 50_000));
  const downloaded = await downloadFile({
    statePath,
    remotePath: 'remote/many.bin',
    localPath: downloadPath,
    resume: true,
    timeoutSec: 30,
    chunkSize: 8192,
  });
  assert.equal(downloaded.verified, true);
  assert.deepEqual(fs.readFileSync(downloadPath), payload);
});

test('monitors, screenshot --monitor/--out, update check/apply', async (t) => {
  const { tmpDir, statePath } = await pairedSetup(t, { v2: true });

  let run = await runCli(['monitors', '--timeout', '15'], statePath);
  assert.equal(run.code, 0, run.stderr);
  assert.equal(JSON.parse(run.stdout).monitors.length, 2);

  const shotPath = path.join(tmpDir, 'shot.bmp');
  run = await runCli(
    ['screenshot', '--monitor', 'all', '--out', shotPath, '--timeout', '15'],
    statePath,
  );
  assert.equal(run.code, 0, run.stderr);
  const shot = JSON.parse(run.stdout);
  assert.equal(shot.monitor, 'all');
  assert.equal(shot.data_b64, undefined);
  assert.equal(fs.readFileSync(shotPath, 'utf8'), 'fake-bmp-bytes');

  run = await runCli(['screenshot', '--monitor', '1', '--timeout', '15'], statePath);
  assert.equal(run.code, 0, run.stderr);
  assert.equal(JSON.parse(run.stdout).monitor, 1);

  run = await runCli(['update', 'check', '--timeout', '15'], statePath);
  assert.equal(run.code, 0, run.stderr);
  assert.equal(JSON.parse(run.stdout).update_available, false);

  run = await runCli(['update', 'apply', '--timeout', '15'], statePath);
  assert.equal(run.code, 0, run.stderr);
  assert.equal(JSON.parse(run.stdout).applied, false);
});

test('relay: per-mailbox rate limit', async (t) => {
  const relay = await startRelay({ token: null, mailboxRateLimitPerMin: 3 });
  t.after(() => relay.close());
  const mailbox = 'd'.repeat(64);
  const post = () =>
    fetch(`${relay.url}/v1/mailbox/${mailbox}/messages`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ v: 2, seq: 1, from: 'client', nonce: 'AA==', ct: 'AA==' }),
    });
  assert.equal((await post()).status, 202);
  assert.equal((await post()).status, 202);
  assert.equal((await post()).status, 202);
  const limited = await post();
  assert.equal(limited.status, 429);
  assert.equal((await limited.json()).error, 'mailbox_rate_limited');
  // A different mailbox (either label derivation; both are 64 hex) is fine.
  const other = await fetch(`${relay.url}/v1/mailbox/${'e'.repeat(64)}/messages`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ v: 1, seq: 1, from: 'client', nonce: 'AA==', ct: 'AA==' }),
  });
  assert.equal(other.status, 202);
});

test('panel i18n fa/en key parity', async () => {
  const { readFile } = await import('node:fs/promises');
  const html = await readFile(new URL('../ui/index.html', import.meta.url), 'utf8');
  const fa = html.slice(html.indexOf('  fa: {'), html.indexOf('  en: {'));
  const enAll = html.slice(html.indexOf('  en: {'));
  const en = enAll.slice(0, enAll.indexOf('\n};'));
  const keys = (s) => new Set([...s.matchAll(/^ {4}(\w+):/gm)].map((m) => m[1]));
  assert.deepEqual([...keys(fa)].sort(), [...keys(en)].sort());
});

test('deepnote poll cap + transient gateway classification', () => {
  assert.equal(pollWaitCapSeconds('https://x.prod-ue1.deepnoteproject.com'), 5);
  assert.equal(pollWaitCapSeconds('https://relay.example.com'), 25);
  assert.ok(isTransientRelayError(new Error('relay responded 504: <html>')));
  assert.ok(isTransientRelayError(new Error('relay responded 502: bad gateway')));
  assert.ok(!isTransientRelayError(new Error('relay responded 401: unauthorized')));
});

test('deepnote detection is by hostname suffix, not substring (C5)', () => {
  // Real Deepnote hosts.
  assert.equal(isDeepnoteRelay('https://deepnoteproject.com'), true);
  assert.equal(isDeepnoteRelay('https://bb15.prod-ue1.deepnoteproject.com'), true);
  assert.equal(isDeepnoteRelay('https://X.DeepNoteProject.COM:443/path'), true);
  assert.equal(pollWaitCapSeconds('https://bb15.prod-ue1.deepnoteproject.com'), 5);
  // Lookalikes a substring check would have matched.
  for (const relay of [
    'https://evil-deepnoteproject.com',
    'https://notdeepnoteproject.com',
    'https://deepnoteproject.com.evil.example',
    'https://relay.example.com/deepnoteproject.com',
    'https://relay.example.com/?next=deepnoteproject.com',
    'https://deepnoteproject.com@evil.example/',
    'not a url deepnoteproject.com',
  ]) {
    assert.equal(isDeepnoteRelay(relay), false, relay);
    assert.equal(pollWaitCapSeconds(relay), 25, relay);
  }
});

test('state lock staleness: threshold exceeds max call, pid liveness (A8)', () => {
  assert.equal(MAX_CALL_TIMEOUT_SEC, 900);
  assert.ok(STATE_LOCK_STALE_MS > MAX_CALL_TIMEOUT_SEC * 1000);
  const now = 10_000_000_000;
  const alive = () => true;
  const dead = () => false;
  const lock = (ageMs, pid = 4242) =>
    parseStateLock(JSON.stringify({ pid, created_at_ms: now - ageMs, token: 't' }), now - ageMs);
  // Live holder, fresh heartbeat: never stolen — including at ages that
  // the old 180s threshold would have stolen from a 900s call.
  assert.equal(stateLockIsStale(lock(0), { nowMs: now, pidAlive: alive }), false);
  assert.equal(stateLockIsStale(lock(180_001), { nowMs: now, pidAlive: alive }), false);
  assert.equal(stateLockIsStale(lock(900_000), { nowMs: now, pidAlive: alive }), false);
  assert.equal(stateLockIsStale(lock(STATE_LOCK_STALE_MS), { nowMs: now, pidAlive: alive }), false);
  // Silent past the threshold: stolen even if the pid looks alive
  // (hung holder / reused pid; a live holder heartbeats the mtime).
  assert.equal(
    stateLockIsStale(lock(STATE_LOCK_STALE_MS + 1), { nowMs: now, pidAlive: alive }),
    true,
  );
  // Dead pid: stolen immediately, however fresh.
  assert.equal(stateLockIsStale(lock(0), { nowMs: now, pidAlive: dead }), true);
  // Legacy empty lock: mtime only.
  const legacyFresh = parseStateLock('', now - 1000);
  const legacyOld = parseStateLock('', now - STATE_LOCK_STALE_MS - 1);
  assert.equal(legacyFresh.pid, null);
  assert.equal(stateLockIsStale(legacyFresh, { nowMs: now, pidAlive: dead }), false);
  assert.equal(stateLockIsStale(legacyOld, { nowMs: now, pidAlive: alive }), true);
  assert.equal(isPidAlive(process.pid), true);
  assert.equal(isPidAlive(0), false);
  assert.equal(isPidAlive(-1), false);
});

test('state lock: fresh live lock not stolen, stale/dead locks stolen (A8)', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'musedesk-lock-'));
  const statePath = path.join(tmpDir, 'client.json');
  const lockPath = `${statePath}.lock`;
  try {
    // Fresh lock held by a live pid: waiter times out, lock untouched,
    // fn never runs.
    const held = JSON.stringify({ pid: process.pid, created_at_ms: Date.now(), token: 'holder' });
    fs.writeFileSync(lockPath, held);
    let ran = false;
    await assert.rejects(
      withStateLock(statePath, async () => { ran = true; }, { waitMs: 150, pollMs: 10 }),
      /another musedesk client call is in progress/,
    );
    assert.equal(ran, false);
    assert.equal(fs.readFileSync(lockPath, 'utf8'), held);

    // Same lock, mtime aged past the stale threshold: stolen, fn runs,
    // and our lock (pid+timestamp+token) is what fn observes.
    const old = new Date(Date.now() - STATE_LOCK_STALE_MS - 60_000);
    fs.utimesSync(lockPath, old, old);
    const observed = await withStateLock(statePath, async () => {
      const parsed = parseStateLock(fs.readFileSync(lockPath, 'utf8'));
      assert.equal(parsed.pid, process.pid);
      assert.ok(parsed.createdAtMs > Date.now() - 60_000);
      assert.ok(parsed.token && parsed.token !== 'holder');
      return 'ran';
    }, { waitMs: 1000, pollMs: 10 });
    assert.equal(observed, 'ran');
    assert.equal(fs.existsSync(lockPath), false); // released

    // Fresh lock whose pid is dead: stolen immediately.
    fs.writeFileSync(
      lockPath,
      JSON.stringify({ pid: 424242, created_at_ms: Date.now(), token: 'crashed' }),
    );
    assert.equal(
      await withStateLock(statePath, async () => 'ran', {
        waitMs: 1000,
        pollMs: 10,
        pidAlive: () => false,
      }),
      'ran',
    );
    assert.equal(fs.existsSync(lockPath), false);

    // Release never deletes another holder's lock (stolen + recreated
    // while fn ran).
    await withStateLock(statePath, async () => {
      fs.unlinkSync(lockPath);
      fs.writeFileSync(
        lockPath,
        JSON.stringify({ pid: process.pid, created_at_ms: Date.now(), token: 'other' }),
      );
    });
    assert.equal(parseStateLock(fs.readFileSync(lockPath, 'utf8')).token, 'other');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('relay waiter double-check: message landing before registration (C3)', async () => {
  const waiters = new Set();
  const messages = [];
  // Caller checked (empty), then a post landed before the waiter was
  // registered — the missed-wakeup window. Registration + recheck must
  // finish immediately instead of sleeping the full wait.
  assert.deepEqual(messages, []);
  messages.push({ cursor: 1, envelope: { seq: 1 } });
  const started = Date.now();
  const early = await waitWithRecheck(waiters, () => [...messages], 5000).promise;
  assert.equal(early.length, 1);
  assert.ok(Date.now() - started < 1000, 'double-check should not wait for timeout');
  assert.equal(waiters.size, 0);

  // Normal wake path: poster calls every waiter; caller rechecks.
  const waiting = waitWithRecheck(waiters, () => [...messages].slice(1), 5000);
  assert.equal(waiters.size, 1);
  messages.push({ cursor: 2, envelope: { seq: 2 } });
  for (const wake of [...waiters]) wake();
  assert.equal(await waiting.promise, undefined);
  assert.equal(waiters.size, 0);

  // Timeout path removes the waiter.
  assert.equal(await waitWithRecheck(waiters, () => [], 20).promise, undefined);
  assert.equal(waiters.size, 0);
});

test('timeout carries command_id/may_have_executed; cached duplicate handled (A5)', async (t) => {
  const { agent, statePath } = await pairedSetup(t, { v2: false });

  // Invalid command id is rejected before anything is sent.
  const methodsBefore = [...agent.methods];
  await assert.rejects(
    callMethod({ statePath, method: 'echo', params: {}, timeoutSec: 5, commandId: 'nope' }),
    /--command-id must be 16 hex/,
  );
  assert.deepEqual(agent.methods, methodsBefore);
  assert.equal(normalizeCommandId('ABCDEF0123456789'), 'abcdef0123456789');
  assert.equal(normalizeCommandId(undefined), null);

  // Cached duplicate response: accepted, flagged, result unchanged.
  const outcome = await withSession({ statePath }, (session) =>
    session.rawCall('cached.test', {}, 15, { commandId: '0123456789abcdef' }),
  );
  assert.deepEqual(outcome.result, { cached_result: true });
  assert.equal(outcome.duplicate, true);
  assert.equal(outcome.cached, true);
  assert.equal(outcome.commandId, '0123456789abcdef');

  // Timeout: no blind retry happened (exactly one never.test reached
  // the agent), and the error tells the caller it may have executed
  // and which command id to reuse for a deliberate, deduped retry.
  const run = await runCli(['call', 'never.test', '--timeout', '1'], statePath);
  assert.notEqual(run.code, 0);
  assert.match(run.stderr, /TIMEOUT: the command may have executed/);
  const parsed = JSON.parse(run.stderr.slice(run.stderr.indexOf('{')));
  assert.equal(parsed.error.code, 'timeout');
  assert.equal(parsed.error.may_have_executed, true);
  assert.equal(parsed.error.method, 'never.test');
  assert.match(parsed.error.command_id, /^[0-9a-f]{16}$/);
  assert.match(parsed.error.retry_hint, /Do not blindly retry/);
  assert.ok(parsed.error.retry_hint.includes(parsed.error.command_id));
  assert.equal(agent.methods.filter((m) => m === 'never.test').length, 1);
});

test('chat arg parsing: --since/--conv/--text, stdin marker, bad values', () => {
  let parsed = parseArgs(['poll', '--since', '1767225600000', '--json', '--timeout', '15']);
  assert.deepEqual(parsed.positionals, ['poll']);
  assert.equal(parsed.options.since, 1767225600000);
  assert.equal(parsed.options.json, true);
  assert.equal(parsed.options.timeout, 15);

  // ISO --since converts to unix milliseconds; no --since stays unset.
  parsed = parseArgs(['poll', '--since', '2026-01-01T00:00:00.000Z']);
  assert.equal(parsed.options.since, 1767225600000);
  assert.equal(parseArgs(['poll']).options.since, undefined);

  parsed = parseArgs(['reply', '--conv', 'conv-1', '--text', 'hello world']);
  assert.deepEqual(parsed.positionals, ['reply']);
  assert.equal(parsed.options.conv, 'conv-1');
  assert.equal(parsed.options.text, 'hello world');

  // --text - is the stdin marker, kept verbatim for main() to resolve.
  parsed = parseArgs(['reply', '--conv', 'conv-1', '--text', '-']);
  assert.equal(parsed.options.text, '-');

  assert.throws(() => parseArgs(['poll', '--since', 'not-a-date']), /--since must be/);
  assert.throws(() => parseArgs(['poll', '--since', '-5']), /--since must be/);
  assert.throws(() => parseArgs(['reply', '--conv', 'conv-1', '--text']), /--text requires a value/);
  assert.throws(() => parseArgs(['reply', '--text', 'hi', '--conv']), /--conv requires a value/);
});

test('chat poll formatting: conv id, title, text, time; empty; raw fallback', () => {
  assert.equal(
    formatChatPoll({
      messages: [
        { conv_id: 'conv-1', title: 'Greeting', text: 'Hello', ts: 1767225600000 },
        { conv_id: 'conv-2', text: 'No title here', ts: 1767225660 }, // unix seconds
      ],
    }),
    '2 pending messages:\n\n' +
      '[conv-1] Greeting — 2026-01-01T00:00:00.000Z\nHello\n\n' +
      '[conv-2] — 2026-01-01T00:01:00.000Z\nNo title here',
  );
  assert.equal(formatChatPoll({ messages: [] }), 'No pending messages.');
  assert.equal(formatChatPoll([]), 'No pending messages.');
  // Bare array and nested-conversation shapes read the same way.
  assert.match(
    formatChatPoll([{ conversation_id: 'c9', message: 'hi', created_at: '2026-01-01' }]),
    /\[c9\] — 2026-01-01\nhi/,
  );
  assert.match(
    formatChatPoll({
      conversations: [{ id: 'c1', title: 'T', messages: [{ text: 'nested', ts: 1767225600000 }] }],
    }),
    /\[c1\] T — 2026-01-01T00:00:00\.000Z\nnested/,
  );
  // Unrecognized shapes are shown as raw JSON, never hidden.
  assert.equal(formatChatPoll({ unexpected: 1 }), '{\n  "unexpected": 1\n}');
});

test('chat CLI: poll human/--json/--since, list, reply, reply via stdin, errors', async (t) => {
  const { agent, statePath } = await pairedSetup(t, { v2: false });

  // Help documents the exact chat syntax.
  let run = await runCli(['--help'], statePath);
  assert.equal(run.code, 0, run.stderr);
  assert.match(run.stdout, /chat poll \[--since TS\] \[--json\]/);
  assert.match(run.stdout, /chat list/);
  assert.match(run.stdout, /chat reply --conv ID --text "\.\.\."/);
  assert.match(run.stdout, /--text - reads the reply text from stdin/);

  // poll: human-readable by default, params {} without --since.
  run = await runCli(['chat', 'poll', '--timeout', '15'], statePath);
  assert.equal(run.code, 0, run.stderr);
  assert.match(run.stdout, /2 pending messages:/);
  assert.match(run.stdout, /\[conv-1\] Greeting — 2026-01-01T00:00:00\.000Z\nHello from the user/);
  assert.match(run.stdout, /\[conv-2\] — 2026-01-01T00:01:00\.000Z\nSecond message/);
  assert.deepEqual(agent.chatCalls.at(-1), { method: 'chat.poll', params: {} });

  // poll --json: raw result; --since is passed through as a number.
  run = await runCli(['chat', 'poll', '--since', '1767225600000', '--json', '--timeout', '15'], statePath);
  assert.equal(run.code, 0, run.stderr);
  const pollRaw = JSON.parse(run.stdout);
  assert.equal(pollRaw.messages.length, 2);
  assert.equal(pollRaw.messages[0].conv_id, 'conv-1');
  assert.deepEqual(agent.chatCalls.at(-1), {
    method: 'chat.poll',
    params: { since: 1767225600000 },
  });

  // list: chat.list {}, JSON stdout like the other commands.
  run = await runCli(['chat', 'list', '--timeout', '15'], statePath);
  assert.equal(run.code, 0, run.stderr);
  assert.equal(JSON.parse(run.stdout).conversations.length, 2);
  assert.deepEqual(agent.chatCalls.at(-1), { method: 'chat.list', params: {} });

  // reply: chat.reply {conv_id, text}.
  run = await runCli(
    ['chat', 'reply', '--conv', 'conv-1', '--text', 'Reply text', '--timeout', '15'],
    statePath,
  );
  assert.equal(run.code, 0, run.stderr);
  assert.deepEqual(JSON.parse(run.stdout), { ok: true, conv_id: 'conv-1' });
  assert.deepEqual(agent.chatCalls.at(-1), {
    method: 'chat.reply',
    params: { conv_id: 'conv-1', text: 'Reply text' },
  });

  // reply --text -: text from stdin, one trailing newline stripped.
  run = await runCli(
    ['chat', 'reply', '--conv', 'conv-2', '--text', '-', '--timeout', '15'],
    statePath,
    {},
    'Piped reply\nsecond line\n',
  );
  assert.equal(run.code, 0, run.stderr);
  assert.deepEqual(agent.chatCalls.at(-1), {
    method: 'chat.reply',
    params: { conv_id: 'conv-2', text: 'Piped reply\nsecond line' },
  });

  // Argument errors: non-zero exit, nothing sent to the agent.
  const callsBefore = agent.chatCalls.length;
  run = await runCli(['chat', 'reply', '--text', 'hi'], statePath);
  assert.notEqual(run.code, 0);
  assert.match(run.stderr, /chat reply requires --conv <id>/);
  run = await runCli(['chat', 'reply', '--conv', 'conv-1'], statePath);
  assert.notEqual(run.code, 0);
  assert.match(run.stderr, /chat reply requires --text/);
  run = await runCli(['chat', 'reply', '--conv', 'conv-1', '--text', '   '], statePath);
  assert.notEqual(run.code, 0);
  assert.match(run.stderr, /non-empty --text/);
  run = await runCli(['chat', 'bogus'], statePath);
  assert.notEqual(run.code, 0);
  assert.match(run.stderr, /chat requires \\"poll\\", \\"list\\", or \\"reply\\"/);
  run = await runCli(['chat', 'poll', '--since', 'bogus'], statePath);
  assert.notEqual(run.code, 0);
  assert.match(run.stderr, /--since must be/);
  assert.equal(agent.chatCalls.length, callsBefore);
  assert.equal(agent.error, null);
});
