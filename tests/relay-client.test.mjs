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
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { createRelayServer, MAX_BODY_BYTES } from '../relay/relay.mjs';
import {
  base32Encode,
  base32Decode,
  derivePairing,
  deriveSession,
  deriveSharedSecret,
  encryptEnvelope,
  decryptEnvelope,
  generateX25519KeyPair,
  seqNonce,
  postEnvelope,
  pollOnce,
  pair,
} from '../client/2bdesk-client.mjs';

const CLIENT_PATH = fileURLToPath(new URL('../client/2bdesk-client.mjs', import.meta.url));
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

function runCli(args, statePath) {
  return new Promise((resolve) => {
    execFile(
      process.execPath,
      [CLIENT_PATH, ...args],
      { env: { ...process.env, '2BDESK_CLIENT_STATE': statePath } },
      (error, stdout, stderr) => {
        resolve({ code: error ? error.code : 0, stdout, stderr });
      },
    );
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
  assert.deepEqual(await res.json(), { ok: true });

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
  constructor(relayUrl, token, secret, { reject = false } = {}) {
    this.relay = relayUrl;
    this.token = token;
    this.secret = secret;
    this.reject = reject;
    this.stopped = false;
    this.error = null;
    this.seqOut = 0; // last response seq used
    this.seqIn = 0; // last command seq seen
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

    // --- command phase
    cursor = 0;
    while (!this.stopped) {
      const page = await pollOnce(this.relay, this.session.mailboxAgent, cursor, 2, this.token);
      for (const message of page.messages) {
        cursor = message.cursor;
        if (message.envelope.from !== 'client') continue;
        let command;
        try {
          command = decryptEnvelope(this.session.kC2A, C2A_AAD, message.envelope);
        } catch {
          continue;
        }
        if (command.type !== 'command' || command.seq <= this.seqIn) continue;
        this.seqIn = command.seq;
        await this.handle(command);
      }
    }
  }

  async sendResponse(command, ok, payload, seqOverride) {
    const seq = seqOverride ?? ++this.seqOut;
    const msg = ok
      ? { type: 'response', id: command.id, seq, ok: true, result: payload }
      : { type: 'response', id: command.id, seq, ok: false, error: payload };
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

  async handle(command) {
    switch (command.method) {
      case 'echo':
        return this.sendResponse(command, true, {
          method: command.method,
          params: command.params,
        });
      case 'shell.exec':
        return this.sendResponse(command, true, {
          stdout: `ran: ${command.params.command}\n`,
          stderr: '',
          exit_code: 0,
        });
      case 'system.info':
        return this.sendResponse(command, true, {
          device_name: 'Fake Windows PC',
          os: 'fake-windows',
        });
      case 'dup.test': {
        // Replay/stale response first: correct id, but seq already seen by
        // the client. The client must skip it and wait for the real one.
        await this.sendResponse(command, true, { stale: true }, this.seqOut);
        return this.sendResponse(command, true, { stale: false });
      }
      case 'fail.test':
        return this.sendResponse(command, false, { code: 'boom', message: 'it broke' });
      default:
        return this.sendResponse(command, false, {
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
  assert.equal(whoami.seq_out, 5);
  assert.equal(whoami.seq_in, 5);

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
