#!/usr/bin/env node
// Muse Desk client (Muse side).
//
// Pairs with the Windows desktop agent through a blind relay, then sends
// end-to-end encrypted commands and waits for encrypted responses. The
// relay only ever sees opaque envelopes. Node >= 20, stdlib only.
//
// Protocol summary (the Rust agent implements the mirror image):
//   Envelope: {v:1, seq, from:"client"|"agent", nonce:b64(12B), ct:b64}
//             ct = ChaCha20-Poly1305 ciphertext || 16B tag.
//   Pairing:  16-byte secret shown by the agent as base32 (RFC 4648, no
//             padding, groups of 4 separated by '-'). Pair mailbox =
//             sha256hex(utf8("2bdesk/pair-mailbox/v1") || secret).
//             Pair key = HKDF-SHA256(secret, salt="", info=
//             "2bdesk/pair-key/v1", 32), AAD "2bdesk-pair-v1", random nonce.
//             client -> pair_hello {client_pub, client_name, nonce(16B), ts}
//             agent  -> pair_accept {device_pub, device_name, nonce}
//                       or pair_reject.
//   Session:  shared = X25519(client_priv, device_pub);
//             transcript = sha256(client_pub || device_pub ||
//                                 client_nonce || device_nonce);
//             k_c2a / k_a2c = HKDF(shared, salt=transcript,
//                                  info="2bdesk/c2a/v1" / "2bdesk/a2c/v1", 32);
//             mailbox_agent / mailbox_client = hex(HKDF(shared,
//                                  salt=transcript,
//                                  info="2bdesk/mailbox/agent" /
//                                       "2bdesk/mailbox/client", 32)).
//   Command:  {type:"command", id:hex16, seq, method, params, ts, exp}
//             under k_c2a, AAD "2bdesk/v1/c2a",
//             nonce = 0x00000000 || seq as u64 BE.
//   Response: {type:"response", id, seq, ok, result|error:{code,message}}
//             under k_a2c, AAD "2bdesk/v1/a2c", same nonce scheme with the
//             agent's own seq. Response seq must strictly increase.
//   ts/exp are unix milliseconds.
//
// State (default ~/.config/2bdesk/client.json, override with env
// 2BDESK_CLIENT_STATE) is written with mode 0600. It holds the client
// private key but never the shared secret: session keys are re-derived
// from client_priv + device_pub on every call. The pairing nonces are
// stored because the transcript (and therefore every session key and
// mailbox id) is derived from them.
//
// CLI:
//   pair --relay URL --code CODE [--name Muse] [--relay-token T] [--timeout 120]
//   call <method> [paramsJSON] [--timeout 60]
//   shell "<command>" [--timeout 60]     (method shell.exec, params {command})
//   status [--timeout 60]                (method system.info)
//   whoami                               (state summary, no secrets)

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const PAIR_MAILBOX_PREFIX = '2bdesk/pair-mailbox/v1';
const PAIR_KEY_INFO = '2bdesk/pair-key/v1';
const PAIR_AAD = '2bdesk-pair-v1';
const C2A_AAD = '2bdesk/v1/c2a';
const A2C_AAD = '2bdesk/v1/a2c';
// Fixed SPKI DER prefix for an X25519 public key; raw key is the last 32B.
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

export class RpcError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'RpcError';
    this.code = code;
  }
}

// ---------------------------------------------------------------- crypto

export function hkdf(ikm, salt, info, length = 32) {
  return Buffer.from(
    crypto.hkdfSync('sha256', ikm, salt, Buffer.from(info, 'utf8'), length),
  );
}

function sha256(...parts) {
  const hash = crypto.createHash('sha256');
  for (const part of parts) hash.update(part);
  return hash.digest();
}

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** RFC 4648 base32, no padding, groups of 4 separated by '-'. */
export function base32Encode(bytes) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out.replace(/(.{4})(?=.)/g, '$1-');
}

/** Decode a pairing code: dashes/whitespace ignored, case-insensitive. */
export function base32Decode(code) {
  const normalized = String(code).replace(/[-\s]/g, '').toUpperCase();
  if (normalized.length === 0) throw new Error('empty pairing code');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of normalized) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error(`invalid character in pairing code: ${ch}`);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function generateX25519KeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  return {
    privateKey,
    publicKey,
    publicRaw: Buffer.from(spki.subarray(12)), // strip 12-byte SPKI header
    privateDerB64: privateKey
      .export({ type: 'pkcs8', format: 'der' })
      .toString('base64'),
  };
}

export function publicKeyFromRaw(raw) {
  if (raw.length !== 32) throw new Error('X25519 public key must be 32 bytes');
  return crypto.createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, raw]),
    format: 'der',
    type: 'spki',
  });
}

export function privateKeyFromDerB64(b64) {
  return crypto.createPrivateKey({
    key: Buffer.from(b64, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
}

export function deriveSharedSecret(privateKey, peerPublicRaw) {
  return crypto.diffieHellman({
    privateKey,
    publicKey: publicKeyFromRaw(peerPublicRaw),
  });
}

/** Pairing mailbox id + AEAD key from the 16-byte pairing secret. */
export function derivePairing(secretBytes) {
  return {
    mailbox: sha256(Buffer.from(PAIR_MAILBOX_PREFIX, 'utf8'), secretBytes).toString('hex'),
    key: hkdf(secretBytes, Buffer.alloc(0), PAIR_KEY_INFO, 32),
  };
}

/**
 * Session keys and mailbox ids. Argument order is always client-first,
 * on both sides: transcript = sha256(client_pub || device_pub ||
 * client_nonce || device_nonce).
 */
export function deriveSession(shared, clientPubRaw, devicePubRaw, clientNonce, deviceNonce) {
  const transcript = sha256(clientPubRaw, devicePubRaw, clientNonce, deviceNonce);
  return {
    transcript,
    kC2A: hkdf(shared, transcript, '2bdesk/c2a/v1', 32),
    kA2C: hkdf(shared, transcript, '2bdesk/a2c/v1', 32),
    mailboxAgent: hkdf(shared, transcript, '2bdesk/mailbox/agent', 32).toString('hex'),
    mailboxClient: hkdf(shared, transcript, '2bdesk/mailbox/client', 32).toString('hex'),
  };
}

/** Deterministic AEAD nonce for command/response seq: 4 zero bytes || u64 BE. */
export function seqNonce(seq) {
  const nonce = Buffer.alloc(12);
  nonce.writeBigUInt64BE(BigInt(seq), 4);
  return nonce;
}

export function encryptEnvelope(key, aad, plaintext, { seq, from, nonce }) {
  const cipher = crypto.createCipheriv('chacha20-poly1305', key, nonce, {
    authTagLength: 16,
  });
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ct = Buffer.concat([
    cipher.update(JSON.stringify(plaintext), 'utf8'),
    cipher.final(),
    cipher.getAuthTag(),
  ]);
  return {
    v: 1,
    seq,
    from,
    nonce: nonce.toString('base64'),
    ct: ct.toString('base64'),
  };
}

/** Throws on any malformation or authentication failure. */
export function decryptEnvelope(key, aad, envelope, { sessionSeqNonce = false } = {}) {
  if (!envelope || envelope.v !== 1) throw new Error('unsupported envelope version');
  const nonce = Buffer.from(envelope.nonce ?? '', 'base64');
  if (sessionSeqNonce) {
    // Envelope metadata is not AEAD-covered; the deterministic seq nonce
    // binds seq to the ciphertext so a relay cannot replay with a
    // bumped seq.
    if (!Number.isInteger(envelope.seq) || envelope.seq < 0) {
      throw new Error('bad envelope seq');
    }
    if (!nonce.equals(seqNonce(envelope.seq))) {
      throw new Error('envelope nonce does not match seq');
    }
  }
  const ct = Buffer.from(envelope.ct ?? '', 'base64');
  if (nonce.length !== 12) throw new Error('bad envelope nonce');
  if (ct.length <= 16) throw new Error('envelope ciphertext too short');
  const decipher = crypto.createDecipheriv('chacha20-poly1305', key, nonce, {
    authTagLength: 16,
  });
  decipher.setAAD(Buffer.from(aad, 'utf8'));
  decipher.setAuthTag(ct.subarray(ct.length - 16));
  const plaintext = Buffer.concat([
    decipher.update(ct.subarray(0, ct.length - 16)),
    decipher.final(),
  ]);
  return JSON.parse(plaintext.toString('utf8'));
}

// ------------------------------------------------------------------ state

export function defaultStatePath() {
  return (
    process.env['2BDESK_CLIENT_STATE'] ||
    path.join(os.homedir(), '.config', '2bdesk', 'client.json')
  );
}

export function saveState(state, statePath = defaultStatePath()) {
  fs.mkdirSync(path.dirname(statePath), { recursive: true, mode: 0o700 });
  const tmp = `${statePath}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, statePath);
  fs.chmodSync(statePath, 0o600);
}

export function loadState(statePath = defaultStatePath()) {
  let raw;
  try {
    raw = fs.readFileSync(statePath, 'utf8');
  } catch {
    throw new Error(`no paired device state at ${statePath}; run "pair" first`);
  }
  const state = JSON.parse(raw);
  for (const field of ['relay', 'client_priv', 'client_pub', 'device_pub', 'client_nonce', 'device_nonce']) {
    if (!state[field]) throw new Error(`state file is missing ${field}; pair again`);
  }
  state.seq_out ??= 0;
  state.seq_in ??= 0;
  state.cursor ??= 0;
  return state;
}

/** State summary safe to print: no private key, token, or nonces. */
export function whoamiSummary(state) {
  return {
    paired: true,
    relay: state.relay,
    client_name: state.client_name ?? null,
    client_pub: state.client_pub,
    device_name: state.device_name ?? null,
    device_pub: state.device_pub,
    seq_out: state.seq_out ?? 0,
    seq_in: state.seq_in ?? 0,
    cursor: state.cursor ?? 0,
  };
}

// ------------------------------------------------------------------ relay

function normalizeRelay(relay) {
  const url = new URL(relay);
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error(`relay URL must be http(s): ${relay}`);
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error('relay URL must not contain credentials, query or fragment');
  }
  const loopback = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(url.hostname);
  if (url.protocol === 'http:' && !loopback) {
    throw new Error('relay over the internet must be HTTPS (the relay token would leak over HTTP)');
  }
  return relay.replace(/\/+$/, '');
}

// Minimal HTTPS-over-CONNECT-proxy transport. Some environments (including
// Muse's own VM) can only reach the internet through an HTTP proxy from
// https_proxy/HTTPS_PROXY, and Node's fetch does not use it by default.
async function proxyFetch(urlString, { method, headers, body, signal }) {
  const proxyRaw = process.env.https_proxy || process.env.HTTPS_PROXY;
  if (!proxyRaw) return null;
  const url = new URL(urlString);
  if (url.protocol !== 'https:') return null;
  const proxy = new URL(proxyRaw);
  const http = await import('node:http');
  const tls = await import('node:tls');
  const https = await import('node:https');
  const targetPort = url.port || '443';
  const socket = await new Promise((resolve, reject) => {
    const req = http.request({
      host: proxy.hostname,
      port: proxy.port || 80,
      method: 'CONNECT',
      path: `${url.hostname}:${targetPort}`,
      headers: proxy.username
        ? {
            'proxy-authorization':
              'Basic ' +
              Buffer.from(
                `${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`,
              ).toString('base64'),
          }
        : {},
    });
    req.on('connect', (res, sock) => {
      if (res.statusCode !== 200) {
        sock.destroy();
        reject(new Error(`proxy CONNECT failed: ${res.statusCode}`));
        return;
      }
      const tlsSock = tls.connect({ socket: sock, servername: url.hostname });
      tlsSock.on('secureConnect', () => resolve(tlsSock));
      tlsSock.on('error', reject);
    });
    req.on('error', reject);
    if (signal) {
      if (signal.aborted) req.destroy(new Error('aborted'));
      else signal.addEventListener('abort', () => req.destroy(new Error('aborted')), { once: true });
    }
    req.end();
  });
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        host: url.hostname,
        port: targetPort,
        path: url.pathname + url.search,
        method,
        headers: { ...headers, host: url.host },
        agent: false,
        createConnection: () => socket,
        signal,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () =>
          resolve({
            ok: res.statusCode >= 200 && res.statusCode < 300,
            status: res.statusCode,
            text: async () => Buffer.concat(chunks).toString('utf8'),
          }),
        );
      },
    );
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

async function relayRequest(relay, pathSuffix, { token, method = 'GET', body, signal } = {}) {
  const headers = {};
  if (token) headers.authorization = `Bearer ${token}`;
  if (body !== undefined) headers['content-type'] = 'application/json';
  const bodyText = body === undefined ? undefined : JSON.stringify(body);
  let res;
  try {
    res =
      (await proxyFetch(`${relay}${pathSuffix}`, { method, headers, body: bodyText, signal })) ??
      (await fetch(`${relay}${pathSuffix}`, { method, headers, body: bodyText, signal }));
  } catch (err) {
    if (err.name === 'AbortError' || err.name === 'TimeoutError') throw err;
    throw new Error(`cannot reach relay at ${relay}: ${err.cause?.message ?? err.message}`);
  }
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    /* non-JSON response; handled below */
  }
  if (!res.ok) {
    const detail = data?.error ?? text.slice(0, 200);
    throw new Error(`relay responded ${res.status}: ${detail}`);
  }
  return data;
}

export function postEnvelope(relay, mailbox, envelope, token) {
  return relayRequest(relay, `/v1/mailbox/${mailbox}/messages`, {
    token,
    method: 'POST',
    body: envelope,
  });
}

export function pollOnce(relay, mailbox, after, waitSeconds, token, signal) {
  const query = `?wait=${waitSeconds}&after=${after}`;
  return relayRequest(relay, `/v1/mailbox/${mailbox}/messages${query}`, { token, signal });
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Long-poll a mailbox until `onMessage(envelope)` returns a non-undefined
 * value (the result), or the deadline passes. onMessage may throw to abort
 * (e.g. pair_reject). Returns {value, cursor}; value is undefined on timeout.
 * Cursor advances past every delivered message, including skipped ones.
 */
async function pollUntil(relay, mailbox, token, startCursor, deadlineMs, onMessage) {
  let cursor = startCursor;
  for (;;) {
    const remainingMs = deadlineMs - Date.now();
    if (remainingMs <= 0) return { value: undefined, cursor };
    const waitSeconds = Math.max(0, Math.min(25, Math.floor(remainingMs / 1000)));
    let page;
    try {
      page = await pollOnce(
        relay,
        mailbox,
        cursor,
        waitSeconds,
        token,
        AbortSignal.timeout(remainingMs + 5000),
      );
    } catch (err) {
      if ((err.name === 'AbortError' || err.name === 'TimeoutError') && Date.now() >= deadlineMs) {
        return { value: undefined, cursor };
      }
      throw err;
    }
    const messages = page.messages ?? [];
    for (const message of messages) {
      cursor = message.cursor;
      const value = onMessage(message.envelope, () => cursor);
      if (value !== undefined) return { value, cursor };
    }
    if (messages.length === 0) {
      // Relay cursor moved backwards (restart): resync instead of sticking.
      if (typeof page.cursor === 'number' && page.cursor < cursor) cursor = page.cursor;
      if (waitSeconds === 0) await sleep(Math.min(250, Math.max(0, deadlineMs - Date.now())));
    } else if (typeof page.cursor === 'number' && page.cursor > cursor) {
      cursor = page.cursor;
    }
  }
}

// ---------------------------------------------------------------- pairing

export async function pair(args = {}) {
  const statePath = args.statePath ?? defaultStatePath();
  return withStateLock(statePath, () => pairLocked({ ...args, statePath }));
}

async function pairLocked({
  relay,
  code,
  name = 'Muse',
  relayToken,
  timeoutSec = 120,
  statePath = defaultStatePath(),
} = {}) {
  relay = normalizeRelay(relay);
  const secret = base32Decode(code);
  if (secret.length !== 16) {
    throw new Error(`pairing code must decode to 16 bytes, got ${secret.length}`);
  }
  const { mailbox, key } = derivePairing(secret);

  const keyPair = generateX25519KeyPair();
  const clientNonce = crypto.randomBytes(16);
  const hello = {
    type: 'pair_hello',
    client_pub: keyPair.publicRaw.toString('base64'),
    client_name: name,
    nonce: clientNonce.toString('base64'),
    ts: Math.floor(Date.now() / 1000),
  };
  await postEnvelope(
    relay,
    mailbox,
    encryptEnvelope(key, PAIR_AAD, hello, {
      seq: 0,
      from: 'client',
      nonce: crypto.randomBytes(12),
    }),
    relayToken,
  );

  const deadline = Date.now() + timeoutSec * 1000;
  const { value: accept } = await pollUntil(relay, mailbox, relayToken, 0, deadline, (envelope) => {
    if (envelope?.from !== 'agent') return undefined; // our own hello, etc.
    let msg;
    try {
      msg = decryptEnvelope(key, PAIR_AAD, envelope);
    } catch {
      return undefined; // not for us / not decryptable: skip
    }
    if (msg.type === 'pair_reject') {
      const reason = msg.reason ?? msg.message;
      throw new Error(`pairing rejected by device${reason ? `: ${reason}` : ''}`);
    }
    if (msg.type !== 'pair_accept') return undefined; // unknown type: skip
    return msg;
  });
  if (!accept) {
    throw new Error(`pairing timed out after ${timeoutSec}s waiting for the device to accept`);
  }

  const devicePubRaw = Buffer.from(accept.device_pub ?? '', 'base64');
  const deviceNonce = Buffer.from(accept.nonce ?? '', 'base64');
  if (devicePubRaw.length !== 32) throw new Error('pair_accept has an invalid device_pub');
  if (deviceNonce.length !== 16) throw new Error('pair_accept has an invalid nonce');

  const state = {
    v: 1,
    relay,
    ...(relayToken ? { relay_token: relayToken } : {}),
    client_name: name,
    client_priv: keyPair.privateDerB64,
    client_pub: keyPair.publicRaw.toString('base64'),
    device_pub: devicePubRaw.toString('base64'),
    device_name: accept.device_name ?? null,
    client_nonce: clientNonce.toString('base64'),
    device_nonce: deviceNonce.toString('base64'),
    seq_out: 0,
    seq_in: 0,
    cursor: 0,
  };
  saveState(state, statePath);
  return state;
}

// ------------------------------------------------------------------- call

function sessionFromState(state) {
  const shared = deriveSharedSecret(
    privateKeyFromDerB64(state.client_priv),
    Buffer.from(state.device_pub, 'base64'),
  );
  return deriveSession(
    shared,
    Buffer.from(state.client_pub, 'base64'),
    Buffer.from(state.device_pub, 'base64'),
    Buffer.from(state.client_nonce, 'base64'),
    Buffer.from(state.device_nonce, 'base64'),
  );
}

async function withStateLock(statePath, fn) {
  // Serialize concurrent CLI processes: two calls sharing one state file
  // would otherwise allocate the same seq (AEAD nonce reuse) and clobber
  // each other's cursor/seq progress.
  fs.mkdirSync(path.dirname(statePath), { recursive: true, mode: 0o700 });
  const lockPath = `${statePath}.lock`;
  const deadline = Date.now() + 120_000;
  let fd;
  for (;;) {
    try {
      fd = fs.openSync(lockPath, 'wx', 0o600);
      break;
    } catch (err) {
      if (err.code !== 'EEXIST') throw err;
      try {
        const age = Date.now() - fs.statSync(lockPath).mtimeMs;
        if (age > 180_000) {
          fs.unlinkSync(lockPath); // stale lock from a crashed process
          continue;
        }
      } catch { /* raced removal; retry */ }
      if (Date.now() > deadline) throw new Error('another 2bdesk client call is in progress');
      await sleep(100);
    }
  }
  try {
    return await fn();
  } finally {
    fs.closeSync(fd);
    try { fs.unlinkSync(lockPath); } catch { /* already gone */ }
  }
}

export async function callMethod(args = {}) {
  const statePath = args.statePath ?? defaultStatePath();
  return withStateLock(statePath, () => callMethodLocked({ ...args, statePath }));
}

async function callMethodLocked({
  method,
  params = {},
  timeoutSec = 60,
  statePath = defaultStatePath(),
  state = loadState(statePath),
} = {}) {
  if (timeoutSec > 900) throw new Error('--timeout must be at most 900 seconds');
  const session = sessionFromState(state);

  // Consume and persist the outgoing seq BEFORE sending: reusing a seq
  // would reuse the AEAD nonce under k_c2a and be rejected by the agent.
  state.seq_out += 1;
  const seq = state.seq_out;
  saveState(state, statePath);

  const id = crypto.randomBytes(8).toString('hex'); // hex16, unique per call
  const ts = Date.now();
  const command = {
    type: 'command',
    id,
    seq,
    method,
    params,
    ts,
    exp: ts + Math.ceil(timeoutSec) * 1000,
  };
  await postEnvelope(
    state.relay,
    session.mailboxAgent,
    encryptEnvelope(session.kC2A, C2A_AAD, command, {
      seq,
      from: 'client',
      nonce: seqNonce(seq),
    }),
    state.relay_token,
  );

  const deadline = Date.now() + timeoutSec * 1000;
  let outcome;
  try {
    const { value, cursor } = await pollUntil(
      state.relay,
      session.mailboxClient,
      state.relay_token,
      state.cursor,
      deadline,
      (envelope) => {
        if (envelope?.from !== 'agent') return undefined;
        let msg;
        try {
          msg = decryptEnvelope(session.kA2C, A2C_AAD, envelope, { sessionSeqNonce: true });
        } catch {
          return undefined; // undecryptable: skip
        }
        if (msg.type !== 'response') return undefined;
        if (msg.seq !== envelope.seq) return undefined;
        // Replay/stale protection: response seq must strictly increase.
        if (!Number.isInteger(msg.seq) || msg.seq <= state.seq_in) return undefined;
        state.seq_in = msg.seq;
        if (msg.id !== id) return undefined; // response to an earlier call
        return msg;
      },
    );
    state.cursor = cursor;
    outcome = value;
  } finally {
    // Persist seq_in/cursor progress even on timeout or error.
    saveState(state, statePath);
  }

  if (!outcome) {
    throw new RpcError('timeout', `timed out after ${timeoutSec}s waiting for ${method} response`);
  }
  if (outcome.ok) return outcome.result ?? null;
  const error = outcome.error ?? {};
  throw new RpcError(error.code ?? 'agent_error', error.message ?? `${method} failed`);
}

// -------------------------------------------------------------------- CLI

const USAGE = `Muse Desk client

Usage:
  2bdesk-client pair --relay URL --code CODE [--name Muse] [--relay-token T] [--timeout 120]
  2bdesk-client call <method> [paramsJSON] [--timeout 60]
  2bdesk-client shell "<command>" [--timeout 60]
  2bdesk-client status [--timeout 60]
  2bdesk-client whoami

State: env 2BDESK_CLIENT_STATE or ~/.config/2bdesk/client.json (mode 0600)`;

function parseArgs(args) {
  const options = {};
  const positionals = [];
  const known = {
    '--relay': 'relay',
    '--code': 'code',
    '--name': 'name',
    '--relay-token': 'relayToken',
    '--timeout': 'timeout',
  };
  let literal = false;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (!literal && arg === '--') {
      literal = true;
    } else if (!literal && arg in known) {
      if (i + 1 >= args.length) throw new Error(`${arg} requires a value`);
      options[known[arg]] = args[i + 1];
      i += 1;
    } else {
      positionals.push(arg);
    }
  }
  if (options.timeout !== undefined) {
    options.timeout = Number(options.timeout);
    if (!Number.isFinite(options.timeout) || options.timeout <= 0) {
      throw new Error('--timeout must be a positive number of seconds');
    }
  }
  return { options, positionals };
}

async function main(argv) {
  const [command, ...rest] = argv;
  if (!command || command === '--help' || command === '-h' || command === 'help') {
    console.log(USAGE);
    if (!command) process.exitCode = 1;
    return;
  }
  const { options, positionals } = parseArgs(rest);

  let result;
  switch (command) {
    case 'pair': {
      if (!options.relay) throw new Error('pair requires --relay URL');
      if (!options.code) throw new Error('pair requires --code CODE');
      const state = await pair({
        relay: options.relay,
        code: options.code,
        name: options.name ?? 'Muse',
        relayToken: options.relayToken,
        timeoutSec: options.timeout ?? 120,
      });
      result = { ok: true, ...whoamiSummary(state) };
      break;
    }
    case 'call': {
      const [method, paramsJson] = positionals;
      if (!method) throw new Error('call requires <method> [paramsJSON]');
      let params = {};
      if (paramsJson !== undefined) {
        try {
          params = JSON.parse(paramsJson);
        } catch {
          throw new Error(`paramsJSON is not valid JSON: ${paramsJson}`);
        }
      }
      result = await callMethod({ method, params, timeoutSec: options.timeout ?? 60 });
      break;
    }
    case 'shell': {
      const shellCommand = positionals.join(' ');
      if (!shellCommand) throw new Error('shell requires "<command>"');
      result = await callMethod({
        method: 'shell.exec',
        params: { command: shellCommand },
        timeoutSec: options.timeout ?? 60,
      });
      break;
    }
    case 'status':
      result = await callMethod({
        method: 'system.info',
        params: {},
        timeoutSec: options.timeout ?? 60,
      });
      break;
    case 'whoami':
      result = whoamiSummary(loadState());
      break;
    default:
      throw new Error(`unknown command: ${command}\n\n${USAGE}`);
  }
  console.log(JSON.stringify(result, null, 2));
}

if (process.argv[1] && fileURLToPath(import.meta.url) === fs.realpathSync(process.argv[1])) {
  main(process.argv.slice(2)).catch((err) => {
    console.error(
      JSON.stringify(
        { ok: false, error: { code: err.code ?? 'error', message: err.message } },
        null,
        2,
      ),
    );
    process.exitCode = 1;
  });
}
