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
// Timeout / retry safety (A5): a command timeout does NOT mean the
// command did not run — the agent may have executed it and the response
// may simply be late or lost. The client therefore never automatically
// retries a command (only idempotent long-poll GETs are retried on
// transient gateway errors), and a timeout error carries the command_id
// plus may_have_executed:true. Do not blindly retry a non-idempotent
// method (shell.exec, update.apply, writes) after a timeout: check the
// resulting state first. If a retry is safe, reuse the same command id
// (--command-id / {commandId}) so an agent that dedupes by command id
// can return its cached response instead of executing twice. Such a
// cached response must arrive under a FRESH response seq (same command
// id, optionally duplicate/cached:true); the client keeps strict
// response-seq monotonicity and will skip a replayed old seq. A cached
// response is surfaced as duplicate/cached in rawCall's return value;
// call()/CLI results are unchanged.
//
// Protocol v2 (forward secrecy, negotiated per client process/session):
//   Client sends on the v1 static mailbox, encrypted with static keys
//   (AAD "2bdesk/v1/c2a", envelope v1):
//     {"type":"hello","proto":2,"eph_pub":b64,"nonce":b64(16),"ts":ms,"seq":n}
//   Agent replies on the static mailbox:
//     {"type":"hello_ack","proto":2,"eph_pub":b64,"nonce":b64(16),
//      "hello_seq":n,"client_nonce":b64(16),...}
//     or {"type":"hello_reject","reason":...,"hello_seq":n,
//         "client_nonce":b64(16)}
//   The hello_seq/client_nonce echo correlates the ack to its hello:
//   acks for hellos queued in the relay during an agent outage are
//   skipped, not mistaken for the current hello's ack.
//   Derivation (must match agent src/state.rs derive_session_v2):
//     transcript = sha256("musedesk/transcript/v2" || client_pub ||
//       device_pub || client_eph_pub || agent_eph_pub || client_nonce ||
//       agent_nonce)
//     root = HKDF(static_shared || eph_shared, salt=transcript,
//                 info="musedesk/session-root/v2", 32)
//     epoch key(dir) = HKDF(root, salt=transcript,
//                 info="musedesk/{c2a|a2c}/v2/epoch/{epoch}", 32),
//                 epoch = floor((seq-1)/100)  (ratchet-lite rekey)
//     session mailboxes = hex(HKDF(root, salt=transcript,
//                 info="musedesk/mailbox/{agent|client}/v2", 32))
//   Session envelopes {v:2, seq, from, nonce, ct}, AAD
//   "musedesk/v2/c2a" / "musedesk/v2/a2c", seq nonce scheme, global seq.
//   Session expires after 1h on the agent; a new process re-hellos.
//   Fallback: hello_reject or timeout (min(--timeout,15s)) -> stay v1.
//   Opt out: env MUSEDESK_PROTOCOL=1 / --protocol 1.
//
// State (default ~/.config/musedesk/client.json, override with env
// MUSEDESK_CLIENT_STATE, legacy 2BDESK_CLIENT_STATE still honored) is
// written with mode 0600. If the new default path is absent but the old
// ~/.config/2bdesk/client.json exists, it is copied over (never deleted).
// State holds the client private key but never the shared secret: session
// keys are re-derived from client_priv + device_pub on every call. The
// pairing nonces are stored because the transcript (and therefore every
// session key and mailbox id) is derived from them.
//
// CLI (musedesk-client, version 0.3.2):
//   pair --relay URL --code CODE [--name Muse] [--api-key K] [--timeout 120]
//        (--relay-token T is the legacy alias for --api-key; the relay URL
//        may carry a path, e.g. https://relay.example.com/k/<key-id>, and
//        the credential is stored in the state field relay_token either
//        way — no state migration. whoami reports only the credential
//        type, "api-key" for mdk1.* keys and "token" otherwise, never
//        the value.)
//   call <method> [paramsJSON] [--timeout 60]
//   shell "<command>" [--timeout 60]     (method shell.exec, params {command})
//   status [--timeout 60]                (method system.info)
//   upload <local> <remote-path> [--timeout 60]     (file.write_chunk, 512KiB)
//   download <remote-path> <local> [--resume] [--timeout 60] (file.read_chunk)
//   screenshot [--monitor N|all] [--out file] [--timeout 60] (screen.capture)
//   monitors [--timeout 60]              (method screen.monitors)
//   update check|apply [--timeout 60|300] (update.check / update.apply)
//   chat poll [--since TS] [--json] [--timeout 60]  (chat.poll; pending user
//        messages printed human-readably, --json prints the raw result)
//   chat list [--timeout 60]             (chat.list)
//   chat reply --conv ID --text "..." [--timeout 60]
//                                        (chat.reply {conv_id, text};
//                                         --text - reads the text from stdin)
//   whoami                               (state summary, no secrets)
//   --json: chat poll raw JSON result; errors as pure JSON on stderr
//        (default: human line + JSON)
// Exit codes: 0 ok, 1 generic error, 3 correction_requested, 4 denied_by_user.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const CLIENT_VERSION = '0.3.2';
export const CHUNK_SIZE = 512 * 1024; // 512 KiB file transfer chunks
export const REKEY_EVERY = 100; // v2 ratchet-lite: rekey every N messages/direction
export const MAX_CALL_TIMEOUT_SEC = 900;
// State-lock staleness must exceed the longest single call (900s), or a
// waiter could steal the lock from a live 900s call and both processes
// would allocate the same seq (AEAD nonce reuse). The holder also
// heartbeats the lock mtime, so multi-chunk sessions longer than this
// are not stolen either; see withStateLock.
export const STATE_LOCK_STALE_MS = 960_000;
export const STATE_LOCK_WAIT_MS = 120_000;
const STATE_LOCK_HEARTBEAT_MS = 30_000;

const PAIR_MAILBOX_PREFIX = '2bdesk/pair-mailbox/v1';
const PAIR_KEY_INFO = '2bdesk/pair-key/v1';
const PAIR_AAD = '2bdesk-pair-v1';
const C2A_AAD = '2bdesk/v1/c2a';
const A2C_AAD = '2bdesk/v1/a2c';
export const V2_C2A_AAD = 'musedesk/v2/c2a';
export const V2_A2C_AAD = 'musedesk/v2/a2c';

/** Env lookup: MUSEDESK_* first, legacy 2BDESK_* as fallback. */
export function envFirst(...names) {
  for (const name of names) {
    if (process.env[name] !== undefined && process.env[name] !== '') return process.env[name];
  }
  return undefined;
}
// Fixed SPKI DER prefix for an X25519 public key; raw key is the last 32B.
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

export class RpcError extends Error {
  constructor(code, message, extra = {}) {
    super(message);
    this.name = 'RpcError';
    this.code = code;
    this.details = extra && typeof extra === 'object' ? extra : {};
    this.feedback = extractCorrectionFeedback(this.details) ?? undefined;
  }
}

/** User correction feedback, wherever the agent put it in the error object. */
export function extractCorrectionFeedback(error) {
  if (!error || typeof error !== 'object') return null;
  for (const value of [
    error.feedback,
    error.correction,
    error.correction_feedback,
    error.details?.feedback,
    error.details?.correction,
  ]) {
    if (typeof value === 'string' && value.length > 0) return value;
  }
  return null;
}

export const CORRECTION_HINT =
  'The user requested a correction instead of approving this. Fix the request ' +
  'according to the feedback above and resend it; do not retry it unchanged.';

/** Distinct exit codes so callers can branch without parsing text. */
export function exitCodeForError(err) {
  if (err?.code === 'correction_requested') return 3;
  if (err?.code === 'denied_by_user') return 4;
  return 1;
}

/** JSON error shape printed on stderr (feedback/hint preserved verbatim). */
export function formatErrorJson(err) {
  const error = { code: err?.code ?? 'error', message: err?.message ?? String(err) };
  if (err?.code === 'correction_requested') {
    error.correction_requested = true;
    if (err.feedback) error.feedback = err.feedback;
    error.hint = CORRECTION_HINT;
  }
  if (err?.code === 'denied_by_user') error.denied_by_user = true;
  if (err?.code === 'timeout') {
    // The command may have executed; see the A5 note at the top.
    error.may_have_executed = true;
    if (err.details?.command_id) error.command_id = err.details.command_id;
    if (err.details?.method) error.method = err.details.method;
    error.retry_hint =
      err.details?.retry_hint ??
      'Do not blindly retry a non-idempotent method after a timeout; ' +
        'check the resulting state first, or retry with the same --command-id.';
  }
  return { ok: false, error };
}

/** Human-readable stderr lines for correction/denied (JSON follows). */
export function formatErrorHuman(err) {
  if (err?.code === 'correction_requested') {
    const lines = ['CORRECTION REQUESTED BY USER: the request was not approved as-is.'];
    if (err.feedback) lines.push(`User feedback (verbatim): ${err.feedback}`);
    else if (err.message) lines.push(`User feedback: ${err.message}`);
    lines.push(CORRECTION_HINT);
    return lines.join('\n');
  }
  if (err?.code === 'denied_by_user') {
    return `DENIED BY USER: ${err.message || 'the user denied this request.'} Do not retry it unchanged.`;
  }
  if (err?.code === 'timeout') {
    return (
      'TIMEOUT: the command may have executed even though no response arrived. ' +
      'Do not blindly retry a non-idempotent method; check the resulting state first' +
      (err.details?.command_id
        ? `, or retry with the same --command-id ${err.details.command_id}.`
        : '.')
    );
  }
  return null;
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

/**
 * Protocol v2 session derivation; byte-for-byte mirror of the agent's
 * derive_session_v2 (src/state.rs).
 */
export function deriveSessionV2({
  staticShared,
  ephemeralShared,
  clientPubRaw,
  devicePubRaw,
  clientEphemeralPubRaw,
  agentEphemeralPubRaw,
  clientNonce,
  agentNonce,
}) {
  const transcript = sha256(
    Buffer.from('musedesk/transcript/v2', 'utf8'),
    clientPubRaw,
    devicePubRaw,
    clientEphemeralPubRaw,
    agentEphemeralPubRaw,
    clientNonce,
    agentNonce,
  );
  const ikm = Buffer.concat([staticShared, ephemeralShared]);
  const root = hkdf(ikm, transcript, 'musedesk/session-root/v2', 32);
  return {
    transcript,
    root,
    mailboxAgent: hkdf(root, transcript, 'musedesk/mailbox/agent/v2', 32).toString('hex'),
    mailboxClient: hkdf(root, transcript, 'musedesk/mailbox/client/v2', 32).toString('hex'),
  };
}

/** Epoch key for a direction; epoch = floor((seq-1)/100). */
export function epochKey(root, transcript, direction, epoch) {
  return hkdf(root, transcript, `musedesk/${direction}/v2/epoch/${epoch}`, 32);
}

export function v2EpochForSeq(seq) {
  return seq <= 1 ? 0 : Math.floor((seq - 1) / REKEY_EVERY);
}

/** Deterministic AEAD nonce for command/response seq: 4 zero bytes || u64 BE. */
export function seqNonce(seq) {
  const nonce = Buffer.alloc(12);
  nonce.writeBigUInt64BE(BigInt(seq), 4);
  return nonce;
}

export function encryptEnvelope(key, aad, plaintext, { seq, from, nonce, version = 1 }) {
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
    v: version,
    seq,
    from,
    nonce: nonce.toString('base64'),
    ct: ct.toString('base64'),
  };
}

/** Throws on any malformation or authentication failure. */
export function decryptEnvelope(key, aad, envelope, { sessionSeqNonce = false } = {}) {
  if (!envelope || (envelope.v !== 1 && envelope.v !== 2)) {
    throw new Error('unsupported envelope version');
  }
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

export function legacyStatePath() {
  return path.join(os.homedir(), '.config', '2bdesk', 'client.json');
}

export function newDefaultStatePath() {
  return path.join(os.homedir(), '.config', 'musedesk', 'client.json');
}

/**
 * Copy legacy ~/.config/2bdesk/client.json to the new musedesk path if the
 * new file is absent. The old file is never deleted or modified. Returns
 * true if a copy was made.
 */
export function migrateLegacyState(
  newPath = newDefaultStatePath(),
  oldPath = legacyStatePath(),
) {
  try {
    if (fs.existsSync(newPath) || !fs.existsSync(oldPath)) return false;
    fs.mkdirSync(path.dirname(newPath), { recursive: true, mode: 0o700 });
    fs.copyFileSync(oldPath, newPath, fs.constants.COPYFILE_EXCL);
    fs.chmodSync(newPath, 0o600);
    return true;
  } catch {
    return false; // raced creation / unreadable legacy file: loadState reports it
  }
}

export function defaultStatePath() {
  const fromEnv = envFirst('MUSEDESK_CLIENT_STATE', '2BDESK_CLIENT_STATE');
  if (fromEnv) return fromEnv;
  const statePath = newDefaultStatePath();
  migrateLegacyState(statePath);
  return statePath;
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

/** Credential type from its shape only; the value is never exposed. */
export function credentialType(credential) {
  if (typeof credential !== 'string' || credential.length === 0) return null;
  return credential.startsWith('mdk1.') ? 'api-key' : 'token';
}

/** State summary safe to print: no private key, credential, or nonces. */
export function whoamiSummary(state) {
  return {
    paired: true,
    relay: state.relay,
    credential: credentialType(state.relay_token),
    client_name: state.client_name ?? null,
    client_pub: state.client_pub,
    device_name: state.device_name ?? null,
    device_pub: state.device_pub,
    seq_out: state.seq_out ?? 0,
    seq_in: state.seq_in ?? 0,
    cursor: state.cursor ?? 0,
    client_version: CLIENT_VERSION,
    last_protocol: state.last_protocol ?? null,
  };
}

// ------------------------------------------------------------------ relay

/** Validate a relay base URL, preserving any path (e.g. /k/<key-id>). */
export function normalizeRelay(relay) {
  const url = new URL(relay);
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error(`relay URL must be http(s): ${relay}`);
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error('relay URL must not contain credentials, query or fragment');
  }
  const loopback = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(url.hostname);
  if (url.protocol === 'http:' && !loopback) {
    throw new Error('relay over the internet must be HTTPS (the relay credential would leak over HTTP)');
  }
  // Keep the path: an API key's dedicated URL is <origin>/k/<key-id>,
  // and mailbox requests append /v1/mailbox/... to it. Trailing
  // slashes are dropped so the append never doubles them.
  return url.origin + url.pathname.replace(/\/+$/, '');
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
        headers: {
          ...headers,
          host: url.host,
          ...(body !== undefined
            ? { 'content-length': Buffer.byteLength(body) }
            : {}),
        },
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

/**
 * True only for a Deepnote project host: hostname is exactly
 * deepnoteproject.com or a subdomain of it. A substring check would
 * also match evil-deepnoteproject.com, deepnoteproject.com.evil.example,
 * and URLs merely containing the string in path/query/userinfo.
 */
export function isDeepnoteRelay(relay) {
  let hostname;
  try {
    hostname = new URL(String(relay)).hostname.toLowerCase();
  } catch {
    return false;
  }
  return hostname === 'deepnoteproject.com' || hostname.endsWith('.deepnoteproject.com');
}

/** Deepnote gateway 504s on long polls; cap wait there. */
export function pollWaitCapSeconds(relay) {
  return isDeepnoteRelay(relay) ? 5 : 25;
}
export function isTransientRelayError(err) {
  return /relay responded (502|503|504)\b/.test(String(err?.message ?? err));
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
  let transientFailures = 0;
  for (;;) {
    const remainingMs = deadlineMs - Date.now();
    if (remainingMs <= 0) return { value: undefined, cursor };
    const waitSeconds = Math.max(
      0,
      Math.min(pollWaitCapSeconds(relay), Math.floor(remainingMs / 1000)),
    );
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
      // Transient gateway errors (Deepnote 504 etc.): keep cursor,
      // back off, retry until the deadline.
      if (isTransientRelayError(err) && Date.now() < deadlineMs) {
        const backoff = Math.min(5000, 1000 * 2 ** transientFailures++);
        await sleep(Math.min(backoff, Math.max(0, deadlineMs - Date.now())));
        continue;
      }
      throw err;
    }
    transientFailures = 0;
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
  apiKey,
  relayToken,
  timeoutSec = 120,
  statePath = defaultStatePath(),
} = {}) {
  // --api-key is preferred; --relay-token stays as the legacy alias.
  // Either way the credential lands in the state field relay_token.
  const credential = [apiKey, relayToken].find(
    (v) => typeof v === 'string' && v.length > 0,
  );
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
    version: 2,
    protocol: 2,
    client_version: CLIENT_VERSION,
  };
  await postEnvelope(
    relay,
    mailbox,
    encryptEnvelope(key, PAIR_AAD, hello, {
      seq: 0,
      from: 'client',
      nonce: crypto.randomBytes(12),
    }),
    credential,
  );

  const deadline = Date.now() + timeoutSec * 1000;
  const { value: accept } = await pollUntil(relay, mailbox, credential, 0, deadline, (envelope) => {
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
    ...(credential ? { relay_token: credential } : {}),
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
    client_version: CLIENT_VERSION,
    ...(accept.version ?? accept.protocol
      ? { device_protocol: accept.version ?? accept.protocol }
      : {}),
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
  return {
    shared,
    ...deriveSession(
      shared,
      Buffer.from(state.client_pub, 'base64'),
      Buffer.from(state.device_pub, 'base64'),
      Buffer.from(state.client_nonce, 'base64'),
      Buffer.from(state.device_nonce, 'base64'),
    ),
  };
}

/** Signal-0 liveness probe; EPERM means the pid exists but is not ours. */
export function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  if (pid === process.pid) return true;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err.code === 'EPERM';
  }
}

/**
 * Parse a state-lock file: JSON {pid, created_at_ms, token} written by
 * current clients. Legacy locks are empty/unparseable; pid/token are
 * then null and staleness falls back to the file mtime alone.
 */
export function parseStateLock(content, mtimeMs) {
  let pid = null;
  let createdAtMs = null;
  let token = null;
  try {
    const parsed = JSON.parse(content);
    if (Number.isInteger(parsed?.pid) && parsed.pid > 0) pid = parsed.pid;
    if (Number.isFinite(parsed?.created_at_ms)) createdAtMs = parsed.created_at_ms;
    if (typeof parsed?.token === 'string' && parsed.token) token = parsed.token;
  } catch { /* legacy or partially written lock */ }
  return {
    pid,
    createdAtMs,
    token,
    mtimeMs: Number.isFinite(mtimeMs) ? mtimeMs : null,
  };
}

/**
 * A lock may be stolen only when its holder is provably gone or silent:
 * the recorded pid is dead, OR the lock has not been heartbeated for
 * longer than staleMs (default 960s > the 900s max call timeout). A
 * live holder heartbeats the mtime, so neither a single 900s call nor
 * a longer multi-chunk session is ever stolen from. Age is measured
 * from mtime (last heartbeat), falling back to the recorded timestamp.
 */
export function stateLockIsStale(
  lock,
  { nowMs = Date.now(), staleMs = STATE_LOCK_STALE_MS, pidAlive = isPidAlive } = {},
) {
  if (!lock) return true;
  const lastSeenMs = lock.mtimeMs ?? lock.createdAtMs;
  if (lastSeenMs === null || nowMs - lastSeenMs > staleMs) return true;
  if (lock.pid !== null && !pidAlive(lock.pid)) return true;
  return false;
}

function readStateLockSnapshot(lockPath) {
  const stat = fs.statSync(lockPath);
  const content = fs.readFileSync(lockPath, 'utf8');
  return { stat, content, lock: parseStateLock(content, stat.mtimeMs) };
}

/**
 * Serialize concurrent CLI processes: two calls sharing one state file
 * would otherwise allocate the same seq (AEAD nonce reuse) and clobber
 * each other's cursor/seq progress. Options exist for tests; defaults
 * are the production values.
 */
export async function withStateLock(statePath, fn, options = {}) {
  const waitMs = options.waitMs ?? STATE_LOCK_WAIT_MS;
  const staleMs = options.staleMs ?? STATE_LOCK_STALE_MS;
  const heartbeatMs = options.heartbeatMs ?? STATE_LOCK_HEARTBEAT_MS;
  const pollMs = options.pollMs ?? 100;
  const pidAlive = options.pidAlive ?? isPidAlive;
  fs.mkdirSync(path.dirname(statePath), { recursive: true, mode: 0o700 });
  const lockPath = `${statePath}.lock`;
  const token = crypto.randomBytes(8).toString('hex');
  const deadline = Date.now() + waitMs;
  let fd;
  for (;;) {
    try {
      fd = fs.openSync(lockPath, 'wx', 0o600);
      try {
        fs.writeSync(
          fd,
          JSON.stringify({ pid: process.pid, created_at_ms: Date.now(), token }) + '\n',
        );
      } catch (err) {
        fs.closeSync(fd);
        try { fs.unlinkSync(lockPath); } catch { /* already gone */ }
        throw err;
      }
      break;
    } catch (err) {
      if (err.code !== 'EEXIST') throw err;
      let stoleStaleLock = false;
      try {
        const snapshot = readStateLockSnapshot(lockPath);
        if (stateLockIsStale(snapshot.lock, { staleMs, pidAlive })) {
          // Re-verify identity immediately before unlinking so a lock
          // freshly created by another waiter is not deleted instead.
          const again = readStateLockSnapshot(lockPath);
          if (
            again.stat.ino === snapshot.stat.ino &&
            again.content === snapshot.content &&
            again.stat.mtimeMs === snapshot.stat.mtimeMs
          ) {
            fs.unlinkSync(lockPath); // stale lock from a crashed/hung process
            stoleStaleLock = true;
          }
        }
      } catch { /* raced removal; retry after the poll sleep */ }
      if (stoleStaleLock) continue;
      if (Date.now() >= deadline) {
        throw new Error('another musedesk client call is in progress');
      }
      await sleep(Math.min(pollMs, Math.max(0, deadline - Date.now())));
    }
  }
  // Heartbeat: refresh mtime while held (only if the lock is still
  // ours), so long sessions are never mistaken for stale.
  const heartbeat = setInterval(() => {
    try {
      const { lock } = readStateLockSnapshot(lockPath);
      if (lock.token !== token) {
        clearInterval(heartbeat); // stolen/replaced; leave it alone
        return;
      }
      const now = new Date();
      fs.utimesSync(lockPath, now, now);
    } catch { /* lock vanished; release path handles it */ }
  }, heartbeatMs);
  heartbeat.unref?.();
  try {
    return await fn();
  } finally {
    clearInterval(heartbeat);
    fs.closeSync(fd);
    try {
      // Only remove our own lock; if it was stolen and recreated, the
      // file now belongs to another process.
      if (readStateLockSnapshot(lockPath).lock.token === token) {
        fs.unlinkSync(lockPath);
      }
    } catch { /* already gone */ }
  }
}

/**
 * Validate/normalize a caller-supplied command id (hex16, the same
 * shape the client generates). Returns null when none was supplied.
 */
export function normalizeCommandId(commandId) {
  if (commandId === undefined || commandId === null) return null;
  const normalized = String(commandId).toLowerCase();
  if (!/^[0-9a-f]{16}$/.test(normalized)) {
    throw new Error('--command-id must be 16 hex characters');
  }
  return normalized;
}

/**
 * One locked client session: v2 is negotiated once (lazily, on the first
 * command) and reused for every command in the session, so multi-chunk
 * transfers pay one hello. Ephemeral keys live only in this object.
 */
export class ClientSession {
  constructor({ state, statePath, protocol, helloTimeoutSec } = {}) {
    this.state = state;
    this.statePath = statePath;
    this.v1 = sessionFromState(state);
    this.v2 = null;
    this.v2Tried = false;
    const envProtocol = envFirst('MUSEDESK_PROTOCOL', '2BDESK_PROTOCOL');
    this.protocol = protocol ?? (envProtocol ? Number(envProtocol) : 2);
    const envHello = envFirst('MUSEDESK_HELLO_TIMEOUT', '2BDESK_HELLO_TIMEOUT');
    this.helloTimeoutSec =
      helloTimeoutSec ?? (envHello ? Number(envHello) : undefined);
    this.epochCache = {
      c2a: { epoch: 0, key: null },
      a2c: { epoch: 0, key: null },
    };
  }

  /** Epoch key for a direction/seq (epoch = floor((seq-1)/100)). */
  keyFor(direction, seq) {
    if (!this.v2) return null;
    const epoch = v2EpochForSeq(seq);
    const cache = this.epochCache[direction];
    if (cache.key === null || cache.epoch !== epoch) {
      cache.key = epochKey(this.v2.root, this.v2.transcript, direction, epoch);
      cache.epoch = epoch;
    }
    return cache.key;
  }

  async ensureV2(timeoutSec) {
    if (this.v2Tried || this.protocol === 1) return;
    this.v2Tried = true;
    const helloTimeoutSec =
      this.helloTimeoutSec !== undefined &&
      Number.isFinite(this.helloTimeoutSec) &&
      this.helloTimeoutSec > 0
        ? this.helloTimeoutSec
        : Math.min(timeoutSec, 15);
    const { state, statePath } = this;
    const ephemeral = generateX25519KeyPair();
    const clientNonce = crypto.randomBytes(16);
    state.seq_out += 1;
    const seq = state.seq_out;
    saveState(state, statePath);
    const hello = {
      type: 'hello',
      proto: 2,
      eph_pub: ephemeral.publicRaw.toString('base64'),
      nonce: clientNonce.toString('base64'),
      ts: Date.now(),
      seq,
    };
    try {
      await postEnvelope(
        state.relay,
        this.v1.mailboxAgent,
        encryptEnvelope(this.v1.kC2A, C2A_AAD, hello, {
          seq,
          from: 'client',
          nonce: seqNonce(seq),
        }),
        state.relay_token,
      );
      const deadline = Date.now() + helloTimeoutSec * 1000;
      const { value: ack, cursor } = await pollUntil(
        state.relay,
        this.v1.mailboxClient,
        state.relay_token,
        state.cursor,
        deadline,
        (env) => {
          if (env?.from !== 'agent' || env.v !== 1) return undefined;
          let msg;
          try {
            msg = decryptEnvelope(this.v1.kA2C, A2C_AAD, env, { sessionSeqNonce: true });
          } catch {
            return undefined;
          }
          if (msg.seq !== env.seq) return undefined;
          if (!Number.isInteger(msg.seq) || msg.seq <= state.seq_in) return undefined;
          state.seq_in = msg.seq;
          if (msg.type === 'hello_ack' || msg.type === 'hello_reject') {
            // Correlation: after an agent outage, acks for hellos queued
            // in the relay sit ahead of this hello's ack. Accepting one
            // derives a session from the wrong ephemeral keys and the
            // command goes to a mailbox nobody polls. Agents echo the
            // hello seq + client nonce; skip acks that are not ours.
            // Acks without the echo come from older agents: accept.
            const correlated =
              msg.hello_seq === undefined && msg.client_nonce === undefined
                ? true
                : msg.hello_seq === seq &&
                  msg.client_nonce === clientNonce.toString('base64');
            if (correlated) return msg;
          }
          return undefined;
        },
      );
      state.cursor = cursor;
      if (!ack || ack.type !== 'hello_ack' || ack.proto !== 2) {
        throw new Error(ack?.reason ?? 'agent did not ack v2 hello');
      }
      const agentEphemeralPubRaw = Buffer.from(ack.eph_pub ?? '', 'base64');
      const agentNonce = Buffer.from(ack.nonce ?? '', 'base64');
      if (agentEphemeralPubRaw.length !== 32 || agentNonce.length !== 16) {
        throw new Error('bad hello_ack');
      }
      const ephemeralShared = deriveSharedSecret(ephemeral.privateKey, agentEphemeralPubRaw);
      this.v2 = deriveSessionV2({
        staticShared: this.v1.shared,
        ephemeralShared,
        clientPubRaw: Buffer.from(state.client_pub, 'base64'),
        devicePubRaw: Buffer.from(state.device_pub, 'base64'),
        clientEphemeralPubRaw: ephemeral.publicRaw,
        agentEphemeralPubRaw,
        clientNonce,
        agentNonce,
      });
      this.v2Cursor = 0;
      state.last_protocol = 2;
    } catch {
      // Old agent (no hello handling), reject, or timeout: stay on v1.
      this.v2 = null;
      state.last_protocol = 1;
    }
    saveState(state, statePath);
  }

  async call(method, params = {}, timeoutSec = 60, { commandId } = {}) {
    if (!(timeoutSec > 0) || timeoutSec > MAX_CALL_TIMEOUT_SEC) {
      throw new Error(`--timeout must be between 1 and ${MAX_CALL_TIMEOUT_SEC} seconds`);
    }
    normalizeCommandId(commandId); // validate before hello/seq allocation
    await this.ensureV2(timeoutSec);
    return (await this.rawCall(method, params, timeoutSec, { commandId })).result;
  }

  async rawCall(method, params, timeoutSec, { forceV1 = false, commandId } = {}) {
    const { state, statePath } = this;
    const useV2 = !forceV1 && this.v2 !== null;
    // Default: a fresh id per call. A caller retrying after a timeout
    // may pass the original id so an agent deduping by command id can
    // return its cached response instead of executing twice (A5). The
    // client itself never retries a command automatically.
    const id = normalizeCommandId(commandId) ?? crypto.randomBytes(8).toString('hex');

    // Consume and persist the outgoing seq BEFORE sending: reusing a seq
    // would reuse the AEAD nonce and be rejected by the agent.
    state.seq_out += 1;
    const seq = state.seq_out;
    saveState(state, statePath);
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
    const envelope = useV2
      ? encryptEnvelope(this.keyFor('c2a', seq), V2_C2A_AAD, command, {
          seq,
          from: 'client',
          nonce: seqNonce(seq),
          version: 2,
        })
      : encryptEnvelope(this.v1.kC2A, C2A_AAD, command, {
          seq,
          from: 'client',
          nonce: seqNonce(seq),
        });
    await postEnvelope(
      state.relay,
      useV2 ? this.v2.mailboxAgent : this.v1.mailboxAgent,
      envelope,
      state.relay_token,
    );

    const deadline = Date.now() + timeoutSec * 1000;
    let outcome;
    try {
      const { value, cursor } = await pollUntil(
        state.relay,
        useV2 ? this.v2.mailboxClient : this.v1.mailboxClient,
        state.relay_token,
        useV2 ? (this.v2Cursor ?? 0) : state.cursor,
        deadline,
        (env) => {
          if (env?.from !== 'agent') return undefined;
          // Dispatch on envelope version: v2 only decrypts inside the
          // session that negotiated it; stale v2 replies from an earlier
          // process are skipped (their ephemeral keys are gone).
          let key;
          let aad;
          if (env.v === 2) {
            if (!this.v2) return undefined;
            key = this.keyFor('a2c', env.seq);
            if (!key) return undefined;
            aad = V2_A2C_AAD;
          } else if (env.v === 1) {
            key = this.v1.kA2C;
            aad = A2C_AAD;
          } else {
            return undefined;
          }
          let msg;
          try {
            msg = decryptEnvelope(key, aad, env, { sessionSeqNonce: true });
          } catch {
            return undefined; // undecryptable: skip
          }
          if (msg.type !== 'response') return undefined;
          if (msg.seq !== env.seq) return undefined;
          // Replay/stale protection: response seq must strictly increase.
          if (!Number.isInteger(msg.seq) || msg.seq <= state.seq_in) return undefined;
          state.seq_in = msg.seq;
          if (msg.id !== id) return undefined; // response to an earlier call
          return msg;
        },
      );
      if (useV2) this.v2Cursor = cursor;
      else state.cursor = cursor;
      outcome = value;
    } finally {
      // Persist seq_in/cursor progress even on timeout or error.
      saveState(state, statePath);
    }

    if (!outcome) {
      // A5: no automatic retry — the command may have executed. Surface
      // the id so a deliberate retry can reuse it for agent-side dedup.
      throw new RpcError(
        'timeout',
        `timed out after ${timeoutSec}s waiting for ${method} response`,
        {
          method,
          command_id: id,
          seq,
          may_have_executed: true,
          retry_hint:
            'Do not blindly retry a non-idempotent method after a timeout; ' +
            `check the resulting state first, or retry with the same --command-id ${id}.`,
        },
      );
    }
    // Agent dedup: a cached response to a duplicate command id. It is
    // accepted like any response (fresh response seq, matching id —
    // enforced above) and merely flagged for the caller.
    const duplicate = Boolean(outcome.duplicate ?? outcome.cached ?? outcome.deduped);
    if (outcome.ok) {
      return {
        result: outcome.result ?? null,
        seq,
        responseSeq: outcome.seq,
        protocol: useV2 ? 2 : 1,
        commandId: id,
        ...(duplicate ? { duplicate: true, cached: true } : {}),
      };
    }
    const error = { ...(outcome.error ?? {}), ...(duplicate ? { duplicate: true, cached: true } : {}) };
    const rpcError = new RpcError(
      error.code ?? 'agent_error',
      error.message ?? `${method} failed`,
      error,
    );
    if (rpcError.code === 'correction_requested' && !rpcError.feedback) {
      rpcError.feedback = rpcError.message;
    }
    throw rpcError;
  }
}

export async function withSession(args = {}, fn) {
  const statePath = args.statePath ?? defaultStatePath();
  return withStateLock(statePath, async () => {
    const state = args.state ?? loadState(statePath);
    const session = new ClientSession({
      state,
      statePath,
      protocol: args.protocol,
      helloTimeoutSec: args.helloTimeoutSec,
    });
    return fn(session);
  });
}

export async function callMethod(args = {}) {
  return withSession(args, (session) =>
    session.call(args.method, args.params ?? {}, args.timeoutSec ?? 60, {
      commandId: args.commandId,
    }),
  );
}

// -------------------------------------------------------- chunked transfer

export function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('error', reject);
    stream.on('end', () => resolve(hash.digest('hex')));
  });
}

async function verifyRemoteHash(session, remotePath, localSha256, timeoutSec) {
  const result = await session.call('file.hash', { path: remotePath }, timeoutSec);
  const remoteSha256 = (
    result?.sha256 ??
    result?.hash ??
    result?.sha256_hex ??
    ''
  ).toLowerCase();
  if (!remoteSha256) {
    throw new RpcError('hash_unavailable', `file.hash for ${remotePath} returned no sha256`);
  }
  if (remoteSha256 !== localSha256.toLowerCase()) {
    throw new RpcError(
      'hash_mismatch',
      `SHA-256 mismatch for ${remotePath}: local ${localSha256}, remote ${remoteSha256}`,
      { local_sha256: localSha256, remote_sha256: remoteSha256 },
    );
  }
  return remoteSha256;
}

function progressEvent(direction, transferred, total) {
  return {
    direction,
    transferred,
    total: total ?? null,
    percent: total ? Math.floor((transferred / total) * 100) : total === 0 ? 100 : null,
  };
}

async function uploadWithSession(
  session,
  { localPath, remotePath, timeoutSec = 60, onProgress, chunkSize = CHUNK_SIZE },
) {
  const fd = fs.openSync(localPath, 'r');
  const hash = crypto.createHash('sha256');
  let size;
  let offset = 0;
  let chunks = 0;
  try {
    size = fs.fstatSync(fd).size;
    // Empty file still sends one truncate chunk so the remote is created.
    while (offset < size || chunks === 0) {
      const length = Math.min(chunkSize, size - offset);
      const buffer = Buffer.alloc(length);
      let read = 0;
      while (read < length) {
        const n = fs.readSync(fd, buffer, read, length - read, offset + read);
        if (n === 0) throw new Error(`local file ${localPath} shrank during upload`);
        read += n;
      }
      hash.update(buffer);
      const result = await session.call(
        'file.write_chunk',
        {
          path: remotePath,
          offset,
          data_b64: buffer.toString('base64'),
          truncate: offset === 0, // restart cleanly, never append to stale data
        },
        timeoutSec,
      );
      if (typeof result?.written === 'number' && result.written !== length) {
        throw new RpcError(
          'protocol_error',
          `file.write_chunk wrote ${result.written} of ${length} bytes at offset ${offset}`,
        );
      }
      if (typeof result?.size === 'number' && result.size !== offset + length) {
        throw new RpcError(
          'protocol_error',
          `file.write_chunk size ${result.size}, expected ${offset + length}`,
        );
      }
      offset += length;
      chunks += 1;
      onProgress?.(progressEvent('upload', offset, size));
    }
  } finally {
    fs.closeSync(fd);
  }
  const localSha256 = hash.digest('hex');
  const remoteSha256 = await verifyRemoteHash(session, remotePath, localSha256, timeoutSec);
  return {
    ok: true,
    direction: 'upload',
    local: localPath,
    remote: remotePath,
    size,
    chunks,
    sha256: remoteSha256,
    verified: true,
    protocol: session.v2 ? 2 : 1,
  };
}

export async function uploadFile(args = {}) {
  return withSession(args, (session) => uploadWithSession(session, args));
}

async function downloadWithSession(
  session,
  { remotePath, localPath, resume = false, timeoutSec = 60, onProgress, chunkSize = CHUNK_SIZE },
) {
  let offset = 0;
  if (resume && fs.existsSync(localPath)) offset = fs.statSync(localPath).size;
  const resumedFrom = offset;

  const fetchChunk = (at) =>
    session.call('file.read_chunk', { path: remotePath, offset: at, length: chunkSize }, timeoutSec);

  // Fetch the first chunk before touching the local file, so a missing
  // remote (or a resume offset past the remote end) cannot truncate it.
  let pending = await fetchChunk(offset);
  if (typeof pending?.size === 'number' && pending.size < offset) {
    throw new RpcError(
      'resume_mismatch',
      `local file is ${offset} bytes but remote ${remotePath} is ${pending.size} bytes; ` +
        'rerun download without --resume to restart',
    );
  }

  fs.mkdirSync(path.dirname(path.resolve(localPath)), { recursive: true });
  const fd = fs.openSync(localPath, resume && resumedFrom > 0 ? 'r+' : 'w+');
  let total = null;
  let chunks = 0;
  try {
    for (;;) {
      const result = pending ?? (await fetchChunk(offset));
      pending = null;
      const data = Buffer.from(result?.data_b64 ?? result?.data ?? '', 'base64');
      if (typeof result?.size === 'number') total = result.size;
      if (total !== null && total < offset) {
        throw new RpcError('resume_mismatch', `remote ${remotePath} shrank during download`);
      }
      const nextOffset =
        typeof result?.next_offset === 'number' ? result.next_offset : offset + data.length;
      if (nextOffset !== offset + data.length) {
        throw new RpcError(
          'protocol_error',
          `file.read_chunk next_offset ${nextOffset}, expected ${offset + data.length}`,
        );
      }
      if (data.length > 0) fs.writeSync(fd, data, 0, data.length, offset);
      offset = nextOffset;
      if (data.length > 0 || chunks === 0) chunks += 1;
      onProgress?.(progressEvent('download', offset, total));
      if (result?.eof) break;
      if (data.length === 0) {
        if (total !== null && offset >= total) break;
        throw new RpcError(
          'incomplete_transfer',
          `file.read_chunk returned no data at offset ${offset} before EOF; ` +
            'rerun with --resume to continue',
        );
      }
      if (total !== null && offset >= total) break;
    }
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  const localSha256 = await sha256File(localPath);
  const remoteSha256 = await verifyRemoteHash(session, remotePath, localSha256, timeoutSec);
  return {
    ok: true,
    direction: 'download',
    remote: remotePath,
    local: localPath,
    size: total ?? offset,
    chunks,
    resumed_from: resumedFrom,
    sha256: remoteSha256,
    verified: true,
    protocol: session.v2 ? 2 : 1,
  };
}

export async function downloadFile(args = {}) {
  return withSession(args, (session) => downloadWithSession(session, args));
}

/** screen.capture with optional monitor; --out writes the image bytes. */
export async function takeScreenshot(args = {}) {
  return withSession(args, async (session) => {
    const params = {};
    if (args.monitor !== undefined) params.monitor = args.monitor;
    const result = await session.call('screen.capture', params, args.timeoutSec ?? 60);
    if (!args.outPath) return result;
    const dataB64 = result?.data_b64 ?? result?.data;
    if (!dataB64) throw new RpcError('protocol_error', 'screen.capture returned no data_b64');
    const bytes = Buffer.from(dataB64, 'base64');
    fs.mkdirSync(path.dirname(path.resolve(args.outPath)), { recursive: true });
    fs.writeFileSync(args.outPath, bytes);
    const { data_b64: _dropped, data: _droppedData, ...summary } = result;
    return { ok: true, ...summary, out: args.outPath, bytes: bytes.length };
  });
}

// -------------------------------------------------------------------- CLI

const USAGE = `Muse Desk client ${CLIENT_VERSION} (musedesk-client)

Usage:
  musedesk-client pair --relay URL --code CODE [--name Muse] [--api-key K] [--timeout 120]
  musedesk-client call <method> [paramsJSON] [--timeout 60]
  musedesk-client shell "<command>" [--timeout 60]
  musedesk-client status [--timeout 60]
  musedesk-client upload <local> <remote-path> [--timeout 60]
  musedesk-client download <remote-path> <local> [--resume] [--timeout 60]
  musedesk-client screenshot [--monitor N|all] [--out file] [--timeout 60]
  musedesk-client monitors [--timeout 60]
  musedesk-client update check [--timeout 60]
  musedesk-client update apply [--timeout 300]
  musedesk-client chat poll [--since TS] [--json] [--timeout 60]
  musedesk-client chat list [--timeout 60]
  musedesk-client chat reply --conv ID --text "..." [--timeout 60]
  musedesk-client whoami
  musedesk-client --version

pair: --api-key K is the relay credential (an mdk1.* API key; use it with
the key's dedicated relay URL, e.g. --relay https://relay.example.com/k/<key-id>).
--relay-token T is the legacy alias and still works; --api-key wins when both
are given (env: MUSEDESK_API_KEY, then MUSEDESK_RELAY_TOKEN). The credential
is stored in the state field relay_token either way; whoami shows only its
type ("api-key" or "token"), never the value.
Upload/download transfer in 512KiB chunks (file.write_chunk/file.read_chunk)
and verify the final SHA-256 against file.hash; --timeout is per chunk.
download --resume continues from the existing local file size.
screenshot --monitor takes a monitor index or "all" (screen.monitors lists them).
chat poll calls chat.poll and prints pending user messages human-readably
(conversation id, title if present, text, time); --since TS (unix
milliseconds or an ISO date) asks only for messages after TS, and --json
prints the raw chat.poll result instead. chat list (chat.list) and
chat reply (chat.reply {conv_id, text}) print JSON like the other commands;
chat reply --text - reads the reply text from stdin.

Options: --json (chat poll: raw JSON result; errors as pure JSON on stderr),
--protocol 1|2 (1 = no v2 hello), --state PATH, --command-id HEX16
(call/shell/status/monitors/update/chat: reuse a timed-out command's id so
the agent can dedupe instead of
re-executing; a timeout may mean the command already ran — do not blindly
retry non-idempotent methods).
State: env MUSEDESK_CLIENT_STATE (legacy 2BDESK_CLIENT_STATE honored) or
~/.config/musedesk/client.json (mode 0600; a legacy ~/.config/2bdesk/
client.json is copied over if the new file is absent, never deleted).
Exit codes: 0 ok, 1 error, 3 correction_requested, 4 denied_by_user.`;

export function parseArgs(args) {
  const options = {};
  const positionals = [];
  const known = {
    '--relay': 'relay',
    '--code': 'code',
    '--name': 'name',
    '--api-key': 'apiKey',
    '--relay-token': 'relayToken',
    '--timeout': 'timeout',
    '--monitor': 'monitor',
    '--out': 'out',
    '--protocol': 'protocol',
    '--state': 'state',
    '--command-id': 'commandId',
    '--since': 'since',
    '--conv': 'conv',
    '--text': 'text',
  };
  const flags = { '--resume': 'resume', '--json': 'json' };
  let literal = false;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (!literal && arg === '--') {
      literal = true;
    } else if (!literal && arg in flags) {
      options[flags[arg]] = true;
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
  if (options.protocol !== undefined) {
    options.protocol = Number(options.protocol);
    if (options.protocol !== 1 && options.protocol !== 2) {
      throw new Error('--protocol must be 1 or 2');
    }
  }
  if (options.monitor !== undefined && options.monitor !== 'all') {
    const monitor = Number(options.monitor);
    if (!Number.isInteger(monitor) || monitor < 0) {
      throw new Error('--monitor must be a non-negative integer or "all"');
    }
    options.monitor = monitor;
  }
  if (options.since !== undefined) {
    // chat poll --since TS: a unix-ms number is passed through as a
    // number; an ISO date is converted to unix ms.
    const raw = String(options.since).trim();
    const numeric = raw === '' ? NaN : Number(raw);
    const since = Number.isFinite(numeric) ? numeric : Date.parse(raw);
    if (!Number.isFinite(since) || since < 0) {
      throw new Error('--since must be a non-negative timestamp (unix milliseconds or ISO date)');
    }
    options.since = since;
  }
  return { options, positionals };
}

function printProgress({ direction, transferred, total, percent }) {
  const suffix = total === null ? '' : `/${total} bytes (${percent}%)`;
  console.error(`${direction}: ${transferred}${suffix || ' bytes'}`);
}

// ------------------------------------------------------------- chat (CLI)

// First present, non-empty field among `names` (agent result shapes for
// chat.* are read leniently; --json always shows the raw result).
function chatField(obj, names) {
  if (!obj || typeof obj !== 'object') return undefined;
  for (const name of names) {
    const value = obj[name];
    if (value !== undefined && value !== null && value !== '') return value;
  }
  return undefined;
}

function chatText(message) {
  const text = chatField(message, ['text', 'message', 'body', 'content']);
  return typeof text === 'string' ? text : undefined;
}

/**
 * Pending messages from a chat.poll result, or null when the shape is
 * not recognized (the caller then falls back to raw JSON rather than
 * hiding anything). Accepts a bare array, {messages|pending|items:[...]},
 * {conversations:[{id, title, messages:[...]}]}, or a single message.
 */
function chatMessageList(result) {
  if (result === null || result === undefined) return [];
  if (Array.isArray(result)) return result;
  if (typeof result !== 'object') return null;
  for (const key of ['messages', 'pending', 'items']) {
    if (Array.isArray(result[key])) return result[key];
  }
  if (Array.isArray(result.conversations)) {
    const messages = [];
    for (const conv of result.conversations) {
      const convId = chatField(conv, ['conv_id', 'conversation_id', 'id']);
      const title = chatField(conv, ['title', 'conv_title', 'conversation_title']);
      if (Array.isArray(conv?.messages)) {
        for (const message of conv.messages) {
          messages.push({
            ...message,
            conv_id: chatField(message, ['conv_id', 'conversation_id']) ?? convId,
            title: chatField(message, ['title', 'conv_title']) ?? title,
          });
        }
      } else if (chatText(conv) !== undefined) {
        messages.push({ ...conv, conv_id: convId, title });
      }
    }
    return messages;
  }
  if (chatText(result) !== undefined) return [result];
  if (result.ok === true && Object.keys(result).length === 1) return [];
  return null;
}

function formatChatTime(value) {
  if (value === undefined) return undefined;
  const numeric =
    typeof value === 'number'
      ? value
      : typeof value === 'string' && value.trim() !== '' && Number.isFinite(Number(value))
        ? Number(value)
        : NaN;
  if (Number.isFinite(numeric)) {
    // Unix seconds vs milliseconds (protocol ts/exp are milliseconds).
    const ms = Math.abs(numeric) < 1e11 ? numeric * 1000 : numeric;
    const date = new Date(ms);
    if (!Number.isNaN(date.getTime())) return date.toISOString();
  }
  return String(value);
}

/**
 * Human-readable chat.poll output: one block per pending user message
 * with conversation id, title (if present), time, and the text.
 */
export function formatChatPoll(result) {
  const messages = chatMessageList(result);
  if (messages === null) return JSON.stringify(result ?? null, null, 2);
  if (messages.length === 0) return 'No pending messages.';
  const blocks = messages.map((message) => {
    if (typeof message === 'string') return message;
    const convId = chatField(message, [
      'conv_id',
      'conversation_id',
      'convId',
      'conversationId',
    ]);
    const title = chatField(message, [
      'title',
      'conv_title',
      'conversation_title',
      'conversationTitle',
    ]);
    const time = formatChatTime(
      chatField(message, ['ts', 'timestamp', 'created_at', 'createdAt', 'sent_at', 'time']),
    );
    const heading = [
      convId !== undefined ? `[${convId}]` : null,
      title !== undefined ? String(title) : null,
    ]
      .filter(Boolean)
      .join(' ');
    const header = [heading || null, time ?? null].filter(Boolean).join(' — ');
    const text = chatText(message) ?? '';
    return header ? `${header}\n${text}` : text;
  });
  return `${messages.length} pending message${messages.length === 1 ? '' : 's'}:\n\n${blocks.join('\n\n')}`;
}

/** Reply text from stdin (--text -); one trailing newline is stripped. */
async function readStdinText() {
  let text = '';
  process.stdin.setEncoding('utf8');
  for await (const chunk of process.stdin) text += chunk;
  return text.replace(/\r\n$|\n$|\r$/, '');
}

async function main(argv) {
  const [command, ...rest] = argv;
  if (!command || command === '--help' || command === '-h' || command === 'help') {
    console.log(USAGE);
    if (!command) process.exitCode = 1;
    return;
  }
  if (command === '--version' || command === '-V' || command === 'version') {
    console.log(`musedesk-client ${CLIENT_VERSION}`);
    return;
  }
  const { options, positionals } = parseArgs(rest);
  const sessionArgs = {
    ...(options.state ? { statePath: options.state } : {}),
    ...(options.protocol ? { protocol: options.protocol } : {}),
  };

  let result;
  switch (command) {
    case 'pair': {
      if (!options.relay) throw new Error('pair requires --relay URL');
      if (!options.code) throw new Error('pair requires --code CODE');
      const state = await pair({
        relay: options.relay,
        code: options.code,
        name: options.name ?? 'Muse',
        apiKey: options.apiKey ?? envFirst('MUSEDESK_API_KEY'),
        relayToken:
          options.relayToken ?? envFirst('MUSEDESK_RELAY_TOKEN', '2BDESK_RELAY_TOKEN'),
        timeoutSec: options.timeout ?? 120,
        ...(options.state ? { statePath: options.state } : {}),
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
      result = await callMethod({
        ...sessionArgs,
        method,
        params,
        timeoutSec: options.timeout ?? 60,
        commandId: options.commandId,
      });
      break;
    }
    case 'shell': {
      const shellCommand = positionals.join(' ');
      if (!shellCommand) throw new Error('shell requires "<command>"');
      result = await callMethod({
        ...sessionArgs,
        method: 'shell.exec',
        params: { command: shellCommand },
        timeoutSec: options.timeout ?? 60,
        commandId: options.commandId,
      });
      break;
    }
    case 'status':
      result = await callMethod({
        ...sessionArgs,
        method: 'system.info',
        params: {},
        timeoutSec: options.timeout ?? 60,
        commandId: options.commandId,
      });
      break;
    case 'upload': {
      const [localPath, remotePath] = positionals;
      if (!localPath || !remotePath) throw new Error('upload requires <local> <remote-path>');
      result = await uploadFile({
        ...sessionArgs,
        localPath,
        remotePath,
        timeoutSec: options.timeout ?? 60,
        onProgress: printProgress,
      });
      break;
    }
    case 'download': {
      const [remotePath, localPath] = positionals;
      if (!remotePath || !localPath) {
        throw new Error('download requires <remote-path> <local> [--resume]');
      }
      result = await downloadFile({
        ...sessionArgs,
        remotePath,
        localPath,
        resume: options.resume ?? false,
        timeoutSec: options.timeout ?? 60,
        onProgress: printProgress,
      });
      break;
    }
    case 'screenshot':
      result = await takeScreenshot({
        ...sessionArgs,
        monitor: options.monitor,
        outPath: options.out,
        timeoutSec: options.timeout ?? 60,
      });
      break;
    case 'monitors':
      result = await callMethod({
        ...sessionArgs,
        method: 'screen.monitors',
        params: {},
        timeoutSec: options.timeout ?? 60,
        commandId: options.commandId,
      });
      break;
    case 'update': {
      const [subcommand] = positionals;
      if (subcommand !== 'check' && subcommand !== 'apply') {
        throw new Error('update requires "check" or "apply"');
      }
      result = await callMethod({
        ...sessionArgs,
        method: `update.${subcommand}`,
        params: {},
        timeoutSec: options.timeout ?? (subcommand === 'apply' ? 300 : 60),
        commandId: options.commandId,
      });
      break;
    }
    case 'chat': {
      const [subcommand, ...extra] = positionals;
      if (subcommand !== 'poll' && subcommand !== 'list' && subcommand !== 'reply') {
        throw new Error('chat requires "poll", "list", or "reply"');
      }
      if (extra.length > 0) {
        throw new Error(`chat ${subcommand} takes no arguments: ${extra.join(' ')}`);
      }
      if (subcommand === 'poll') {
        result = await callMethod({
          ...sessionArgs,
          method: 'chat.poll',
          params: options.since !== undefined ? { since_ts: options.since } : {},
          timeoutSec: options.timeout ?? 60,
          commandId: options.commandId,
        });
        if (!options.json) {
          console.log(formatChatPoll(result));
          return;
        }
      } else if (subcommand === 'list') {
        result = await callMethod({
          ...sessionArgs,
          method: 'chat.list',
          params: {},
          timeoutSec: options.timeout ?? 60,
          commandId: options.commandId,
        });
      } else {
        if (!options.conv) throw new Error('chat reply requires --conv <id>');
        if (options.text === undefined) {
          throw new Error('chat reply requires --text "..." (or --text - to read from stdin)');
        }
        const text = options.text === '-' ? await readStdinText() : options.text;
        if (!text.trim()) {
          throw new Error('chat reply requires non-empty --text "..." (or --text - to read from stdin)');
        }
        result = await callMethod({
          ...sessionArgs,
          method: 'chat.reply',
          params: { conv_id: options.conv, text },
          timeoutSec: options.timeout ?? 60,
          commandId: options.commandId,
        });
      }
      break;
    }
    case 'whoami':
      result = whoamiSummary(loadState(options.state ?? defaultStatePath()));
      break;
    default:
      throw new Error(`unknown command: ${command}\n\n${USAGE}`);
  }
  console.log(JSON.stringify(result, null, 2));
}

if (process.argv[1] && fileURLToPath(import.meta.url) === fs.realpathSync(process.argv[1])) {
  const jsonOnly = process.argv.includes('--json');
  main(process.argv.slice(2)).catch((err) => {
    const human = formatErrorHuman(err);
    if (human && !jsonOnly) console.error(human);
    console.error(JSON.stringify(formatErrorJson(err), null, 2));
    process.exitCode = exitCodeForError(err);
  });
}
