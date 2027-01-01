// Phone PWA for Muse Desk, served by the relay Worker at GET /app.
//
// The phone is its OWN paired client: it generates its own X25519
// keypair, pairs with the code shown in the PC panel (name "Phone" by
// default) and starts at the agent's Observe tier like every new
// client. Raising the tier, approving Confirm-class commands
// (shell.exec etc.) and revoking the client all stay on the PC
// panel/popup — the phone can request, never approve. Nothing here
// weakens the agent-side approval tiers.
//
// Protocol (byte-for-byte the v1 static-mailbox protocol of
// client/musedesk-client.mjs and src/net.rs; v2 ephemeral sessions are
// NOT implemented on the phone — documented limitation, so there is no
// forward secrecy for phone traffic: whoever obtains the phone's
// stored private key plus recorded relay envelopes can decrypt them):
//   Pairing: 16-byte secret as base32 (RFC 4648, no padding, '-' groups).
//     pair mailbox = sha256hex(utf8("2bdesk/pair-mailbox/v1") || secret)
//     pair key = HKDF-SHA256(secret, salt="", info="2bdesk/pair-key/v1")
//     AAD "2bdesk-pair-v1", random nonce, envelope {v:1,seq:0,from,nonce,ct}
//     phone -> pair_hello {client_pub, client_name, nonce(16B), ts(sec)}
//     agent -> pair_accept {device_pub, device_name, nonce} | pair_reject
//     (no "proto" field: the agent negotiates v1 static keys)
//   Session: shared = X25519(client_priv, device_pub), all-zero rejected;
//     transcript = sha256(client_pub || device_pub || client_nonce ||
//                         device_nonce);
//     k_c2a/k_a2c = HKDF(shared, salt=transcript,
//                        info="2bdesk/c2a/v1" / "2bdesk/a2c/v1", 32);
//     mailbox_agent/client = hex(HKDF(shared, salt=transcript,
//                        info="2bdesk/mailbox/agent" / ".../client", 32)).
//   Command: {type:"command", id:hex16, seq, method, params, ts, exp}
//     (ts/exp unix ms, exp-ts <= 20 min) under k_c2a, AAD
//     "2bdesk/v1/c2a", nonce = 0x00000000 || seq as u64 BE.
//   Response: {type:"response", id, seq, ok, result|error:{code,message}}
//     under k_a2c, AAD "2bdesk/v1/a2c", same nonce scheme; response seq
//     must strictly increase. seq_out is persisted BEFORE posting so a
//     crash/reload can never reuse an AEAD nonce. A timeout does not
//     mean the command did not run; the UI says so and never auto-retries.
//
// Crypto: WebCrypto has no ChaCha20-Poly1305 and X25519 support is
// still uneven across phone browsers, so SHA-256/HMAC/HKDF, X25519
// (RFC 7748, BigInt Montgomery ladder) and ChaCha20-Poly1305
// (RFC 8439, BigInt Poly1305) are implemented in pure JS below. The
// exact functions exported here are stringified into the page, so the
// node --test vectors cover the shipped code. This is NOT constant
// time (BigInt and JS arithmetic are variable-time) and keys live in
// JS memory; treat it as correct-but-not-hardened. Randomness comes
// from crypto.getRandomValues.
//
// Storage: the relay API key (mdk1...), the phone private key and the
// seq/cursor state live only in this origin's localStorage on the
// phone. They are never sent anywhere except the API key as the
// Bearer credential to this same relay origin. Anyone with unlocked
// access to the phone browser profile can use them — revoke the
// "Phone" client in the PC panel and the API key in the portal if the
// phone is lost.
//
// Chat: the agent currently has NO chat.* methods (checked
// src/commands.rs). The UI is written against this contract, to be
// implemented agent-side (suggested tier: Act; chat.send_user appends
// a message with role "user" — chat.reply, if it ever exists, appends
// role "Muse" and must never be used by the phone):
//   chat.list {} -> {conversations:[{conv_id, title?, updated_at?,
//                                    last_text?}]}
//   chat.poll {conv_id, after?} -> {messages:[{id, role, text, ts}],
//                                   cursor?}   role: user|Muse|system
//   chat.send_user {conv_id|null, text} -> {conv_id, message_id}
//     (conv_id null/omitted starts a new conversation)
// Until then the agent answers unknown_method and the UI shows that
// honestly instead of pretending a message was sent.
//
// Approvals view: there is no approvals command; agent.status reports
// pending_approvals (count only). The UI shows the count and states
// that approving happens only on the PC.

export const APP_CSP = [
  "default-src 'none'",
  "script-src 'unsafe-inline'",
  "style-src 'unsafe-inline'",
  "connect-src 'self'",
  "img-src 'self' data:",
  "manifest-src 'self'",
  "worker-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join('; ');

const PAIR_MAILBOX_PREFIX = '2bdesk/pair-mailbox/v1';
const PAIR_KEY_INFO = '2bdesk/pair-key/v1';
const PAIR_AAD = '2bdesk-pair-v1';
const C2A_AAD = '2bdesk/v1/c2a';
const A2C_AAD = '2bdesk/v1/a2c';
const STORAGE_KEY = 'musedesk-phone-v1';

// ------------------------------------------------------------------
// Pure-JS crypto + encoding helpers. Everything in this section is
// stringified into the page (see CLIENT_JS below), so each function
// must be self-contained: no module-scope references except the
// constants above (re-declared in the page prelude) and each other.
// ------------------------------------------------------------------

function utf8(str) {
  return new TextEncoder().encode(str);
}

function concatBytes(parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

function randomBytes(n) {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function b64encode(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i];
    const b = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const c = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += B64_ALPHABET[a >> 2];
    out += B64_ALPHABET[((a & 3) << 4) | (b >> 4)];
    out += i + 1 < bytes.length ? B64_ALPHABET[((b & 15) << 2) | (c >> 6)] : '=';
    out += i + 2 < bytes.length ? B64_ALPHABET[c & 63] : '=';
  }
  return out;
}

function b64decode(str) {
  const clean = String(str).replace(/=+$/, '');
  const out = [];
  let bits = 0;
  let value = 0;
  for (const ch of clean) {
    const idx = B64_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error('invalid base64');
    value = (value << 6) | idx;
    bits += 6;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

function hexEncode(bytes) {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

/** Decode a pairing code: dashes/whitespace ignored, case-insensitive. */
function base32Decode(code) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const normalized = String(code).replace(/[-\s]/g, '').toUpperCase();
  if (normalized.length === 0) throw new Error('empty pairing code');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of normalized) {
    const idx = alphabet.indexOf(ch);
    if (idx === -1) throw new Error('invalid character in pairing code: ' + ch);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

function sha256Bytes(data) {
  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  const H = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const bitLen = data.length * 8;
  const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
  const msg = new Uint8Array(paddedLen);
  msg.set(data);
  msg[data.length] = 0x80;
  const view = new DataView(msg.buffer);
  view.setUint32(paddedLen - 4, bitLen >>> 0);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000));
  const w = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let block = 0; block < paddedLen; block += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(block + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + w[i]) | 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0;
      d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0;
    H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
    H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0;
    H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
  }
  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) outView.setUint32(i * 4, H[i]);
  return out;
}

function hmacSha256(key, data) {
  const blockKey = key.length > 64 ? sha256Bytes(key) : key;
  const ipad = new Uint8Array(64).fill(0x36);
  const opad = new Uint8Array(64).fill(0x5c);
  for (let i = 0; i < blockKey.length; i++) {
    ipad[i] ^= blockKey[i];
    opad[i] ^= blockKey[i];
  }
  return sha256Bytes(concatBytes([opad, sha256Bytes(concatBytes([ipad, data]))]));
}

/** RFC 5869 HKDF-SHA256. Empty salt means HashLen zeros. */
function hkdfSha256(ikm, salt, info, length) {
  const effectiveSalt = salt && salt.length > 0 ? salt : new Uint8Array(32);
  const prk = hmacSha256(effectiveSalt, ikm);
  const out = new Uint8Array(length);
  let previous = new Uint8Array(0);
  let offset = 0;
  for (let counter = 1; offset < length; counter++) {
    previous = hmacSha256(prk, concatBytes([previous, info, new Uint8Array([counter])]));
    const take = Math.min(32, length - offset);
    out.set(previous.subarray(0, take), offset);
    offset += take;
  }
  return out;
}

/**
 * RFC 7748 X25519 via a BigInt Montgomery ladder. The scalar is
 * clamped and the u-coordinate's top bit masked, per the RFC.
 * Not constant time (BigInt arithmetic is variable-time).
 */
function x25519(scalarBytes, uBytes) {
  if (scalarBytes.length !== 32 || uBytes.length !== 32) {
    throw new Error('X25519 inputs must be 32 bytes');
  }
  const p = (1n << 255n) - 19n;
  const clamp = new Uint8Array(scalarBytes);
  clamp[0] &= 248;
  clamp[31] &= 127;
  clamp[31] |= 64;
  const decodeLE = (bytes, maskTop) => {
    let n = 0n;
    for (let i = 31; i >= 0; i--) {
      let byte = bytes[i];
      if (maskTop && i === 31) byte &= 127;
      n = (n << 8n) | BigInt(byte);
    }
    return n;
  };
  const k = decodeLE(clamp, false);
  const x1 = decodeLE(uBytes, true);
  const mod = (n) => ((n % p) + p) % p;
  const a24 = 121665n;
  let x2 = 1n;
  let z2 = 0n;
  let x3 = x1;
  let z3 = 1n;
  let swap = 0n;
  for (let t = 254; t >= 0; t--) {
    const bit = (k >> BigInt(t)) & 1n;
    swap ^= bit;
    if (swap === 1n) {
      [x2, x3] = [x3, x2];
      [z2, z3] = [z3, z2];
    }
    swap = bit;
    const A = mod(x2 + z2);
    const AA = mod(A * A);
    const B = mod(x2 - z2);
    const BB = mod(B * B);
    const E = mod(AA - BB);
    const C = mod(x3 + z3);
    const D = mod(x3 - z3);
    const DA = mod(D * A);
    const CB = mod(C * B);
    x3 = mod((DA + CB) * (DA + CB));
    z3 = mod(x1 * mod((DA - CB) * (DA - CB)));
    x2 = mod(AA * BB);
    z2 = mod(E * mod(AA + mod(a24 * E)));
  }
  if (swap === 1n) {
    [x2, x3] = [x3, x2];
    [z2, z3] = [z3, z2];
  }
  // result = x2 * z2^(p-2) mod p
  let inv = 1n;
  let base = z2;
  let exp = p - 2n;
  while (exp > 0n) {
    if (exp & 1n) inv = mod(inv * base);
    base = mod(base * base);
    exp >>= 1n;
  }
  const result = mod(x2 * inv);
  const out = new Uint8Array(32);
  let n = result;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

function x25519Public(privateBytes) {
  const base = new Uint8Array(32);
  base[0] = 9;
  return x25519(privateBytes, base);
}

/** Shared secret; rejects the all-zero output of low-order points. */
function sharedSecret(privateBytes, peerPublicBytes) {
  const shared = x25519(privateBytes, peerPublicBytes);
  if (shared.every((b) => b === 0)) {
    throw new Error('invalid peer public key (low-order point)');
  }
  return shared;
}

function chacha20Block(key, nonce, counter) {
  const constants = utf8('expand 32-byte k');
  const state = new Uint32Array(16);
  const read32 = (bytes, off) =>
    (bytes[off] | (bytes[off + 1] << 8) | (bytes[off + 2] << 16) |
      (bytes[off + 3] << 24)) >>> 0;
  for (let i = 0; i < 4; i++) state[i] = read32(constants, i * 4);
  for (let i = 0; i < 8; i++) state[4 + i] = read32(key, i * 4);
  state[12] = counter >>> 0;
  for (let i = 0; i < 3; i++) state[13 + i] = read32(nonce, i * 4);
  const working = new Uint32Array(state);
  const rotl = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;
  const quarter = (a, b, c, d) => {
    working[a] = (working[a] + working[b]) >>> 0;
    working[d] = rotl(working[d] ^ working[a], 16);
    working[c] = (working[c] + working[d]) >>> 0;
    working[b] = rotl(working[b] ^ working[c], 12);
    working[a] = (working[a] + working[b]) >>> 0;
    working[d] = rotl(working[d] ^ working[a], 8);
    working[c] = (working[c] + working[d]) >>> 0;
    working[b] = rotl(working[b] ^ working[c], 7);
  };
  for (let round = 0; round < 10; round++) {
    quarter(0, 4, 8, 12); quarter(1, 5, 9, 13);
    quarter(2, 6, 10, 14); quarter(3, 7, 11, 15);
    quarter(0, 5, 10, 15); quarter(1, 6, 11, 12);
    quarter(2, 7, 8, 13); quarter(3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    const word = (working[i] + state[i]) >>> 0;
    out[i * 4] = word & 0xff;
    out[i * 4 + 1] = (word >>> 8) & 0xff;
    out[i * 4 + 2] = (word >>> 16) & 0xff;
    out[i * 4 + 3] = (word >>> 24) & 0xff;
  }
  return out;
}

function chacha20Xor(key, nonce, initialCounter, data) {
  const out = new Uint8Array(data.length);
  let counter = initialCounter;
  for (let offset = 0; offset < data.length; offset += 64) {
    const block = chacha20Block(key, nonce, counter++);
    const take = Math.min(64, data.length - offset);
    for (let i = 0; i < take; i++) out[offset + i] = data[offset + i] ^ block[i];
  }
  return out;
}

/** RFC 8439 Poly1305 one-time authenticator (BigInt; not constant time). */
function poly1305Tag(key32, message) {
  const decodeLE = (bytes) => {
    let n = 0n;
    for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]);
    return n;
  };
  const rBytes = new Uint8Array(key32.subarray(0, 16));
  rBytes[3] &= 15; rBytes[7] &= 15; rBytes[11] &= 15; rBytes[15] &= 15;
  rBytes[4] &= 252; rBytes[8] &= 252; rBytes[12] &= 252;
  const r = decodeLE(rBytes);
  const s = decodeLE(key32.subarray(16, 32));
  const prime = (1n << 130n) - 5n;
  let acc = 0n;
  for (let offset = 0; offset < message.length; offset += 16) {
    const chunk = message.subarray(offset, offset + 16);
    const n = decodeLE(chunk) + (1n << BigInt(chunk.length * 8));
    acc = ((acc + n) * r) % prime;
  }
  let tag = (acc + s) % (1n << 128n);
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    out[i] = Number(tag & 0xffn);
    tag >>= 8n;
  }
  return out;
}

function aeadMacData(aad, ciphertext) {
  const pad = (len) => new Uint8Array((16 - (len % 16)) % 16);
  const lengths = new Uint8Array(16);
  const view = new DataView(lengths.buffer);
  view.setUint32(0, aad.length >>> 0, true);
  view.setUint32(4, Math.floor(aad.length / 0x100000000), true);
  view.setUint32(8, ciphertext.length >>> 0, true);
  view.setUint32(12, Math.floor(ciphertext.length / 0x100000000), true);
  return concatBytes([aad, pad(aad.length), ciphertext, pad(ciphertext.length), lengths]);
}

/** ChaCha20-Poly1305 AEAD encrypt; returns ciphertext || 16-byte tag. */
function aeadEncrypt(key, nonce, aad, plaintext) {
  const polyKey = chacha20Block(key, nonce, 0).subarray(0, 32);
  const ciphertext = chacha20Xor(key, nonce, 1, plaintext);
  const tag = poly1305Tag(polyKey, aeadMacData(aad, ciphertext));
  return concatBytes([ciphertext, tag]);
}

/** AEAD decrypt; throws on any authentication failure. */
function aeadDecrypt(key, nonce, aad, ctAndTag) {
  if (ctAndTag.length < 16) throw new Error('ciphertext too short');
  const ciphertext = ctAndTag.subarray(0, ctAndTag.length - 16);
  const tag = ctAndTag.subarray(ctAndTag.length - 16);
  const polyKey = chacha20Block(key, nonce, 0).subarray(0, 32);
  const expected = poly1305Tag(polyKey, aeadMacData(aad, ciphertext));
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= expected[i] ^ tag[i];
  if (diff !== 0) throw new Error('AEAD authentication failed');
  return chacha20Xor(key, nonce, 1, ciphertext);
}

/** Pairing mailbox id + AEAD key from the 16-byte pairing secret. */
function derivePairing(secretBytes) {
  return {
    mailbox: hexEncode(sha256Bytes(concatBytes([utf8(PAIR_MAILBOX_PREFIX), secretBytes]))),
    key: hkdfSha256(secretBytes, new Uint8Array(0), utf8(PAIR_KEY_INFO), 32),
  };
}

/**
 * v1 session keys and mailbox ids. Argument order is always
 * client-first, on both sides (see header).
 */
function deriveSessionKeys(shared, clientPub, devicePub, clientNonce, deviceNonce) {
  const transcript = sha256Bytes(concatBytes([clientPub, devicePub, clientNonce, deviceNonce]));
  return {
    transcript,
    kC2A: hkdfSha256(shared, transcript, utf8('2bdesk/c2a/v1'), 32),
    kA2C: hkdfSha256(shared, transcript, utf8('2bdesk/a2c/v1'), 32),
    mailboxAgent: hexEncode(hkdfSha256(shared, transcript, utf8('2bdesk/mailbox/agent'), 32)),
    mailboxClient: hexEncode(hkdfSha256(shared, transcript, utf8('2bdesk/mailbox/client'), 32)),
  };
}

/** Deterministic AEAD nonce for a seq: 4 zero bytes || seq as u64 BE. */
function seqNonce(seq) {
  const nonce = new Uint8Array(12);
  let n = BigInt(seq);
  for (let i = 11; i >= 4; i--) {
    nonce[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return nonce;
}

function encryptEnvelopeObj(key, aad, plaintextObj, seq, from, nonce) {
  const ct = aeadEncrypt(key, nonce, utf8(aad), utf8(JSON.stringify(plaintextObj)));
  return { v: 1, seq, from, nonce: b64encode(nonce), ct: b64encode(ct) };
}

/**
 * Decrypt an envelope to its JSON object. With sessionSeqNonce the
 * envelope nonce must equal seqNonce(seq), binding the (unauthenticated)
 * envelope seq to the ciphertext, exactly like the desktop client.
 */
function decryptEnvelopeObj(key, aad, envelope, sessionSeqNonce) {
  if (!envelope || envelope.v !== 1) throw new Error('unsupported envelope version');
  const nonce = b64decode(envelope.nonce ?? '');
  if (nonce.length !== 12) throw new Error('bad envelope nonce');
  if (sessionSeqNonce) {
    if (!Number.isInteger(envelope.seq) || envelope.seq < 0) {
      throw new Error('bad envelope seq');
    }
    const expected = seqNonce(envelope.seq);
    if (!nonce.every((b, i) => b === expected[i])) {
      throw new Error('envelope nonce does not match seq');
    }
  }
  const ct = b64decode(envelope.ct ?? '');
  if (ct.length <= 16) throw new Error('envelope ciphertext too short');
  const plaintext = aeadDecrypt(key, nonce, utf8(aad), ct);
  return JSON.parse(new TextDecoder().decode(plaintext));
}

/**
 * Resolve the setup form into {apiKey, keyId, base}. The second field
 * may be empty (id taken from the key), a bare 32-hex key id, a
 * /k/<id> path, or the full /k/<id> URL from the portal — which must
 * be on this same origin, since the mailbox API has no CORS and the
 * key must only ever go to this relay.
 */
function parseRelayInput(apiKeyInput, urlOrIdInput, origin) {
  const apiKey = String(apiKeyInput ?? '').trim();
  const keyMatch = /^mdk1\.([0-9a-f]{32})\.([0-9a-f]{64})$/.exec(apiKey);
  if (!keyMatch) {
    throw new Error('کلید API معتبر نیست؛ باید با mdk1 شروع شود و از پنل ریلی گرفته شده باشد.');
  }
  const keyIdFromKey = keyMatch[1];
  const raw = String(urlOrIdInput ?? '').trim();
  let keyId = keyIdFromKey;
  if (raw) {
    if (/^[0-9a-f]{32}$/.test(raw)) {
      keyId = raw;
    } else {
      const pathMatch = /\/k\/([0-9a-f]{32})(?:[/?#]|$)/.exec(raw);
      if (!pathMatch) {
        throw new Error('آدرس کلید معتبر نیست؛ آدرس کامل ‎/k/<id>‎ یا فقط شناسه کلید را وارد کن.');
      }
      keyId = pathMatch[1];
      if (/^https?:\/\//i.test(raw)) {
        let parsed;
        try { parsed = new URL(raw); } catch {
          throw new Error('آدرس کلید معتبر نیست.');
        }
        if (parsed.origin !== origin) {
          throw new Error('این آدرس مال یک ریلی دیگر است؛ صفحه برنامه را از همان ریلی باز کن.');
        }
      }
    }
  }
  if (keyId !== keyIdFromKey) {
    throw new Error('شناسه آدرس با شناسه داخل کلید API یکی نیست.');
  }
  return { apiKey, keyId, base: origin + '/k/' + keyId };
}

export {
  utf8, concatBytes, randomBytes, b64encode, b64decode, hexEncode,
  base32Decode, sha256Bytes, hmacSha256, hkdfSha256,
  x25519, x25519Public, sharedSecret,
  chacha20Block, chacha20Xor, poly1305Tag, aeadEncrypt, aeadDecrypt,
  derivePairing, deriveSessionKeys, seqNonce,
  encryptEnvelopeObj, decryptEnvelopeObj, parseRelayInput,
};

// ------------------------------------------------------------------
// Phone UI. This function is stringified into the page and run there;
// it may only reference the helpers above, the prelude constants and
// browser globals. All dynamic rendering uses textContent /
// createElement — never HTML-string insertion — because device names,
// chat text and shell output are attacker-influencable strings.
// ------------------------------------------------------------------

function phoneAppMain() {
  const $ = (id) => document.getElementById(id);
  const els = {
    msg: $('msg'), setup: $('setup'), main: $('main'),
    apiKey: $('apiKey'), keyUrl: $('keyUrl'), pairCode: $('pairCode'),
    clientName: $('clientName'), pairBtn: $('pairBtn'),
    deviceLine: $('deviceLine'), statusBtn: $('statusBtn'),
    statusRows: $('statusRows'), statusNote: $('statusNote'),
    convSelect: $('convSelect'), chatRefresh: $('chatRefresh'),
    chatMessages: $('chatMessages'), chatInput: $('chatInput'),
    chatSend: $('chatSend'), chatNote: $('chatNote'),
    shellInput: $('shellInput'), shellBtn: $('shellBtn'),
    shellState: $('shellState'), shellOut: $('shellOut'),
    forgetBtn: $('forgetBtn'), installBtn: $('installBtn'),
  };
  let selectedConv = null;
  let chatCursor = 0;

  function showMsg(text, kind) {
    els.msg.textContent = text || '';
    els.msg.className = 'msg' + (text ? ' ' + (kind || 'ok') : ' hidden');
  }

  function loadState() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return null;
      const state = JSON.parse(raw);
      for (const field of ['apiKey', 'base', 'clientPriv', 'clientPub',
        'devicePub', 'clientNonce', 'deviceNonce']) {
        if (!state[field]) return null;
      }
      state.seqOut = state.seqOut || 0;
      state.seqIn = state.seqIn || 0;
      state.cursor = state.cursor || 0;
      return state;
    } catch {
      return null;
    }
  }

  function saveState(state) {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  }

  // Serialize pair/call so two taps can never allocate the same seq
  // (AEAD nonce reuse). navigator.locks extends that across tabs.
  let chain = Promise.resolve();
  function enqueue(fn) {
    const run = () => (navigator.locks
      ? navigator.locks.request('musedesk-phone', fn)
      : fn());
    const result = chain.then(run, run);
    chain = result.catch(() => {});
    return result;
  }

  async function relayFetch(base, apiKey, mailbox, options) {
    const opts = options || {};
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), opts.timeoutMs || 30000);
    let res;
    try {
      res = await fetch(base + '/v1/mailbox/' + mailbox + '/messages' + (opts.query || ''), {
        method: opts.method || 'GET',
        headers: {
          authorization: 'Bearer ' + apiKey,
          ...(opts.body ? { 'content-type': 'application/json' } : {}),
        },
        body: opts.body ? JSON.stringify(opts.body) : undefined,
        signal: controller.signal,
      });
    } catch (err) {
      if (err && err.name === 'AbortError') throw new Error('مهلت ارتباط با ریلی تمام شد.');
      throw new Error('به ریلی وصل نشد؛ اینترنت گوشی را بررسی کن.');
    } finally {
      clearTimeout(timer);
    }
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { /* handled below */ }
    if (!res.ok) {
      if (res.status === 401) {
        throw new Error('ریلی کلید API را قبول نکرد (401)؛ کلید و آدرسش را بررسی کن.');
      }
      throw new Error('ریلی خطا داد: ' + res.status +
        (data && data.error ? ' (' + data.error + ')' : ''));
    }
    return data;
  }

  // Long-poll a mailbox until onMessage(envelope) returns a value or
  // the deadline passes; returns {value, cursor}. Cursor advances past
  // every delivered message, including skipped ones.
  async function pollUntil(base, apiKey, mailbox, startCursor, deadlineMs, onMessage) {
    let cursor = startCursor;
    for (;;) {
      const remainingMs = deadlineMs - Date.now();
      if (remainingMs <= 0) return { value: undefined, cursor };
      const waitSec = Math.max(0, Math.min(25, Math.floor(remainingMs / 1000)));
      const page = await relayFetch(base, apiKey, mailbox, {
        query: '?wait=' + waitSec + '&after=' + cursor,
        timeoutMs: remainingMs + 5000,
      });
      const messages = (page && page.messages) || [];
      for (const message of messages) {
        cursor = message.cursor;
        const value = onMessage(message.envelope);
        if (value !== undefined) return { value, cursor };
      }
      if (messages.length === 0) {
        if (page && typeof page.cursor === 'number' && page.cursor < cursor) {
          cursor = page.cursor; // relay restarted: resync
        }
        if (waitSec === 0) {
          await new Promise((r) => setTimeout(r, Math.min(250, Math.max(0, deadlineMs - Date.now()))));
        }
      } else if (page && typeof page.cursor === 'number' && page.cursor > cursor) {
        cursor = page.cursor;
      }
    }
  }

  async function pair() {
    const relay = parseRelayInput(els.apiKey.value, els.keyUrl.value, location.origin);
    const secret = base32Decode(els.pairCode.value);
    if (secret.length !== 16) {
      throw new Error('کد جفت‌سازی باید ۱۶ بایت باشد؛ کد را از پنل کامپیوتر دقیق وارد کن.');
    }
    const name = (els.clientName.value || 'Phone').trim().slice(0, 64) || 'Phone';
    const pairing = derivePairing(secret);
    const clientPriv = randomBytes(32);
    const clientPub = x25519Public(clientPriv);
    const clientNonce = randomBytes(16);
    const hello = {
      type: 'pair_hello',
      client_pub: b64encode(clientPub),
      client_name: name,
      nonce: b64encode(clientNonce),
      ts: Math.floor(Date.now() / 1000),
      client_version: 'musedesk-phone/1',
    };
    await relayFetch(relay.base, relay.apiKey, pairing.mailbox, {
      method: 'POST',
      body: encryptEnvelopeObj(pairing.key, PAIR_AAD, hello, 0, 'client', randomBytes(12)),
    });
    showMsg('درخواست جفت‌سازی فرستاده شد؛ روی کامپیوتر تأییدش کن…', 'ok');
    const deadline = Date.now() + 120000;
    const found = await pollUntil(relay.base, relay.apiKey, pairing.mailbox, 0, deadline,
      (envelope) => {
        if (!envelope || envelope.from !== 'agent') return undefined;
        let msg;
        try {
          msg = decryptEnvelopeObj(pairing.key, PAIR_AAD, envelope, false);
        } catch {
          return undefined;
        }
        if (msg.type === 'pair_reject') {
          throw new Error('جفت‌سازی روی کامپیوتر رد شد.');
        }
        return msg.type === 'pair_accept' ? msg : undefined;
      });
    const accept = found.value;
    if (!accept) {
      throw new Error('مهلت جفت‌سازی تمام شد؛ کد تازه‌ای از پنل بگیر و دوباره تلاش کن.');
    }
    const devicePub = b64decode(accept.device_pub || '');
    const deviceNonce = b64decode(accept.nonce || '');
    if (devicePub.length !== 32 || deviceNonce.length !== 16) {
      throw new Error('پاسخ جفت‌سازی کامپیوتر نامعتبر است.');
    }
    sharedSecret(clientPriv, devicePub); // reject low-order device key now
    const state = {
      apiKey: relay.apiKey,
      keyId: relay.keyId,
      base: relay.base,
      clientName: name,
      clientPriv: b64encode(clientPriv),
      clientPub: b64encode(clientPub),
      devicePub: b64encode(devicePub),
      deviceName: accept.device_name || null,
      clientNonce: b64encode(clientNonce),
      deviceNonce: b64encode(deviceNonce),
      seqOut: 0,
      seqIn: 0,
      cursor: 0,
    };
    saveState(state);
    return state;
  }

  // One encrypted command/response round trip (v1 static mailbox).
  // Never auto-retries: a timeout may mean the command already ran.
  async function call(method, params, timeoutSec) {
    const state = loadState();
    if (!state) throw new Error('هنوز جفت نشده‌ای.');
    const clientPriv = b64decode(state.clientPriv);
    const shared = sharedSecret(clientPriv, b64decode(state.devicePub));
    const session = deriveSessionKeys(
      shared,
      b64decode(state.clientPub),
      b64decode(state.devicePub),
      b64decode(state.clientNonce),
      b64decode(state.deviceNonce),
    );
    const id = hexEncode(randomBytes(8));
    state.seqOut += 1;
    const seq = state.seqOut;
    saveState(state); // persist seq BEFORE posting: no nonce reuse
    const ts = Date.now();
    const command = {
      type: 'command', id, seq, method, params: params || {},
      ts, exp: ts + Math.ceil(timeoutSec) * 1000,
    };
    await relayFetch(state.base, state.apiKey, session.mailboxAgent, {
      method: 'POST',
      body: encryptEnvelopeObj(session.kC2A, C2A_AAD, command, seq, 'client', seqNonce(seq)),
    });
    const deadline = Date.now() + timeoutSec * 1000;
    let outcome;
    try {
      const found = await pollUntil(
        state.base, state.apiKey, session.mailboxClient, state.cursor, deadline,
        (envelope) => {
          if (!envelope || envelope.from !== 'agent' || envelope.v !== 1) return undefined;
          let msg;
          try {
            msg = decryptEnvelopeObj(session.kA2C, A2C_AAD, envelope, true);
          } catch {
            return undefined;
          }
          if (msg.type !== 'response' || msg.seq !== envelope.seq) return undefined;
          if (!Number.isInteger(msg.seq) || msg.seq <= state.seqIn) return undefined;
          state.seqIn = msg.seq;
          return msg.id === id ? msg : undefined;
        },
      );
      state.cursor = found.cursor;
      outcome = found.value;
    } finally {
      saveState(state);
    }
    if (!outcome) {
      const err = new Error('پاسخی از کامپیوتر نیامد. ممکن است دستور اجرا شده باشد؛ ' +
        'قبل از تلاش دوباره وضعیت را بررسی کن.');
      err.code = 'timeout';
      throw err;
    }
    if (outcome.ok) return outcome.result ?? null;
    const info = outcome.error || {};
    const err = new Error(info.message || (method + ' ناموفق بود'));
    err.code = info.code || 'agent_error';
    throw err;
  }

  function errorText(err) {
    if (err && err.code === 'denied_by_user') {
      return 'روی کامپیوتر رد شد (یا مهلت تأیید تمام شد).';
    }
    if (err && err.code === 'correction_requested') {
      return 'کاربر روی کامپیوتر درخواست اصلاح کرد: ' + err.message;
    }
    if (err && err.code === 'permission_denied') {
      return 'سطح دسترسی گوشی کافی نیست: ' + err.message +
        ' از پنل کامپیوتر سطح «Phone» را بالا ببر.';
    }
    if (err && err.code === 'paused') return 'دسترسی روی کامپیوتر متوقف (Paused) است.';
    if (err && err.code === 'unknown_method') {
      return 'این نسخه از ایجنت کامپیوتر این دستور را ندارد (unknown_method).';
    }
    return err && err.message ? err.message : String(err);
  }

  function renderPaired() {
    const state = loadState();
    els.setup.classList.toggle('hidden', Boolean(state));
    els.main.classList.toggle('hidden', !state);
    if (state) {
      els.deviceLine.textContent = 'جفت‌شده با: ' + (state.deviceName || 'کامپیوتر') +
        ' — به‌عنوان «' + (state.clientName || 'Phone') + '»';
    }
    return state;
  }

  function statusRow(label, value) {
    const row = document.createElement('div');
    row.className = 'rowline';
    const a = document.createElement('span');
    a.textContent = label;
    const b = document.createElement('b');
    b.textContent = value;
    row.append(a, b);
    return row;
  }

  async function refreshStatus() {
    els.statusBtn.disabled = true;
    try {
      const s = await enqueue(() => call('agent.status', {}, 30));
      els.statusRows.replaceChildren(
        statusRow('دستگاه', String(s.device_name ?? '—')),
        statusRow('نسخه ایجنت', String(s.version ?? '—')),
        statusRow('وضعیت', s.paused ? 'متوقف (Paused)' : 'فعال'),
        statusRow('درخواست تأیید در انتظار', String(s.pending_approvals ?? 0)),
        statusRow('کلاینت‌های جفت‌شده', String(s.clients ?? '—')),
        statusRow('زمان روشن بودن', Math.floor((s.uptime_s || 0) / 60) + ' دقیقه'),
        statusRow('اعتماد موقت (Trusted)',
          s.trust_remaining_s > 0
            ? Math.ceil(s.trust_remaining_s / 60) + ' دقیقه مانده'
            : 'فعال نیست'),
      );
      els.statusNote.textContent =
        'تأیید درخواست‌ها فقط روی خود کامپیوتر (پنل/پاپ‌آپ) انجام می‌شود؛ ' +
        'گوشی نمی‌تواند چیزی را تأیید کند.';
      showMsg('');
    } catch (err) {
      showMsg(errorText(err), 'err');
    } finally {
      els.statusBtn.disabled = false;
    }
  }

  function renderMessages(messages) {
    els.chatMessages.replaceChildren();
    if (!messages.length) {
      const p = document.createElement('p');
      p.className = 'warn';
      p.textContent = 'پیامی نیست.';
      els.chatMessages.append(p);
      return;
    }
    for (const m of messages) {
      const bubble = document.createElement('div');
      bubble.className = 'bubble ' + (m.role === 'user' ? 'me' : 'them');
      const who = document.createElement('div');
      who.className = 'who';
      who.textContent = m.role === 'user' ? 'تو' : (m.role === 'Muse' ? 'Muse' : String(m.role || ''));
      const body = document.createElement('div');
      body.textContent = String(m.text ?? '');
      bubble.append(who, body);
      els.chatMessages.append(bubble);
    }
    els.chatMessages.scrollTop = els.chatMessages.scrollHeight;
  }

  async function refreshChat() {
    els.chatRefresh.disabled = true;
    try {
      const listed = await enqueue(() => call('chat.list', {}, 30));
      const conversations = Array.isArray(listed)
        ? listed
        : (listed && listed.conversations) || [];
      els.convSelect.replaceChildren();
      const fresh = document.createElement('option');
      fresh.value = '';
      fresh.textContent = 'گفت‌وگوی تازه';
      els.convSelect.append(fresh);
      for (const conv of conversations) {
        const opt = document.createElement('option');
        opt.value = String(conv.id || conv.conv_id);
        opt.textContent = String(conv.title || conv.last_preview || conv.last_text || conv.id || conv.conv_id);
        els.convSelect.append(opt);
      }
      if (selectedConv) els.convSelect.value = selectedConv;
      if (selectedConv) {
        const hist = await enqueue(() => call('chat.history',
          { conv_id: selectedConv }, 30));
        const messages = (hist && hist.conversation && hist.conversation.messages) || [];
        chatCursor = messages.length;
        renderMessages(messages);
      } else {
        renderMessages([]);
      }
      els.chatNote.textContent = '';
      showMsg('');
    } catch (err) {
      els.chatNote.textContent = err && err.code === 'unknown_method'
        ? 'چت هنوز روی ایجنت کامپیوتر پیاده نشده (chat.list وجود ندارد)؛ ' +
          'پیامی فرستاده نمی‌شود.'
        : errorText(err);
    } finally {
      els.chatRefresh.disabled = false;
    }
  }

  async function sendChat() {
    const text = els.chatInput.value.trim();
    if (!text) return;
    els.chatSend.disabled = true;
    try {
      const result = await enqueue(() => call('chat.send_user',
        { conv_id: selectedConv || null, text }, 60));
      if (result && result.conv_id) selectedConv = String(result.conv_id);
      els.chatInput.value = '';
      await refreshChat();
    } catch (err) {
      els.chatNote.textContent = err && err.code === 'unknown_method'
        ? 'چت هنوز روی ایجنت کامپیوتر پیاده نشده (chat.send_user وجود ندارد)؛ ' +
          'پیام فرستاده نشد.'
        : errorText(err);
    } finally {
      els.chatSend.disabled = false;
    }
  }

  async function runShell() {
    const command = els.shellInput.value.trim();
    if (!command) return;
    els.shellBtn.disabled = true;
    els.shellOut.textContent = '';
    els.shellState.textContent =
      'درخواست فرستاده شد؛ اگر سطح دسترسی Trusted نباشد، روی کامپیوتر منتظر تأیید می‌ماند…';
    try {
      // Approval may take up to 90s on the PC plus up to 60s of runtime.
      const result = await enqueue(() => call('shell.exec',
        { command, timeout_ms: 60000 }, 240));
      els.shellState.textContent = 'تمام شد — کد خروج: ' +
        (result.exit_code ?? '—') + (result.timed_out ? ' (مهلت اجرا تمام شد)' : '') +
        (result.truncated ? ' — خروجی بریده شده است' : '');
      els.shellOut.textContent =
        (result.stdout || '') +
        (result.stderr ? '\n[stderr]\n' + result.stderr : '');
    } catch (err) {
      els.shellState.textContent = errorText(err);
    } finally {
      els.shellBtn.disabled = false;
    }
  }

  els.pairBtn.addEventListener('click', async () => {
    els.pairBtn.disabled = true;
    try {
      await enqueue(pair);
      showMsg('جفت‌سازی انجام شد. سطح دسترسی گوشی «فقط مشاهده» است؛ ' +
        'برای اجرای دستور، از پنل کامپیوتر سطحش را بالا ببر.', 'ok');
      els.pairCode.value = '';
      renderPaired();
      await refreshStatus();
    } catch (err) {
      showMsg(errorText(err), 'err');
    } finally {
      els.pairBtn.disabled = false;
    }
  });
  els.statusBtn.addEventListener('click', refreshStatus);
  els.chatRefresh.addEventListener('click', refreshChat);
  els.chatSend.addEventListener('click', sendChat);
  els.convSelect.addEventListener('change', () => {
    selectedConv = els.convSelect.value || null;
    chatCursor = 0;
    refreshChat();
  });
  els.shellBtn.addEventListener('click', runShell);
  els.forgetBtn.addEventListener('click', () => {
    if (!confirm('کلید API و کلید خصوصی گوشی از این مرورگر پاک شود؟ ' +
      'برای قطع کامل، کلاینت Phone را هم از پنل کامپیوتر حذف کن.')) return;
    localStorage.removeItem(STORAGE_KEY);
    selectedConv = null;
    renderPaired();
    showMsg('اطلاعات گوشی پاک شد.', 'ok');
  });

  let installPrompt = null;
  window.addEventListener('beforeinstallprompt', (event) => {
    event.preventDefault();
    installPrompt = event;
    els.installBtn.classList.remove('hidden');
  });
  els.installBtn.addEventListener('click', async () => {
    if (!installPrompt) return;
    await installPrompt.prompt();
    installPrompt = null;
    els.installBtn.classList.add('hidden');
  });

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('/app/sw.js', { scope: '/app' })
      .catch(() => { /* shell caching is best-effort */ });
  }

  if (renderPaired()) refreshStatus();
}

// The shipped page script: prelude constants + the exact helper
// functions exported above (stringified) + the UI main. The RFC test
// vectors therefore run against the code the phone executes.
const CLIENT_HELPERS = [
  utf8, concatBytes, randomBytes, b64encode, b64decode, hexEncode,
  base32Decode, sha256Bytes, hmacSha256, hkdfSha256,
  x25519, x25519Public, sharedSecret,
  chacha20Block, chacha20Xor, poly1305Tag, aeadEncrypt, aeadDecrypt,
  derivePairing, deriveSessionKeys, seqNonce,
  encryptEnvelopeObj, decryptEnvelopeObj, parseRelayInput,
];

export const CLIENT_JS = [
  "'use strict';",
  `const PAIR_MAILBOX_PREFIX = ${JSON.stringify(PAIR_MAILBOX_PREFIX)};`,
  `const PAIR_KEY_INFO = ${JSON.stringify(PAIR_KEY_INFO)};`,
  `const PAIR_AAD = ${JSON.stringify(PAIR_AAD)};`,
  `const C2A_AAD = ${JSON.stringify(C2A_AAD)};`,
  `const A2C_AAD = ${JSON.stringify(A2C_AAD)};`,
  `const STORAGE_KEY = ${JSON.stringify(STORAGE_KEY)};`,
  `const B64_ALPHABET = ${JSON.stringify(B64_ALPHABET)};`,
  ...CLIENT_HELPERS.map((fn) => fn.toString()),
  phoneAppMain.toString(),
  'phoneAppMain();',
].join('\n');

// Inline SVG icon (also served at /app/icon.svg for the manifest).
// Note: some browsers only offer an install prompt with PNG icons;
// "add to home screen" works with this SVG either way.
export const APP_ICON_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">' +
  '<rect width="512" height="512" rx="96" fill="#14100d"/>' +
  '<rect x="56" y="56" width="400" height="400" rx="72" fill="none" ' +
  'stroke="#e07a2f" stroke-width="28"/>' +
  '<path d="M150 176 L246 256 L150 336" fill="none" stroke="#f3e9dc" ' +
  'stroke-width="44" stroke-linecap="round" stroke-linejoin="round"/>' +
  '<rect x="282" y="316" width="104" height="40" rx="20" fill="#e07a2f"/>' +
  '</svg>';

export const APP_MANIFEST = {
  name: 'Muse Desk — گوشی',
  short_name: 'Muse Desk',
  description: 'کنترل Muse Desk از گوشی، با رمزنگاری سرتاسری از طریق ریلی',
  lang: 'fa',
  dir: 'rtl',
  start_url: '/app',
  scope: '/app',
  display: 'standalone',
  background_color: '#14100d',
  theme_color: '#14100d',
  icons: [
    { src: '/app/icon.svg', sizes: 'any', type: 'image/svg+xml', purpose: 'any' },
    { src: '/app/icon.svg', sizes: 'any', type: 'image/svg+xml', purpose: 'maskable' },
  ],
};

// Service worker: caches ONLY the app shell (/app, manifest, icon),
// network-first so a new deploy wins. Mailbox/API traffic is never
// intercepted or cached — envelopes must not sit in a cache.
export const APP_SW_JS = `'use strict';
const CACHE = 'musedesk-phone-shell-v1';
const SHELL = ['/app', '/app/manifest.webmanifest', '/app/icon.svg'];
self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL))
    .then(() => self.skipWaiting()));
});
self.addEventListener('activate', (event) => {
  event.waitUntil(caches.keys()
    .then((keys) => Promise.all(keys.filter((k) => k !== CACHE)
      .map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});
self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  const isShell = url.origin === self.location.origin &&
    (url.pathname === '/app' || url.pathname.startsWith('/app/'));
  if (!isShell || event.request.method !== 'GET') return; // passthrough
  event.respondWith(fetch(event.request).then((res) => {
    const copy = res.clone();
    caches.open(CACHE).then((c) => c.put(event.request, copy));
    return res;
  }).catch(() => caches.match(event.request)));
});
`;

export const APP_HTML = `<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#14100d">
<title>Muse Desk — گوشی</title>
<link rel="manifest" href="/app/manifest.webmanifest">
<link rel="icon" href="data:image/svg+xml,${encodeURIComponent(APP_ICON_SVG)}">
<link rel="apple-touch-icon" href="/app/icon.svg">
<style>
*{box-sizing:border-box}
body{font-family:Vazirmatn,Tahoma,system-ui,sans-serif;background:#14100d;color:#f3e9dc;
margin:0;display:flex;min-height:100vh;align-items:flex-start;justify-content:center;
padding:16px 0 40px}
main{max-width:620px;width:94%}
.card{background:#1f1915;border:1px solid #3a2d22;border-radius:16px;padding:20px;
margin-bottom:14px}
h1{font-size:22px;margin:0 0 8px}.accent{color:#e07a2f}
h2{font-size:16px;margin:0 0 10px}
p{line-height:1.9;color:#cbb9a3;font-size:15px}
button{background:#e07a2f;color:#fff;border:0;border-radius:10px;padding:11px 20px;
font-size:15px;cursor:pointer;font-family:inherit}
button:hover{background:#c9661f}
button.ghost{background:#3a2d22;color:#f3e9dc}
button.danger{background:#8c2f22}
button:disabled{opacity:.5;cursor:default}
label{display:block;margin:14px 0 6px;font-size:13px;color:#cbb9a3}
input,textarea,select{width:100%;background:#14100d;color:#f3e9dc;
border:1px solid #3a2d22;border-radius:10px;padding:11px;font-family:inherit;font-size:15px}
input.ltr,textarea.ltr{direction:ltr;text-align:left;font-family:monospace;font-size:13px}
.row{display:flex;gap:8px}.row>*{flex:1}.row button{flex:0 0 auto}
.hidden{display:none!important}
.msg{border-radius:10px;padding:11px 14px;margin:0 0 14px;font-size:14px;line-height:1.8}
.msg.err{background:#3d1a14;color:#f0b8a8}
.msg.ok{background:#1d2f1a;color:#b8e0ae}
.warn{font-size:13px;color:#a08b74;line-height:1.9}
.rowline{display:flex;justify-content:space-between;gap:12px;padding:7px 0;
border-bottom:1px solid #2b2119;font-size:14px;color:#cbb9a3}
.rowline b{color:#f3e9dc;font-weight:600}
#chatMessages{max-height:46vh;overflow-y:auto;display:flex;flex-direction:column;
gap:8px;margin:10px 0}
.bubble{max-width:85%;border-radius:14px;padding:9px 13px;line-height:1.8;
font-size:14px;white-space:pre-wrap;word-break:break-word}
.bubble.me{align-self:flex-start;background:#e07a2f;color:#fff}
.bubble.them{align-self:flex-end;background:#2b2119;color:#f3e9dc}
.bubble .who{font-size:11px;opacity:.75;margin-bottom:2px}
pre{direction:ltr;text-align:left;background:#14100d;border:1px solid #3a2d22;
border-radius:10px;padding:12px;font-size:13px;white-space:pre-wrap;
word-break:break-word;max-height:40vh;overflow-y:auto}
.top{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
</style></head><body><main>
<div class="card">
  <div class="top">
    <h1>Muse Desk <span class="accent">گوشی</span></h1>
    <button id="installBtn" class="ghost hidden" type="button">نصب برنامه</button>
  </div>
  <p>گوشی به‌عنوان یک کلاینت جدا با کامپیوتر جفت می‌شود و پیام‌ها سرتاسری
  رمزنگاری‌اند؛ ریلی فقط صندوق پستی رمزنگاری‌شده است و محتوای پیام‌ها را نمی‌بیند.
  تأیید دستورهای حساس همیشه روی خود کامپیوتر انجام می‌شود.</p>
</div>
<div id="msg" class="msg hidden"></div>

<section id="setup" class="card">
  <h2>جفت‌سازی گوشی</h2>
  <label for="apiKey">کلید API ریلی (mdk1…)</label>
  <input id="apiKey" class="ltr" autocomplete="off" autocapitalize="none" spellcheck="false">
  <label for="keyUrl">آدرس اختصاصی کلید (…/k/…) یا فقط شناسه کلید — اختیاری</label>
  <input id="keyUrl" class="ltr" autocomplete="off" autocapitalize="none" spellcheck="false">
  <label for="pairCode">کد جفت‌سازی از پنل Muse Desk روی کامپیوتر</label>
  <input id="pairCode" class="ltr" autocomplete="off" autocapitalize="characters" spellcheck="false">
  <label for="clientName">نام این گوشی در پنل</label>
  <input id="clientName" value="Phone" maxlength="64">
  <p><button id="pairBtn" type="button">جفت‌سازی</button></p>
  <p class="warn">کلید API و کلید خصوصی گوشی فقط در حافظه همین مرورگر روی گوشی
  می‌مانند. بعد از جفت‌سازی سطح دسترسی «فقط مشاهده» است؛ برای اجرای دستور از پنل
  کامپیوتر سطح «Phone» را بالا ببر.</p>
</section>

<div id="main" class="hidden">
  <section class="card">
    <div class="top"><h2>وضعیت کامپیوتر</h2>
    <button id="statusBtn" class="ghost" type="button">به‌روزرسانی</button></div>
    <p id="deviceLine" class="warn"></p>
    <div id="statusRows"></div>
    <p id="statusNote" class="warn"></p>
  </section>

  <section class="card">
    <h2>چت</h2>
    <div class="row">
      <select id="convSelect" aria-label="گفت‌وگو"></select>
      <button id="chatRefresh" class="ghost" type="button">به‌روزرسانی</button>
    </div>
    <div id="chatMessages"></div>
    <label for="chatInput">پیام تو</label>
    <textarea id="chatInput" rows="3"></textarea>
    <p><button id="chatSend" type="button">فرستادن</button></p>
    <p id="chatNote" class="warn"></p>
  </section>

  <section class="card">
    <h2>اجرای دستور</h2>
    <label for="shellInput">دستور ترمینال روی کامپیوتر</label>
    <textarea id="shellInput" class="ltr" rows="3" spellcheck="false"></textarea>
    <p><button id="shellBtn" type="button">اجرا</button></p>
    <p id="shellState" class="warn"></p>
    <pre id="shellOut"></pre>
    <p class="warn">اجرای دستور نیازمند سطح دسترسی بالاتر از «فقط مشاهده» است و
    بدون اعتماد موقت (Trusted) روی کامپیوتر تأیید می‌خواهد.</p>
  </section>

  <section class="card">
    <h2>قطع اتصال این گوشی</h2>
    <p class="warn">اطلاعات ذخیره‌شده روی گوشی پاک می‌شود. برای قطع کامل، کلاینت
    «Phone» را از پنل کامپیوتر و در صورت نیاز کلید API را از پنل ریلی هم حذف کن.</p>
    <button id="forgetBtn" class="danger" type="button">پاک کردن اطلاعات گوشی</button>
  </section>
</div>
</main>
<script>
${CLIENT_JS}
</script>
</body></html>
`;
