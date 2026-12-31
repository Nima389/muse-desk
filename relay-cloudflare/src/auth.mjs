// Accounts + API keys for the Muse Desk Cloudflare relay (0.3.1).
//
// Pure helpers only (WebCrypto, no Cloudflare APIs, no npm deps) so
// node --test can cover them. Formats (see spec 1.3):
//   password hash : pbkdf2-sha256$<iterations>$<salt b64url>$<hash b64url>
//                   salt 16 random bytes, hash 32 bytes, b64url no padding
//   session cookie: mds_session=mds1.<payload b64url>.<hmac-sha256 hex>
//                   payload JSON {"u":"<32hex userId>","iat":sec,"exp":sec}
//   API key       : mdk1.<32hex id>.<64hex secret>
//                   server stores only sha256hex(secret); id is the URL id

import { timingSafeEqualStr } from './lib.mjs';

export const DEFAULT_PBKDF2_ITERATIONS = 21000;
const MAX_PBKDF2_ITERATIONS = 10_000_000;
export const SESSION_COOKIE = 'mds_session';
export const SESSION_TTL_SECONDS = 604800; // 7 days
export const MAX_ACTIVE_KEYS = 10;
export const KEY_CACHE_TTL_MS = 30_000; // revocation propagates within this
export const LAST_USED_THROTTLE_SECONDS = 300; // 5 minutes
export const LOGIN_MAX_FAILURES = 10;
export const LOGIN_LOCK_SECONDS = 900; // 15 minutes

const enc = new TextEncoder();
const dec = new TextDecoder();

export function toHex(bytes) {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function randomHex(byteCount) {
  return toHex(crypto.getRandomValues(new Uint8Array(byteCount)));
}

/**
 * base64url without padding. Accepts a string (encoded as UTF-8) or a
 * byte array / ArrayBuffer. (Known draft bug: strings must not be treated
 * as byte arrays — that silently produced empty output.)
 */
export function b64urlEncode(input) {
  const bytes = typeof input === 'string' ? enc.encode(input) : new Uint8Array(input);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Decode base64url (no padding) to bytes; null on any invalid input. */
export function b64urlDecode(str) {
  if (typeof str !== 'string' || str.length === 0 || !/^[A-Za-z0-9_-]+$/.test(str)) return null;
  if (str.length % 4 === 1) return null; // impossible base64 length
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/')
    + '='.repeat((4 - (str.length % 4)) % 4);
  try {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    // Reject non-canonical encodings (unused trailing bits set).
    if (b64urlEncode(bytes) !== str) return null;
    return bytes;
  } catch {
    return null;
  }
}

export async function sha256Hex(text) {
  return toHex(await crypto.subtle.digest('SHA-256', enc.encode(text)));
}

async function hmacHex(secret, message) {
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return toHex(await crypto.subtle.sign('HMAC', key, enc.encode(message)));
}

/** PBKDF2 iterations from env (PBKDF2_ITERATIONS), default 21000. */
export function resolveIterations(envValue) {
  const n = Number(envValue);
  if (Number.isFinite(n) && n >= 1 && n <= MAX_PBKDF2_ITERATIONS) return Math.floor(n);
  return DEFAULT_PBKDF2_ITERATIONS;
}

async function pbkdf2(password, saltBytes, iterations) {
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: saltBytes, iterations }, key, 256);
  return new Uint8Array(bits);
}

export async function hashPassword(password, iterations = DEFAULT_PBKDF2_ITERATIONS) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await pbkdf2(password, salt, iterations);
  return `pbkdf2-sha256$${iterations}$${b64urlEncode(salt)}$${b64urlEncode(hash)}`;
}

/** Parse a stored hash; null unless it matches the exact format. */
export function parsePasswordHash(stored) {
  if (typeof stored !== 'string') return null;
  const parts = stored.split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2-sha256') return null;
  const iterations = Number(parts[1]);
  if (!Number.isInteger(iterations) || iterations < 1 || iterations > MAX_PBKDF2_ITERATIONS) {
    return null;
  }
  const salt = b64urlDecode(parts[2]);
  const hash = b64urlDecode(parts[3]);
  if (!salt || salt.length !== 16 || !hash || hash.length !== 32) return null;
  return { iterations, salt, hash };
}

/**
 * Verify against a stored hash, using the iterations recorded in the
 * hash itself so old hashes keep verifying after the default is raised.
 * Comparison is constant-time over the derived bytes.
 */
export async function verifyPassword(password, stored) {
  const parsed = parsePasswordHash(stored);
  if (!parsed || typeof password !== 'string') return false;
  const derived = await pbkdf2(password, parsed.salt, parsed.iterations);
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= derived[i] ^ parsed.hash[i];
  return diff === 0;
}

/**
 * A syntactically valid hash that matches no password, at the configured
 * iteration count. Login verifies against this when the email does not
 * exist, so response timing does not reveal whether an account exists.
 */
export function dummyPasswordHash(iterations = DEFAULT_PBKDF2_ITERATIONS) {
  return `pbkdf2-sha256$${iterations}$${b64urlEncode(new Uint8Array(16))}$${b64urlEncode(new Uint8Array(32))}`;
}

/** Length-only password policy (NIST style): 10..128 code points. */
export function passwordLengthOk(password) {
  if (typeof password !== 'string') return false;
  const len = [...password].length;
  return len >= 10 && len <= 128;
}

/**
 * Normalize (trim + lowercase) and validate an email identifier.
 * Returns the normalized email or null. Max 254 chars; dangerous
 * characters (<>()[]\,;: quotes, whitespace, controls) are rejected.
 */
export function normalizeEmail(email) {
  if (typeof email !== 'string') return null;
  const e = email.trim().toLowerCase();
  if (e.length === 0 || e.length > 254) return null;
  if (/[\s<>()[\]\\,;:"\u0000-\u001f\u007f]/.test(e)) return null;
  const m = /^([^@]+)@([^@]+)$/.exec(e);
  if (!m) return null;
  const [, local, domain] = m;
  if (local.length > 64 || local.startsWith('.') || local.endsWith('.') || local.includes('..')) {
    return null;
  }
  const labels = domain.split('.');
  if (labels.length < 2) return null;
  for (const label of labels) {
    if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(label)) return null;
  }
  return e;
}

/** Display name for an API key: trimmed, 1..60 code points, no controls. */
export function normalizeKeyName(name) {
  if (typeof name !== 'string') return null;
  const n = name.trim();
  const len = [...n].length;
  if (len < 1 || len > 60) return null;
  if (/[\u0000-\u001f\u007f]/.test(n)) return null;
  return n;
}

// --- Sessions ---------------------------------------------------------------

export async function mintSession(userId, secret, nowSec = Math.floor(Date.now() / 1000)) {
  const payload = b64urlEncode(JSON.stringify({
    u: userId, iat: nowSec, exp: nowSec + SESSION_TTL_SECONDS,
  }));
  const sig = await hmacHex(secret, `mds1.${payload}`);
  return `mds1.${payload}.${sig}`;
}

/** Returns {userId, iat, exp} or null (bad format/signature/expired). */
export async function verifySession(token, secret, nowSec = Math.floor(Date.now() / 1000)) {
  if (typeof token !== 'string' || !secret) return null;
  const m = /^mds1\.([A-Za-z0-9_-]+)\.([0-9a-f]{64})$/.exec(token);
  if (!m) return null;
  const expected = await hmacHex(secret, `mds1.${m[1]}`);
  if (!timingSafeEqualStr(m[2], expected)) return null;
  const raw = b64urlDecode(m[1]);
  if (!raw) return null;
  let payload;
  try { payload = JSON.parse(dec.decode(raw)); } catch { return null; }
  if (!payload || typeof payload !== 'object') return null;
  const { u, iat, exp } = payload;
  if (typeof u !== 'string' || !/^[0-9a-f]{32}$/.test(u)) return null;
  if (!Number.isFinite(iat) || !Number.isFinite(exp)) return null;
  if (exp <= nowSec || iat > exp || iat > nowSec + 60) return null;
  return { userId: u, iat, exp };
}

export function sessionCookie(token) {
  return `${SESSION_COOKIE}=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL_SECONDS}`;
}

export function clearSessionCookie() {
  return `${SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`;
}

/** Extract the session token from a Cookie header, or null. */
export function sessionFromCookieHeader(header) {
  if (typeof header !== 'string') return null;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    if (part.slice(0, eq).trim() === SESSION_COOKIE) {
      const value = part.slice(eq + 1).trim();
      return value || null;
    }
  }
  return null;
}

// --- API keys ---------------------------------------------------------------

export const API_KEY_RE = /^mdk1\.([0-9a-f]{32})\.([0-9a-f]{64})$/;
export const KEY_ID_RE = /^[0-9a-f]{32}$/;
export const KEYED_MAILBOX_ROUTE = /^\/k\/([^/]+)\/v1\/mailbox\/([^/]+)\/messages$/;

/**
 * Strict parse: lowercase hex only (uppercase rejected), exactly two
 * parts after the prefix; a legacy mdr1 token never parses as a key.
 */
export function parseApiKey(key) {
  if (typeof key !== 'string') return null;
  const m = API_KEY_RE.exec(key);
  if (!m) return null;
  return { id: m[1], secret: m[2] };
}

/** Mint a fresh key; caller stores sha256Hex(secret), shows key once. */
export function mintApiKey() {
  const id = randomHex(16);
  const secret = randomHex(32);
  return { id, secret, key: `mdk1.${id}.${secret}` };
}

/**
 * Does a presented key authorize the /k/<urlKeyId>/ route against the
 * stored row? URL id must equal the key's own id, key must not be
 * revoked, and sha256(secret) must match secret_hash (constant-time).
 */
export async function apiKeyMatches(presentedKey, urlKeyId, row) {
  const parsed = parseApiKey(presentedKey);
  if (!parsed || !row) return false;
  if (parsed.id !== urlKeyId || row.id !== urlKeyId) return false;
  if (row.revoked_at !== null && row.revoked_at !== undefined) return false;
  return timingSafeEqualStr(await sha256Hex(parsed.secret), row.secret_hash);
}

/**
 * Durable Object name for a mailbox. Keyed mailboxes are namespaced by
 * key id ("<keyid>:<mailboxid>") so two keys can never reach each
 * other's mailbox even with the same mailbox id; legacy stays bare.
 */
export function mailboxDoName(mailboxId, keyId = null) {
  const mb = String(mailboxId).toLowerCase();
  return keyId ? `${keyId}:${mb}` : mb;
}

/**
 * Same-origin check for account mutations: Origin, when present, must
 * equal the request origin; Sec-Fetch-Site, when present, must be
 * same-origin or none. Absent headers (non-browser clients) pass —
 * the session cookie is SameSite=Strict, this is defense in depth.
 */
export function sameOriginOk(request, url) {
  const origin = request.headers.get('origin');
  if (origin !== null && origin !== url.origin) return false;
  const site = request.headers.get('sec-fetch-site');
  if (site !== null && site !== 'same-origin' && site !== 'none') return false;
  return true;
}
