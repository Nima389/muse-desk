// Pure logic for the Muse Desk Cloudflare relay: token mint/verify and
// mailbox bookkeeping. No Cloudflare APIs here, so node --test can cover it.
// Same token format as relay_public.py: mdr1.<32hex>.<hmac-sha256 hex>
// where the HMAC is over "mdr1.<id>" keyed with RELAY_SECRET.

export const MAX_BODY_BYTES = 4 * 1024 * 1024;
export const MAX_MESSAGES_PER_MAILBOX = 200;
export const MESSAGE_TTL_MS = 60 * 60 * 1000;
export const MAX_WAIT_SECONDS = 25;
export const MAX_MAILBOX_BYTES = 16 * 1024 * 1024;
export const MAX_WAITERS_PER_MAILBOX = 20;

export const MAILBOX_ROUTE = /^\/v1\/mailbox\/([^/]+)\/messages$/;
export const MAILBOX_ID = /^[0-9a-fA-F]{64}$/;
export const TOKEN_RE = /^mdr1\.([0-9a-f]{32})\.([0-9a-f]{64})$/;

const enc = new TextEncoder();

function toHex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function hmacHex(secret, message) {
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return toHex(await crypto.subtle.sign('HMAC', key, enc.encode(message)));
}

export function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export async function mintToken(secret) {
  const id = toHex(crypto.getRandomValues(new Uint8Array(16)));
  return `mdr1.${id}.${await hmacHex(secret, `mdr1.${id}`)}`;
}

/** header: Authorization value; masterToken optional env override. */
export async function tokenOk(header, secret, masterToken) {
  if (typeof header !== 'string' || !header.startsWith('Bearer ')) return false;
  const token = header.slice(7).trim();
  if (masterToken && timingSafeEqualStr(token, masterToken)) return true;
  const m = TOKEN_RE.exec(token);
  if (!m || !secret) return false;
  return timingSafeEqualStr(m[2], await hmacHex(secret, `mdr1.${m[1]}`));
}

/** Monotonic wall-clock cursor (same scheme as relay.mjs). */
export function nextCursor(lastCursor, nowMs = Date.now()) {
  return Math.max(nowMs * 1000, lastCursor + 1);
}

/** Drop expired messages in place; returns total bytes of survivors. */
export function pruneExpired(messages, nowMs = Date.now()) {
  let drop = 0;
  while (drop < messages.length && messages[drop].expiresAt <= nowMs) drop++;
  if (drop) messages.splice(0, drop);
  return messages.reduce((sum, m) => sum + m.bytes, 0);
}

/**
 * Messages after `after`. If the client cursor is ahead of everything
 * held (relay restarted / clock moved), return the whole mailbox instead
 * of deadlocking; peers reject replays by their own sequence checks.
 */
export function messagesAfter(messages, after, nowMs = Date.now()) {
  pruneExpired(messages, nowMs);
  if (messages.length === 0) return [];
  const latest = messages[messages.length - 1].cursor;
  if (after > latest) return [...messages];
  return messages.filter((m) => m.cursor > after);
}

/**
 * Append a message enforcing caps. Returns {cursor} or {error}.
 * Mutates `messages`; caller persists.
 */
export function appendMessage(messages, envelope, bytes, lastCursor, nowMs = Date.now()) {
  pruneExpired(messages, nowMs);
  if (bytes > MAX_MAILBOX_BYTES) return { error: 'relay_capacity_exceeded' };
  const cursor = nextCursor(lastCursor, nowMs);
  messages.push({ cursor, envelope, bytes, expiresAt: nowMs + MESSAGE_TTL_MS });
  let total = messages.reduce((sum, m) => sum + m.bytes, 0);
  while (messages.length > MAX_MESSAGES_PER_MAILBOX || total > MAX_MAILBOX_BYTES) {
    total -= messages.shift().bytes;
  }
  return { cursor };
}

/**
 * Register a long-poll waiter, then immediately recheck for messages
 * (missed-wakeup double-check): a message that landed between the
 * caller's first check and waiter registration must finish the wait at
 * once instead of sleeping until the wait timeout. Resolves with the
 * recheck result when it is non-empty, otherwise with undefined when
 * woken (a poster calls every waiter in the set), when `finish()` is
 * called, or on timeout — the caller then rechecks. Keep in sync with
 * relay/relay.mjs (separate deployments, no shared import).
 */
export function waitWithRecheck(waiters, recheck, waitMs) {
  let finish = () => {};
  const promise = new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => finish(), waitMs);
    finish = (value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      waiters.delete(finish);
      resolve(value);
    };
    waiters.add(finish);
    let messages;
    try {
      messages = recheck();
    } catch (err) {
      settled = true;
      clearTimeout(timer);
      waiters.delete(finish);
      reject(err);
      return;
    }
    if (messages?.length) finish(messages);
  });
  return { promise, finish: () => finish() };
}

/** Fixed-window rate limiter (per isolate; basic abuse brake only). */
export class RateLimiter {
  constructor(limitPerMin) {
    this.limit = limitPerMin;
    this.buckets = new Map();
  }
  limited(key, nowMs = Date.now()) {
    let bucket = this.buckets.get(key);
    if (!bucket || bucket.resetAt <= nowMs) {
      bucket = { count: 0, resetAt: nowMs + 60_000 };
      this.buckets.set(key, bucket);
      if (this.buckets.size > 10000) this.buckets.clear();
    }
    bucket.count += 1;
    return bucket.count > this.limit;
  }
}
