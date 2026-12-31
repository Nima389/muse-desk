#!/usr/bin/env node
// Muse Desk relay — a blind, in-memory mailbox store.
//
// The relay never interprets envelope contents. It only stores opaque JSON
// envelopes under a mailbox id and hands them to whoever long-polls that
// mailbox. All command/response payloads are end-to-end encrypted between
// the client (Muse side) and the desktop agent; the relay sees only
// metadata (mailbox ids, timing, sizes, client IPs).
//
// Protocol:
//   POST /v1/mailbox/{id}/messages            -> 202 {ok:true, cursor}
//   GET  /v1/mailbox/{id}/messages?wait=&after=
//        long-poll up to `wait` seconds (cap 30)
//                                             -> 200 {messages:[{cursor,envelope}], cursor}
//   GET  /healthz                             -> 200 {ok:true}
//
// Mailbox ids are 64 hex chars. Each mailbox keeps at most 200 messages,
// each with a 1-hour TTL. Cursors are opaque, monotonically increasing
// numbers; clients must only compare them, never interpret them.
//
// Env: PORT (8787), HOST (127.0.0.1), RELAY_TOKEN (optional bearer token
// required on every route except /healthz), TLS_CERT + TLS_KEY (paths;
// both set -> HTTPS, neither -> plain HTTP for use behind a reverse proxy),
// RELAY_RATE_LIMIT_PER_MIN (per-IP request cap, default 6000; behind a
// reverse proxy all peers share one bucket, and chunked transfers use
// ~4 requests per 512KiB chunk across both peers),
// RELAY_MAILBOX_RATE_LIMIT_PER_MIN (per-mailbox request cap, default 1200).
//
// Version 0.3.1. Mailbox ids are opaque 64-hex strings: both the legacy
// 2bdesk-labelled derivations and the musedesk-labelled v2 derivations
// produce ids of exactly that shape, and both are accepted. Envelopes are
// stored as opaque JSON regardless of their inner protocol version (v1 or
// v2), so protocol upgrades need no relay change.
//
// Node >= 20, standard library only, no dependencies.

import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const MAX_BODY_BYTES = 4 * 1024 * 1024; // 4 MiB envelope cap
export const MAX_MESSAGES_PER_MAILBOX = 200;
export const MESSAGE_TTL_MS = 60 * 60 * 1000; // 1 hour
export const MAX_WAIT_SECONDS = 30;
export const MAX_MAILBOXES = 1000;
export const MAX_TOTAL_MESSAGES = 20000;
export const MAX_TOTAL_BYTES = 64 * 1024 * 1024;
export const MAX_MAILBOX_BYTES = 16 * 1024 * 1024;
export const MAX_WAITERS_PER_MAILBOX = 20;
export const RELAY_VERSION = '0.3.1';
export const DEFAULT_MAILBOX_RATE_LIMIT_PER_MIN = 1200;

const MAILBOX_ROUTE = /^\/v1\/mailbox\/([^/]+)\/messages$/;
const MAILBOX_ID = /^[0-9a-fA-F]{64}$/;

/**
 * Register a long-poll waiter, then immediately recheck for messages
 * (missed-wakeup double-check): a message that landed between the
 * caller's first check and waiter registration must finish the wait at
 * once instead of sleeping until the wait timeout. Resolves with the
 * recheck result when it is non-empty, otherwise with undefined when
 * woken (a poster calls every waiter in the set), when `finish()` is
 * called (e.g. client disconnect), or on timeout — the caller then
 * rechecks. Keep in sync with relay-cloudflare/src/lib.mjs (separate
 * deployments, no shared import).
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

function sendJson(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function sendError(res, status, error, extraHeaders) {
  sendJson(res, status, { ok: false, error }, extraHeaders);
}

function tokenMatches(header, token) {
  if (typeof header !== 'string') return false;
  const expected = Buffer.from(`Bearer ${token}`, 'utf8');
  const actual = Buffer.from(header, 'utf8');
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

/**
 * Create (but do not listen on) a relay server.
 * options: { token, rateLimitPerMin, mailboxRateLimitPerMin, tls: {cert, key} }
 * If `token` is undefined it falls back to env RELAY_TOKEN; pass null to
 * explicitly disable auth. Same for the rate limit env fallback.
 */
export function createRelayServer(options = {}) {
  const token = 'token' in options ? options.token : process.env.RELAY_TOKEN || null;
  const rateLimitPerMin =
    options.rateLimitPerMin ??
    (Number.parseInt(process.env.RELAY_RATE_LIMIT_PER_MIN, 10) || 6000);
  const mailboxRateLimitPerMin =
    options.mailboxRateLimitPerMin ??
    (Number.parseInt(process.env.RELAY_MAILBOX_RATE_LIMIT_PER_MIN, 10) ||
      DEFAULT_MAILBOX_RATE_LIMIT_PER_MIN);

  const maxMailboxes = options.maxMailboxes ?? MAX_MAILBOXES;
  const maxTotalMessages = options.maxTotalMessages ?? MAX_TOTAL_MESSAGES;
  const maxTotalBytes = options.maxTotalBytes ?? MAX_TOTAL_BYTES;
  const maxMailboxBytes = options.maxMailboxBytes ?? MAX_MAILBOX_BYTES;
  // mailboxId -> { messages: [{cursor, envelope, bytes, expiresAt}], waiters: Set<fn>, bytes }
  const mailboxes = new Map();
  let totalMessages = 0;
  let totalBytes = 0;
  // ip -> { count, resetAt }
  const rateBuckets = new Map();
  // mailboxId -> { count, resetAt } (per-mailbox request cap, so one hot
  // mailbox cannot monopolize the relay even from many IPs)
  const mailboxRateBuckets = new Map();

  // Cursor: wall-clock based so cursors keep increasing across relay
  // restarts (clients persist their cursor; a restarted relay must not
  // reissue small cursors that clients would filter out as "already seen").
  // Date.now()*1000 stays an exact integer in a double until ~year 2255.
  let lastCursor = 0;
  function nextCursor() {
    lastCursor = Math.max(Date.now() * 1000, lastCursor + 1);
    return lastCursor;
  }

  function getMailbox(id, create = true) {
    let box = mailboxes.get(id);
    if (!box && create) {
      if (mailboxes.size >= maxMailboxes) return null;
      box = { messages: [], waiters: new Set(), bytes: 0 };
      mailboxes.set(id, box);
    }
    return box ?? null;
  }

  function dropMessages(box, count) {
    const dropped = box.messages.splice(0, count);
    for (const m of dropped) {
      box.bytes -= m.bytes;
      totalBytes -= m.bytes;
      totalMessages -= 1;
    }
  }

  function pruneExpired(box, now = Date.now()) {
    let expired = 0;
    while (expired < box.messages.length && box.messages[expired].expiresAt <= now) {
      expired += 1;
    }
    if (expired > 0) dropMessages(box, expired);
  }

  // Periodic sweep so idle mailboxes/rate buckets do not accumulate.
  const sweep = setInterval(() => {
    const now = Date.now();
    for (const [id, box] of mailboxes) {
      pruneExpired(box, now);
      if (box.messages.length === 0 && box.waiters.size === 0) mailboxes.delete(id);
    }
    for (const [ip, bucket] of rateBuckets) {
      if (bucket.resetAt <= now) rateBuckets.delete(ip);
    }
    for (const [id, bucket] of mailboxRateBuckets) {
      if (bucket.resetAt <= now) mailboxRateBuckets.delete(id);
    }
  }, 60_000);
  sweep.unref();

  function rateLimited(ip) {
    const now = Date.now();
    let bucket = rateBuckets.get(ip);
    if (!bucket || bucket.resetAt <= now) {
      bucket = { count: 0, resetAt: now + 60_000 };
      rateBuckets.set(ip, bucket);
    }
    bucket.count += 1;
    return bucket.count > rateLimitPerMin;
  }

  function mailboxRateLimited(id) {
    const now = Date.now();
    let bucket = mailboxRateBuckets.get(id);
    if (!bucket || bucket.resetAt <= now) {
      bucket = { count: 0, resetAt: now + 60_000 };
      mailboxRateBuckets.set(id, bucket);
    }
    bucket.count += 1;
    return bucket.count > mailboxRateLimitPerMin;
  }

  function messagesAfter(box, after) {
    pruneExpired(box);
    if (box.messages.length === 0) return [];
    const latest = box.messages[box.messages.length - 1].cursor;
    // Client cursor is ahead of everything we hold: the relay must have
    // restarted (or its clock moved) since the client last polled. Return
    // the whole mailbox instead of deadlocking the client; replayed
    // envelopes are rejected by the peers' own sequence checks.
    if (after > latest) return [...box.messages];
    return box.messages.filter((m) => m.cursor > after);
  }

  function readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let total = 0;
      let tooLarge = false;
      req.on('data', (chunk) => {
        total += chunk.length;
        if (total > MAX_BODY_BYTES) {
          // Keep draining (discarding) so the client reliably receives the
          // 413 instead of a reset socket, but never buffer past the cap.
          tooLarge = true;
          chunks.length = 0;
          if (total > MAX_BODY_BYTES * 16) req.destroy();
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => resolve({ tooLarge, body: tooLarge ? null : Buffer.concat(chunks) }));
      req.on('error', reject);
    });
  }

  async function handlePost(req, res, box) {
    const { tooLarge, body } = await readBody(req);
    if (tooLarge) return sendError(res, 413, 'payload_too_large');

    let envelope;
    try {
      envelope = JSON.parse(body.toString('utf8'));
    } catch {
      return sendError(res, 400, 'invalid_json');
    }
    // Blind by design: only require a JSON object, never look inside it.
    if (envelope === null || typeof envelope !== 'object' || Array.isArray(envelope)) {
      return sendError(res, 400, 'invalid_envelope');
    }

    pruneExpired(box);
    const bytes = body.length;
    if (
      bytes > maxMailboxBytes ||
      totalMessages >= maxTotalMessages ||
      totalBytes + bytes > maxTotalBytes
    ) {
      return sendError(res, 507, 'relay_capacity_exceeded');
    }
    const cursor = nextCursor();
    box.messages.push({ cursor, envelope, bytes, expiresAt: Date.now() + MESSAGE_TTL_MS });
    box.bytes += bytes;
    totalMessages += 1;
    totalBytes += bytes;
    while (
      box.messages.length > MAX_MESSAGES_PER_MAILBOX ||
      box.bytes > maxMailboxBytes
    ) {
      dropMessages(box, 1);
    }
    // Wake long-pollers waiting on this mailbox.
    for (const wake of [...box.waiters]) wake();
    return sendJson(res, 202, { ok: true, cursor });
  }

  async function handleGet(req, res, box, url) {
    const afterRaw = url.searchParams.get('after');
    const waitRaw = url.searchParams.get('wait');
    const after = afterRaw === null ? 0 : Number(afterRaw);
    const waitParsed = waitRaw === null ? 0 : Number(waitRaw);
    if (!Number.isFinite(after) || after < 0 || !Number.isFinite(waitParsed) || waitParsed < 0) {
      return sendError(res, 400, 'invalid_query');
    }
    const waitSeconds = Math.min(waitParsed, MAX_WAIT_SECONDS);

    let messages = messagesAfter(box, after);
    if (messages.length === 0 && waitSeconds > 0 && box.waiters.size >= MAX_WAITERS_PER_MAILBOX) {
      return sendError(res, 429, 'too_many_waiters', { 'retry-after': '5' });
    }
    if (messages.length === 0 && waitSeconds > 0) {
      // Double-check after registering the waiter (see waitWithRecheck).
      const waiting = waitWithRecheck(
        box.waiters,
        () => messagesAfter(box, after),
        waitSeconds * 1000,
      );
      res.on('close', waiting.finish); // client went away; stop waiting
      const early = await waiting.promise;
      res.off('close', waiting.finish);
      if (res.writableEnded || res.destroyed) return;
      messages = early?.length ? early : messagesAfter(box, after);
    }

    const cursor = messages.length > 0 ? messages[messages.length - 1].cursor : after;
    return sendJson(res, 200, {
      messages: messages.map((m) => ({ cursor: m.cursor, envelope: m.envelope })),
      cursor,
    });
  }

  async function handler(req, res) {
    let url;
    try {
      url = new URL(req.url, 'http://relay.invalid');
    } catch {
      return sendError(res, 400, 'bad_request');
    }

    if (url.pathname === '/healthz') {
      if (req.method !== 'GET') return sendError(res, 405, 'method_not_allowed');
      return sendJson(res, 200, { ok: true, service: 'musedesk-relay', version: RELAY_VERSION });
    }

    // Simple fixed-window per-IP rate limit (direct peer IP; behind a
    // reverse proxy all clients share the proxy's bucket, hence the
    // generous default — tune with RELAY_RATE_LIMIT_PER_MIN).
    if (rateLimited(req.socket.remoteAddress || 'unknown')) {
      return sendError(res, 429, 'rate_limited', { 'retry-after': '60' });
    }

    if (token && !tokenMatches(req.headers.authorization, token)) {
      return sendError(res, 401, 'unauthorized');
    }

    const match = MAILBOX_ROUTE.exec(url.pathname);
    if (!match) return sendError(res, 404, 'not_found');
    if (!MAILBOX_ID.test(match[1])) return sendError(res, 400, 'invalid_mailbox_id');
    const mailboxId = match[1].toLowerCase();
    if (mailboxRateLimited(mailboxId)) {
      return sendError(res, 429, 'mailbox_rate_limited', { 'retry-after': '60' });
    }
    const box = getMailbox(mailboxId);
    if (!box) return sendError(res, 507, 'relay_capacity_exceeded');

    try {
      if (req.method === 'POST') return await handlePost(req, res, box);
      if (req.method === 'GET') return await handleGet(req, res, box, url);
      return sendError(res, 405, 'method_not_allowed');
    } catch {
      if (!res.headersSent && !res.destroyed) sendError(res, 500, 'internal_error');
      return undefined;
    }
  }

  const server = options.tls
    ? https.createServer(options.tls, handler)
    : http.createServer(handler);
  // Slow-loris bounds; long-poll waits are capped at MAX_WAIT_SECONDS.
  server.headersTimeout = 10_000;
  server.requestTimeout = (MAX_WAIT_SECONDS + 15) * 1000;
  server.keepAliveTimeout = 5_000;
  server.maxRequestsPerSocket = 100;
  server.on('close', () => clearInterval(sweep));
  return server;
}

function main() {
  const port = Number.parseInt(process.env.PORT, 10) || 8787;
  const host = process.env.HOST || '127.0.0.1';
  const certPath = process.env.TLS_CERT;
  const keyPath = process.env.TLS_KEY;

  let tls;
  if (certPath && keyPath) {
    tls = { cert: fs.readFileSync(certPath), key: fs.readFileSync(keyPath) };
  } else if (certPath || keyPath) {
    // Fail closed: a half-configured TLS setup must not silently serve HTTP.
    console.error('musedesk relay: TLS_CERT and TLS_KEY must be set together');
    process.exit(1);
  }

  const server = createRelayServer({ tls });
  server.listen(port, host, () => {
    const scheme = tls ? 'https' : 'http';
    console.log(`musedesk relay ${RELAY_VERSION} listening on ${scheme}://${host}:${port}`);
    if (!process.env.RELAY_TOKEN) {
      console.log('musedesk relay: RELAY_TOKEN not set; mailbox access is unauthenticated');
    }
  });
  for (const signal of ['SIGINT', 'SIGTERM']) {
    process.on(signal, () => server.close(() => process.exit(0)));
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === fs.realpathSync(process.argv[1])) {
  main();
}
