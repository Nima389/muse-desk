// Muse Desk public relay on Cloudflare Workers + Durable Objects (+ D1
// for accounts).
//
// Blind mailbox relay, same mailbox API as relay/relay.mjs and the
// Deepnote relay_public.py. Envelope contents are end-to-end encrypted
// between the Muse client and the desktop agent; this Worker only stores
// opaque JSON under a mailbox id. It is NOT a proxy: it never fetches or
// forwards user traffic anywhere.
//
// Accounts (0.3.1): register with email + password, mint API keys
// (mdk1.<id>.<secret>, shown once). Each key has its own URL prefix
// /k/<key-id>/v1/mailbox/... and its mailboxes live in a separate
// Durable Object namespace ("<keyid>:<mailboxid>"), so a leaked key
// only works on its own URL and revoking it leaves other keys intact.
// Revocation propagates within the per-isolate key-row cache TTL
// (<= 30 s; immediate in the isolate that handled the revoke).
//
// Legacy anonymous tokens keep working unchanged (deprecated):
//   POST /api/token                         -> {ok, token, deprecated:true}
//   POST|GET /v1/mailbox/{64hex}/messages   Bearer mdr1 token / MASTER_TOKEN
//
//   GET  /                                  account portal (fa/RTL)
//   GET  /app                               phone PWA (fa/RTL, see app.mjs)
//   GET  /app/manifest.webmanifest|sw.js|icon.svg   PWA assets
//   GET  /healthz                           -> {ok, service, accounts}
//   POST /api/auth/register|login|logout|password
//   GET|POST /api/keys, POST /api/keys/<id>/revoke
//   POST|GET /k/<keyid>/v1/mailbox/{64hex}/messages   Bearer API key
//
// Bindings/secrets: DB (D1, accounts; without it account routes answer
// 503 accounts_not_configured and legacy routes keep working),
// RELAY_SECRET (required: session + legacy token signing),
// MASTER_TOKEN (optional legacy bearer), PBKDF2_ITERATIONS (optional,
// default 21000). Never hardcode secret values.

import {
  MAX_BODY_BYTES, MAX_WAIT_SECONDS, MAX_WAITERS_PER_MAILBOX,
  MAILBOX_ROUTE, MAILBOX_ID, RateLimiter,
  mintToken, tokenOk, messagesAfter, appendMessage, pruneExpired,
  waitWithRecheck,
} from './lib.mjs';
import {
  KEYED_MAILBOX_ROUTE, KEY_ID_RE, MAX_ACTIVE_KEYS, KEY_CACHE_TTL_MS,
  LAST_USED_THROTTLE_SECONDS, LOGIN_MAX_FAILURES, LOGIN_LOCK_SECONDS,
  resolveIterations, hashPassword, verifyPassword, parsePasswordHash,
  dummyPasswordHash, passwordLengthOk, normalizeEmail, normalizeKeyName,
  mintSession, verifySession, sessionCookie, clearSessionCookie,
  sessionFromCookieHeader, mintApiKey, parseApiKey, apiKeyMatches,
  sha256Hex, randomHex, mailboxDoName, sameOriginOk,
} from './auth.mjs';
import { PORTAL_HTML, PORTAL_CSP } from './portal.mjs';
import {
  APP_HTML, APP_CSP, APP_MANIFEST, APP_SW_JS, APP_ICON_SVG,
} from './app.mjs';

const mailboxLimiter = new RateLimiter(600); // legacy, per IP
const tokenLimiter = new RateLimiter(10); // legacy token mint, per IP
const authLimiter = new RateLimiter(30); // auth mutations, per IP
const registerLimiter = new RateLimiter(3); // register, per IP
const keysLimiter = new RateLimiter(30); // key management, per IP
const keyMailboxLimiter = new RateLimiter(600); // keyed mailbox, per key id

// Per-isolate cache of api_keys rows (TTL <= 30 s). Revocation in another
// isolate takes effect when the cached row expires; the isolate that
// handled the revoke evicts immediately.
const keyRowCache = new Map();

export function clearKeyCache() {
  keyRowCache.clear();
}

/** Test hook: rate limiters and the key cache are module state. */
export function resetRelayStateForTests() {
  clearKeyCache();
  for (const limiter of [
    mailboxLimiter, tokenLimiter, authLimiter, registerLimiter,
    keysLimiter, keyMailboxLimiter,
  ]) limiter.buckets.clear();
}

const JSON_HEADERS = {
  'content-type': 'application/json; charset=utf-8',
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
};

function json(status, obj, extra = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { ...JSON_HEADERS, ...extra },
  });
}
const fail = (status, error, extra) => json(status, { ok: false, error }, extra);
const nowSec = () => Math.floor(Date.now() / 1000);
const hasDb = (env) => Boolean(env.DB && typeof env.DB.prepare === 'function');

/**
 * One Durable Object per mailbox. Messages persist in DO storage
 * (survive hibernation/eviction); long-poll waiters are in-memory
 * promises woken on post. An alarm prunes expired messages and clears
 * storage when the mailbox empties. The DO name is the bare mailbox id
 * for legacy traffic and "<keyid>:<mailboxid>" for keyed traffic.
 */
export class Mailbox {
  constructor(state) {
    this.state = state;
    this.messages = null; // lazy-loaded [{cursor,envelope,bytes,expiresAt}]
    this.lastCursor = 0;
    this.waiters = new Set();
  }

  async load() {
    if (this.messages === null) {
      this.messages = (await this.state.storage.get('messages')) ?? [];
      this.lastCursor = (await this.state.storage.get('lastCursor')) ?? 0;
      pruneExpired(this.messages);
    }
  }

  async persist() {
    if (this.messages.length === 0) {
      await this.state.storage.deleteAll();
      await this.state.storage.deleteAlarm();
      return;
    }
    await this.state.storage.put('messages', this.messages);
    await this.state.storage.put('lastCursor', this.lastCursor);
    const nextExpiry = Math.min(...this.messages.map((m) => m.expiresAt));
    await this.state.storage.setAlarm(nextExpiry);
  }

  async alarm() {
    await this.load();
    pruneExpired(this.messages);
    await this.persist();
  }

  wake() {
    for (const finish of [...this.waiters]) finish();
  }

  async fetch(request) {
    await this.load();
    const url = new URL(request.url);

    if (request.method === 'POST') {
      const raw = await request.text();
      let envelope;
      try { envelope = JSON.parse(raw); } catch { return fail(400, 'invalid_json'); }
      if (envelope === null || typeof envelope !== 'object' || Array.isArray(envelope)) {
        return fail(400, 'invalid_envelope');
      }
      const bytes = new TextEncoder().encode(raw).length;
      const result = appendMessage(this.messages, envelope, bytes, this.lastCursor);
      if (result.error) return fail(507, result.error);
      this.lastCursor = result.cursor;
      await this.persist();
      this.wake();
      return json(202, { ok: true, cursor: result.cursor });
    }

    if (request.method === 'GET') {
      const after = Number(url.searchParams.get('after') ?? 0);
      const waitParsed = Number(url.searchParams.get('wait') ?? 0);
      if (!Number.isFinite(after) || after < 0 || !Number.isFinite(waitParsed) || waitParsed < 0) {
        return fail(400, 'invalid_query');
      }
      const waitSeconds = Math.min(waitParsed, MAX_WAIT_SECONDS);
      let messages = messagesAfter(this.messages, after);
      if (messages.length === 0 && waitSeconds > 0) {
        if (this.waiters.size >= MAX_WAITERS_PER_MAILBOX) {
          return fail(429, 'too_many_waiters', { 'retry-after': '5' });
        }
        // Double-check after registering the waiter (see
        // waitWithRecheck in lib.mjs): a post that landed between the
        // first check and registration finishes the wait immediately.
        const waiting = waitWithRecheck(
          this.waiters,
          () => messagesAfter(this.messages, after),
          waitSeconds * 1000,
        );
        const early = await waiting.promise;
        messages = early?.length ? early : messagesAfter(this.messages, after);
      }
      const cursor = messages.length > 0 ? messages[messages.length - 1].cursor : after;
      return json(200, {
        messages: messages.map((m) => ({ cursor: m.cursor, envelope: m.envelope })),
        cursor,
      });
    }

    return fail(405, 'method_not_allowed');
  }
}

// --- Account helpers --------------------------------------------------------

const MAX_JSON_BODY_BYTES = 16 * 1024;

/** Parse a small JSON object body; returns {body} or {response}. */
async function readJsonBody(request) {
  const length = Number(request.headers.get('content-length') ?? 0);
  if (length > MAX_JSON_BODY_BYTES) return { response: fail(413, 'payload_too_large') };
  const raw = await request.text();
  if (new TextEncoder().encode(raw).length > MAX_JSON_BODY_BYTES) {
    return { response: fail(413, 'payload_too_large') };
  }
  let body;
  try { body = JSON.parse(raw); } catch { return { response: fail(400, 'invalid_json') }; }
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    return { response: fail(400, 'invalid_json') };
  }
  return { body };
}

const isUniqueViolation = (err) => /unique/i.test(String(err?.message ?? err));

async function userByEmail(env, email) {
  return env.DB.prepare(
    'SELECT id, email, password_hash, created_at, login_attempts, login_locked_until FROM users WHERE email = ?',
  ).bind(email).first();
}

async function userById(env, id) {
  return env.DB.prepare(
    'SELECT id, email, password_hash, created_at, login_attempts, login_locked_until FROM users WHERE id = ?',
  ).bind(id).first();
}

/**
 * Resolve the session cookie to a user row.
 * Returns {user} or {response} (500 without RELAY_SECRET, else 401).
 */
async function requireSession(request, env) {
  if (!env.RELAY_SECRET) return { response: fail(500, 'relay_secret_not_configured') };
  const token = sessionFromCookieHeader(request.headers.get('cookie'));
  const session = token ? await verifySession(token, env.RELAY_SECRET) : null;
  if (!session) return { response: fail(401, 'unauthorized') };
  const user = await userById(env, session.userId);
  if (!user) return { response: fail(401, 'unauthorized') };
  return { user };
}

async function sessionResponse(env, status, userId) {
  const token = await mintSession(userId, env.RELAY_SECRET);
  return json(status, { ok: true }, { 'set-cookie': sessionCookie(token) });
}

// --- Account route handlers -------------------------------------------------

async function handleRegister(request, env) {
  if (!env.RELAY_SECRET) return fail(500, 'relay_secret_not_configured');
  const { body, response } = await readJsonBody(request);
  if (response) return response;
  const email = normalizeEmail(body.email);
  if (!email) return fail(400, 'invalid_email');
  if (!passwordLengthOk(body.password)) return fail(400, 'password_length');
  if (await userByEmail(env, email)) return fail(409, 'email_taken');
  const iterations = resolveIterations(env.PBKDF2_ITERATIONS);
  const userId = randomHex(16);
  try {
    await env.DB.prepare(
      'INSERT INTO users (id, email, password_hash, created_at, login_attempts, login_locked_until) VALUES (?, ?, ?, ?, 0, 0)',
    ).bind(userId, email, await hashPassword(body.password, iterations), nowSec()).run();
  } catch (err) {
    if (isUniqueViolation(err)) return fail(409, 'email_taken');
    throw err;
  }
  return sessionResponse(env, 201, userId);
}

async function handleLogin(request, env) {
  if (!env.RELAY_SECRET) return fail(500, 'relay_secret_not_configured');
  const { body, response } = await readJsonBody(request);
  if (response) return response;
  const email = normalizeEmail(body.email);
  const password = typeof body.password === 'string' ? body.password : '';
  const user = email ? await userByEmail(env, email) : null;
  const now = nowSec();
  if (user && user.login_locked_until > now) {
    return fail(423, 'account_locked', {
      'retry-after': String(user.login_locked_until - now),
    });
  }
  // Timing equalizer: unknown emails run the same PBKDF2 work against a
  // dummy hash and get the same 401, so timing/response do not reveal
  // whether the account exists.
  const iterations = resolveIterations(env.PBKDF2_ITERATIONS);
  const stored = user ? user.password_hash : dummyPasswordHash(iterations);
  const ok = await verifyPassword(password, stored);
  if (!user || !ok) {
    if (user) {
      const attempts = (user.login_attempts ?? 0) + 1;
      const locked = attempts >= LOGIN_MAX_FAILURES;
      await env.DB.prepare(
        'UPDATE users SET login_attempts = ?, login_locked_until = ? WHERE id = ?',
      ).bind(locked ? 0 : attempts, locked ? now + LOGIN_LOCK_SECONDS : 0, user.id).run();
    }
    return fail(401, 'bad_credentials');
  }
  if (user.login_attempts || user.login_locked_until) {
    await env.DB.prepare(
      'UPDATE users SET login_attempts = ?, login_locked_until = ? WHERE id = ?',
    ).bind(0, 0, user.id).run();
  }
  // Transparently upgrade hashes minted with fewer iterations.
  const parsed = parsePasswordHash(user.password_hash);
  if (parsed && parsed.iterations < iterations) {
    await env.DB.prepare('UPDATE users SET password_hash = ? WHERE id = ?')
      .bind(await hashPassword(password, iterations), user.id).run();
  }
  return sessionResponse(env, 200, user.id);
}

async function handlePassword(request, env) {
  const { user, response } = await requireSession(request, env);
  if (response) return response;
  const parsedBody = await readJsonBody(request);
  if (parsedBody.response) return parsedBody.response;
  const { current, next } = parsedBody.body;
  const currentOk = typeof current === 'string'
    && await verifyPassword(current, user.password_hash);
  if (!currentOk) return fail(401, 'bad_credentials');
  if (!passwordLengthOk(next)) return fail(400, 'password_length');
  const iterations = resolveIterations(env.PBKDF2_ITERATIONS);
  await env.DB.prepare('UPDATE users SET password_hash = ? WHERE id = ?')
    .bind(await hashPassword(next, iterations), user.id).run();
  return sessionResponse(env, 200, user.id);
}

async function handleListKeys(request, env) {
  const { user, response } = await requireSession(request, env);
  if (response) return response;
  const { results } = await env.DB.prepare(
    'SELECT id, name, created_at, last_used_at, revoked_at FROM api_keys WHERE user_id = ? ORDER BY created_at DESC',
  ).bind(user.id).all();
  return json(200, {
    ok: true,
    email: user.email,
    keys: (results ?? []).map((k) => ({
      id: k.id,
      name: k.name,
      created_at: k.created_at,
      last_used_at: k.last_used_at,
      revoked_at: k.revoked_at ?? null,
    })),
  });
}

async function handleCreateKey(request, env, url) {
  const { user, response } = await requireSession(request, env);
  if (response) return response;
  const { body, response: bodyResponse } = await readJsonBody(request);
  if (bodyResponse) return bodyResponse;
  const name = normalizeKeyName(body.name);
  if (!name) return fail(400, 'invalid_name');
  const countRow = await env.DB.prepare(
    'SELECT COUNT(*) AS n FROM api_keys WHERE user_id = ? AND revoked_at IS NULL',
  ).bind(user.id).first();
  if ((countRow?.n ?? 0) >= MAX_ACTIVE_KEYS) return fail(409, 'key_limit_reached');
  for (let attempt = 0; attempt < 3; attempt++) {
    const minted = mintApiKey();
    try {
      await env.DB.prepare(
        'INSERT INTO api_keys (id, user_id, name, secret_hash, created_at, last_used_at, revoked_at) VALUES (?, ?, ?, ?, ?, 0, NULL)',
      ).bind(minted.id, user.id, name, await sha256Hex(minted.secret), nowSec()).run();
    } catch (err) {
      if (isUniqueViolation(err)) continue; // id collision: mint another
      throw err;
    }
    keyRowCache.delete(minted.id);
    // The full key is returned exactly once, here; only its hash is kept.
    return json(201, {
      ok: true,
      key: minted.key,
      key_id: minted.id,
      url: `${url.origin}/k/${minted.id}`,
    });
  }
  return fail(500, 'key_create_failed');
}

async function handleRevokeKey(request, env, keyId) {
  const { user, response } = await requireSession(request, env);
  if (response) return response;
  if (!KEY_ID_RE.test(keyId)) return fail(404, 'key_not_found');
  const result = await env.DB.prepare(
    'UPDATE api_keys SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL',
  ).bind(nowSec(), keyId, user.id).run();
  if (!result?.meta?.changes) return fail(404, 'key_not_found');
  keyRowCache.delete(keyId);
  return json(200, { ok: true });
}

/**
 * Account routes (/api/auth/*, /api/keys*). Returns null when the path
 * is not an account route. Mutations must be same-origin; without the
 * D1 binding every account route answers 503 accounts_not_configured.
 */
async function handleAccountRoutes(request, env, url, ip) {
  const path = url.pathname;
  const revokeMatch = /^\/api\/keys\/([^/]+)\/revoke$/.exec(path);
  const isAuth = path.startsWith('/api/auth/');
  const isKeys = path === '/api/keys' || revokeMatch !== null;
  if (!isAuth && !isKeys && !path.startsWith('/api/keys/')) return null;

  const routes = {
    '/api/auth/register': ['POST', () => handleRegister(request, env)],
    '/api/auth/login': ['POST', () => handleLogin(request, env)],
    '/api/auth/logout': ['POST', () => json(200, { ok: true }, { 'set-cookie': clearSessionCookie() })],
    '/api/auth/password': ['POST', () => handlePassword(request, env)],
  };
  let route = routes[path];
  if (path === '/api/keys') {
    route = request.method === 'GET'
      ? ['GET', () => handleListKeys(request, env)]
      : ['POST', () => handleCreateKey(request, env, url)];
  } else if (revokeMatch) {
    route = ['POST', () => handleRevokeKey(request, env, revokeMatch[1])];
  }
  if (!route) return fail(404, 'not_found');
  if (request.method !== route[0]) return fail(405, 'method_not_allowed');
  // Every account mutation must be same-origin (defense in depth on top
  // of the SameSite=Strict session cookie).
  if (request.method !== 'GET' && !sameOriginOk(request, url)) {
    return fail(403, 'cross_origin');
  }
  if (!hasDb(env)) return fail(503, 'accounts_not_configured');
  if (path === '/api/auth/register') {
    if (registerLimiter.limited(`register:${ip}`) || authLimiter.limited(`auth:${ip}`)) {
      return fail(429, 'rate_limited', { 'retry-after': '60' });
    }
  } else if (isAuth) {
    if (authLimiter.limited(`auth:${ip}`)) {
      return fail(429, 'rate_limited', { 'retry-after': '60' });
    }
  } else if (keysLimiter.limited(`keys:${ip}`)) {
    return fail(429, 'rate_limited', { 'retry-after': '60' });
  }
  return route[1]();
}

// --- Keyed mailbox ----------------------------------------------------------

async function keyRow(env, keyId) {
  const cached = keyRowCache.get(keyId);
  if (cached && cached.expiresAt > Date.now()) return cached.row;
  const row = await env.DB.prepare(
    'SELECT id, user_id, secret_hash, last_used_at, revoked_at FROM api_keys WHERE id = ?',
  ).bind(keyId).first();
  if (!row) {
    keyRowCache.delete(keyId);
    return null; // negatives are not cached
  }
  const stored = { ...row };
  keyRowCache.set(keyId, { row: stored, expiresAt: Date.now() + KEY_CACHE_TTL_MS });
  if (keyRowCache.size > 10000) keyRowCache.clear();
  return stored;
}

async function touchLastUsed(env, row) {
  const now = nowSec();
  if (now - (row.last_used_at ?? 0) < LAST_USED_THROTTLE_SECONDS) return;
  try {
    await env.DB.prepare('UPDATE api_keys SET last_used_at = ? WHERE id = ?')
      .bind(now, row.id).run();
    row.last_used_at = now; // keep the cached row in step
  } catch {
    // Bookkeeping only: never fail mailbox traffic over last_used_at.
  }
}

async function handleKeyedMailbox(request, env, match) {
  const [, keyId, mailboxId] = match;
  if (!hasDb(env)) return fail(503, 'accounts_not_configured');
  if (!KEY_ID_RE.test(keyId)) return fail(400, 'invalid_key_id');
  if (keyMailboxLimiter.limited(`k:${keyId}`)) {
    return fail(429, 'rate_limited', { 'retry-after': '60' });
  }
  const header = request.headers.get('authorization');
  const presented = typeof header === 'string' && header.startsWith('Bearer ')
    ? header.slice(7).trim()
    : null;
  // Strict parse first: legacy mdr1 tokens / master token never pass,
  // and the key's own id must equal the id in the URL.
  const parsed = presented ? parseApiKey(presented) : null;
  if (!parsed || parsed.id !== keyId) return fail(401, 'unauthorized');
  const row = await keyRow(env, keyId);
  if (!(await apiKeyMatches(presented, keyId, row))) {
    return fail(401, 'unauthorized');
  }
  if (!MAILBOX_ID.test(mailboxId)) return fail(400, 'invalid_mailbox_id');
  if (request.method === 'POST') {
    const length = Number(request.headers.get('content-length') ?? 0);
    if (length > MAX_BODY_BYTES) return fail(413, 'payload_too_large');
  } else if (request.method !== 'GET') {
    return fail(405, 'method_not_allowed');
  }
  await touchLastUsed(env, row);
  const id = env.MAILBOX.idFromName(mailboxDoName(mailboxId, keyId));
  return env.MAILBOX.get(id).fetch(request);
}

// --- Worker entry -----------------------------------------------------------

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const ip = request.headers.get('cf-connecting-ip') ?? 'unknown';

    if (url.pathname === '/' || url.pathname === '/index.html') {
      if (request.method !== 'GET') return fail(405, 'method_not_allowed');
      return new Response(PORTAL_HTML, {
        headers: {
          'content-type': 'text/html; charset=utf-8',
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
          'referrer-policy': 'no-referrer',
          'content-security-policy': PORTAL_CSP,
        },
      });
    }
    // Phone PWA (app.mjs): static shell only. The phone pairs as its
    // own client and talks to the keyed mailbox API like any other
    // client; these routes hold no secrets and need no auth.
    if (url.pathname === '/app' || url.pathname === '/app/') {
      if (request.method !== 'GET') return fail(405, 'method_not_allowed');
      return new Response(APP_HTML, {
        headers: {
          'content-type': 'text/html; charset=utf-8',
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
          'referrer-policy': 'no-referrer',
          'content-security-policy': APP_CSP,
        },
      });
    }
    if (url.pathname === '/app/manifest.webmanifest') {
      if (request.method !== 'GET') return fail(405, 'method_not_allowed');
      return new Response(JSON.stringify(APP_MANIFEST), {
        headers: {
          'content-type': 'application/manifest+json; charset=utf-8',
          'cache-control': 'public, max-age=3600',
          'x-content-type-options': 'nosniff',
          'referrer-policy': 'no-referrer',
        },
      });
    }
    if (url.pathname === '/app/sw.js') {
      if (request.method !== 'GET') return fail(405, 'method_not_allowed');
      return new Response(APP_SW_JS, {
        headers: {
          'content-type': 'text/javascript; charset=utf-8',
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
          'referrer-policy': 'no-referrer',
          'content-security-policy': "default-src 'none'",
          // The page lives at /app (no trailing slash), outside the
          // script's default /app/ scope; this widens it to /app.
          'service-worker-allowed': '/',
        },
      });
    }
    if (url.pathname === '/app/icon.svg') {
      if (request.method !== 'GET') return fail(405, 'method_not_allowed');
      return new Response(APP_ICON_SVG, {
        headers: {
          'content-type': 'image/svg+xml; charset=utf-8',
          'cache-control': 'public, max-age=86400',
          'x-content-type-options': 'nosniff',
          'referrer-policy': 'no-referrer',
          'content-security-policy': "default-src 'none'; sandbox",
        },
      });
    }
    if (url.pathname === '/healthz') {
      if (request.method !== 'GET') return fail(405, 'method_not_allowed');
      return json(200, { ok: true, service: 'muse-desk-relay', accounts: hasDb(env) });
    }
    if (url.pathname === '/api/token') {
      if (request.method !== 'POST') return fail(405, 'method_not_allowed');
      if (!env.RELAY_SECRET) return fail(500, 'relay_secret_not_configured');
      if (tokenLimiter.limited(`token:${ip}`)) return fail(429, 'rate_limited', { 'retry-after': '60' });
      // Legacy anonymous token: still works, but deprecated in favor of
      // account API keys.
      return json(200, { ok: true, token: await mintToken(env.RELAY_SECRET), deprecated: true });
    }

    const accountResponse = await handleAccountRoutes(request, env, url, ip);
    if (accountResponse) return accountResponse;

    const keyedMatch = KEYED_MAILBOX_ROUTE.exec(url.pathname);
    if (keyedMatch) return handleKeyedMailbox(request, env, keyedMatch);

    const match = MAILBOX_ROUTE.exec(url.pathname);
    if (!match) return fail(404, 'not_found');
    if (mailboxLimiter.limited(ip)) return fail(429, 'rate_limited', { 'retry-after': '60' });
    if (!(await tokenOk(request.headers.get('authorization'), env.RELAY_SECRET, env.MASTER_TOKEN))) {
      return fail(401, 'unauthorized');
    }
    if (!MAILBOX_ID.test(match[1])) return fail(400, 'invalid_mailbox_id');
    if (request.method === 'POST') {
      const length = Number(request.headers.get('content-length') ?? 0);
      if (length > MAX_BODY_BYTES) return fail(413, 'payload_too_large');
    } else if (request.method !== 'GET') {
      return fail(405, 'method_not_allowed');
    }

    const id = env.MAILBOX.idFromName(mailboxDoName(match[1]));
    return env.MAILBOX.get(id).fetch(request);
  },
};
