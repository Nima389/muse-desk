// Worker integration tests with a fake D1 + fake Durable Object
// namespace in Node (no wrangler/miniflare, stdlib only). The fake D1
// understands exactly the SQL statements worker.js issues; the fake DO
// namespace runs the real Mailbox class over in-memory storage and
// records the DO names it was asked for (namespace assertions).
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import worker, { Mailbox, clearKeyCache, resetRelayStateForTests } from '../src/worker.js';

const SECRET = 'test-secret-at-least-32-chars-long!!';
const ORIGIN = 'https://relay.example.com';
const MAILBOX_ID = 'a'.repeat(64);

beforeEach(() => resetRelayStateForTests());

class FakeStatement {
  constructor(db, sql) { this.db = db; this.sql = sql.replace(/\s+/g, ' '); this.args = []; }
  bind(...args) { this.args = args; return this; }

  async first() {
    const { db, sql, args } = this;
    if (sql.includes('FROM users WHERE email = ?')) {
      const row = db.users.find((u) => u.email === args[0]);
      return row ? { ...row } : null;
    }
    if (sql.includes('FROM users WHERE id = ?')) {
      const row = db.users.find((u) => u.id === args[0]);
      return row ? { ...row } : null;
    }
    if (sql.includes('COUNT(*) AS n FROM api_keys')) {
      return {
        n: db.keys.filter((k) => k.user_id === args[0] && k.revoked_at === null).length,
      };
    }
    if (sql.includes('FROM api_keys WHERE id = ?')) {
      const row = db.keys.find((k) => k.id === args[0]);
      return row ? { ...row } : null;
    }
    throw new Error(`fake D1: unhandled first(): ${sql}`);
  }

  async all() {
    const { db, sql, args } = this;
    if (sql.includes('FROM api_keys WHERE user_id = ?')) {
      const results = db.keys
        .filter((k) => k.user_id === args[0])
        .sort((a, b) => b.created_at - a.created_at)
        .map((k) => ({ ...k }));
      return { results };
    }
    throw new Error(`fake D1: unhandled all(): ${sql}`);
  }

  async run() {
    const { db, sql, args } = this;
    let changes = 0;
    if (sql.startsWith('INSERT INTO users')) {
      const [id, email, password_hash, created_at] = args;
      if (db.users.some((u) => u.id === id)) throw new Error('UNIQUE constraint failed: users.id');
      if (db.users.some((u) => u.email === email)) throw new Error('UNIQUE constraint failed: users.email');
      db.users.push({
        id, email, password_hash, created_at, login_attempts: 0, login_locked_until: 0,
      });
      changes = 1;
    } else if (sql.startsWith('UPDATE users SET login_attempts')) {
      const [attempts, lockedUntil, id] = args;
      const row = db.users.find((u) => u.id === id);
      if (row) { row.login_attempts = attempts; row.login_locked_until = lockedUntil; changes = 1; }
    } else if (sql.startsWith('UPDATE users SET password_hash')) {
      const [hash, id] = args;
      const row = db.users.find((u) => u.id === id);
      if (row) { row.password_hash = hash; changes = 1; }
    } else if (sql.startsWith('INSERT INTO api_keys')) {
      const [id, user_id, name, secret_hash, created_at] = args;
      if (db.keys.some((k) => k.id === id)) throw new Error('UNIQUE constraint failed: api_keys.id');
      db.keys.push({
        id, user_id, name, secret_hash, created_at, last_used_at: 0, revoked_at: null,
      });
      changes = 1;
    } else if (sql.startsWith('UPDATE api_keys SET revoked_at')) {
      const [revokedAt, id, userId] = args;
      const row = db.keys.find(
        (k) => k.id === id && k.user_id === userId && k.revoked_at === null);
      if (row) { row.revoked_at = revokedAt; changes = 1; }
    } else if (sql.startsWith('UPDATE api_keys SET last_used_at')) {
      const [lastUsed, id] = args;
      const row = db.keys.find((k) => k.id === id);
      if (row) { row.last_used_at = lastUsed; changes = 1; }
    } else {
      throw new Error(`fake D1: unhandled run(): ${sql}`);
    }
    return { success: true, meta: { changes } };
  }
}

class FakeD1 {
  constructor() { this.users = []; this.keys = []; }
  prepare(sql) { return new FakeStatement(this, sql); }
}

class FakeMailboxNamespace {
  constructor() { this.instances = new Map(); this.names = []; }
  idFromName(name) { this.names.push(name); return name; }
  get(name) {
    if (!this.instances.has(name)) {
      const store = new Map();
      const storage = {
        get: async (k) => (store.has(k) ? structuredClone(store.get(k)) : undefined),
        put: async (k, v) => { store.set(k, structuredClone(v)); },
        deleteAll: async () => { store.clear(); },
        deleteAlarm: async () => {},
        setAlarm: async () => {},
      };
      this.instances.set(name, new Mailbox({ storage }));
    }
    const instance = this.instances.get(name);
    return { fetch: (request) => instance.fetch(request) };
  }
}

function makeEnv({ withDb = true } = {}) {
  return {
    ...(withDb ? { DB: new FakeD1() } : {}),
    RELAY_SECRET: SECRET,
    MASTER_TOKEN: 'master-xyz',
    MAILBOX: new FakeMailboxNamespace(),
    PBKDF2_ITERATIONS: '1000', // test speed; production default is 21000
  };
}

let ipCounter = 0;
async function call(env, method, path, { body, cookie, bearer, headers = {}, ip } = {}) {
  const finalHeaders = { ...headers };
  finalHeaders['cf-connecting-ip'] = ip ?? `203.0.113.${(ipCounter += 1) % 250}`;
  if (cookie) finalHeaders.cookie = cookie;
  if (bearer) finalHeaders.authorization = `Bearer ${bearer}`;
  let payload;
  if (body !== undefined) {
    finalHeaders['content-type'] = 'application/json';
    payload = typeof body === 'string' ? body : JSON.stringify(body);
  }
  const res = await worker.fetch(
    new Request(`${ORIGIN}${path}`, { method, headers: finalHeaders, body: payload }), env);
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch { /* HTML portal */ }
  const setCookie = res.headers.get('set-cookie');
  return {
    status: res.status,
    data,
    text,
    headers: res.headers,
    cookie: setCookie ? setCookie.split(';')[0] : null,
    setCookie,
  };
}

async function register(env, email = 'user@example.com', password = 'a-long-enough-password') {
  const r = await call(env, 'POST', '/api/auth/register', { body: { email, password } });
  assert.equal(r.status, 201, JSON.stringify(r.data));
  assert.ok(r.cookie?.startsWith('mds_session=mds1.'));
  return r;
}

async function createKey(env, cookie, name = 'laptop') {
  const r = await call(env, 'POST', '/api/keys', { cookie, body: { name } });
  assert.equal(r.status, 201, JSON.stringify(r.data));
  assert.match(r.data.key, /^mdk1\.[0-9a-f]{32}\.[0-9a-f]{64}$/);
  assert.equal(r.data.url, `${ORIGIN}/k/${r.data.key_id}`);
  return r.data;
}

const keyedPath = (keyId, mailbox = MAILBOX_ID) => `/k/${keyId}/v1/mailbox/${mailbox}/messages`;

function assertJsonSecurityHeaders(r) {
  assert.equal(r.headers.get('cache-control'), 'no-store');
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(r.headers.get('referrer-policy'), 'no-referrer');
}

test('portal HTML: fa/RTL, CSP, textContent-only rendering', async () => {
  const env = makeEnv();
  const r = await call(env, 'GET', '/');
  assert.equal(r.status, 200);
  assert.match(r.headers.get('content-type'), /text\/html/);
  assert.ok(r.text.includes('lang="fa"'));
  assert.ok(r.text.includes('dir="rtl"'));
  assert.ok(r.text.includes('#14100d'));
  assert.ok(r.text.includes('#e07a2f'));
  assert.ok(!r.text.includes('innerHTML'), 'dynamic data must use textContent only');
  assert.ok(r.text.includes('textContent'));
  const csp = r.headers.get('content-security-policy');
  assert.ok(csp.includes("default-src 'none'"));
  assert.ok(csp.includes("connect-src 'self'"));
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');

  const health = await call(env, 'GET', '/healthz');
  assert.deepEqual(health.data, { ok: true, service: 'muse-desk-relay', accounts: true });
  assertJsonSecurityHeaders(health);
});

test('without DB binding: accounts 503, legacy token + mailbox keep working', async () => {
  const env = makeEnv({ withDb: false });
  const health = await call(env, 'GET', '/healthz');
  assert.equal(health.data.accounts, false);

  for (const [method, path, body] of [
    ['POST', '/api/auth/register', { email: 'a@example.com', password: 'a-long-enough-password' }],
    ['POST', '/api/auth/login', { email: 'a@example.com', password: 'a-long-enough-password' }],
    ['POST', '/api/auth/logout', {}],
    ['GET', '/api/keys', undefined],
    ['POST', '/api/keys', { name: 'x' }],
  ]) {
    const r = await call(env, method, path, { body });
    assert.equal(r.status, 503, path);
    assert.equal(r.data.error, 'accounts_not_configured');
    assertJsonSecurityHeaders(r);
  }
  const keyed = await call(env, 'GET', keyedPath('b'.repeat(32)), { bearer: 'whatever' });
  assert.equal(keyed.status, 503);
  assert.equal(keyed.data.error, 'accounts_not_configured');

  // Legacy still fully works.
  const tok = await call(env, 'POST', '/api/token', { body: {} });
  assert.equal(tok.status, 200);
  assert.equal(tok.data.deprecated, true);
  const post = await call(env, 'POST', `/v1/mailbox/${MAILBOX_ID}/messages`, {
    bearer: tok.data.token, body: { hello: 'legacy' },
  });
  assert.equal(post.status, 202);
  const get = await call(env, 'GET', `/v1/mailbox/${MAILBOX_ID}/messages`, {
    bearer: tok.data.token,
  });
  assert.equal(get.status, 200);
  assert.equal(get.data.messages[0].envelope.hello, 'legacy');
  assert.deepEqual(env.MAILBOX.names, [MAILBOX_ID, MAILBOX_ID]); // bare legacy name

  const portal = await call(env, 'GET', '/');
  assert.equal(portal.status, 200);
});

test('register/login validation, duplicate, bad credentials, session guard', async () => {
  const env = makeEnv();
  let r = await call(env, 'POST', '/api/auth/register', {
    body: { email: 'not-an-email', password: 'a-long-enough-password' },
  });
  assert.equal(r.status, 400);
  assert.equal(r.data.error, 'invalid_email');

  r = await call(env, 'POST', '/api/auth/register', {
    body: { email: 'a@example.com', password: 'short' },
  });
  assert.equal(r.status, 400);
  assert.equal(r.data.error, 'password_length');

  const reg = await register(env, 'User@Example.com');
  for (const flag of ['HttpOnly', 'Secure', 'SameSite=Strict', 'Path=/', 'Max-Age=604800']) {
    assert.ok(reg.setCookie.includes(flag), flag);
  }
  assert.equal(env.DB.users[0].email, 'user@example.com'); // lowercased
  assert.match(env.DB.users[0].password_hash, /^pbkdf2-sha256\$1000\$/);

  r = await call(env, 'POST', '/api/auth/register', {
    body: { email: 'user@example.com', password: 'another-long-password' },
  });
  assert.equal(r.status, 409);
  assert.equal(r.data.error, 'email_taken');

  // Wrong password and unknown email: identical response shape.
  const wrong = await call(env, 'POST', '/api/auth/login', {
    body: { email: 'user@example.com', password: 'wrong-password-here' },
  });
  const unknown = await call(env, 'POST', '/api/auth/login', {
    body: { email: 'ghost@example.com', password: 'wrong-password-here' },
  });
  assert.equal(wrong.status, 401);
  assert.deepEqual(unknown.data, wrong.data);
  assert.equal(wrong.data.error, 'bad_credentials');

  const login = await call(env, 'POST', '/api/auth/login', {
    body: { email: ' USER@example.com ', password: 'a-long-enough-password' },
  });
  assert.equal(login.status, 200);
  assert.ok(login.cookie);

  // Session guard on key management.
  assert.equal((await call(env, 'GET', '/api/keys')).status, 401);
  const tampered = login.cookie.slice(0, -1) + (login.cookie.endsWith('0') ? '1' : '0');
  assert.equal((await call(env, 'GET', '/api/keys', { cookie: tampered })).status, 401);
  const list = await call(env, 'GET', '/api/keys', { cookie: login.cookie });
  assert.equal(list.status, 200);
  assert.equal(list.data.email, 'user@example.com');
  assert.deepEqual(list.data.keys, []);
  assertJsonSecurityHeaders(list);
});

test('key flow: create, keyed mailbox, wrong/other/legacy credentials, namespace isolation', async () => {
  const env = makeEnv();
  const alice = await register(env, 'alice@example.com');
  const bob = await register(env, 'bob@example.com');
  const keyA = await createKey(env, alice.cookie, 'alice laptop');
  const keyB = await createKey(env, bob.cookie, 'bob laptop');

  // Only the hash is stored; list never leaks secret or hash.
  const stored = env.DB.keys.find((k) => k.id === keyA.key_id);
  assert.match(stored.secret_hash, /^[0-9a-f]{64}$/);
  assert.ok(!JSON.stringify(stored).includes(keyA.key.split('.')[2]));
  const list = await call(env, 'GET', '/api/keys', { cookie: alice.cookie });
  assert.equal(list.data.keys.length, 1);
  assert.deepEqual(Object.keys(list.data.keys[0]).sort(),
    ['created_at', 'id', 'last_used_at', 'name', 'revoked_at']);
  assert.ok(!JSON.stringify(list.data).includes(stored.secret_hash));

  // POST/GET on the key's own URL.
  const post = await call(env, 'POST', keyedPath(keyA.key_id), {
    bearer: keyA.key, body: { hello: 'alice' },
  });
  assert.equal(post.status, 202);
  const get = await call(env, 'GET', keyedPath(keyA.key_id), { bearer: keyA.key });
  assert.equal(get.status, 200);
  assert.equal(get.data.messages[0].envelope.hello, 'alice');

  // Wrong secret, other user's key on this URL, legacy token, master
  // token, uppercase key: all 401.
  const wrongSecret = `mdk1.${keyA.key_id}.${'0'.repeat(64)}`;
  for (const bearer of [wrongSecret, keyB.key, keyA.key.toUpperCase(), 'master-xyz']) {
    const r = await call(env, 'GET', keyedPath(keyA.key_id), { bearer });
    assert.equal(r.status, 401, bearer.slice(0, 12));
  }
  const legacy = await call(env, 'POST', '/api/token', { body: {} });
  const legacyOnKeyed = await call(env, 'GET', keyedPath(keyA.key_id), {
    bearer: legacy.data.token,
  });
  assert.equal(legacyOnKeyed.status, 401);
  assert.equal((await call(env, 'GET', keyedPath(keyA.key_id))).status, 401);

  // Non-hex / uppercase key id in URL, invalid mailbox id.
  assert.equal((await call(env, 'GET', keyedPath('Z'.repeat(32)), { bearer: keyA.key })).status, 400);
  assert.equal((await call(env, 'GET', keyedPath(keyA.key_id.toUpperCase()), { bearer: keyA.key })).status, 400);
  const badMailbox = await call(env, 'GET', keyedPath(keyA.key_id, 'not-hex'), { bearer: keyA.key });
  assert.equal(badMailbox.status, 400);
  assert.equal(badMailbox.data.error, 'invalid_mailbox_id');

  // Namespace isolation: same mailbox id under Bob's key is a different
  // mailbox; Alice's message is not visible there.
  const postB = await call(env, 'POST', keyedPath(keyB.key_id), {
    bearer: keyB.key, body: { hello: 'bob' },
  });
  assert.equal(postB.status, 202);
  const getB = await call(env, 'GET', keyedPath(keyB.key_id), { bearer: keyB.key });
  assert.deepEqual(getB.data.messages.map((m) => m.envelope.hello), ['bob']);
  const getA2 = await call(env, 'GET', keyedPath(keyA.key_id), { bearer: keyA.key });
  assert.deepEqual(getA2.data.messages.map((m) => m.envelope.hello), ['alice']);
  assert.ok(env.MAILBOX.names.includes(`${keyA.key_id}:${MAILBOX_ID}`));
  assert.ok(env.MAILBOX.names.includes(`${keyB.key_id}:${MAILBOX_ID}`));
  assert.ok(!env.MAILBOX.names.includes(MAILBOX_ID), 'keyed traffic never uses bare name');
});

test('revoke: own key only, repeat 404, cache TTL propagation, immediate local eviction', async () => {
  const env = makeEnv();
  const alice = await register(env, 'alice@example.com');
  const bob = await register(env, 'bob@example.com');
  const key1 = await createKey(env, alice.cookie, 'one');
  const key2 = await createKey(env, alice.cookie, 'two');

  // Bob cannot revoke Alice's key; unknown id also 404.
  let r = await call(env, 'POST', `/api/keys/${key1.key_id}/revoke`, {
    cookie: bob.cookie, body: {},
  });
  assert.equal(r.status, 404);
  assert.equal(r.data.error, 'key_not_found');
  r = await call(env, 'POST', `/api/keys/${'f'.repeat(32)}/revoke`, {
    cookie: alice.cookie, body: {},
  });
  assert.equal(r.status, 404);

  // Populate the key-row cache, then revoke directly in the DB (as
  // another isolate would see it): cached row still authorizes until
  // the <=30s TTL expires / cache clears, then 401.
  assert.equal((await call(env, 'GET', keyedPath(key1.key_id), { bearer: key1.key })).status, 200);
  env.DB.keys.find((k) => k.id === key1.key_id).revoked_at = Math.floor(Date.now() / 1000);
  assert.equal((await call(env, 'GET', keyedPath(key1.key_id), { bearer: key1.key })).status, 200);
  clearKeyCache();
  assert.equal((await call(env, 'GET', keyedPath(key1.key_id), { bearer: key1.key })).status, 401);
  // API revoke of an already-revoked key: 404.
  r = await call(env, 'POST', `/api/keys/${key1.key_id}/revoke`, {
    cookie: alice.cookie, body: {},
  });
  assert.equal(r.status, 404);

  // API revoke takes effect immediately in this isolate; other key fine.
  assert.equal((await call(env, 'GET', keyedPath(key2.key_id), { bearer: key2.key })).status, 200);
  r = await call(env, 'POST', `/api/keys/${key2.key_id}/revoke`, {
    cookie: alice.cookie, body: {},
  });
  assert.equal(r.status, 200);
  assert.equal((await call(env, 'GET', keyedPath(key2.key_id), { bearer: key2.key })).status, 401);
  r = await call(env, 'POST', `/api/keys/${key2.key_id}/revoke`, {
    cookie: alice.cookie, body: {},
  });
  assert.equal(r.status, 404, 'repeat revoke');
});

test('key limit: max 10 active, invalid names, revoked frees a slot', async () => {
  const env = makeEnv();
  const { cookie } = await register(env);
  for (const name of ['', '   ', 'x'.repeat(61), 42]) {
    const r = await call(env, 'POST', '/api/keys', { cookie, body: { name } });
    assert.equal(r.status, 400);
    assert.equal(r.data.error, 'invalid_name');
  }
  const created = [];
  for (let i = 0; i < 10; i++) created.push(await createKey(env, cookie, `key ${i}`));
  const over = await call(env, 'POST', '/api/keys', { cookie, body: { name: 'one too many' } });
  assert.equal(over.status, 409);
  assert.equal(over.data.error, 'key_limit_reached');
  await call(env, 'POST', `/api/keys/${created[0].key_id}/revoke`, { cookie, body: {} });
  const again = await call(env, 'POST', '/api/keys', { cookie, body: { name: 'replacement' } });
  assert.equal(again.status, 201);
});

test('login lockout: 10 failures lock 15 minutes, then login works again', async () => {
  const env = makeEnv();
  await register(env);
  for (let i = 0; i < 10; i++) {
    const r = await call(env, 'POST', '/api/auth/login', {
      body: { email: 'user@example.com', password: 'wrong-password-here' },
    });
    assert.equal(r.status, 401, `failure ${i + 1}`);
  }
  const locked = await call(env, 'POST', '/api/auth/login', {
    body: { email: 'user@example.com', password: 'a-long-enough-password' },
  });
  assert.equal(locked.status, 423);
  assert.equal(locked.data.error, 'account_locked');
  const retryAfter = Number(locked.headers.get('retry-after'));
  assert.ok(retryAfter > 0 && retryAfter <= 900, `retry-after ${retryAfter}`);

  // Simulate the lock expiring.
  env.DB.users[0].login_locked_until = Math.floor(Date.now() / 1000) - 1;
  const ok = await call(env, 'POST', '/api/auth/login', {
    body: { email: 'user@example.com', password: 'a-long-enough-password' },
  });
  assert.equal(ok.status, 200);
  // Attempts were reset: one failure does not re-lock.
  assert.equal((await call(env, 'POST', '/api/auth/login', {
    body: { email: 'user@example.com', password: 'wrong-password-here' },
  })).status, 401);
  assert.equal((await call(env, 'POST', '/api/auth/login', {
    body: { email: 'user@example.com', password: 'a-long-enough-password' },
  })).status, 200);
});

test('password change and logout', async () => {
  const env = makeEnv();
  const { cookie } = await register(env);
  let r = await call(env, 'POST', '/api/auth/password', {
    cookie, body: { current: 'wrong-password-here', next: 'a-brand-new-password' },
  });
  assert.equal(r.status, 401);
  assert.equal(r.data.error, 'bad_credentials');
  r = await call(env, 'POST', '/api/auth/password', {
    cookie, body: { current: 'a-long-enough-password', next: 'short' },
  });
  assert.equal(r.status, 400);
  assert.equal(r.data.error, 'password_length');
  r = await call(env, 'POST', '/api/auth/password', {
    cookie, body: { current: 'a-long-enough-password', next: 'a-brand-new-password' },
  });
  assert.equal(r.status, 200);
  assert.ok(r.cookie, 'fresh session cookie issued');

  const out = await call(env, 'POST', '/api/auth/logout', { cookie: r.cookie, body: {} });
  assert.equal(out.status, 200);
  assert.ok(out.setCookie.includes('mds_session=;'));
  assert.ok(out.setCookie.includes('Max-Age=0'));

  assert.equal((await call(env, 'POST', '/api/auth/login', {
    body: { email: 'user@example.com', password: 'a-long-enough-password' },
  })).status, 401);
  assert.equal((await call(env, 'POST', '/api/auth/login', {
    body: { email: 'user@example.com', password: 'a-brand-new-password' },
  })).status, 200);
});

test('cross-origin mutations are 403; same-origin and no-Origin pass', async () => {
  const env = makeEnv();
  const evil = { origin: 'https://evil.example.com' };
  let r = await call(env, 'POST', '/api/auth/register', {
    headers: evil, body: { email: 'a@example.com', password: 'a-long-enough-password' },
  });
  assert.equal(r.status, 403);
  assert.equal(env.DB.users.length, 0, 'cross-origin register created nothing');

  r = await call(env, 'POST', '/api/auth/register', {
    headers: { 'sec-fetch-site': 'cross-site' },
    body: { email: 'a@example.com', password: 'a-long-enough-password' },
  });
  assert.equal(r.status, 403);

  const { cookie } = await register(env, 'a@example.com');
  r = await call(env, 'POST', '/api/auth/login', {
    headers: evil, body: { email: 'a@example.com', password: 'a-long-enough-password' },
  });
  assert.equal(r.status, 403);

  r = await call(env, 'POST', '/api/keys', { cookie, headers: evil, body: { name: 'x' } });
  assert.equal(r.status, 403);
  assert.equal(env.DB.keys.length, 0);

  // Same-origin header passes.
  r = await call(env, 'POST', '/api/keys', {
    cookie, headers: { origin: ORIGIN, 'sec-fetch-site': 'same-origin' }, body: { name: 'ok' },
  });
  assert.equal(r.status, 201);
  const keyId = r.data.key_id;

  r = await call(env, 'POST', `/api/keys/${keyId}/revoke`, { cookie, headers: evil, body: {} });
  assert.equal(r.status, 403);
  assert.equal(env.DB.keys[0].revoked_at, null, 'cross-origin revoke did nothing');

  r = await call(env, 'POST', '/api/auth/password', {
    cookie, headers: evil,
    body: { current: 'a-long-enough-password', next: 'a-brand-new-password' },
  });
  assert.equal(r.status, 403);
  r = await call(env, 'POST', '/api/auth/logout', { cookie, headers: evil, body: {} });
  assert.equal(r.status, 403);
});

test('legacy mailbox unchanged: deprecated token, master token, wrong token', async () => {
  const env = makeEnv();
  const tok = await call(env, 'POST', '/api/token', { body: {} });
  assert.equal(tok.status, 200);
  assert.equal(tok.data.deprecated, true);
  assert.match(tok.data.token, /^mdr1\.[0-9a-f]{32}\.[0-9a-f]{64}$/);
  assertJsonSecurityHeaders(tok);

  const path = `/v1/mailbox/${MAILBOX_ID}/messages`;
  assert.equal((await call(env, 'POST', path, {
    bearer: tok.data.token, body: { n: 1 },
  })).status, 202);
  assert.equal((await call(env, 'GET', path, { bearer: 'master-xyz' })).status, 200);
  assert.equal((await call(env, 'GET', path, { bearer: 'mdr1.' + '0'.repeat(32) + '.' + '0'.repeat(64) })).status, 401);
  assert.equal((await call(env, 'GET', path)).status, 401);
  // An API key is not a legacy credential.
  const { cookie } = await register(env);
  const key = await createKey(env, cookie);
  assert.equal((await call(env, 'GET', path, { bearer: key.key })).status, 401);
});

test('last_used_at updates at most every 5 minutes', async () => {
  const env = makeEnv();
  const { cookie } = await register(env);
  const key = await createKey(env, cookie);
  const row = () => env.DB.keys.find((k) => k.id === key.key_id);
  assert.equal(row().last_used_at, 0);

  await call(env, 'GET', keyedPath(key.key_id), { bearer: key.key });
  const first = row().last_used_at;
  assert.ok(Math.abs(first - Math.floor(Date.now() / 1000)) <= 2);

  // Recent last_used: no write.
  row().last_used_at = first - 10;
  clearKeyCache();
  await call(env, 'GET', keyedPath(key.key_id), { bearer: key.key });
  assert.equal(row().last_used_at, first - 10);

  // Stale last_used: written again.
  row().last_used_at = first - 301;
  clearKeyCache();
  await call(env, 'GET', keyedPath(key.key_id), { bearer: key.key });
  assert.ok(row().last_used_at >= first - 1);
});

test('rate limits: register 3/min and auth 30/min per IP', async () => {
  const env = makeEnv();
  const ip = '198.51.100.7';
  for (let i = 0; i < 3; i++) {
    const r = await call(env, 'POST', '/api/auth/register', {
      ip, body: { email: `u${i}@example.com`, password: 'a-long-enough-password' },
    });
    assert.equal(r.status, 201);
  }
  const limited = await call(env, 'POST', '/api/auth/register', {
    ip, body: { email: 'u3@example.com', password: 'a-long-enough-password' },
  });
  assert.equal(limited.status, 429);
  assert.equal(limited.data.error, 'rate_limited');
  // Another IP is unaffected.
  const other = await call(env, 'POST', '/api/auth/register', {
    ip: '198.51.100.8', body: { email: 'u3@example.com', password: 'a-long-enough-password' },
  });
  assert.equal(other.status, 201);

  const authIp = '198.51.100.9';
  for (let i = 0; i < 30; i++) {
    const r = await call(env, 'POST', '/api/auth/login', {
      ip: authIp, body: { email: 'ghost@example.com', password: 'wrong-password-here' },
    });
    assert.equal(r.status, 401, `attempt ${i + 1}`);
  }
  const over = await call(env, 'POST', '/api/auth/login', {
    ip: authIp, body: { email: 'ghost@example.com', password: 'wrong-password-here' },
  });
  assert.equal(over.status, 429);
});

test('login re-hashes when PBKDF2_ITERATIONS is raised', async () => {
  const env = makeEnv();
  await register(env);
  assert.match(env.DB.users[0].password_hash, /\$1000\$/);
  const raised = { ...env, PBKDF2_ITERATIONS: '2000' };
  const r = await call(raised, 'POST', '/api/auth/login', {
    body: { email: 'user@example.com', password: 'a-long-enough-password' },
  });
  assert.equal(r.status, 200);
  assert.match(env.DB.users[0].password_hash, /\$2000\$/);
  // And the upgraded hash still verifies.
  const again = await call(raised, 'POST', '/api/auth/login', {
    body: { email: 'user@example.com', password: 'a-long-enough-password' },
  });
  assert.equal(again.status, 200);
});

test('misc: 404 unknown, 405 wrong method, 400 invalid JSON', async () => {
  const env = makeEnv();
  assert.equal((await call(env, 'GET', '/nope')).status, 404);
  assert.equal((await call(env, 'GET', '/api/auth/nope')).status, 404);
  assert.equal((await call(env, 'GET', '/api/auth/login')).status, 405);
  assert.equal((await call(env, 'DELETE', '/api/keys')).status, 405);
  assert.equal((await call(env, 'PUT', '/api/token', { body: {} })).status, 405);
  const bad = await call(env, 'POST', '/api/auth/login', { body: '{not json' });
  assert.equal(bad.status, 400);
  assert.equal(bad.data.error, 'invalid_json');
  const array = await call(env, 'POST', '/api/auth/login', { body: '[1,2]' });
  assert.equal(array.status, 400);
});
