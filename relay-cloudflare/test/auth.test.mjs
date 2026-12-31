import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  b64urlEncode, b64urlDecode, hashPassword, verifyPassword, parsePasswordHash,
  dummyPasswordHash, resolveIterations, DEFAULT_PBKDF2_ITERATIONS,
  passwordLengthOk, normalizeEmail, normalizeKeyName,
  mintSession, verifySession, sessionCookie, clearSessionCookie,
  sessionFromCookieHeader, SESSION_TTL_SECONDS,
  mintApiKey, parseApiKey, apiKeyMatches, sha256Hex,
  mailboxDoName, KEYED_MAILBOX_ROUTE, KEY_ID_RE, sameOriginOk,
} from '../src/auth.mjs';

const SECRET = 'test-secret-at-least-32-chars-long!!';
const USER_ID = '0123456789abcdef0123456789abcdef';

test('b64url roundtrip: UTF-8 string and bytes, no padding', () => {
  for (const s of ['', 'a', 'hello world', 'سلام دنیا ✓', '{"u":"x"}']) {
    const encoded = b64urlEncode(s);
    assert.ok(!encoded.includes('='), 'no padding');
    assert.ok(!/[+/]/.test(encoded), 'url-safe alphabet');
    if (s) assert.equal(new TextDecoder().decode(b64urlDecode(encoded)), s);
  }
  const bytes = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255]);
  assert.deepEqual(b64urlDecode(b64urlEncode(bytes)), bytes);
  // Known draft bug regression: a string must not encode as empty.
  assert.notEqual(b64urlEncode('hello'), '');
  assert.equal(b64urlEncode(new Uint8Array(16)), 'AAAAAAAAAAAAAAAAAAAAAA');
});

test('b64urlDecode rejects invalid input', () => {
  assert.equal(b64urlDecode(''), null);
  assert.equal(b64urlDecode('a=b'), null);
  assert.equal(b64urlDecode('ab+c'), null);
  assert.equal(b64urlDecode('a'), null); // impossible length
  assert.equal(b64urlDecode(null), null);
  assert.equal(b64urlDecode(42), null);
});

test('password hash format, verify right/wrong', async () => {
  const stored = await hashPassword('correct horse battery', 1000);
  assert.match(stored, /^pbkdf2-sha256\$1000\$[A-Za-z0-9_-]{22}\$[A-Za-z0-9_-]{43}$/);
  const parsed = parsePasswordHash(stored);
  assert.equal(parsed.iterations, 1000);
  assert.equal(parsed.salt.length, 16);
  assert.equal(parsed.hash.length, 32);
  assert.equal(await verifyPassword('correct horse battery', stored), true);
  assert.equal(await verifyPassword('correct horse batterx', stored), false);
  assert.equal(await verifyPassword('', stored), false);
  // Random salt: same password hashes differently.
  assert.notEqual(await hashPassword('correct horse battery', 1000), stored);
});

test('old-iteration hashes still verify; malformed hashes rejected', async () => {
  const old = await hashPassword('رمز عبور فارسی ۱۲۳', 500);
  assert.equal(await verifyPassword('رمز عبور فارسی ۱۲۳', old), true);
  assert.equal(parsePasswordHash(old).iterations, 500);
  for (const bad of [
    '', 'plain', 'pbkdf2-sha256$abc$x$y', 'pbkdf2-sha256$0$x$y',
    'bcrypt$1000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    'pbkdf2-sha256$1000$short$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    null, undefined, 7,
  ]) {
    assert.equal(parsePasswordHash(bad), null, String(bad));
    assert.equal(await verifyPassword('whatever-password', bad), false);
  }
});

test('dummy hash has configured cost and never verifies', async () => {
  const dummy = dummyPasswordHash(1000);
  assert.equal(parsePasswordHash(dummy).iterations, 1000);
  assert.equal(await verifyPassword('any-password-here', dummy), false);
});

test('resolveIterations defaults to 21000 and honors env override', () => {
  assert.equal(DEFAULT_PBKDF2_ITERATIONS, 21000);
  assert.equal(resolveIterations(undefined), 21000);
  assert.equal(resolveIterations(''), 21000);
  assert.equal(resolveIterations('nope'), 21000);
  assert.equal(resolveIterations('0'), 21000);
  assert.equal(resolveIterations('-5'), 21000);
  assert.equal(resolveIterations('100000'), 100000);
  assert.equal(resolveIterations(5000), 5000);
});

test('password policy: 10..128 code points', () => {
  assert.equal(passwordLengthOk('123456789'), false);
  assert.equal(passwordLengthOk('1234567890'), true);
  assert.equal(passwordLengthOk('x'.repeat(128)), true);
  assert.equal(passwordLengthOk('x'.repeat(129)), false);
  assert.equal(passwordLengthOk('🔑'.repeat(10)), true); // code points, not UTF-16 units
  assert.equal(passwordLengthOk('🔑'.repeat(9)), false);
  assert.equal(passwordLengthOk(null), false);
  assert.equal(passwordLengthOk(123456789012), false);
});

test('email normalization and validation', () => {
  assert.equal(normalizeEmail('  User@Example.COM '), 'user@example.com');
  assert.equal(normalizeEmail('a.b+tag@sub.example.co'), 'a.b+tag@sub.example.co');
  for (const bad of [
    '', 'no-at-sign', 'a@b', 'a@.com', 'a@com.', 'a b@example.com',
    'a<@example.com', 'a>@example.com', 'a(@example.com', 'a)@example.com',
    'a[@example.com', 'a]@example.com', 'a\\@example.com', 'a,@example.com',
    'a;@example.com', 'a:@example.com', 'a"@example.com', '@example.com',
    'a@', 'a@@example.com', '.a@example.com', 'a.@example.com',
    'a..b@example.com', 'a@-example.com', 'a@example-.com',
    `${'a'.repeat(65)}@example.com`,
    `${'a'.repeat(250)}@example.com`, // > 254 total
    null, 42,
  ]) {
    assert.equal(normalizeEmail(bad), null, String(bad));
  }
});

test('key name validation', () => {
  assert.equal(normalizeKeyName('  لپ‌تاپ  '), 'لپ‌تاپ');
  assert.equal(normalizeKeyName('x'.repeat(60)), 'x'.repeat(60));
  assert.equal(normalizeKeyName('x'.repeat(61)), null);
  assert.equal(normalizeKeyName(''), null);
  assert.equal(normalizeKeyName('   '), null);
  assert.equal(normalizeKeyName('a\nb'), null);
  assert.equal(normalizeKeyName(null), null);
});

test('session mint/verify roundtrip and cookie flags', async () => {
  const now = 1_700_000_000;
  const token = await mintSession(USER_ID, SECRET, now);
  assert.match(token, /^mds1\.[A-Za-z0-9_-]+\.[0-9a-f]{64}$/);
  const session = await verifySession(token, SECRET, now + 10);
  assert.equal(session.userId, USER_ID);
  assert.equal(session.iat, now);
  assert.equal(session.exp, now + SESSION_TTL_SECONDS);
  const cookie = sessionCookie(token);
  assert.ok(cookie.startsWith(`mds_session=${token};`));
  for (const flag of ['HttpOnly', 'Secure', 'SameSite=Strict', 'Path=/', 'Max-Age=604800']) {
    assert.ok(cookie.includes(flag), flag);
  }
  assert.ok(clearSessionCookie().includes('Max-Age=0'));
  assert.equal(sessionFromCookieHeader(`other=1; mds_session=${token}; x=y`), token);
  assert.equal(sessionFromCookieHeader('other=1'), null);
  assert.equal(sessionFromCookieHeader(null), null);
});

test('session rejected: tampered, expired, wrong secret, bad user id', async () => {
  const now = 1_700_000_000;
  const token = await mintSession(USER_ID, SECRET, now);
  const tamperedSig = token.slice(0, -1) + (token.endsWith('0') ? '1' : '0');
  assert.equal(await verifySession(tamperedSig, SECRET, now), null);
  const [, payload, sig] = token.split('.');
  const forgedPayload = b64urlEncode(JSON.stringify({
    u: 'f'.repeat(32), iat: now, exp: now + 99999,
  }));
  assert.equal(await verifySession(`mds1.${forgedPayload}.${sig}`, SECRET, now), null);
  assert.equal(await verifySession(token, 'other-secret', now), null);
  assert.equal(await verifySession(token, SECRET, now + SESSION_TTL_SECONDS + 1), null);
  assert.equal(await verifySession(token, SECRET, now - 3600), null); // iat in future
  assert.equal(await verifySession('mds1.nope.nope', SECRET, now), null);
  assert.equal(await verifySession('', SECRET, now), null);
  assert.equal(await verifySession(null, SECRET, now), null);
  // Validly signed but user id is not 32 lowercase hex.
  const badUser = await mintSession('NOT-HEX', SECRET, now);
  assert.equal(await verifySession(badUser, SECRET, now), null);
  void payload;
});

test('api key format and strict parse', () => {
  const { id, secret, key } = mintApiKey();
  assert.match(id, /^[0-9a-f]{32}$/);
  assert.match(secret, /^[0-9a-f]{64}$/);
  assert.equal(key, `mdk1.${id}.${secret}`);
  assert.deepEqual(parseApiKey(key), { id, secret });
  assert.notEqual(mintApiKey().key, key);
  for (const bad of [
    key.toUpperCase(), // uppercase hex rejected
    `mdk1.${id.toUpperCase()}.${secret}`,
    `mdk1.${id}.${secret.toUpperCase()}`,
    `${key}.extra`, // extra part
    `mdk1.${id}`, // missing secret
    `mdk1.${id.slice(1)}.${secret}`, // short id
    `mdk1.${id}.${secret.slice(1)}`, // short secret
    `mdr1.${id}.${secret}`, // legacy token is not a key
    `mdk2.${id}.${secret}`,
    ` mdk1.${id}.${secret}`,
    '', null, 42,
  ]) {
    assert.equal(parseApiKey(bad), null, String(bad));
  }
});

test('apiKeyMatches: url id, revocation, secret', async () => {
  const { id, secret, key } = mintApiKey();
  const row = { id, secret_hash: await sha256Hex(secret), revoked_at: null };
  assert.equal(await apiKeyMatches(key, id, row), true);
  // Key presented on another key's URL.
  const other = mintApiKey();
  assert.equal(await apiKeyMatches(key, other.id, { ...row, id: other.id }), false);
  assert.equal(await apiKeyMatches(other.key, id, row), false);
  // Revoked.
  assert.equal(await apiKeyMatches(key, id, { ...row, revoked_at: 123 }), false);
  // Wrong secret, same id.
  const wrong = `mdk1.${id}.${'0'.repeat(64)}`;
  assert.equal(await apiKeyMatches(wrong, id, row), false);
  // No row / malformed key.
  assert.equal(await apiKeyMatches(key, id, null), false);
  assert.equal(await apiKeyMatches('mdr1.' + id + '.' + secret, id, row), false);
});

test('keyed mailbox DO namespace and route regex', () => {
  const mailbox = 'a'.repeat(64);
  const keyId = 'b'.repeat(32);
  assert.equal(mailboxDoName(mailbox, keyId), `${keyId}:${mailbox}`);
  assert.equal(mailboxDoName(mailbox), mailbox);
  assert.equal(mailboxDoName(mailbox.toUpperCase(), keyId), `${keyId}:${mailbox}`);
  // Two keys, same mailbox id -> different DOs.
  assert.notEqual(mailboxDoName(mailbox, 'b'.repeat(32)), mailboxDoName(mailbox, 'c'.repeat(32)));

  const m = KEYED_MAILBOX_ROUTE.exec(`/k/${keyId}/v1/mailbox/${mailbox}/messages`);
  assert.equal(m[1], keyId);
  assert.equal(m[2], mailbox);
  assert.equal(KEYED_MAILBOX_ROUTE.exec(`/v1/mailbox/${mailbox}/messages`), null);
  assert.equal(KEYED_MAILBOX_ROUTE.exec(`/k/${keyId}/v1/mailbox/${mailbox}`), null);
  // Non-hex / uppercase key ids in the URL are rejected by KEY_ID_RE.
  assert.equal(KEY_ID_RE.test(keyId), true);
  assert.equal(KEY_ID_RE.test('B'.repeat(32)), false);
  assert.equal(KEY_ID_RE.test('z'.repeat(32)), false);
  assert.equal(KEY_ID_RE.test('b'.repeat(31)), false);
});

test('sameOriginOk: Origin and Sec-Fetch-Site', () => {
  const url = new URL('https://relay.example.com/api/keys');
  const req = (headers) => new Request(url, { method: 'POST', headers });
  assert.equal(sameOriginOk(req({}), url), true); // non-browser client
  assert.equal(sameOriginOk(req({ origin: 'https://relay.example.com' }), url), true);
  assert.equal(sameOriginOk(req({ origin: 'https://evil.example.com' }), url), false);
  assert.equal(sameOriginOk(req({ 'sec-fetch-site': 'same-origin' }), url), true);
  assert.equal(sameOriginOk(req({ 'sec-fetch-site': 'none' }), url), true);
  assert.equal(sameOriginOk(req({ 'sec-fetch-site': 'cross-site' }), url), false);
  assert.equal(sameOriginOk(req({ 'sec-fetch-site': 'same-site' }), url), false);
});
