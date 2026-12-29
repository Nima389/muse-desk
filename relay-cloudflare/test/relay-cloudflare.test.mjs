import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  mintToken, tokenOk, nextCursor, messagesAfter, appendMessage,
  pruneExpired, RateLimiter, TOKEN_RE,
  MAX_MESSAGES_PER_MAILBOX, MESSAGE_TTL_MS,
} from '../src/lib.mjs';

const SECRET = 'test-secret-at-least-32-chars-long!!';

test('minted token has mdr1 shape and verifies', async () => {
  const token = await mintToken(SECRET);
  assert.match(token, TOKEN_RE);
  assert.equal(await tokenOk(`Bearer ${token}`, SECRET), true);
});

test('token rejected with wrong secret / tampered / malformed', async () => {
  const token = await mintToken(SECRET);
  assert.equal(await tokenOk(`Bearer ${token}`, 'other-secret'), false);
  const tampered = token.slice(0, -1) + (token.endsWith('0') ? '1' : '0');
  assert.equal(await tokenOk(`Bearer ${tampered}`, SECRET), false);
  assert.equal(await tokenOk('Bearer nope', SECRET), false);
  assert.equal(await tokenOk(null, SECRET), false);
  assert.equal(await tokenOk(token, SECRET), false); // missing Bearer
});

test('master token accepted, others not', async () => {
  assert.equal(await tokenOk('Bearer master-xyz', SECRET, 'master-xyz'), true);
  assert.equal(await tokenOk('Bearer master-xyzz', SECRET, 'master-xyz'), false);
});

test('tokens are unique per mint', async () => {
  assert.notEqual(await mintToken(SECRET), await mintToken(SECRET));
});

test('cursor is monotonic wall-clock based', () => {
  assert.equal(nextCursor(0, 1000), 1_000_000);
  assert.equal(nextCursor(1_000_000, 1000), 1_000_001);
  assert.equal(nextCursor(5, 2000), 2_000_000);
});

test('append + messagesAfter roundtrip with cursor semantics', () => {
  const msgs = [];
  const a = appendMessage(msgs, { n: 1 }, 10, 0, 1000);
  const b = appendMessage(msgs, { n: 2 }, 10, a.cursor, 1000);
  assert.ok(b.cursor > a.cursor);
  assert.deepEqual(messagesAfter(msgs, 0, 1000).map((m) => m.envelope.n), [1, 2]);
  assert.deepEqual(messagesAfter(msgs, a.cursor, 1000).map((m) => m.envelope.n), [2]);
  assert.deepEqual(messagesAfter(msgs, b.cursor, 1000), []);
  // Cursor ahead of mailbox (restart/clock move): whole mailbox returned.
  assert.equal(messagesAfter(msgs, b.cursor + 10 ** 9, 1000).length, 2);
});

test('expired messages are pruned', () => {
  const msgs = [];
  appendMessage(msgs, { n: 1 }, 10, 0, 1000);
  assert.equal(messagesAfter(msgs, 0, 1000 + MESSAGE_TTL_MS + 1).length, 0);
  assert.equal(pruneExpired(msgs, 1000 + MESSAGE_TTL_MS + 1), 0);
});

test('mailbox message cap drops oldest', () => {
  const msgs = [];
  let cursor = 0;
  for (let i = 0; i < MAX_MESSAGES_PER_MAILBOX + 5; i++) {
    cursor = appendMessage(msgs, { n: i }, 10, cursor, 1000 + i).cursor;
  }
  assert.equal(msgs.length, MAX_MESSAGES_PER_MAILBOX);
  assert.equal(msgs[0].envelope.n, 5);
});

test('oversized single message rejected', () => {
  const msgs = [];
  const r = appendMessage(msgs, { n: 1 }, 17 * 1024 * 1024, 0, 1000);
  assert.equal(r.error, 'relay_capacity_exceeded');
  assert.equal(msgs.length, 0);
});

test('rate limiter fixed window', () => {
  const rl = new RateLimiter(2);
  assert.equal(rl.limited('1.2.3.4', 0), false);
  assert.equal(rl.limited('1.2.3.4', 0), false);
  assert.equal(rl.limited('1.2.3.4', 0), true);
  assert.equal(rl.limited('5.6.7.8', 0), false);
  assert.equal(rl.limited('1.2.3.4', 61_000), false); // window reset
});
