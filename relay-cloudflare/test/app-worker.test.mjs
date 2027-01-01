// Phone PWA routes on the Worker + an end-to-end phone<->agent flow
// through the real Worker mailbox routes, with the agent side played
// by the desktop client's crypto (client/musedesk-client.mjs) — the
// same derivation the Rust agent mirrors.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import worker, { resetRelayStateForTests } from '../src/worker.js';
import {
  APP_CSP, APP_HTML, CLIENT_JS,
  b64encode, b64decode, base32Decode, randomBytes,
  x25519Public, sharedSecret, derivePairing, deriveSessionKeys,
  seqNonce, encryptEnvelopeObj, decryptEnvelopeObj,
} from '../src/app.mjs';
import {
  base32Encode, derivePairing as clientDerivePairing,
  deriveSession as clientDeriveSession,
  encryptEnvelope as clientEncryptEnvelope,
  decryptEnvelope as clientDecryptEnvelope,
  seqNonce as clientSeqNonce,
  generateX25519KeyPair, deriveSharedSecret,
} from '../../client/musedesk-client.mjs';

const ORIGIN = 'https://relay.example.com';
const MASTER = 'master-token-for-tests';

beforeEach(() => resetRelayStateForTests());

/** Minimal in-memory Durable Object namespace (mailbox semantics). */
function fakeMailboxNamespace() {
  const boxes = new Map();
  return {
    idFromName: (name) => name,
    get: (name) => ({
      async fetch(request) {
        if (!boxes.has(name)) boxes.set(name, []);
        const messages = boxes.get(name);
        const url = new URL(request.url);
        if (request.method === 'POST') {
          const envelope = await request.json();
          const cursor = messages.length + 1;
          messages.push({ cursor, envelope });
          return Response.json({ ok: true, cursor }, { status: 202 });
        }
        const after = Number(url.searchParams.get('after') ?? 0);
        const fresh = messages.filter((m) => m.cursor > after);
        return Response.json({
          messages: fresh,
          cursor: fresh.length ? fresh[fresh.length - 1].cursor : after,
        });
      },
    }),
  };
}

const env = () => ({
  RELAY_SECRET: 'test-secret-at-least-32-chars-long!!',
  MASTER_TOKEN: MASTER,
  MAILBOX: fakeMailboxNamespace(),
});

test('GET /app serves the fa/RTL PWA shell with CSP', async () => {
  const res = await worker.fetch(new Request(`${ORIGIN}/app`), env());
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type'), /text\/html/);
  assert.equal(res.headers.get('content-security-policy'), APP_CSP);
  const html = await res.text();
  assert.equal(html, APP_HTML);
  assert.match(html, /<html lang="fa" dir="rtl">/);
  assert.match(html, /rel="manifest" href="\/app\/manifest\.webmanifest"/);
  assert.match(html, /name="theme-color" content="#14100d"/);
  // Features wired to the real agent methods; chat uses the defined
  // user-role contract, never chat.reply (wrong role for the phone).
  assert.match(CLIENT_JS, /agent\.status/);
  assert.match(CLIENT_JS, /shell\.exec/);
  assert.match(CLIENT_JS, /chat\.list/);
  assert.match(CLIENT_JS, /chat.history/);
  assert.match(CLIENT_JS, /chat\.send_user/);
  assert.doesNotMatch(CLIENT_JS, /chat\.reply/);
  assert.match(CLIENT_JS, /localStorage/);
  assert.match(CLIENT_JS, /serviceWorker.*register\('\/app\/sw\.js'/s);
  // XSS rule: dynamic data only via textContent/createElement.
  assert.doesNotMatch(CLIENT_JS, /innerHTML|outerHTML|document\.write|insertAdjacentHTML/);
  // The API key is only ever a Bearer credential to this origin.
  assert.doesNotMatch(CLIENT_JS, /https?:\/\//);
  assert.doesNotThrow(() => new Function(CLIENT_JS)); // shipped script parses
  const post = await worker.fetch(
    new Request(`${ORIGIN}/app`, { method: 'POST' }), env());
  assert.equal(post.status, 405);
});

test('manifest, service worker and icon routes', async () => {
  const e = env();
  const manifestRes = await worker.fetch(
    new Request(`${ORIGIN}/app/manifest.webmanifest`), e);
  assert.equal(manifestRes.status, 200);
  assert.match(manifestRes.headers.get('content-type'), /manifest\+json/);
  const manifest = await manifestRes.json();
  assert.equal(manifest.start_url, '/app');
  assert.equal(manifest.scope, '/app');
  assert.equal(manifest.display, 'standalone');
  assert.equal(manifest.lang, 'fa');
  assert.equal(manifest.dir, 'rtl');
  assert.ok(manifest.icons.length >= 1);
  assert.equal(manifest.icons[0].src, '/app/icon.svg');

  const swRes = await worker.fetch(new Request(`${ORIGIN}/app/sw.js`), e);
  assert.equal(swRes.status, 200);
  assert.match(swRes.headers.get('content-type'), /javascript/);
  assert.equal(swRes.headers.get('service-worker-allowed'), '/');
  const sw = await swRes.text();
  // Shell-only caching: mailbox/API paths are never intercepted.
  assert.match(sw, /startsWith\('\/app\/'\)/);
  assert.doesNotMatch(sw, /mailbox|\/k\/|\/v1\/|\/api\//);

  const iconRes = await worker.fetch(new Request(`${ORIGIN}/app/icon.svg`), e);
  assert.equal(iconRes.status, 200);
  assert.match(iconRes.headers.get('content-type'), /image\/svg\+xml/);
  assert.match(await iconRes.text(), /^<svg /);
});

test('phone pairs and calls agent.status through the Worker mailbox', async () => {
  const e = env();
  const auth = { authorization: `Bearer ${MASTER}` };
  const post = async (mailbox, envelope) => {
    const res = await worker.fetch(new Request(
      `${ORIGIN}/v1/mailbox/${mailbox}/messages`,
      { method: 'POST', headers: { ...auth, 'content-type': 'application/json' },
        body: JSON.stringify(envelope) }), e);
    assert.equal(res.status, 202);
  };
  const poll = async (mailbox, after = 0) => {
    const res = await worker.fetch(new Request(
      `${ORIGIN}/v1/mailbox/${mailbox}/messages?wait=0&after=${after}`,
      { headers: auth }), e);
    assert.equal(res.status, 200);
    return (await res.json()).messages;
  };

  // --- phone side: pair_hello (exactly what the page sends)
  const secret = new Uint8Array(crypto.randomBytes(16));
  const code = base32Encode(Buffer.from(secret));
  const pairing = derivePairing(base32Decode(code));
  const clientPriv = randomBytes(32);
  const clientPub = x25519Public(clientPriv);
  const clientNonce = randomBytes(16);
  await post(pairing.mailbox, encryptEnvelopeObj(pairing.key, '2bdesk-pair-v1', {
    type: 'pair_hello',
    client_pub: b64encode(clientPub),
    client_name: 'Phone',
    nonce: b64encode(clientNonce),
    ts: Math.floor(Date.now() / 1000),
    client_version: 'musedesk-phone/1',
  }, 0, 'client', randomBytes(12)));

  // --- agent side: decrypt hello, answer pair_accept
  const agentPairing = clientDerivePairing(Buffer.from(secret));
  assert.equal(agentPairing.mailbox, pairing.mailbox);
  const [helloMsg] = await poll(pairing.mailbox);
  const hello = clientDecryptEnvelope(
    agentPairing.key, '2bdesk-pair-v1', helloMsg.envelope);
  assert.equal(hello.type, 'pair_hello');
  assert.equal(hello.client_name, 'Phone');
  assert.equal(hello.proto, undefined); // v1 static negotiation
  const device = generateX25519KeyPair();
  const deviceNonce = crypto.randomBytes(16);
  await post(pairing.mailbox, clientEncryptEnvelope(
    agentPairing.key, '2bdesk-pair-v1', {
      type: 'pair_accept',
      device_pub: device.publicRaw.toString('base64'),
      device_name: 'DESKTOP-TEST',
      nonce: deviceNonce.toString('base64'),
      proto: 1,
    }, { seq: 0, from: 'agent', nonce: crypto.randomBytes(12) }));

  // --- phone side: accept, derive session, send agent.status
  const pairMessages = await poll(pairing.mailbox);
  const accept = pairMessages
    .filter((m) => m.envelope.from === 'agent')
    .map((m) => decryptEnvelopeObj(pairing.key, '2bdesk-pair-v1', m.envelope, false))
    .find((m) => m.type === 'pair_accept');
  assert.ok(accept);
  const devicePub = b64decode(accept.device_pub);
  const session = deriveSessionKeys(
    sharedSecret(clientPriv, devicePub), clientPub, devicePub,
    clientNonce, b64decode(accept.nonce));
  const ts = Date.now();
  await post(session.mailboxAgent, encryptEnvelopeObj(
    session.kC2A, '2bdesk/v1/c2a', {
      type: 'command', id: '0123456789abcdef', seq: 1,
      method: 'agent.status', params: {}, ts, exp: ts + 30000,
    }, 1, 'client', seqNonce(1)));

  // --- agent side: derive the same session, decrypt, respond
  const agentShared = deriveSharedSecret(device.privateKey, Buffer.from(clientPub));
  const agentSession = clientDeriveSession(
    agentShared, Buffer.from(clientPub), device.publicRaw,
    Buffer.from(clientNonce), deviceNonce);
  assert.equal(agentSession.mailboxAgent, session.mailboxAgent);
  assert.equal(agentSession.mailboxClient, session.mailboxClient);
  const [cmdMsg] = await poll(session.mailboxAgent);
  const command = clientDecryptEnvelope(
    agentSession.kC2A, '2bdesk/v1/c2a', cmdMsg.envelope,
    { sessionSeqNonce: true });
  assert.equal(command.method, 'agent.status');
  await post(session.mailboxClient, clientEncryptEnvelope(
    agentSession.kA2C, '2bdesk/v1/a2c', {
      type: 'response', id: command.id, seq: 1, ok: true,
      result: { paused: false, version: '0.3.1', pending_approvals: 0 },
    }, { seq: 1, from: 'agent', nonce: clientSeqNonce(1) }));

  // --- phone side: decrypt the response
  const [resMsg] = await poll(session.mailboxClient);
  const response = decryptEnvelopeObj(
    session.kA2C, '2bdesk/v1/a2c', resMsg.envelope, true);
  assert.equal(response.ok, true);
  assert.equal(response.result.version, '0.3.1');
});
