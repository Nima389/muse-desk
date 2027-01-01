// Phone PWA crypto: RFC test vectors + byte-for-byte interop with the
// desktop client (client/musedesk-client.mjs), whose protocol the
// phone replicates. The functions under test are the exact ones
// stringified into the /app page.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  utf8, b64encode, b64decode, hexEncode, base32Decode,
  sha256Bytes, hkdfSha256, x25519, x25519Public, sharedSecret,
  poly1305Tag, aeadEncrypt, aeadDecrypt,
  derivePairing, deriveSessionKeys, seqNonce,
  encryptEnvelopeObj, decryptEnvelopeObj, parseRelayInput,
} from '../src/app.mjs';
import {
  base32Encode, derivePairing as clientDerivePairing,
  deriveSession as clientDeriveSession,
  encryptEnvelope as clientEncryptEnvelope,
  decryptEnvelope as clientDecryptEnvelope,
  seqNonce as clientSeqNonce,
} from '../../client/musedesk-client.mjs';

const unhex = (hex) => new Uint8Array(Buffer.from(hex, 'hex'));
const hex = (bytes) => Buffer.from(bytes).toString('hex');

test('SHA-256 vectors', () => {
  assert.equal(hex(sha256Bytes(utf8(''))),
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(hex(sha256Bytes(utf8('abc'))),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  // Multi-block + padding edge (1,000,000 x 'a', FIPS 180-4 example).
  assert.equal(hex(sha256Bytes(new Uint8Array(1_000_000).fill(0x61))),
    'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0');
});

test('HKDF-SHA256 RFC 5869 test case 1', () => {
  const okm = hkdfSha256(
    new Uint8Array(22).fill(0x0b),
    unhex('000102030405060708090a0b0c'),
    unhex('f0f1f2f3f4f5f6f7f8f9'),
    42,
  );
  assert.equal(hex(okm),
    '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf' +
    '34007208d5b887185865');
});

test('X25519 RFC 7748 vectors', () => {
  // Section 5.2 single-operation vectors.
  assert.equal(
    hex(x25519(
      unhex('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4'),
      unhex('e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c'),
    )),
    'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552',
  );
  // Section 6.1 Diffie-Hellman example.
  const alicePriv = unhex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
  const alicePub = unhex('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a');
  assert.equal(hex(x25519Public(alicePriv)), hex(alicePub));
  // Agreement with Node's X25519 on random keys (both directions).
  for (let i = 0; i < 3; i++) {
    const a = crypto.randomBytes(32);
    const b = crypto.randomBytes(32);
    const aPub = x25519Public(new Uint8Array(a));
    const bPub = x25519Public(new Uint8Array(b));
    const sharedAB = sharedSecret(new Uint8Array(a), bPub);
    const sharedBA = sharedSecret(new Uint8Array(b), aPub);
    assert.equal(hex(sharedAB), hex(sharedBA));
    // Node must derive the same public key from the raw private bytes.
    const nodePriv = crypto.createPrivateKey({
      key: Buffer.concat([
        Buffer.from('302e020100300506032b656e04220420', 'hex'), a,
      ]),
      format: 'der', type: 'pkcs8',
    });
    const nodePub = crypto.createPublicKey(nodePriv)
      .export({ type: 'spki', format: 'der' }).subarray(12);
    assert.equal(hex(aPub), nodePub.toString('hex'));
    const nodeShared = crypto.diffieHellman({
      privateKey: nodePriv,
      publicKey: crypto.createPublicKey({
        key: Buffer.concat([
          Buffer.from('302a300506032b656e032100', 'hex'), Buffer.from(bPub),
        ]),
        format: 'der', type: 'spki',
      }),
    });
    assert.equal(hex(sharedAB), nodeShared.toString('hex'));
  }
  // Low-order peer key (all zero u) must be rejected.
  assert.throws(() => sharedSecret(new Uint8Array(32).fill(3), new Uint8Array(32)),
    /low-order/);
});

test('Poly1305 RFC 8439 section 2.5.2 vector', () => {
  const tag = poly1305Tag(
    unhex('85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b'),
    utf8('Cryptographic Forum Research Group'),
  );
  assert.equal(hex(tag), 'a8061dc1305136c6c22b8baf0c0127a9');
});

test('ChaCha20-Poly1305 AEAD interop with node:crypto + tamper rejection', () => {
  for (const plaintext of ['', 'a', 'hello phone', 'x'.repeat(500)]) {
    const key = new Uint8Array(crypto.randomBytes(32));
    const nonce = new Uint8Array(crypto.randomBytes(12));
    const aad = utf8('2bdesk/v1/c2a');
    const mine = aeadEncrypt(key, nonce, aad, utf8(plaintext));
    // Node decrypts mine.
    const decipher = crypto.createDecipheriv(
      'chacha20-poly1305', Buffer.from(key), Buffer.from(nonce),
      { authTagLength: 16 });
    decipher.setAAD(Buffer.from(aad));
    decipher.setAuthTag(Buffer.from(mine.subarray(mine.length - 16)));
    const opened = Buffer.concat([
      decipher.update(Buffer.from(mine.subarray(0, mine.length - 16))),
      decipher.final(),
    ]);
    assert.equal(opened.toString('utf8'), plaintext);
    // I decrypt Node's.
    const cipher = crypto.createCipheriv(
      'chacha20-poly1305', Buffer.from(key), Buffer.from(nonce),
      { authTagLength: 16 });
    cipher.setAAD(Buffer.from(aad));
    const nodeCt = Buffer.concat([
      cipher.update(plaintext, 'utf8'), cipher.final(), cipher.getAuthTag(),
    ]);
    assert.equal(
      new TextDecoder().decode(aeadDecrypt(key, nonce, aad, new Uint8Array(nodeCt))),
      plaintext);
    // Tampered tag / aad / ciphertext all fail.
    const bad = new Uint8Array(mine);
    bad[bad.length - 1] ^= 1;
    assert.throws(() => aeadDecrypt(key, nonce, aad, bad), /authentication/);
    assert.throws(() => aeadDecrypt(key, nonce, utf8('other'), mine), /authentication/);
  }
});

test('pairing + session derivation match the desktop client exactly', () => {
  const secret = new Uint8Array(crypto.randomBytes(16));
  const code = base32Encode(Buffer.from(secret));
  assert.equal(hex(base32Decode(code)), hex(secret));
  assert.equal(hex(base32Decode(code.toLowerCase().replace(/-/g, ' '))), hex(secret));

  const mine = derivePairing(secret);
  const theirs = clientDerivePairing(Buffer.from(secret));
  assert.equal(mine.mailbox, theirs.mailbox);
  assert.equal(hex(mine.key), theirs.key.toString('hex'));

  const clientPriv = new Uint8Array(crypto.randomBytes(32));
  const devicePriv = new Uint8Array(crypto.randomBytes(32));
  const clientPub = x25519Public(clientPriv);
  const devicePub = x25519Public(devicePriv);
  const clientNonce = new Uint8Array(crypto.randomBytes(16));
  const deviceNonce = new Uint8Array(crypto.randomBytes(16));
  const shared = sharedSecret(clientPriv, devicePub);
  const session = deriveSessionKeys(shared, clientPub, devicePub, clientNonce, deviceNonce);
  const clientSession = clientDeriveSession(
    Buffer.from(shared), Buffer.from(clientPub), Buffer.from(devicePub),
    Buffer.from(clientNonce), Buffer.from(deviceNonce));
  assert.equal(hex(session.kC2A), clientSession.kC2A.toString('hex'));
  assert.equal(hex(session.kA2C), clientSession.kA2C.toString('hex'));
  assert.equal(session.mailboxAgent, clientSession.mailboxAgent);
  assert.equal(session.mailboxClient, clientSession.mailboxClient);
});

test('envelopes interop with the desktop client, seq nonce enforced', () => {
  const key = new Uint8Array(crypto.randomBytes(32));
  const command = { type: 'command', id: '0123456789abcdef', seq: 7, method: 'agent.status' };
  assert.equal(hex(seqNonce(7)), clientSeqNonce(7).toString('hex'));

  const mine = encryptEnvelopeObj(key, '2bdesk/v1/c2a', command, 7, 'client', seqNonce(7));
  assert.deepEqual(
    clientDecryptEnvelope(Buffer.from(key), '2bdesk/v1/c2a', mine,
      { sessionSeqNonce: true }),
    command);

  const theirs = clientEncryptEnvelope(Buffer.from(key), '2bdesk/v1/a2c',
    { type: 'response', id: command.id, seq: 3, ok: true },
    { seq: 3, from: 'agent', nonce: clientSeqNonce(3) });
  assert.deepEqual(decryptEnvelopeObj(key, '2bdesk/v1/a2c', theirs, true),
    { type: 'response', id: command.id, seq: 3, ok: true });

  // A relay bumping the envelope seq breaks the nonce binding.
  assert.throws(
    () => decryptEnvelopeObj(key, '2bdesk/v1/a2c', { ...theirs, seq: 4 }, true),
    /nonce does not match/);
  // Wrong AAD / direction fails authentication.
  assert.throws(() => decryptEnvelopeObj(key, '2bdesk/v1/c2a', theirs, true),
    /authentication/);
  assert.equal(hex(b64decode(b64encode(unhex('00ff10')))), '00ff10');
});

test('parseRelayInput: key-only, bare id, path, full URL, mismatches', () => {
  const id = 'a'.repeat(32);
  const apiKey = `mdk1.${id}.${'b'.repeat(64)}`;
  const origin = 'https://relay.example.com';
  assert.deepEqual(parseRelayInput(apiKey, '', origin),
    { apiKey, keyId: id, base: `${origin}/k/${id}` });
  assert.equal(parseRelayInput(apiKey, id, origin).keyId, id);
  assert.equal(parseRelayInput(apiKey, `/k/${id}`, origin).keyId, id);
  assert.equal(parseRelayInput(` ${apiKey} `, `${origin}/k/${id}`, origin).keyId, id);
  assert.equal(parseRelayInput(apiKey, `${origin}/k/${id}/`, origin).keyId, id);
  assert.throws(() => parseRelayInput('mdr1.legacy', '', origin));
  assert.throws(() => parseRelayInput(apiKey, 'c'.repeat(32), origin));
  assert.throws(() => parseRelayInput(apiKey, `https://other.example/k/${id}`, origin));
  assert.throws(() => parseRelayInput(apiKey, 'not a url', origin));
});
