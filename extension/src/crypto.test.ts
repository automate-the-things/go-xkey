// Tests of the session encryption between the extension and the native host.
// Run with: node --test src/*.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SessionCrypto } from './crypto.ts';

/** Two sessions that completed a handshake with each other. */
async function pair(): Promise<[SessionCrypto, SessionCrypto]> {
  const a = await SessionCrypto.create();
  const b = await SessionCrypto.create();
  await a.completeHandshake(b.getPublicKeyBase64());
  await b.completeHandshake(a.getPublicKeyBase64());
  return [a, b];
}

test('both sides read what the other one sent', async () => {
  const [a, b] = await pair();
  for (const text of ['first', 'second: grüße ✓', '']) {
    const sent = await a.encrypt(text);
    assert.equal(await b.decrypt(sent.nonce, sent.ciphertext), text);
    const reply = await b.encrypt(text);
    assert.equal(await a.decrypt(reply.nonce, reply.ciphertext), text);
  }
});

test('nonces start at 1 and count up, as the native host expects', async () => {
  const [a] = await pair();
  assert.equal((await a.encrypt('x')).nonce, 1);
  assert.equal((await a.encrypt('x')).nonce, 2);
});

test('a replayed or a skipped message is refused', async () => {
  const [a, b] = await pair();
  const first = await a.encrypt('first');
  await b.decrypt(first.nonce, first.ciphertext);
  await assert.rejects(b.decrypt(first.nonce, first.ciphertext), /unexpected nonce 1, expected 2/);

  await a.encrypt('lost');
  const third = await a.encrypt('third');
  await assert.rejects(b.decrypt(third.nonce, third.ciphertext), /unexpected nonce 3, expected 2/);
});

test('a changed message is refused', async () => {
  const [a, b] = await pair();
  const sent = await a.encrypt('hello');
  const bytes = Buffer.from(sent.ciphertext, 'base64');
  bytes[0] ^= 1;
  await assert.rejects(b.decrypt(sent.nonce, bytes.toString('base64')));
});

test('a third party cannot read a message', async () => {
  const [a, b] = await pair();
  const other = await SessionCrypto.create();
  await other.completeHandshake(b.getPublicKeyBase64());
  const sent = await a.encrypt('hello');
  await assert.rejects(other.decrypt(sent.nonce, sent.ciphertext));
});

test('nothing is encrypted or decrypted before the handshake', async () => {
  const session = await SessionCrypto.create();
  assert.equal(session.ready, false);
  await assert.rejects(session.encrypt('x'), /handshake not completed/);
  await assert.rejects(session.decrypt(1, 'AAAA'), /handshake not completed/);

  const [a] = await pair();
  assert.equal(a.ready, true);
});
