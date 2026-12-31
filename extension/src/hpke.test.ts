// Tests for HPKE over Web Crypto (run: npm test -- node's test runner with
// type stripping, so they are not part of the extension build).
//
// testdata/rfc9180.json is cut from the published test vectors of RFC 9180
// (its reference [TestVectors]); the file names its source. It holds the
// base-mode vectors of the two suites that have some, with the messages the
// appendix of the RFC prints: numbers 0, 1, 2, 4, 255 and 256. The fields that
// no test reads are left out. The output of the KEM, kem_shared here and
// kemShared below, is shared_secret in the published files.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Hpke, HpkeError, HPKE_SUITES } from './hpke.ts';
import type { HpkeErrorCode, HpkeKeyPair, HpkeRecipient, HpkeSender, HpkeSuite } from './hpke.ts';

const [X25519, P256, P384] = HPKE_SUITES;

interface Encryption {
  seq: number;
  aad: string;
  ct: string;
  pt: string;
}

interface Vector {
  mode: number;
  kem_id: number;
  kdf_id: number;
  aead_id: number;
  info: string;
  skRm: string;
  skEm: string;
  pkRm: string;
  pkEm: string;
  enc: string;
  kem_shared: string;
  encryptions: Encryption[];
}

const { vectors } = JSON.parse(
  readFileSync(new URL('./testdata/rfc9180.json', import.meta.url), 'utf8')) as { vectors: Vector[] };

// RFC 9180 publishes no vector for DHKEM(P-384, HKDF-SHA384). This one, of the
// KEM alone, is kem_id 17 in the test vectors of draft-ietf-hpke-pq:
// https://github.com/hpkewg/hpke-pq/blob/11b5b9541e9976fc9ce25902011d20dacc089066/test-vectors.json
const P384_KEM = {
  skRm: '679172205e04663f40fda1018cd46c18ebaa876ede6998ba86b051614ca4d5e4bfbea34b720617a4b958cc80f6305244',
  pkRm: '04a5f53da8564364255bc36850df793672782a5c9e4a7fb5fb2e2146eb12e4d8477ab1f326a361dfd1e41212109510e813380547c68c0964c1908f16f67b902a061be27b2f8b43f1fab1bf0dbf89f5167ce80aca2c210b8fc0f040699db9ee1229',
  enc: '049f1da943827d165268869c842962c1feba1fb46402fd3fac50c002cf44bb103c1aa8fb15a848f9908554624b0eac4573ec258788335421dcbfa625bfc9136cfa0e335f0de018e4f9517ae0a8863f1b3631343c49c67fd240213f86af1b235ba4',
  kemShared: 'f609b68f1e65f077d9cca41ad41d45dd66284adfb8341b9ebdd0ff39c90917a1af423d5b70d6a917ebf469e093023850',
};

const bytes = (hex: string): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(hex, 'hex'));
const hex = (data: Uint8Array): string => Buffer.from(data).toString('hex');
const text = (value: string): Uint8Array => new TextEncoder().encode(value);

const INFO = text('info of the test');

function hasCode(code: HpkeErrorCode): (error: unknown) => boolean {
  return (error) => error instanceof HpkeError && error.code === code && error.cause === undefined;
}

/** The algorithm a Web Crypto call names, as `X25519` or as its curve. */
function algorithmName(algorithm: unknown): string {
  const { name, namedCurve } = algorithm as { name?: string; namedCurve?: string };
  return namedCurve ?? name ?? String(algorithm);
}

/** The Web Crypto of this process with some of its calls replaced. */
function cryptoWith(replaced: Record<string, (...args: any[]) => unknown>): Pick<Crypto, 'subtle'> {
  return {
    subtle: new Proxy(crypto.subtle, {
      get(target, name) {
        const own = target[name as keyof SubtleCrypto] as (...args: unknown[]) => unknown;
        return replaced[String(name)] ?? own.bind(target);
      },
    }),
  };
}

/** Import the published key pair of a vector. */
async function importPair(suite: HpkeSuite, privateHex: string, publicHex: string): Promise<CryptoKeyPair> {
  const base64url = (data: string): string => Buffer.from(data, 'hex').toString('base64url');
  const point = publicHex.slice(2);
  const half = point.length / 2;
  const [algorithm, jwk]: [EcKeyImportParams | Algorithm, JsonWebKey] = suite === X25519
    ? [{ name: 'X25519' }, { kty: 'OKP', crv: 'X25519', x: base64url(publicHex) }]
    : [
      { name: 'ECDH', namedCurve: suite === P256 ? 'P-256' : 'P-384' },
      {
        kty: 'EC',
        crv: suite === P256 ? 'P-256' : 'P-384',
        x: base64url(point.slice(0, half)),
        y: base64url(point.slice(half)),
      },
    ];
  return {
    privateKey: await crypto.subtle.importKey('jwk', { ...jwk, d: base64url(privateHex) }, algorithm, false, ['deriveBits']),
    publicKey: await crypto.subtle.importKey('jwk', jwk, algorithm, true, []),
  };
}

async function recipientPair(suite: HpkeSuite, privateHex: string, publicHex: string): Promise<HpkeKeyPair> {
  const { privateKey } = await importPair(suite, privateHex, publicHex);
  return { suite, publicKey: bytes(publicHex), privateKey };
}

/** A sender and a recipient of one context, with fresh keys. */
async function contexts(suite: HpkeSuite): Promise<[HpkeSender, HpkeRecipient]> {
  const hpke = await Hpke.start();
  const pair = await hpke.generateKeyPair(suite);
  const sender = await hpke.setupSender(suite, pair.publicKey, INFO);
  return [sender, await hpke.setupRecipient(pair, sender.enc, INFO)];
}

/**
 * The key schedule of RFC 9180, section 5.1, written over node:crypto from the
 * RFC and apart from hpke.ts: seals message 0 under a known shared secret.
 */
function sealFirst(
  suiteId: string, hash: string, sharedSecret: Uint8Array, info: Uint8Array, aad: Uint8Array, plaintext: Uint8Array,
): Uint8Array {
  const prefix = Buffer.concat([text('HPKE-v1'), text('HPKE'), bytes(suiteId)]);
  const extract = (salt: Uint8Array, label: string, ikm: Uint8Array): Buffer =>
    createHmac(hash, salt).update(prefix).update(label).update(ikm).digest();
  // One block of HKDF-Expand is enough for a key of 32 bytes and a nonce of 12.
  const expand = (prk: Uint8Array, label: string, context: Uint8Array, length: number): Buffer =>
    createHmac(hash, prk).update(Uint8Array.of(0, length)).update(prefix).update(label).update(context)
      .update(Uint8Array.of(1)).digest().subarray(0, length);

  const none = new Uint8Array(0);
  const context = Buffer.concat(
    [Uint8Array.of(0), extract(none, 'psk_id_hash', none), extract(none, 'info_hash', info)]);
  const secret = extract(sharedSecret, 'secret', none);
  const cipher = createCipheriv('aes-256-gcm', expand(secret, 'key', context, 32), expand(secret, 'base_nonce', context, 12));
  cipher.setAAD(aad);
  return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

test('passes the RFC 9180 vectors of each DHKEM suite', async (t) => {
  for (const [suite, kemId] of [[X25519, 0x20], [P256, 0x10]] as const) {
    await t.test(suite, async () => {
      const vector = vectors.find(({ mode, kem_id, kdf_id, aead_id }) =>
        mode === 0 && kem_id === kemId && kdf_id === 1 && aead_id === 2);
      assert.ok(vector);
      const ephemeral = await importPair(suite, vector.skEm, vector.pkEm);
      const wanted = suite === X25519 ? 'X25519' : 'P-256';
      const hpke = await Hpke.start(cryptoWith({
        generateKey: (algorithm, extractable, usages) => algorithmName(algorithm) === wanted
          ? Promise.resolve(ephemeral)
          : crypto.subtle.generateKey(algorithm, extractable, usages),
      }));

      const sender = await hpke.setupSender(suite, bytes(vector.pkRm), bytes(vector.info));
      assert.equal(hex(sender.enc), vector.enc);
      const pair = await recipientPair(suite, vector.skRm, vector.pkRm);
      const recipient = await hpke.setupRecipient(pair, bytes(vector.enc), bytes(vector.info));

      let compared = 0;
      for (let seq = 0; seq <= 256; seq++) {
        const published: Encryption | undefined = vector.encryptions.find((encryption) => encryption.seq === seq);
        const plaintext: Uint8Array = published ? bytes(published.pt) : text(`message ${seq}`);
        const aad: Uint8Array = published ? bytes(published.aad) : text(`aad ${seq}`);
        const sealed = await sender.seal(plaintext, aad);
        if (published) {
          assert.equal(hex(sealed), published.ct, `message ${seq}`);
          compared++;
        }
        assert.equal(hex(await recipient.open(sealed, aad)), hex(plaintext), `message ${seq}`);
      }
      assert.equal(compared, 6);
    });
  }

  await t.test(`${P384}, by the vector of its KEM`, async () => {
    const aad = text('aad');
    const plaintext = text('plaintext');
    const sealed = sealFirst('001100020002', 'sha384', bytes(P384_KEM.kemShared), INFO, aad, plaintext);

    const hpke = await Hpke.start();
    const pair = await recipientPair(P384, P384_KEM.skRm, P384_KEM.pkRm);
    const recipient = await hpke.setupRecipient(pair, bytes(P384_KEM.enc), INFO);
    assert.equal(hex(await recipient.open(sealed, aad)), hex(plaintext));
  });

  await t.test('the key schedule the P-384 case compares with is that of the RFC', () => {
    for (const vector of vectors) {
      const [first] = vector.encryptions;
      const suiteId = `00${vector.kem_id.toString(16)}00010002`;
      const sealed = sealFirst(
        suiteId, 'sha256', bytes(vector.kem_shared), bytes(vector.info), bytes(first.aad), bytes(first.pt));
      assert.equal(hex(sealed), first.ct);
    }
  });
});

test('each suite opens what it sealed', async () => {
  for (const suite of HPKE_SUITES) {
    const [sender, recipient] = await contexts(suite);
    for (const message of ['', 'one', 'two']) {
      const sealed = await sender.seal(text(message), text('aad'));
      assert.equal(hex(await recipient.open(sealed, text('aad'))), hex(text(message)));
    }
  }
});

test('opens nothing out of order', async () => {
  for (const suite of HPKE_SUITES) {
    const [sender, recipient] = await contexts(suite);
    const sealed: Uint8Array[] = [];
    for (const message of ['zero', 'one', 'two']) {
      sealed.push(await sender.seal(text(message), text('aad')));
    }
    const refused = (message: Uint8Array, aad = 'aad'): Promise<void> =>
      assert.rejects(recipient.open(message, text(aad)), hasCode('open_failed'));

    await refused(sealed[1]); // skipped one
    assert.equal(hex(await recipient.open(sealed[0], text('aad'))), hex(text('zero')));

    await refused(sealed[0]); // repeated
    await refused(sealed[2]); // skipped one
    const changed = sealed[1].slice();
    changed[0] ^= 1;
    await refused(changed);
    await refused(sealed[1].slice(0, -1));
    await refused(new Uint8Array(0));
    await refused(sealed[1], 'another aad');

    assert.equal(hex(await recipient.open(sealed[1], text('aad'))), hex(text('one')));
    assert.equal(hex(await recipient.open(sealed[2], text('aad'))), hex(text('two')));
  }
});

test('calls that overlap keep their order', async () => {
  const [sender, recipient] = await contexts(P256);
  const messages = Array.from({ length: 20 }, (_, index) => `message ${index}`);
  const sealed = await Promise.all(messages.map((message) => sender.seal(text(message))));

  const spoiled = recipient.open(sealed[5]);
  const opened = Promise.all(sealed.map((message) => recipient.open(message)));
  await assert.rejects(spoiled, hasCode('open_failed'));
  assert.deepEqual((await opened).map(hex), messages.map((message) => hex(text(message))));
});

test('finds the suites by trying them', async () => {
  assert.deepEqual((await Hpke.start()).suites, [X25519, P256, P384]);

  const missing = () => Promise.reject(new DOMException('Unrecognized name.', 'NotSupportedError'));
  const tried: string[] = [];
  const hpke = await Hpke.start(cryptoWith({
    generateKey: (algorithm, extractable, usages) => {
      tried.push(algorithmName(algorithm));
      return algorithmName(algorithm) === 'X25519' ? missing() : crypto.subtle.generateKey(algorithm, extractable, usages);
    },
  }));
  assert.deepEqual(hpke.suites, [P256, P384]);
  assert.deepEqual(tried.sort(), ['P-256', 'P-384', 'X25519']);
  await assert.rejects(hpke.generateKeyPair(X25519), hasCode('unsupported_suite'));
  await assert.rejects(hpke.setupSender(X25519, new Uint8Array(32), INFO), hasCode('unsupported_suite'));

  const withoutSha384 = await Hpke.start(cryptoWith({
    importKey: (format, key, algorithm, extractable, usages) => algorithm.hash === 'SHA-384'
      ? missing()
      : crypto.subtle.importKey(format, key, algorithm, extractable, usages),
  }));
  assert.deepEqual(withoutSha384.suites, [X25519, P256]);

  assert.deepEqual((await Hpke.start(cryptoWith({ encrypt: missing }))).suites, []);
});

test('a changed info does not open', async () => {
  const hpke = await Hpke.start();
  for (const suite of HPKE_SUITES) {
    const pair = await hpke.generateKeyPair(suite);
    const sender = await hpke.setupSender(suite, pair.publicKey, INFO);
    const sealed = await sender.seal(text('message'));

    const other = await hpke.setupRecipient(pair, sender.enc, text('info of the tesT'));
    await assert.rejects(other.open(sealed), hasCode('open_failed'));
    const right = await hpke.setupRecipient(pair, sender.enc, INFO);
    assert.equal(hex(await right.open(sealed)), hex(text('message')));
  }
});

test('a public key that is not one of the suite is refused', async () => {
  const hpke = await Hpke.start();
  for (const suite of HPKE_SUITES) {
    const pair = await hpke.generateKeyPair(suite);
    const zeros = new Uint8Array(pair.publicKey.length);
    const offCurve = zeros.slice();
    offCurve[0] = suite === X25519 ? 0 : 4;
    for (const bad of [zeros, offCurve, pair.publicKey.slice(1), new Uint8Array(0)]) {
      await assert.rejects(hpke.setupSender(suite, bad, INFO), hasCode('setup_failed'));
      await assert.rejects(hpke.setupRecipient(pair, bad, INFO), hasCode('setup_failed'));
    }
  }
});

test('the private key of a pair cannot be exported', async () => {
  const hpke = await Hpke.start();
  for (const suite of HPKE_SUITES) {
    const { privateKey } = await hpke.generateKeyPair(suite);
    assert.equal(privateKey.extractable, false);
    await assert.rejects(crypto.subtle.exportKey('pkcs8', privateKey));
  }
});
