// xKey AutoFill Extension - HPKE (RFC 9180, base mode) over Web Crypto.
//
// One sender context seals and one recipient context opens, each in one
// direction. The context counts its messages and makes every nonce itself, so
// a caller never sees either. The module uses the browser's own primitives and
// no library of cryptography.

/** The suites by the canonical names of go-xkms, the preferred one first. */
export const HPKE_SUITES = [
  'DHKEM-X25519/HKDF-SHA-256/AES-256-GCM',
  'DHKEM-P-256/HKDF-SHA-256/AES-256-GCM',
  'DHKEM-P-384/HKDF-SHA-384/AES-256-GCM',
] as const;

export type HpkeSuite = (typeof HPKE_SUITES)[number];

/** Web Crypto takes views of an ArrayBuffer only, never of a shared one. */
type Bytes = Uint8Array<ArrayBuffer>;

type WebCrypto = Pick<Crypto, 'subtle'>;

interface SuiteParameters {
  readonly kemId: number;
  readonly kdfId: number;
  readonly aeadId: number;
  readonly dh: EcKeyGenParams | Algorithm;
  readonly hash: 'SHA-256' | 'SHA-384';
  /** Nh of the hash, which is also Nsecret of the KEM in each suite here. */
  readonly hashLength: number;
  /** Npk and Nenc of the KEM: the length of a serialized public key. */
  readonly publicKeyLength: number;
  /** Ndh of the KEM: the length of the shared point. */
  readonly dhLength: number;
}

const SUITE_PARAMETERS: Readonly<Record<HpkeSuite, SuiteParameters>> = {
  'DHKEM-X25519/HKDF-SHA-256/AES-256-GCM': {
    kemId: 0x0020, kdfId: 0x0001, aeadId: 0x0002,
    dh: { name: 'X25519' }, hash: 'SHA-256', hashLength: 32, publicKeyLength: 32, dhLength: 32,
  },
  'DHKEM-P-256/HKDF-SHA-256/AES-256-GCM': {
    kemId: 0x0010, kdfId: 0x0001, aeadId: 0x0002,
    dh: { name: 'ECDH', namedCurve: 'P-256' }, hash: 'SHA-256', hashLength: 32, publicKeyLength: 65, dhLength: 32,
  },
  'DHKEM-P-384/HKDF-SHA-384/AES-256-GCM': {
    kemId: 0x0011, kdfId: 0x0002, aeadId: 0x0002,
    dh: { name: 'ECDH', namedCurve: 'P-384' }, hash: 'SHA-384', hashLength: 48, publicKeyLength: 97, dhLength: 48,
  },
};

const MODE_BASE = 0;
const AEAD_KEY_LENGTH = 32;
const AEAD_NONCE_LENGTH = 12;
const EMPTY: Bytes = new Uint8Array(0);

const encoder = new TextEncoder();

export type HpkeErrorCode = 'unsupported_suite' | 'setup_failed' | 'open_failed' | 'message_limit';

const ERROR_MESSAGES: Readonly<Record<HpkeErrorCode, string>> = {
  unsupported_suite: 'the browser does not have this HPKE suite',
  setup_failed: 'the HPKE context could not be set up',
  open_failed: 'the message does not open',
  message_limit: 'the HPKE context has reached its message limit',
};

/** The one error of this module. It never says why a message did not open. */
export class HpkeError extends Error {
  readonly code: HpkeErrorCode;

  constructor(code: HpkeErrorCode) {
    super(ERROR_MESSAGES[code]);
    this.name = 'HpkeError';
    this.code = code;
  }
}

/** A key pair of a suite's KEM. The private key cannot be exported. */
export interface HpkeKeyPair {
  readonly suite: HpkeSuite;
  /** The public key as RFC 9180 serializes it. */
  readonly publicKey: Uint8Array;
  readonly privateKey: CryptoKey;
}

function concat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/** RFC 8017 I2OSP for two bytes. */
function uint16(value: number): Bytes {
  return Uint8Array.of(value >>> 8, value & 0xff);
}

async function hmac(subtle: SubtleCrypto, hash: string, key: Bytes, data: Bytes): Promise<Bytes> {
  const hmacKey = await subtle.importKey('raw', key, { name: 'HMAC', hash }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', hmacKey, data));
}

/** The labeled HKDF of RFC 9180, section 4, bound to one suite_id. */
class LabeledKdf {
  private readonly subtle: SubtleCrypto;
  private readonly parameters: SuiteParameters;
  private readonly suiteId: Bytes;

  constructor(subtle: SubtleCrypto, parameters: SuiteParameters, suiteId: Bytes) {
    this.subtle = subtle;
    this.parameters = parameters;
    this.suiteId = suiteId;
  }

  extract(salt: Bytes, label: string, ikm: Uint8Array): Promise<Bytes> {
    // Web Crypto refuses an empty HMAC key. RFC 5869 defines an absent salt as
    // a block of zeros of the hash's length, which HMAC treats as the same key.
    const key = salt.length > 0 ? salt : new Uint8Array(this.parameters.hashLength);
    return hmac(this.subtle, this.parameters.hash, key, this.labeled(label, ikm));
  }

  async expand(prk: Bytes, label: string, info: Uint8Array, length: number): Promise<Bytes> {
    const labeledInfo = concat(uint16(length), this.labeled(label, info));
    let output = EMPTY;
    let block = EMPTY;
    for (let counter = 1; output.length < length; counter++) {
      block = await hmac(this.subtle, this.parameters.hash, prk, concat(block, labeledInfo, Uint8Array.of(counter)));
      output = concat(output, block);
    }
    return output.slice(0, length);
  }

  private labeled(label: string, data: Uint8Array): Bytes {
    return concat(encoder.encode('HPKE-v1'), this.suiteId, encoder.encode(label), data);
  }
}

/** The key, the base nonce and the message counter of one direction. */
class MessageKey {
  private readonly key: CryptoKey;
  private readonly baseNonce: Bytes;
  private sequence = 0;

  constructor(key: CryptoKey, baseNonce: Bytes) {
    this.key = key;
    this.baseNonce = baseNonce;
  }

  /** The AEAD parameters of the message the counter stands at. */
  parameters(aad: Bytes): AesGcmParams {
    // The counter must stay exact, or two messages would share a nonce.
    if (this.sequence >= Number.MAX_SAFE_INTEGER) {
      throw new HpkeError('message_limit');
    }
    const iv = this.baseNonce.slice();
    const view = new DataView(iv.buffer);
    const high = Math.floor(this.sequence / 0x100000000);
    const low = this.sequence % 0x100000000;
    view.setUint32(4, view.getUint32(4) ^ high);
    view.setUint32(8, view.getUint32(8) ^ low);
    return { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 };
  }

  advance(): void {
    this.sequence++;
  }

  get cryptoKey(): CryptoKey {
    return this.key;
  }
}

/** The sender's context: seals messages in order. */
export class HpkeSender {
  /** The encapsulated key, which the recipient needs to set up its context. */
  readonly enc: Uint8Array;
  private readonly subtle: SubtleCrypto;
  private readonly messageKey: MessageKey;

  constructor(subtle: SubtleCrypto, messageKey: MessageKey, enc: Uint8Array) {
    this.subtle = subtle;
    this.messageKey = messageKey;
    this.enc = enc;
  }

  /** Seal the next message. Calls that overlap are numbered in call order. */
  async seal(plaintext: Uint8Array, aad: Uint8Array = EMPTY): Promise<Uint8Array> {
    // The number is taken before the first await: two calls never share one.
    const parameters = this.messageKey.parameters(concat(aad));
    this.messageKey.advance();
    return new Uint8Array(await this.subtle.encrypt(parameters, this.messageKey.cryptoKey, concat(plaintext)));
  }
}

/** The recipient's context: opens messages in the order they were sealed. */
export class HpkeRecipient {
  private readonly subtle: SubtleCrypto;
  private readonly messageKey: MessageKey;
  private last: Promise<unknown> = Promise.resolve();

  constructor(subtle: SubtleCrypto, messageKey: MessageKey) {
    this.subtle = subtle;
    this.messageKey = messageKey;
  }

  /**
   * Open the next message. One that does not open leaves the counter as it was.
   * Calls that overlap run one after the other, in call order.
   */
  open(ciphertext: Uint8Array, aad: Uint8Array = EMPTY): Promise<Uint8Array> {
    const message = concat(ciphertext);
    const messageAad = concat(aad);
    const opened = this.last.then(() => this.openNext(message, messageAad));
    this.last = opened.catch(() => undefined);
    return opened;
  }

  private async openNext(ciphertext: Bytes, aad: Bytes): Promise<Uint8Array> {
    const parameters = this.messageKey.parameters(aad);
    let plaintext: ArrayBuffer;
    try {
      plaintext = await this.subtle.decrypt(parameters, this.messageKey.cryptoKey, ciphertext);
    } catch {
      throw new HpkeError('open_failed');
    }
    this.messageKey.advance();
    return new Uint8Array(plaintext);
  }
}

/** True when the promise resolves. */
async function works(attempt: () => Promise<unknown>): Promise<boolean> {
  try {
    await attempt();
    return true;
  } catch {
    return false;
  }
}

/** HPKE with the suites this browser has. */
export class Hpke {
  /** The suites the browser has, the preferred one first. */
  readonly suites: readonly HpkeSuite[];
  private readonly subtle: SubtleCrypto;

  private constructor(subtle: SubtleCrypto, suites: readonly HpkeSuite[]) {
    this.subtle = subtle;
    this.suites = suites;
  }

  /** Find the suites of this browser by trying each primitive once. */
  static async start(webCrypto: WebCrypto = globalThis.crypto): Promise<Hpke> {
    const { subtle } = webCrypto;
    const probe = new Hpke(subtle, HPKE_SUITES);
    const parameters = HPKE_SUITES.map((suite) => SUITE_PARAMETERS[suite]);

    const hashes = new Map<string, Promise<boolean>>();
    for (const { hash, hashLength } of parameters) {
      if (!hashes.has(hash)) {
        hashes.set(hash, works(() => hmac(subtle, hash, new Uint8Array(hashLength), EMPTY)));
      }
    }
    const aead = works(async () => {
      const key = await probe.importMessageKey(new Uint8Array(AEAD_KEY_LENGTH), new Uint8Array(AEAD_NONCE_LENGTH));
      const sealed = await new HpkeSender(subtle, key, EMPTY).seal(EMPTY);
      const again = await probe.importMessageKey(new Uint8Array(AEAD_KEY_LENGTH), new Uint8Array(AEAD_NONCE_LENGTH));
      await new HpkeRecipient(subtle, again).open(sealed);
    });

    const found = await Promise.all(HPKE_SUITES.map(async (suite) => {
      const agreement = await works(async () => {
        const pair = await probe.generateKeyPair(suite);
        await probe.agree(suite, pair.privateKey, concat(pair.publicKey));
      });
      return agreement && await aead && await hashes.get(SUITE_PARAMETERS[suite].hash) === true;
    }));
    return new Hpke(subtle, HPKE_SUITES.filter((_, index) => found[index]));
  }

  /** Make a fresh key pair of the suite's KEM. */
  async generateKeyPair(suite: HpkeSuite): Promise<HpkeKeyPair> {
    const { dh } = this.parametersOf(suite);
    const pair = await this.subtle.generateKey(dh, false, ['deriveBits']) as CryptoKeyPair;
    const publicKey = new Uint8Array(await this.subtle.exportKey('raw', pair.publicKey));
    return { suite, publicKey, privateKey: pair.privateKey };
  }

  /** SetupBaseS: a context that seals to the recipient's public key. */
  async setupSender(suite: HpkeSuite, recipientPublicKey: Uint8Array, info: Uint8Array): Promise<HpkeSender> {
    this.parametersOf(suite);
    const publicKey = concat(recipientPublicKey);
    const boundInfo = concat(info);
    try {
      const ephemeral = await this.generateKeyPair(suite);
      const dh = await this.agree(suite, ephemeral.privateKey, publicKey);
      const messageKey = await this.schedule(suite, dh, concat(ephemeral.publicKey, publicKey), boundInfo);
      return new HpkeSender(this.subtle, messageKey, ephemeral.publicKey);
    } catch {
      throw new HpkeError('setup_failed');
    }
  }

  /** SetupBaseR: a context that opens what the sender with this enc sealed. */
  async setupRecipient(keyPair: HpkeKeyPair, enc: Uint8Array, info: Uint8Array): Promise<HpkeRecipient> {
    const { suite, privateKey } = keyPair;
    this.parametersOf(suite);
    const encapsulated = concat(enc);
    const kemContext = concat(enc, keyPair.publicKey);
    const boundInfo = concat(info);
    try {
      const dh = await this.agree(suite, privateKey, encapsulated);
      return new HpkeRecipient(this.subtle, await this.schedule(suite, dh, kemContext, boundInfo));
    } catch {
      throw new HpkeError('setup_failed');
    }
  }

  private parametersOf(suite: HpkeSuite): SuiteParameters {
    // The name can come from a message of the peer, so it is looked up in the list.
    if (!this.suites.includes(suite)) {
      throw new HpkeError('unsupported_suite');
    }
    return SUITE_PARAMETERS[suite];
  }

  /** The Diffie-Hellman step of the KEM, with the checks of RFC 9180, section 7.1.4. */
  private async agree(suite: HpkeSuite, privateKey: CryptoKey, publicKey: Bytes): Promise<Bytes> {
    const { dh, publicKeyLength, dhLength } = this.parametersOf(suite);
    if (publicKey.length !== publicKeyLength) {
      throw new HpkeError('setup_failed');
    }
    // The import checks that a point is on its curve.
    const peer = await this.subtle.importKey('raw', publicKey, dh, true, []);
    const shared = new Uint8Array(await this.subtle.deriveBits({ name: dh.name, public: peer }, privateKey, dhLength * 8));
    if (shared.every((byte) => byte === 0)) {
      throw new HpkeError('setup_failed');
    }
    return shared;
  }

  /** ExtractAndExpand of the KEM, then the key schedule in base mode. */
  private async schedule(suite: HpkeSuite, dh: Bytes, kemContext: Bytes, info: Bytes): Promise<MessageKey> {
    const parameters = this.parametersOf(suite);
    const { kemId, kdfId, aeadId, hashLength } = parameters;

    const kem = new LabeledKdf(this.subtle, parameters, concat(encoder.encode('KEM'), uint16(kemId)));
    const eaePrk = await kem.extract(EMPTY, 'eae_prk', dh);
    const sharedSecret = await kem.expand(eaePrk, 'shared_secret', kemContext, hashLength);

    const kdf = new LabeledKdf(
      this.subtle, parameters, concat(encoder.encode('HPKE'), uint16(kemId), uint16(kdfId), uint16(aeadId)));
    const context = concat(
      Uint8Array.of(MODE_BASE),
      await kdf.extract(EMPTY, 'psk_id_hash', EMPTY),
      await kdf.extract(EMPTY, 'info_hash', info));
    const secret = await kdf.extract(sharedSecret, 'secret', EMPTY);
    const key = await kdf.expand(secret, 'key', context, AEAD_KEY_LENGTH);
    const baseNonce = await kdf.expand(secret, 'base_nonce', context, AEAD_NONCE_LENGTH);
    const messageKey = await this.importMessageKey(key, baseNonce);

    for (const spent of [dh, eaePrk, sharedSecret, secret, key]) {
      spent.fill(0);
    }
    return messageKey;
  }

  private async importMessageKey(key: Bytes, baseNonce: Bytes): Promise<MessageKey> {
    return new MessageKey(
      await this.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt', 'decrypt']), baseNonce);
  }
}
