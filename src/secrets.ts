import { xchacha20, xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { be32, be64, concat, parseHex, randomBytes, readBe32, toHex } from './bytes.js';
import { RANGE, derive, keyed } from './blake3.js';
import { MAX_OBJECT } from './cbor.js';
import { InvalidArgumentError, PermissionError, VerificationError } from './errors.js';

/** A random 32-byte key shared by the readers of a private index: a peering key or an encryption key. */
export class SecretKey {
  readonly #bytes: Uint8Array;

  constructor(bytes: Uint8Array) {
    if (bytes.length !== 32) throw new InvalidArgumentError('A secret key has 32 bytes');
    this.#bytes = bytes.slice();
  }

  static generate(): SecretKey {
    return new SecretKey(randomBytes(32));
  }

  /** Read 64 hexadecimal digits, `nova-peer-…` or `nova-read-…`. */
  static parse(text: string): SecretKey {
    const bytes = parseHex(text.trim().replace(/^nova-(peer|read)-/, ''), 32);
    if (!bytes) throw new InvalidArgumentError('This is not a Nova key');
    return new SecretKey(bytes);
  }

  /** The secret itself. Anyone who has it can use the key. */
  toBytes(): Uint8Array {
    return this.#bytes.slice();
  }

  /** The secret as Nova writes peering keys. */
  toPeeringText(): string {
    return `nova-peer-${toHex(this.#bytes)}`;
  }

  /** The secret as Nova writes encryption keys. */
  toEncryptionText(): string {
    return `nova-read-${toHex(this.#bytes)}`;
  }

  /** @internal */
  derive(context: string): Uint8Array {
    return derive(context, this.#bytes);
  }

  /** @internal */
  equals(other: SecretKey): boolean {
    return Buffer.compare(this.#bytes, other.#bytes) === 0;
  }
}

/** The keys of a private index. A peering key limits who can fetch it, an encryption key who can read it. */
export interface IndexKeys {
  readonly peering?: SecretKey | undefined;
  readonly encryption?: SecretKey | undefined;
}

export const peeringCommitment = (key: SecretKey): string =>
  toHex(key.derive('nova peering commitment v1'));
export const encryptionCommitment = (key: SecretKey): string =>
  toHex(key.derive('nova encryption commitment v1'));

/** Compare keys with what the publisher signed. */
export function checkKeys(
  keys: IndexKeys,
  signed: { peering: string | undefined; encryption: string | undefined },
): void {
  const peering = keys.peering && peeringCommitment(keys.peering);
  if (peering !== signed.peering) {
    throw new PermissionError(
      signed.peering === undefined
        ? 'This index is public, so it takes no peering key'
        : peering === undefined
          ? 'This index needs its peering key'
          : 'The peering key does not belong to this index',
    );
  }
  const encryption = keys.encryption && encryptionCommitment(keys.encryption);
  if (encryption !== signed.encryption) {
    throw new PermissionError(
      signed.encryption === undefined
        ? 'This index is not encrypted, so it takes no encryption key'
        : encryption === undefined
          ? 'This index is encrypted and needs its encryption key'
          : 'The encryption key does not belong to this index',
    );
  }
}

/** What peers call an index or version under a peering key. */
export function alias(id: Uint8Array, peering: SecretKey | undefined): Uint8Array {
  return peering ? keyed(peering.derive('nova private topic v1'), id) : id;
}

const PAD = 256;
const NONCE = 24;

/** Encrypts records and files. The same input gives the same output, so unchanged objects keep their ID. */
export class Cipher {
  readonly #records: Uint8Array;
  readonly #nonces: Uint8Array;
  readonly #files: Uint8Array;

  constructor(key: SecretKey) {
    this.#records = key.derive('nova encrypted record v1');
    this.#nonces = key.derive('nova encrypted record nonce v1');
    this.#files = key.derive('nova encrypted file v1');
  }

  seal(data: Uint8Array): Uint8Array {
    const padded = new Uint8Array(Math.ceil((data.length + 4) / PAD) * PAD);
    padded.set(be32(data.length));
    padded.set(data, 4);
    const nonce = keyed(this.#nonces, padded).slice(0, NONCE);
    return concat(nonce, xchacha20poly1305(this.#records, nonce).encrypt(padded));
  }

  open(data: Uint8Array): Uint8Array {
    const bad = (): VerificationError =>
      new VerificationError('An encrypted record does not match the key of this index');
    if (data.length < NONCE + 16 + PAD || data.length > MAX_OBJECT) throw bad();
    let padded: Uint8Array;
    try {
      padded = xchacha20poly1305(this.#records, data.subarray(0, NONCE)).decrypt(
        data.subarray(NONCE),
      );
    } catch {
      throw bad();
    }
    const end = readBe32(padded) + 4;
    if (Math.ceil(end / PAD) * PAD !== padded.length || padded.subarray(end).some((b) => b !== 0)) {
      throw bad();
    }
    return padded.slice(4, end);
  }

  /** Encrypt or decrypt whole 1 MiB ranges. `start` is where the data begins in the file. */
  file(plain: Uint8Array, start: number, data: Uint8Array): Uint8Array {
    const key = keyed(this.#files, plain);
    const out = new Uint8Array(data.length);
    for (let at = 0; at < data.length; at += RANGE) {
      const nonce = concat(be64((start + at) / RANGE), new Uint8Array(16));
      out.set(xchacha20(key, nonce, data.subarray(at, at + RANGE)), at);
    }
    return out;
  }
}
