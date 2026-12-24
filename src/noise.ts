// The two Noise patterns that Nova uses: NN, and NN with a pre-shared key.
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { blake2s } from '@noble/hashes/blake2.js';
import { hmac } from '@noble/hashes/hmac.js';
import { concat, equal, le64, randomBytes, utf8 } from './bytes.js';
import { ProtocolError } from './errors.js';

const EMPTY = new Uint8Array(0);

function expand(key: Uint8Array, material: Uint8Array, count: number): Uint8Array[] {
  const secret = hmac(blake2s, key, material);
  const out: Uint8Array[] = [];
  let last: Uint8Array = EMPTY;
  for (let i = 1; i <= count; i++) {
    last = hmac(blake2s, secret, concat(last, Uint8Array.of(i)));
    out.push(last);
  }
  return out;
}

/** One direction of an encrypted session. */
export class CipherState {
  #counter = 0;

  constructor(readonly key: Uint8Array) {}

  private nonce(): Uint8Array {
    return concat(new Uint8Array(4), le64(this.#counter++));
  }

  encrypt(data: Uint8Array, associated: Uint8Array = EMPTY): Uint8Array {
    return chacha20poly1305(this.key, this.nonce(), associated).encrypt(data);
  }

  decrypt(data: Uint8Array, associated: Uint8Array = EMPTY): Uint8Array {
    try {
      return chacha20poly1305(this.key, this.nonce(), associated).decrypt(data);
    } catch {
      throw new ProtocolError('The encrypted session failed');
    }
  }
}

export interface Session {
  readonly send: CipherState;
  readonly receive: CipherState;
  /** The same on both sides, and different in every session. */
  readonly id: Uint8Array;
}

export class Handshake {
  #chaining: Uint8Array;
  #hash: Uint8Array;
  #cipher: CipherState | undefined;
  readonly #secret = randomBytes(32);

  constructor(
    prologue: Uint8Array,
    private readonly psk?: Uint8Array,
  ) {
    const name = `Noise_NN${psk ? 'psk0' : ''}_25519_ChaChaPoly_BLAKE2s`;
    const text = utf8(name);
    this.#hash = text.length > 32 ? blake2s(text) : concat(text, new Uint8Array(32 - text.length));
    this.#chaining = this.#hash;
    this.mixHash(prologue);
  }

  private mixHash(data: Uint8Array): void {
    this.#hash = blake2s(concat(this.#hash, data));
  }

  private mixKey(material: Uint8Array): void {
    const [chaining, key] = expand(this.#chaining, material, 2);
    this.#chaining = chaining!;
    this.#cipher = new CipherState(key!);
  }

  private mixPsk(psk: Uint8Array): void {
    const [chaining, hash, key] = expand(this.#chaining, psk, 3);
    this.#chaining = chaining!;
    this.mixHash(hash!);
    this.#cipher = new CipherState(key!);
  }

  private mixPublic(key: Uint8Array): void {
    this.mixHash(key);
    if (this.psk) this.mixKey(key);
  }

  private seal(payload: Uint8Array): Uint8Array {
    const data = this.#cipher ? this.#cipher.encrypt(payload, this.#hash) : payload;
    this.mixHash(data);
    return data;
  }

  private open(data: Uint8Array): Uint8Array {
    const payload = this.#cipher ? this.#cipher.decrypt(data, this.#hash) : data;
    this.mixHash(data);
    return payload;
  }

  private agree(theirs: Uint8Array): void {
    let shared: Uint8Array;
    try {
      shared = x25519.getSharedSecret(this.#secret, theirs);
    } catch {
      throw new ProtocolError('The encrypted session failed');
    }
    this.mixKey(shared);
  }

  private split(initiator: boolean): Session {
    const [first, second] = expand(this.#chaining, EMPTY, 2);
    const [a, b] = [new CipherState(first!), new CipherState(second!)];
    return { send: initiator ? a : b, receive: initiator ? b : a, id: this.#hash };
  }

  /** The first message of the initiator. */
  start(payload: Uint8Array = EMPTY): Uint8Array {
    if (this.psk) this.mixPsk(this.psk);
    const mine = x25519.getPublicKey(this.#secret);
    this.mixPublic(mine);
    return concat(mine, this.seal(payload));
  }

  /** The initiator reads the answer. */
  finish(message: Uint8Array): Session {
    const theirs = message.subarray(0, 32);
    this.mixPublic(theirs);
    this.agree(theirs);
    if (!equal(this.open(message.subarray(32)), EMPTY)) {
      throw new ProtocolError('The encrypted session failed');
    }
    return this.split(true);
  }

  /** The responder reads the first message and answers. */
  answer(message: Uint8Array): { payload: Uint8Array; reply: Uint8Array; session: Session } {
    if (this.psk) this.mixPsk(this.psk);
    const theirs = message.subarray(0, 32);
    this.mixPublic(theirs);
    const payload = this.open(message.subarray(32));
    const mine = x25519.getPublicKey(this.#secret);
    this.mixPublic(mine);
    this.agree(theirs);
    const reply = concat(mine, this.seal(EMPTY));
    return { payload, reply, session: this.split(false) };
  }
}
