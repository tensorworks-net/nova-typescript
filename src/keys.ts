import { createPrivateKey, createPublicKey, randomUUID, sign, verify } from 'node:crypto';
import { link, mkdir, open, readFile, rm, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { concat, fromHex, parseHex, randomBytes, toHex, utf8 } from './bytes.js';
import { InvalidArgumentError, PermissionError } from './errors.js';

/**
 * Anything that can sign with an Ed25519 key. Implement it to keep the key in an HSM, a cloud key service
 * or another process. `sign` returns the 64-byte signature of the exact message.
 */
export interface Signer {
  /** The public key as 64 lowercase hexadecimal digits. */
  readonly publicKey: string;
  sign(message: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

const PKCS8 = fromHex('302e020100300506032b657004220420', 16);
const SPKI = fromHex('302a300506032b6570032100', 12);

function isWeak(point: Uint8Array): boolean {
  try {
    return ed25519.Point.fromBytes(point, true).isSmallOrder();
  } catch {
    return true;
  }
}

/** Whether this is a usable Ed25519 public key in lowercase hexadecimal. */
export function isPublicKey(text: string): boolean {
  const bytes = parseHex(text, 32);
  return bytes !== undefined && text === text.toLowerCase() && !isWeak(bytes);
}

/** Strict verification: canonical signatures only, and no small-order points. */
export function verifySignature(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  if (publicKey.length !== 32 || signature.length !== 64) return false;
  if (isWeak(publicKey) || isWeak(signature.subarray(0, 32))) return false;
  try {
    const key = createPublicKey({
      key: Buffer.from(concat(SPKI, publicKey)),
      format: 'der',
      type: 'spki',
    });
    return verify(null, message, key, signature);
  } catch {
    return false;
  }
}

interface KeyFile {
  version?: unknown;
  name?: unknown;
  algorithm?: unknown;
  public_key?: unknown;
  secret_key?: unknown;
  cipher?: unknown;
  nonce?: unknown;
  kdf?: unknown;
  kdf_params?: { salt?: unknown; m_cost?: unknown; t_cost?: unknown; p_cost?: unknown };
}

const KDF = { m: 19_456, t: 2, p: 1 };

function deriveKey(passphrase: string, salt: Uint8Array, cost: typeof KDF): Promise<Uint8Array> {
  return argon2idAsync(utf8(passphrase), salt, { ...cost, dkLen: 32, version: 0x13 });
}

/** An Ed25519 signing key held in memory. */
export class SigningKey implements Signer {
  readonly #seed: Uint8Array;
  readonly #key: ReturnType<typeof createPrivateKey>;
  readonly publicKey: string;

  private constructor(seed: Uint8Array) {
    this.#seed = seed.slice();
    this.#key = createPrivateKey({
      key: Buffer.from(concat(PKCS8, seed)),
      format: 'der',
      type: 'pkcs8',
    });
    const spki = createPublicKey(this.#key).export({ format: 'der', type: 'spki' });
    this.publicKey = toHex(spki.subarray(-32));
  }

  static generate(): SigningKey {
    return new SigningKey(randomBytes(32));
  }

  /** Use a 32-byte secret seed, as bytes or hexadecimal. */
  static fromSeed(seed: Uint8Array | string): SigningKey {
    const bytes = typeof seed === 'string' ? parseHex(seed, 32) : seed;
    if (bytes?.length !== 32) throw new InvalidArgumentError('A signing key seed has 32 bytes');
    return new SigningKey(bytes);
  }

  /**
   * Read a Nova key file. Keys that Nova locked with the system keystore, Windows Hello or Touch ID open only
   * in Nova on that device: export them there with a passphrase first.
   */
  static async load(path: string, passphrase?: string): Promise<SigningKey> {
    return SigningKey.parse(await readFile(path, 'utf8'), passphrase);
  }

  /** Read the JSON of a Nova key file. */
  static async parse(json: string, passphrase?: string): Promise<SigningKey> {
    let file: KeyFile;
    try {
      file = JSON.parse(json) as KeyFile;
    } catch {
      // The parser's own message can quote the file, and with it the key.
      throw new InvalidArgumentError('This is not a Nova key file');
    }
    if (typeof file !== 'object' || (file as unknown) === null || file.version !== 1) {
      throw new InvalidArgumentError('This is not a supported Nova key file');
    }
    if (file.algorithm !== 'ed25519') throw new InvalidArgumentError('Unsupported key algorithm');
    const secret = await openSecret(file, passphrase);
    const key = SigningKey.fromSeed(secret);
    if (key.publicKey !== file.public_key) {
      throw new InvalidArgumentError('The public key in the file does not match the secret key');
    }
    return key;
  }

  /** The JSON of a Nova key file. Without a passphrase the secret key is stored as it is. */
  async export(name: string, passphrase?: string): Promise<string> {
    if (!/^[A-Za-z0-9 _-]{1,40}$/.test(name) || name.trim() !== name) {
      throw new InvalidArgumentError(
        "A key name has 1 to 40 letters, digits, spaces, '-' and '_', and no spaces around it",
      );
    }
    const base = { version: 1, name, algorithm: 'ed25519', public_key: this.publicKey };
    if (!passphrase) return JSON.stringify({ ...base, secret_key: toHex(this.#seed) }, null, 2);
    const salt = randomBytes(16);
    const nonce = randomBytes(24);
    const key = await deriveKey(passphrase, salt, KDF);
    return JSON.stringify(
      {
        ...base,
        secret_key: toHex(xchacha20poly1305(key, nonce).encrypt(this.#seed)),
        cipher: 'xchacha20poly1305',
        nonce: toHex(nonce),
        kdf: 'argon2id',
        kdf_params: { salt: toHex(salt), m_cost: KDF.m, t_cost: KDF.t, p_cost: KDF.p },
      },
      null,
      2,
    );
  }

  /** Write a Nova key file that only this user can read. It never replaces a file. */
  async save(path: string, name: string, passphrase?: string): Promise<void> {
    const json = await this.export(name, passphrase);
    await mkdir(dirname(path), { recursive: true });
    await createExclusive(path, utf8(json), 0o600);
  }

  sign(message: Uint8Array): Uint8Array {
    return new Uint8Array(sign(null, message, this.#key));
  }

  /** The secret seed. Anyone who has it can sign as this key. */
  toSeed(): Uint8Array {
    return this.#seed.slice();
  }
}

async function openSecret(file: KeyFile, passphrase: string | undefined): Promise<Uint8Array> {
  const damaged = (): InvalidArgumentError => new InvalidArgumentError('The key file is damaged');
  const text = file.secret_key;
  if (typeof text !== 'string') throw damaged();
  if (file.cipher === undefined || file.cipher === null) {
    const secret = parseHex(text, 32);
    if (!secret) throw damaged();
    return secret;
  }
  if (file.kdf === 'keystore' || file.kdf === 'windows-hello') {
    throw new PermissionError(
      'This key is locked to the device it was made on. Export it from Nova with a passphrase.',
    );
  }
  if (file.kdf !== 'argon2id' || file.cipher !== 'xchacha20poly1305') {
    throw new InvalidArgumentError('Unsupported key protection');
  }
  const sealed = parseHex(text, 48);
  const nonce = typeof file.nonce === 'string' ? parseHex(file.nonce, 24) : undefined;
  const { salt: saltText, m_cost: m, t_cost: t, p_cost: p } = file.kdf_params ?? {};
  const salt =
    typeof saltText === 'string' && saltText.length >= 16 && saltText.length <= 128
      ? parseHex(saltText, saltText.length / 2)
      : undefined;
  if (!sealed || !nonce || !salt) throw damaged();
  if (typeof m !== 'number' || typeof t !== 'number' || typeof p !== 'number') throw damaged();
  // The file chooses these, so limit what opening it can cost.
  if (!(p >= 1 && p <= 16 && t >= 1 && t <= 16 && m >= 8 * p && m <= 1 << 20)) {
    throw new InvalidArgumentError('The passphrase settings of the key file are not supported');
  }
  if (!passphrase) throw new PermissionError('This key needs its passphrase');
  const key = await deriveKey(passphrase, salt, { m, t, p });
  try {
    return xchacha20poly1305(key, nonce).decrypt(sealed);
  } catch {
    throw new PermissionError('Wrong passphrase');
  }
}

/** Create a file with its whole content at once, or fail if it exists. */
export async function createExclusive(path: string, data: Uint8Array, mode = 0o666): Promise<void> {
  const temporary = `${path}.${randomUUID()}.tmp`;
  const file = await open(temporary, 'wx', mode);
  try {
    try {
      await file.writeFile(data);
      await file.sync();
    } finally {
      await file.close();
    }
    try {
      await link(temporary, path);
    } catch (error) {
      const code = error instanceof Error && 'code' in error ? error.code : undefined;
      if (!['EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS'].includes(code as string)) throw error;
      // This file system has no hard links.
      await writeFile(path, data, { flag: 'wx', mode });
    }
  } finally {
    await rm(temporary, { force: true });
  }
}
