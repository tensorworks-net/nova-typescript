import { randomUUID } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { mkdir, open, readFile, readdir, rename, rm, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { RANGE, hash, hasher } from './blake3.js';
import { concat, toHex, utf8 } from './bytes.js';
import { ConflictError, InvalidArgumentError } from './errors.js';
import { createExclusive } from './keys.js';

/** The newest version of an index that this store has published or taken over. */
export interface Head {
  readonly index: string;
  readonly version: string;
  readonly sequence: number;
  /** The next unused entry ID. IDs of removed entries are never used again. */
  readonly nextId: number;
}

/**
 * Where published objects are kept, by the hash of their bytes.
 *
 * Use {@link MemoryStore} or {@link DirectoryStore}, or implement this for a database or an object store.
 * Hashes are 64 lowercase hexadecimal digits.
 */
export interface Store {
  /** Keep bytes and return their hash. Storing the same bytes again changes nothing. */
  put(data: Uint8Array | AsyncIterable<Uint8Array>): Promise<{ hash: string; size: number }>;
  /** The size of an object in bytes, or undefined if it is not here. */
  size(hash: string): Promise<number | undefined>;
  /** Read part of an object. The range lies inside it. */
  read(hash: string, offset: number, length: number): Promise<Uint8Array>;
  heads(): Promise<Head[]>;
  /** Record a new version. Fails with a {@link ConflictError} unless its sequence number is the highest. */
  advance(head: Head): Promise<void>;
  /**
   * The separate store for everything under one peering key, named by the public commitment to the key.
   * The server never offers its objects to anyone without that key.
   */
  realm(commitment: string): Store;
}

const stale = (): ConflictError =>
  new ConflictError('Another version of this index was published first');

function checkHash(text: string): string {
  if (!/^[0-9a-f]{64}$/.test(text)) throw new InvalidArgumentError('Expected a hash');
  return text;
}

/** Keeps everything in memory. */
export class MemoryStore implements Store {
  readonly #objects = new Map<string, Uint8Array>();
  readonly #heads = new Map<string, Head>();
  readonly #realms = new Map<string, MemoryStore>();

  async put(data: Uint8Array | AsyncIterable<Uint8Array>): Promise<{ hash: string; size: number }> {
    let bytes: Uint8Array;
    if (data instanceof Uint8Array) bytes = data.slice();
    else {
      const parts: Uint8Array[] = [];
      for await (const part of data) parts.push(part.slice());
      bytes = concat(...parts);
    }
    const id = toHex(hash(bytes));
    this.#objects.set(id, bytes);
    return { hash: id, size: bytes.length };
  }

  size(hash: string): Promise<number | undefined> {
    return Promise.resolve(this.#objects.get(hash)?.length);
  }

  read(hash: string, offset: number, length: number): Promise<Uint8Array> {
    const data = this.#objects.get(hash);
    if (!data) return Promise.reject(new InvalidArgumentError('This object is not in the store'));
    return Promise.resolve(data.slice(offset, offset + length));
  }

  heads(): Promise<Head[]> {
    return Promise.resolve([...this.#heads.values()]);
  }

  advance(head: Head): Promise<void> {
    const known = this.#heads.get(head.index);
    if (known && known.sequence >= head.sequence) return Promise.reject(stale());
    this.#heads.set(head.index, { ...head });
    return Promise.resolve();
  }

  realm(commitment: string): MemoryStore {
    let realm = this.#realms.get(checkHash(commitment));
    if (!realm) this.#realms.set(commitment, (realm = new MemoryStore()));
    return realm;
  }
}

const missing = (error: unknown): boolean =>
  error instanceof Error && 'code' in error && error.code === 'ENOENT';
const exists = (error: unknown): boolean =>
  error instanceof Error && 'code' in error && error.code === 'EEXIST';

/**
 * Keeps objects as files in a folder. Several processes can use the same folder.
 *
 * It holds the published files in full, encrypted if the index is, and no secret keys. It is not a Nova
 * profile, so do not point it at the data folder of the Nova app.
 */
export class DirectoryStore implements Store {
  constructor(readonly path: string) {}

  private object(hash: string): string {
    return join(this.path, 'objects', checkHash(hash).slice(0, 2), hash.slice(2));
  }

  async put(data: Uint8Array | AsyncIterable<Uint8Array>): Promise<{ hash: string; size: number }> {
    if (data instanceof Uint8Array) {
      const id = toHex(hash(data));
      if ((await this.size(id)) === data.length) return { hash: id, size: data.length };
    }
    const folder = join(this.path, 'incoming');
    await mkdir(folder, { recursive: true });
    const temporary = join(folder, randomUUID());
    try {
      const file = await open(temporary, 'wx');
      const digest = hasher();
      let size = 0;
      try {
        const add = async (part: Uint8Array): Promise<void> => {
          digest.update(part);
          size += part.length;
          await file.writeFile(part);
        };
        if (data instanceof Uint8Array) await add(data);
        else for await (const part of data) await add(part);
      } finally {
        await file.close();
      }
      const id = toHex(digest.digest());
      const target = this.object(id);
      await mkdir(join(target, '..'), { recursive: true });
      await rename(temporary, target);
      return { hash: id, size };
    } finally {
      await rm(temporary, { force: true });
    }
  }

  async size(hash: string): Promise<number | undefined> {
    try {
      return (await stat(this.object(hash))).size;
    } catch (error) {
      if (missing(error)) return undefined;
      throw error;
    }
  }

  async read(hash: string, offset: number, length: number): Promise<Uint8Array> {
    const file = await open(this.object(hash));
    try {
      const data = new Uint8Array(length);
      let at = 0;
      while (at < length) {
        const { bytesRead } = await file.read(data, at, length - at, offset + at);
        if (bytesRead === 0) break;
        at += bytesRead;
      }
      return data.subarray(0, at);
    } finally {
      await file.close();
    }
  }

  async heads(): Promise<Head[]> {
    const out: Head[] = [];
    for (const index of await list(join(this.path, 'heads'))) {
      const versions = await list(join(this.path, 'heads', index));
      const newest = versions
        .filter((name) => /^\d+\.json$/.test(name))
        .sort()
        .at(-1);
      if (newest === undefined) continue;
      const text = await readFile(join(this.path, 'heads', index, newest), 'utf8');
      out.push(JSON.parse(text) as Head);
    }
    return out;
  }

  async advance(head: Head): Promise<void> {
    const folder = join(this.path, 'heads', checkHash(head.index));
    const known = (await this.heads()).find((other) => other.index === head.index);
    if (known && known.sequence >= head.sequence) throw stale();
    await mkdir(folder, { recursive: true });
    // One file per version, and only one writer can create it.
    const name = `${head.sequence.toString().padStart(8, '0')}.json`;
    try {
      await createExclusive(join(folder, name), utf8(JSON.stringify(head)));
    } catch (error) {
      if (exists(error)) throw stale();
      throw error;
    }
  }

  realm(commitment: string): DirectoryStore {
    return new DirectoryStore(join(this.path, 'private', checkHash(commitment)));
  }
}

async function list(path: string): Promise<string[]> {
  try {
    return await readdir(path);
  } catch (error) {
    if (missing(error)) return [];
    throw error;
  }
}

/** A small object from a store, or undefined if it is missing or damaged. */
export async function readObject(
  store: Store,
  id: string,
  limit: number,
): Promise<Uint8Array | undefined> {
  const size = await store.size(id);
  if (size === undefined || size > limit) return undefined;
  const data = await store.read(id, 0, size);
  return toHex(hash(data)) === id ? data : undefined;
}

/** The bytes of a file on disk in pieces of 1 MiB, the last one shorter. */
export async function* fileRanges(path: string): AsyncGenerator<Uint8Array, void, undefined> {
  yield* regroup(createReadStream(path, { highWaterMark: RANGE }));
}

/** Cut a stream into pieces of 1 MiB, the last one shorter. */
export async function* regroup(
  source: AsyncIterable<Uint8Array>,
): AsyncGenerator<Uint8Array, void, undefined> {
  let buffer = new Uint8Array(RANGE);
  let used = 0;
  for await (const part of source) {
    for (let at = 0; at < part.length;) {
      const count = Math.min(part.length - at, RANGE - used);
      buffer.set(part.subarray(at, at + count), used);
      at += count;
      used += count;
      if (used === RANGE) {
        yield buffer;
        buffer = new Uint8Array(RANGE);
        used = 0;
      }
    }
  }
  if (used > 0) yield buffer.subarray(0, used);
}
