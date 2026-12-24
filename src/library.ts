import { RANGE } from './blake3.js';
import { MAX_OBJECT } from './cbor.js';
import { Identity } from './channel.js';
import { ConflictError, VerificationError } from './errors.js';
import { PeerPool } from './peers.js';
import { readObject, type Store } from './store.js';
import type { Objects } from './tree.js';
import { Version } from './version.js';

/** Objects from a local store first, and then from peers. */
export class Library implements Objects {
  constructor(
    readonly store: Store | undefined,
    readonly peers: PeerPool | undefined,
  ) {}

  async object(id: string, signal?: AbortSignal): Promise<Uint8Array> {
    const local = this.store && (await readObject(this.store, id, RANGE));
    if (local) return local;
    const data = await (this.peers ?? emptyPool()).object(id, signal);
    if (data.length <= MAX_OBJECT) await this.store?.put(data);
    return data;
  }

  async range(
    root: string,
    size: number,
    start: number,
    length: number,
    signal?: AbortSignal,
  ): Promise<Uint8Array> {
    if (this.store && (await this.store.size(root)) === size) {
      return this.store.read(root, start, length);
    }
    return (this.peers ?? emptyPool()).range(root, size, start, length, signal);
  }
}

const emptyPool = (): PeerPool => new PeerPool({ identity: new Identity(), timeout: 0 });

/** Load a version and check its whole chain, or the part after `since`. */
export async function loadChain(
  objects: Objects,
  version: Version,
  since: string | undefined,
  signal?: AbortSignal,
): Promise<void> {
  let current = version;
  while (current.previous !== undefined && current.hash !== since) {
    const parent = Version.decode(await objects.object(current.previous, signal));
    current.verifyParent(parent);
    current = parent;
  }
  if (since !== undefined && current.hash !== since) {
    throw new ConflictError('The signed history does not include the version you accepted before');
  }
  if (current.previous === undefined && current.hash !== version.indexId) {
    throw new VerificationError('The first version does not match the index ID');
  }
}

/**
 * Check the chain of a version back to the first one, or to `base`, which is verified already. Returns the
 * versions on the way, both ends included.
 */
export async function ancestry(
  objects: Objects,
  version: Version,
  base: string,
  signal?: AbortSignal,
): Promise<Set<string>> {
  const seen = new Set([version.hash]);
  let current = version;
  while (current.previous !== undefined && current.hash !== base) {
    const parent = Version.decode(await objects.object(current.previous, signal));
    current.verifyParent(parent);
    seen.add(parent.hash);
    current = parent;
  }
  if (current.hash !== base && current.hash !== version.indexId) {
    throw new VerificationError('The first version does not match the index ID');
  }
  return seen;
}

/** Run `work` on items ahead of the reader, and hand the results out in order. */
export async function* mapAhead<T, R>(
  items: AsyncIterable<T> | Iterable<T>,
  ahead: number,
  work: (item: T) => Promise<R>,
): AsyncGenerator<R, void, undefined> {
  const queue: Promise<R>[] = [];
  try {
    for await (const item of items) {
      const result = work(item);
      // It is awaited later, and must not count as unhandled until then.
      result.catch(() => undefined);
      queue.push(result);
      if (queue.length >= ahead) yield await queue.shift()!;
    }
    while (queue.length > 0) yield await queue.shift()!;
  } finally {
    await Promise.allSettled(queue);
  }
}
