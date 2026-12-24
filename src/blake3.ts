// BLAKE3 as a tree. @noble/hashes gives the hash of a whole input; Nova's range proofs also need the
// chaining values inside it.
import { blake3 } from '@noble/hashes/blake3.js';
import { be64, concat, equal } from './bytes.js';
import { VerificationError } from './errors.js';

export const CHUNK = 1024;
/** Chunks are proved in groups of this many bytes. */
export const GROUP = 16 * CHUNK;
/** The unit in which files are described, requested and stored. */
export const RANGE = 1024 * CHUNK;

export const hash = (data: Uint8Array): Uint8Array => blake3(data);
export const keyed = (key: Uint8Array, data: Uint8Array): Uint8Array => blake3(data, { key });
export const derive = (context: string, material: Uint8Array): Uint8Array =>
  blake3(material, { context: new TextEncoder().encode(context) });
export const hasher = (): ReturnType<typeof blake3.create> => blake3.create({});

const IV = Uint32Array.of(
  0x6a09e667,
  0xbb67ae85,
  0x3c6ef372,
  0xa54ff53a,
  0x510e527f,
  0x9b05688c,
  0x1f83d9ab,
  0x5be0cd19,
);
const CHUNK_START = 1;
const CHUNK_END = 2;
const PARENT = 4;
const ROOT = 8;

// The message schedule of all seven rounds, written out so that a round is a plain lookup.
const SCHEDULE = ((): Uint8Array => {
  const permutation = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
  let row = permutation.map((_, i) => i);
  const out: number[] = [];
  for (let round = 0; round < 7; round++) {
    out.push(...row);
    row = permutation.map((i) => row[i]!);
  }
  return Uint8Array.from(out);
})();

const v = new Uint32Array(16);

function mix(a: number, b: number, c: number, d: number, x: number, y: number): void {
  let va = v[a]!;
  let vb = v[b]!;
  let vc = v[c]!;
  let vd = v[d]!;
  va = (va + vb + x) | 0;
  vd ^= va;
  vd = (vd >>> 16) | (vd << 16);
  vc = (vc + vd) | 0;
  vb ^= vc;
  vb = (vb >>> 12) | (vb << 20);
  va = (va + vb + y) | 0;
  vd ^= va;
  vd = (vd >>> 8) | (vd << 24);
  vc = (vc + vd) | 0;
  vb ^= vc;
  vb = (vb >>> 7) | (vb << 25);
  v[a] = va;
  v[b] = vb;
  v[c] = vc;
  v[d] = vd;
}

function compress(
  cv: Uint32Array,
  m: Uint32Array,
  counter: number,
  length: number,
  flags: number,
): void {
  v.set(cv, 0);
  v.set(IV.subarray(0, 4), 8);
  v[12] = counter;
  v[13] = Math.floor(counter / 0x1_0000_0000);
  v[14] = length;
  v[15] = flags;
  for (let s = 0; s < 112; s += 16) {
    mix(0, 4, 8, 12, m[SCHEDULE[s]!]!, m[SCHEDULE[s + 1]!]!);
    mix(1, 5, 9, 13, m[SCHEDULE[s + 2]!]!, m[SCHEDULE[s + 3]!]!);
    mix(2, 6, 10, 14, m[SCHEDULE[s + 4]!]!, m[SCHEDULE[s + 5]!]!);
    mix(3, 7, 11, 15, m[SCHEDULE[s + 6]!]!, m[SCHEDULE[s + 7]!]!);
    mix(0, 5, 10, 15, m[SCHEDULE[s + 8]!]!, m[SCHEDULE[s + 9]!]!);
    mix(1, 6, 11, 12, m[SCHEDULE[s + 10]!]!, m[SCHEDULE[s + 11]!]!);
    mix(2, 7, 8, 13, m[SCHEDULE[s + 12]!]!, m[SCHEDULE[s + 13]!]!);
    mix(3, 4, 9, 14, m[SCHEDULE[s + 14]!]!, m[SCHEDULE[s + 15]!]!);
  }
  for (let i = 0; i < 8; i++) cv[i] = v[i]! ^ v[i + 8]!;
}

const block = new Uint8Array(64);
const blockView = new DataView(block.buffer);
const words = new Uint32Array(16);

function loadBlock(data: Uint8Array, start: number, length: number): void {
  if (length < 64) block.fill(0);
  block.set(data.subarray(start, start + length));
  for (let i = 0; i < 16; i++) words[i] = blockView.getUint32(i * 4, true);
}

function output(cv: Uint32Array): Uint8Array {
  const out = new Uint8Array(32);
  const view = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) view.setUint32(i * 4, cv[i]!, true);
  return out;
}

function chunkValue(data: Uint8Array, counter: number, root: boolean): Uint8Array {
  const cv = Uint32Array.from(IV);
  const blocks = Math.max(1, Math.ceil(data.length / 64));
  for (let i = 0; i < blocks; i++) {
    const start = i * 64;
    const length = Math.min(64, data.length - start);
    loadBlock(data, start, length);
    const last = i === blocks - 1;
    const flags = (i === 0 ? CHUNK_START : 0) | (last ? CHUNK_END : 0) | (last && root ? ROOT : 0);
    compress(cv, words, counter, length, flags);
  }
  return output(cv);
}

export function parentValue(left: Uint8Array, right: Uint8Array, root: boolean): Uint8Array {
  const cv = Uint32Array.from(IV);
  block.set(left, 0);
  block.set(right, 32);
  for (let i = 0; i < 16; i++) words[i] = blockView.getUint32(i * 4, true);
  compress(cv, words, 0, 64, PARENT | (root ? ROOT : 0));
  return output(cv);
}

/** Bytes in the left subtree of a node that covers `length` bytes: the largest power of two of chunks. */
function leftLength(length: number): number {
  let left = CHUNK;
  while (left * 2 < length) left *= 2;
  return left;
}

/** The value of the subtree over `data`, which starts at byte `offset` of the whole input. */
export function subtree(data: Uint8Array, offset: number, root: boolean): Uint8Array {
  if (data.length <= CHUNK) return chunkValue(data, offset / CHUNK, root);
  const left = leftLength(data.length);
  return parentValue(
    subtree(data.subarray(0, left), offset, false),
    subtree(data.subarray(left), offset + left, false),
    root,
  );
}

/** The values of all nodes above the chunk groups of one object. */
export class Outboard {
  private constructor(
    readonly size: number,
    private readonly levels: readonly Uint8Array[],
  ) {}

  /** `read` returns the next bytes of the object in order, at least one group each except the last. */
  static async create(
    size: number,
    read: (offset: number, length: number) => Promise<Uint8Array>,
  ): Promise<Outboard> {
    const groups = Math.max(1, Math.ceil(size / GROUP));
    let level = new Uint8Array(groups * 32);
    for (let offset = 0; offset < size; offset += RANGE) {
      const data = await read(offset, Math.min(RANGE, size - offset));
      for (let at = 0; at < data.length; at += GROUP) {
        const value = subtree(data.subarray(at, at + GROUP), offset + at, false);
        level.set(value, ((offset + at) / GROUP) * 32);
      }
    }
    const levels = [level];
    while (level.length > 32) {
      const count = level.length / 32;
      const next = new Uint8Array(Math.ceil(count / 2) * 32);
      for (let i = 0; i < count; i += 2) {
        const left = level.subarray(i * 32, i * 32 + 32);
        // A node without a sibling moves up unchanged.
        const value =
          i + 1 < count ? parentValue(left, level.subarray(i * 32 + 32, i * 32 + 64), false) : left;
        next.set(value, (i / 2) * 32);
      }
      levels.push(next);
      level = next;
    }
    return new Outboard(size, levels);
  }

  /** Whether this belongs to an object with the given hash. An object of one group has nothing to compare. */
  matches(root: Uint8Array): boolean {
    const top = this.levels.at(-2);
    return !top || equal(parentValue(top.subarray(0, 32), top.subarray(32, 64), true), root);
  }

  get bytes(): number {
    return this.levels.reduce((sum, level) => sum + level.length, 0);
  }

  value(offset: number, length: number): Uint8Array {
    let level = 0;
    for (let span = GROUP; span < length; span *= 2) level += 1;
    const index = offset / (GROUP * 2 ** level);
    return this.levels[level]!.subarray(index * 32, index * 32 + 32);
  }
}

/** The bytes whose chunks answer a request, as [start, end). */
function selected(size: number, start: number, length: number): [number, number] {
  return [
    Math.floor(start / CHUNK) * CHUNK,
    Math.min(size, Math.ceil((start + length) / CHUNK) * CHUNK),
  ];
}

/** Encode a range with the proof that ties it to the root of the object. */
export async function encodeRange(
  outboard: Outboard,
  read: (offset: number, length: number) => Promise<Uint8Array>,
  start: number,
  length: number,
): Promise<Uint8Array> {
  const [from, to] = selected(outboard.size, start, length);
  if (from >= to) return new Uint8Array(0);
  const base = Math.floor(from / GROUP) * GROUP;
  const data = await read(base, Math.min(outboard.size, Math.ceil(to / GROUP) * GROUP) - base);
  const out: Uint8Array[] = [];
  const visit = (offset: number, span: number): void => {
    if (offset >= to || offset + span <= from) return;
    if (span <= CHUNK || (span <= GROUP && from <= offset && to >= offset + span)) {
      out.push(data.subarray(offset - base, offset - base + span));
      return;
    }
    const left = leftLength(span);
    const value = (at: number, size: number): Uint8Array =>
      span > GROUP
        ? outboard.value(at, size)
        : subtree(data.subarray(at - base, at - base + size), at, false);
    out.push(value(offset, left), value(offset + left, span - left));
    visit(offset, left);
    visit(offset + left, span - left);
  };
  visit(0, outboard.size);
  return concat(...out);
}

/** Check an encoded range against the root and size, and return the requested bytes. */
export function decodeRange(
  root: Uint8Array,
  size: number,
  start: number,
  length: number,
  encoded: Uint8Array,
): Uint8Array {
  const [from, to] = selected(size, start, length);
  const out = new Uint8Array(to - from);
  let at = 0;
  const take = (count: number): Uint8Array => {
    if (count > encoded.length - at) throw new VerificationError('The range ends too early');
    at += count;
    return encoded.subarray(at - count, at);
  };
  const check = (value: Uint8Array, expected: Uint8Array): void => {
    if (!equal(value, expected)) {
      throw new VerificationError('A peer sent bytes that do not match the signed hash');
    }
  };
  const visit = (offset: number, span: number, expected: Uint8Array, isRoot: boolean): void => {
    if (offset >= to || offset + span <= from) return;
    if (span <= CHUNK || (span <= GROUP && from <= offset && to >= offset + span)) {
      const data = take(span);
      check(subtree(data, offset, isRoot), expected);
      out.set(data, offset - from);
      return;
    }
    const left = take(32);
    const right = take(32);
    check(parentValue(left, right, isRoot), expected);
    const split = leftLength(span);
    visit(offset, split, left, false);
    visit(offset + split, span - split, right, false);
  };
  if (size === 0) check(hash(out), root);
  else visit(0, size, root, true);
  if (at !== encoded.length) throw new VerificationError('The range has trailing bytes');
  return out.subarray(start - from, start - from + length);
}

export const metadataKey = (id: number): Uint8Array => derive('nova metadata v3', be64(id));
export const rangeKey = (root: Uint8Array, start: number): Uint8Array =>
  derive('nova range v3', concat(root, be64(start)));
