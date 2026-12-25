// Compression on the wire. Everything that is signed or hashed is the unpacked form.
import { promisify } from 'node:util';
import * as zlib from 'node:zlib';
import { readBe32 } from './bytes.js';
import { ProtocolError } from './errors.js';

export const ZSTD = 1;
/** What this runtime can unpack, with codec n as bit n − 1. Node.js has zstd since 22.15 and 23.8. */
export const CODECS = 'zstdCompress' in zlib ? 1 << (ZSTD - 1) : 0;

/**
 * The size of the contents that a zstd frame states. Undefined if it states none, or if the data is not exactly
 * one frame, which Node.js does not mind.
 */
function statedSize(data: Uint8Array): number | undefined {
  if (data.length < 5 || readBe32(data) !== 0x28b52ffd) return undefined;
  const flags = data[4]!;
  const single = (flags >> 5) & 1;
  const length = [single, 2, 4, 8][flags >> 6]!;
  let at = 6 - single + [0, 1, 2, 4][flags & 3]!;
  if (length === 0) return undefined;
  let size = length === 2 ? 256 : 0;
  for (let i = 0; i < length; i++) size += (data[at++] ?? 0) * 256 ** i;
  for (let last = false; !last;) {
    if (data.length < at + 3) return undefined;
    const block = data[at]! | (data[at + 1]! << 8) | (data[at + 2]! << 16);
    last = (block & 1) === 1;
    // A block of type 1 is one byte that repeats.
    at += 3 + (((block >> 1) & 3) === 1 ? 1 : block >> 3);
  }
  // A checksum can follow.
  return at + (flags & 4) === data.length ? size : undefined;
}

/** Unpack a zstd frame to at most `limit` bytes. What comes out still has to be verified. */
export async function unpack(frame: Uint8Array, limit: number): Promise<Uint8Array> {
  const size = statedSize(frame);
  if (size === undefined || size > limit) {
    throw new ProtocolError('A peer sent a compressed reply that is damaged or too long');
  }
  let data: Buffer;
  try {
    data = await promisify(zlib.zstdDecompress)(frame, {
      maxOutputLength: Math.max(size, 1),
      chunkSize: Math.max(size + 1, 64),
    });
  } catch (cause) {
    throw new ProtocolError('A peer sent a damaged compressed reply', { cause });
  }
  // Node.js does not mind contents that are shorter than stated.
  if (data.length !== size) throw new ProtocolError('A peer sent a damaged compressed reply');
  return new Uint8Array(data.buffer, data.byteOffset, size);
}

/** One zstd frame that states its size. */
export async function pack(data: Uint8Array, level: number): Promise<Uint8Array> {
  return promisify(zlib.zstdCompress)(data, {
    params: { [zlib.constants.ZSTD_c_compressionLevel]: level },
    // The size of the contents is only in the frame if it is known at its start.
    pledgedSrcSize: data.length,
    chunkSize: Math.max(data.length, 64),
  });
}

// Both rules below are those of Nova. Times are seconds per byte.
const LEVELS = [
  { level: 3, time: 1, saves: 1 },
  { level: 1, time: 0.65, saves: 0.96 },
];
/** What unknown contents may save. */
const HOPE = 0.5;
/** Shorter replies fit into one packet either way. */
const LEAST = 1024;
/** Smaller payloads say more about distance than about pace. */
const MEASURED = 65_536;
const RETRY = 16;

const learn = (known: number, seen: number): number => known + 0.3 * (seen - known);

/** The reader's side: how much time a byte less would save it. */
export class Taker {
  #wire: number | undefined;
  #unpack = 1 / 500e6;

  received(bytes: number, milliseconds: number): void {
    if (bytes < MEASURED) return;
    const seen = milliseconds / 1000 / bytes;
    this.#wire = learn(this.#wire ?? seen, seen);
  }

  unpacked(bytes: number, milliseconds: number): void {
    if (bytes >= MEASURED) this.#unpack = learn(this.#unpack, milliseconds / 1000 / bytes);
  }

  /** For the next request, in eighths of doublings of 1,000 bytes a second. Zero is unknown. */
  get pace(): number {
    if (this.#wire === undefined) return 0;
    const worth = Math.max(this.#wire - this.#unpack / HOPE, 1e-15);
    return Math.min(Math.max(Math.round(8 * Math.log2(1e-3 / worth)), 1), 255);
  }
}

/** The sender's side: whether packing a reply brings it to the reader sooner. */
export class Chooser {
  #pack = 1 / 120e6;
  #saving = HOPE;
  #file = '';
  #skipped = 0;

  /** The level for a reply with this many bytes of a file, to a reader who named this pace. */
  choose(file: string, length: number, pace: number): number | undefined {
    if (length < LEAST) return undefined;
    if (file !== this.#file) {
      this.#file = file;
      this.#saving = Math.max(this.#saving, HOPE);
    }
    // Lines are slow until known.
    const wire = pace === 0 ? 1e-6 : 1e-3 / 2 ** (pace / 8);
    const best = (saving: number): number | undefined => {
      const gains = LEVELS.map((l) => saving * l.saves * wire - this.#pack * l.time);
      const most = Math.max(...gains);
      return most > 0 ? LEVELS[gains.indexOf(most)]!.level : undefined;
    };
    const level = best(this.#saving) ?? (this.#skipped >= RETRY ? best(HOPE) : undefined);
    this.#skipped = level === undefined ? this.#skipped + 1 : 0;
    return level;
  }

  /** Learn from a reply that this level packed. True if it is worth unpacking. */
  packed(level: number, length: number, packed: number, milliseconds: number): boolean {
    const { time, saves } = LEVELS.find((l) => l.level === level)!;
    const saving = 1 - packed / length;
    this.#pack = learn(this.#pack, milliseconds / 1000 / length / time);
    this.#saving = (this.#saving + saving / saves) / 2;
    return saving > 1 / 64;
  }

  /** The reply in packed form, or undefined if it should go out as it is. */
  async shrink(file: string, reply: Uint8Array, pace: number): Promise<Uint8Array | undefined> {
    const level = this.choose(file, reply.length, pace);
    if (level === undefined) return undefined;
    const begun = performance.now();
    const packed = await pack(reply, level);
    const worthwhile = this.packed(level, reply.length, packed.length, performance.now() - begun);
    return worthwhile ? packed : undefined;
  }
}
