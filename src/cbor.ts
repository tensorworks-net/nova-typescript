// Strict DAG-CBOR without links: one valid encoding for each value, and nothing else is read.
import { compareText, concat, utf8 } from './bytes.js';
import { InvalidArgumentError, ProtocolError } from './errors.js';

/**
 * A floating-point number that happens to be whole, such as `1.0`.
 *
 * Nova keeps whole floats and integers apart, but JavaScript has one number type. A metadata value of
 * `1` is written as an integer. Use `new Float(1)` to write `1.0`. Reading returns a `Float` for these
 * values, and a plain number for every other float.
 */
export class Float {
  constructor(readonly value: number) {
    if (!Number.isFinite(value)) throw new InvalidArgumentError('Expected a finite number');
  }

  valueOf(): number {
    return this.value;
  }

  toJSON(): number {
    return this.value;
  }
}

export type Cbor =
  | null
  | boolean
  | number
  | bigint
  | string
  | Float
  | Uint8Array
  | readonly Cbor[]
  | { readonly [key: string]: Cbor | undefined };

export type CborMap = Readonly<Record<string, Cbor | undefined>>;

const MAX_DEPTH = 32;
export const MAX_OBJECT = 65_536;
const U64 = 1n << 64n;
const I64 = 1n << 63n;

export function isMap(value: Cbor | undefined): value is CborMap {
  return (
    typeof value === 'object' &&
    value !== null &&
    !Array.isArray(value) &&
    !(value instanceof Uint8Array) &&
    !(value instanceof Float)
  );
}

function head(major: number, n: number | bigint): Uint8Array {
  const top = major << 5;
  if (n < 24) return Uint8Array.of(top | Number(n));
  const size = n < 0x100 ? 1 : n < 0x10000 ? 2 : n < 0x1_0000_0000 ? 4 : 8;
  const out = new Uint8Array(1 + size);
  out[0] = top | (24 + Math.log2(size));
  const view = new DataView(out.buffer);
  if (size === 1) view.setUint8(1, Number(n));
  else if (size === 2) view.setUint16(1, Number(n));
  else if (size === 4) view.setUint32(1, Number(n));
  else view.setBigUint64(1, BigInt(n));
  return out;
}

function float(value: number): Uint8Array {
  const out = new Uint8Array(9);
  out[0] = 0xfb;
  new DataView(out.buffer).setFloat64(1, value);
  return out;
}

function write(value: Cbor, out: Uint8Array[], depth: number): void {
  if (value === null) out.push(Uint8Array.of(0xf6));
  else if (typeof value === 'boolean') out.push(Uint8Array.of(value ? 0xf5 : 0xf4));
  else if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new InvalidArgumentError('Expected a finite number');
    if (!Number.isSafeInteger(value) || Object.is(value, -0)) out.push(float(value));
    else out.push(value < 0 ? head(1, -1 - value) : head(0, value));
  } else if (typeof value === 'bigint') {
    if (value >= U64 || value < -I64)
      throw new InvalidArgumentError('Integers have at most 64 bits');
    out.push(value < 0n ? head(1, -1n - value) : head(0, value));
  } else if (typeof value === 'string') {
    if (!value.isWellFormed()) throw new InvalidArgumentError('Text contains a lone surrogate');
    const text = utf8(value);
    out.push(head(3, text.length), text);
  } else if (value instanceof Float) out.push(float(value.value));
  else if (value instanceof Uint8Array) out.push(head(2, value.length), value);
  else if (typeof value === 'object') {
    if (depth >= MAX_DEPTH) throw new InvalidArgumentError('Values are nested too deeply');
    if (Array.isArray(value)) {
      const items = value as readonly Cbor[];
      out.push(head(4, items.length));
      for (const item of items) write(item, out, depth + 1);
    } else {
      const map = value as CborMap;
      const keys = Object.keys(map).filter((key) => map[key] !== undefined);
      const order = keys.map((key) => ({ key, size: utf8(key).length }));
      order.sort((a, b) => a.size - b.size || compareText(a.key, b.key));
      out.push(head(5, order.length));
      for (const { key } of order) {
        write(key, out, depth + 1);
        write(map[key]!, out, depth + 1);
      }
    }
  } else throw new InvalidArgumentError(`Cannot store a ${typeof value}`);
}

/** Encode with map keys in canonical order. Keys whose value is undefined are left out. */
export function encode(value: Cbor): Uint8Array {
  const out: Uint8Array[] = [];
  write(value, out, 0);
  return concat(...out);
}

const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const bad = (what: string): ProtocolError => new ProtocolError(`Invalid DAG-CBOR: ${what}`);

class Reader {
  at = 0;
  private readonly view: DataView;

  constructor(private readonly data: Uint8Array) {
    this.view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  }

  private take(length: number): number {
    const start = this.at;
    if (length > this.data.length - start) throw bad('truncated');
    this.at += length;
    return start;
  }

  private argument(info: number): number | bigint {
    if (info < 24) return info;
    let value: number | bigint;
    let least: number;
    if (info === 24) [value, least] = [this.view.getUint8(this.take(1)), 24];
    else if (info === 25) [value, least] = [this.view.getUint16(this.take(2)), 0x100];
    else if (info === 26) [value, least] = [this.view.getUint32(this.take(4)), 0x10000];
    else if (info === 27) [value, least] = [this.view.getBigUint64(this.take(8)), 0x1_0000_0000];
    else throw bad('indefinite or reserved length');
    if (value < least) throw bad('integer is not in its shortest form');
    return typeof value === 'bigint' && value <= BigInt(Number.MAX_SAFE_INTEGER)
      ? Number(value)
      : value;
  }

  private length(info: number, unit: number): number {
    const n = this.argument(info);
    if (typeof n === 'bigint' || n * unit > this.data.length - this.at) throw bad('truncated');
    return n;
  }

  private text(info: number): string {
    const length = this.length(info, 1);
    const start = this.take(length);
    try {
      return decoder.decode(this.data.subarray(start, start + length));
    } catch {
      throw bad('text is not UTF-8');
    }
  }

  value(depth: number): Cbor {
    const first = this.view.getUint8(this.take(1));
    const info = first & 31;
    switch (first >> 5) {
      case 0:
        return this.argument(info);
      case 1: {
        const n = this.argument(info);
        if (typeof n === 'number') {
          const value = -1 - n;
          return Number.isSafeInteger(value) ? value : BigInt(-1) - BigInt(n);
        }
        if (n >= I64) throw bad('integer is too small');
        return -1n - n;
      }
      case 2: {
        const length = this.length(info, 1);
        const start = this.take(length);
        return this.data.slice(start, start + length);
      }
      case 3:
        return this.text(info);
      case 4: {
        if (depth >= MAX_DEPTH) throw bad('nested too deeply');
        const length = this.length(info, 1);
        const out: Cbor[] = [];
        for (let i = 0; i < length; i++) out.push(this.value(depth + 1));
        return out;
      }
      case 5: {
        if (depth >= MAX_DEPTH) throw bad('nested too deeply');
        const length = this.length(info, 2);
        // Without a prototype, `__proto__` is a key like any other.
        const out = Object.create(null) as Record<string, Cbor>;
        let last: Uint8Array | undefined;
        for (let i = 0; i < length; i++) {
          const start = this.at;
          const first = this.view.getUint8(this.take(1));
          if (first >> 5 !== 3) throw bad('map keys must be text');
          const key = this.text(first & 31);
          // With shortest lengths, comparing whole encoded keys orders them by length, then bytes.
          const encoded = this.data.subarray(start, this.at);
          if (last && Buffer.compare(last, encoded) >= 0) throw bad('map keys are out of order');
          last = encoded;
          out[key] = this.value(depth + 1);
        }
        return out;
      }
      case 7:
        if (first === 0xf4) return false;
        if (first === 0xf5) return true;
        if (first === 0xf6) return null;
        if (first === 0xfb) {
          const n = this.view.getFloat64(this.take(8));
          if (!Number.isFinite(n)) throw bad('number is not finite');
          return Number.isSafeInteger(n) && !Object.is(n, -0) ? new Float(n) : n;
        }
        throw bad('unsupported simple value');
      default:
        throw bad('tags are not allowed');
    }
  }
}

export function decode(data: Uint8Array, limit = MAX_OBJECT): Cbor {
  if (data.length > limit) throw bad('object is too large');
  const reader = new Reader(data);
  const value = reader.value(0);
  if (reader.at !== data.length) throw bad('trailing bytes');
  return value;
}

/** Read the fields of a map, refusing missing and unknown ones. */
export class Fields {
  constructor(
    private readonly map: CborMap,
    private readonly what: string,
  ) {}

  static of(
    value: Cbor | undefined,
    what: string,
    required: readonly string[],
    optional: readonly string[] = [],
  ): Fields {
    if (!isMap(value)) throw new ProtocolError(`${what} is not a map`);
    for (const key of required) {
      if (!Object.hasOwn(value, key)) throw new ProtocolError(`${what} has no ${key}`);
    }
    for (const key of Object.keys(value)) {
      if (!required.includes(key) && !optional.includes(key)) {
        throw new ProtocolError(`${what} has an unknown field ${JSON.stringify(key)}`);
      }
    }
    return new Fields(value, what);
  }

  private wrong(key: string, expected: string): ProtocolError {
    return new ProtocolError(`${this.what} ${key} is not ${expected}`);
  }

  has(key: string): boolean {
    return Object.hasOwn(this.map, key);
  }

  get(key: string): Cbor | undefined {
    return this.map[key];
  }

  text(key: string): string {
    const value = this.map[key];
    if (typeof value !== 'string') throw this.wrong(key, 'text');
    return value;
  }

  bool(key: string): boolean {
    const value = this.map[key];
    if (typeof value !== 'boolean') throw this.wrong(key, 'a boolean');
    return value;
  }

  /** A whole number of 0 or more that JavaScript represents exactly. */
  uint(key: string, max = Number.MAX_SAFE_INTEGER): number {
    const value = this.map[key];
    if (typeof value === 'bigint') throw this.wrong(key, 'within the supported range');
    if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > max) {
      throw this.wrong(key, `a whole number up to ${max}`);
    }
    return value;
  }

  bytes(key: string, length?: number): Uint8Array {
    const value = this.map[key];
    if (!(value instanceof Uint8Array) || (length !== undefined && value.length !== length)) {
      throw this.wrong(key, length === undefined ? 'bytes' : `${length} bytes`);
    }
    return value;
  }

  hash(key: string): Uint8Array {
    return this.bytes(key, 32);
  }

  list(key: string): readonly Cbor[] {
    const value = this.map[key];
    if (!Array.isArray(value)) throw this.wrong(key, 'a list');
    return value as readonly Cbor[];
  }
}
