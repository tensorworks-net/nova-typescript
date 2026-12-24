import { InvalidArgumentError } from './errors.js';

const HEX = /^[0-9a-f]*$/;

export function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('hex');
}

/** Lowercase or uppercase hexadecimal of an exact length, or undefined. */
export function parseHex(text: string, length: number): Uint8Array | undefined {
  const lower = text.toLowerCase();
  if (lower.length !== length * 2 || !HEX.test(lower)) return undefined;
  return new Uint8Array(Buffer.from(lower, 'hex'));
}

export function fromHex(text: string, length = 32): Uint8Array {
  const bytes = parseHex(text, length);
  if (!bytes) throw new InvalidArgumentError(`Expected ${length * 2} hexadecimal digits`);
  return bytes;
}

const encoder = new TextEncoder();
export const utf8 = (text: string): Uint8Array => encoder.encode(text);

export function concat(...parts: readonly Uint8Array[]): Uint8Array {
  let length = 0;
  for (const part of parts) length += part.length;
  const out = new Uint8Array(length);
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

export function equal(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && Buffer.compare(a, b) === 0;
}

/** UTF-8 order, which differs from JavaScript's UTF-16 order beyond the basic plane. */
export function compareText(a: string, b: string): number {
  return Buffer.compare(utf8(a), utf8(b));
}

function view(size: number, write: (view: DataView) => void): Uint8Array {
  const out = new Uint8Array(size);
  write(new DataView(out.buffer));
  return out;
}

export const be16 = (n: number): Uint8Array =>
  view(2, (v) => {
    v.setUint16(0, n);
  });
export const be32 = (n: number): Uint8Array =>
  view(4, (v) => {
    v.setUint32(0, n);
  });
export const be64 = (n: number | bigint): Uint8Array =>
  view(8, (v) => {
    v.setBigUint64(0, BigInt(n));
  });
export const le32 = (n: number): Uint8Array =>
  view(4, (v) => {
    v.setUint32(0, n, true);
  });
export const le64 = (n: number | bigint): Uint8Array =>
  view(8, (v) => {
    v.setBigUint64(0, BigInt(n), true);
  });

const at = (bytes: Uint8Array): DataView =>
  new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
export const readBe16 = (bytes: Uint8Array, offset = 0): number => at(bytes).getUint16(offset);
export const readBe32 = (bytes: Uint8Array, offset = 0): number => at(bytes).getUint32(offset);
export const readBe64 = (bytes: Uint8Array, offset = 0): bigint => at(bytes).getBigUint64(offset);

export function randomBytes(length: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(length));
}

export const randomU64 = (): bigint => readBe64(randomBytes(8));
