import { readFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { onTestFinished } from 'vitest';

export interface Published {
  id: string;
  index_id: string;
  count: number;
  seq: number;
  signer: string;
  directory: string;
}

interface Fixtures {
  keys: Record<string, { public_key: string }>;
  passphrase: string;
  v3: Published[];
  v4: Published[];
  upgraded: Published[];
  private: Published;
  invite: { invite: string };
  invite_storage: { invite: string };
  index_keys: Record<string, string>;
}

export const fixturePath = (name: string): string =>
  fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));
const read = (name: string): unknown => JSON.parse(readFileSync(fixturePath(name), 'utf8'));
export const fixtures = read('fixtures.json') as Fixtures;

const objects = (name: string): Map<string, Uint8Array> =>
  new Map(
    Object.entries(read(name) as Record<string, string>).map(([hash, data]) => [
      hash,
      new Uint8Array(Buffer.from(data, 'base64')),
    ]),
  );
export const publicObjects = objects('objects.json');
export const privateObjects = objects('private-objects.json');

/** The large file of the fixtures. */
export function largeFile(): Uint8Array {
  const out = new Uint8Array(1_300_007);
  let x = 1n;
  for (let i = 0; i < out.length; i++) {
    x = (x * 1103515245n + 12345n) & 0x7fffffffn;
    out[i] = Number((x >> 16n) & 255n);
  }
  return out;
}

export async function temporaryDirectory(): Promise<string> {
  const path = await mkdtemp(join(tmpdir(), 'nova-ts-'));
  onTestFinished(() => rm(path, { recursive: true, force: true }));
  return path;
}

export async function collect<T>(items: AsyncIterable<T>): Promise<T[]> {
  const out: T[] = [];
  for await (const item of items) out.push(item);
  return out;
}

export async function readAll(chunks: AsyncIterable<Uint8Array>): Promise<Uint8Array> {
  return new Uint8Array(Buffer.concat(await collect(chunks)));
}
