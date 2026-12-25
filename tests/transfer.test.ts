// What goes over the wire: compressed replies and batches.
import { randomBytes } from 'node:crypto';
import { readFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import * as zlib from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { hash } from '../src/blake3.js';
import { be32, concat, fromHex, toHex, utf8 } from '../src/bytes.js';
import { BATCH, request } from '../src/channel.js';
import { CODECS, Chooser, Taker, ZSTD, pack, unpack } from '../src/compression.js';
import {
  Draft,
  Identity,
  MemoryStore,
  SecretKey,
  SigningKey,
  type Entry,
  type FolderEntry,
} from '../src/index.js';
import { Library } from '../src/library.js';
import { PeerPool, parseAddress } from '../src/peers.js';
import { dial, liar, newClient, startServer, watchTraffic } from './helpers.js';
import { collect, readAll, temporaryDirectory } from './support.js';

const MIB = 1 << 20;
const owner = SigningKey.generate();
const noise = (length: number): Uint8Array => new Uint8Array(randomBytes(length));

/** Lines that shrink to about an eighth. */
function lines(length: number): Uint8Array {
  let text = '';
  for (let i = 0; text.length < length; i++) text += `line ${i} of ${(i * i) % 977}\n`;
  return utf8(text.slice(0, length));
}

const record = (i: number): Uint8Array =>
  utf8(`{"name":"record ${i}","text":"${'some words '.repeat(i % 40)}"}`);

async function put(store: MemoryStore, items: readonly Uint8Array[]): Promise<string[]> {
  const ids: string[] = [];
  for (const item of items) ids.push((await store.put(item)).hash);
  return ids;
}

const batch = (...ids: readonly string[]): Uint8Array => {
  const body = concat(...ids.map((id) => fromHex(id)));
  return request(new Uint8Array(32), BATCH, body.length, body);
};

function library(peers: readonly string[]): Library {
  const pool = new PeerPool({ identity: new Identity(), timeout: 3000, compression: true });
  for (const peer of peers) pool.add(parseAddress(peer));
  return new Library(undefined, pool);
}

const reply = (codec: number, payload: Uint8Array): Uint8Array =>
  concat(be32(codec * 2 ** 24 + payload.length), payload);

describe.skipIf(!CODECS)('compression', () => {
  it('states the size and unpacks no more than that', async () => {
    const data = lines(300_000);
    const frame = await pack(data, 3);
    expect(frame.length).toBeLessThan(data.length / 4);
    expect(Buffer.compare(await unpack(frame, data.length), data)).toBe(0);
    const checked = zlib.zstdCompressSync(data, {
      pledgedSrcSize: data.length,
      params: { [zlib.constants.ZSTD_c_checksumFlag]: 1 },
    });
    expect(Buffer.compare(await unpack(checked, data.length), data)).toBe(0);
    for (const some of [noise(300_000), new Uint8Array(300_000)]) {
      expect(Buffer.compare(await unpack(await pack(some, 3), some.length), some)).toBe(0);
    }
    for (const size of [0, 1, 255, 256, 65_791, 65_792]) {
      expect(await unpack(await pack(data.subarray(0, size), 1), size)).toHaveLength(size);
    }

    // The size is in the four bytes after the magic number and the flags.
    const stating = (size: number): Uint8Array => {
      const lie = frame.slice();
      new DataView(lie.buffer).setUint32(5, size, true);
      return lie;
    };
    const unsized = zlib.createZstdCompress();
    unsized.end(data);
    const bomb = zlib.zstdCompressSync(new Uint8Array(64 * MIB));
    expect(bomb.length).toBeLessThan(MIB);
    const lyingBomb = new Uint8Array(bomb);
    new DataView(lyingBomb.buffer).setUint32(5, 1000, true);
    for (const [name, bad] of Object.entries({
      'too small a size': stating(1000),
      'too large a size': stating(data.length + 1),
      'beyond the limit': stating(2 ** 32 - 1),
      'no size': await readAll(unsized),
      'a bomb': bomb,
      'a bomb with a false size': lyingBomb,
      'a cut frame': frame.subarray(0, frame.length / 2),
      'a frame without its last byte': frame.subarray(0, -1),
      'a header': frame.subarray(0, 9),
      'two frames': concat(frame, frame),
      'an empty frame after it': concat(frame, await pack(new Uint8Array(0), 3)),
      'a skippable frame after it': concat(frame, Buffer.from('502a4d1801000000ff', 'hex')),
      'a byte after it': concat(frame, Uint8Array.of(0)),
      'no frame': utf8('plain text'),
      nothing: new Uint8Array(0),
    })) {
      await expect(unpack(bad, MIB), name).rejects.toMatchObject({ code: 'PROTOCOL' });
    }
    await expect(unpack(frame, data.length - 1)).rejects.toMatchObject({ code: 'PROTOCOL' });
  });

  it('is used if the reader offers it and it helps', async () => {
    const store = new MemoryStore();
    const [soft, hard, short] = (await put(store, [lines(MIB), noise(MIB), lines(900)])).map((id) =>
      fromHex(id),
    ) as [Uint8Array, Uint8Array, Uint8Array];
    const server = await startServer(store);
    const ask = await dial(server.port);
    const plain = await ask(request(soft, 0, MIB));
    expect(plain.codec).toBe(0);
    // Codecs that do not exist yet
    expect((await ask(request(soft, 0, MIB), 0xfe)).codec).toBe(0);
    const packed = await ask(request(soft, 0, MIB), 0xff);
    expect(packed.codec).toBe(ZSTD);
    expect(packed.payload.length).toBeLessThan(plain.payload.length / 4);
    expect(Buffer.compare(await unpack(packed.payload, 2 * MIB), plain.payload)).toBe(0);
    const whole = await ask(request(soft, 0, 0), CODECS);
    expect(whole.codec).toBe(ZSTD);
    expect(await unpack(whole.payload, 2 * MIB)).toHaveLength(plain.payload.length + 8);

    const raw = await ask(request(hard, 0, MIB), CODECS);
    expect(raw.codec).toBe(0);
    expect(raw.payload.length).toBeGreaterThan(MIB);
    expect((await ask(request(short, 0, 0), CODECS)).codec).toBe(0);
    // A line of terabytes per second, and one of 1 MB
    expect((await ask(request(soft, 0, MIB), CODECS, 255)).codec).toBe(0);
    expect((await ask(request(soft, 0, MIB), CODECS, 80)).codec).toBe(ZSTD);

    const off = await dial((await startServer(store, { compression: false })).port);
    const reply = await off(request(soft, 0, MIB), CODECS);
    expect([reply.codec, reply.payload.length]).toEqual([0, plain.payload.length]);
  });

  it('delivers the same bytes with any settings', async () => {
    const store = new MemoryStore();
    const draft = Draft.create(store, 'Index');
    const data = lines(3 * MIB + 4321);
    const id = await draft.addFile(data, { name: 'lines.txt' });
    const { indexId } = await draft.publish(owner);
    const { requests } = watchTraffic().client;
    for (const [sends, takes] of [
      [true, true],
      [true, false],
      [false, true],
      [false, false],
    ] as const) {
      const server = await startServer(store, { compression: sends });
      const client = newClient({ peers: [server.address], compression: takes });
      const index = await client.open(indexId);
      requests.length = 0;
      const file = await index.entry(id);
      if (file?.kind !== 'file') throw new Error('The file is missing');
      expect(Buffer.compare(await readAll(index.read(file)), data)).toBe(0);
      expect(new Set(requests.map((request) => request.codecs))).toEqual(
        new Set([takes ? CODECS : 0]),
      );
      if (takes) await readAll(index.read(file));
      expect(requests.at(-1)!.pace > 0).toBe(takes);
    }
  });

  it('does not take a reply that came with its prefix for a fast line', async () => {
    const store = new MemoryStore();
    const [root] = (await put(store, [noise(66_000)])) as [string];
    const ask = await dial((await startServer(store)).port);
    const { payload } = await ask(request(fromHex(root), 0, 66_000));
    // One frame has nearly all of it.
    const peers = library([await liar(reply(0, payload))]);
    const { requests } = watchTraffic().client;
    for (let i = 0; i < 2; i++) await peers.range(root, 66_000, 0, 66_000);
    expect(requests.map((request) => request.pace)).toEqual([0, 0]);
  });

  it('refuses bad payloads and asks another peer', async () => {
    const store = new MemoryStore();
    const data = lines(200_000);
    const [root] = (await put(store, [data])) as [string];
    const good = await startServer(store);
    const ask = await dial(good.port);
    const { payload } = await ask(request(fromHex(root), 0, data.length), CODECS);
    const other = zlib.zstdCompressSync(lines(150_000));
    for (const [name, bad] of Object.entries({
      'a bomb': reply(ZSTD, zlib.zstdCompressSync(new Uint8Array(64 * MIB))),
      'other contents': reply(ZSTD, other),
      'a cut frame': reply(ZSTD, payload.subarray(0, payload.length / 2)),
      'no frame': reply(ZSTD, utf8('plain')),
      'an unknown codec': reply(9, payload),
      'a codec of 33, which is bit 0 to a careless shift': reply(33, payload),
      'too long': Uint8Array.of(0, 255, 255, 255),
    })) {
      const peer = await liar(bad);
      const read = (peers: string[]) => library(peers).range(root, data.length, 0, data.length);
      await expect(read([peer]), name).rejects.toThrow();
      expect(Buffer.compare(await read([peer, good.address]), data), name).toBe(0);
    }
    // The same frame is fine for a client that offered the codec.
    const peers = [await liar(reply(ZSTD, payload))];
    const pool = (compression: boolean) => {
      const pool = new PeerPool({ identity: new Identity(), timeout: 3000, compression });
      for (const peer of peers) pool.add(parseAddress(peer));
      return pool.range(root, data.length, 0, data.length);
    };
    expect(Buffer.compare(await pool(true), data)).toBe(0);
    await expect(pool(false)).rejects.toMatchObject({ code: 'UNAVAILABLE' });
  });
});

describe('the choice to compress', () => {
  it('names a pace that survives its byte', () => {
    for (const wire of [1e-4, 1e-6, 2e-8]) {
      const taker = new Taker();
      expect(taker.pace).toBe(0);
      taker.received(1000, 9000);
      expect(taker.pace).toBe(0);
      for (let i = 0; i < 50; i++) taker.unpacked(MIB, 0);
      taker.received(MIB, wire * MIB * 1000);
      const named = 1e-3 / 2 ** (taker.pace / 8);
      expect(Math.abs(named / wire - 1)).toBeLessThan(0.05);
    }
    // Unpacking takes longer than the line does.
    const slow = new Taker();
    slow.received(MIB, 9);
    slow.unpacked(MIB, 60);
    expect(slow.pace).toBeGreaterThan(200);
  });

  it('packs for slow lines and not for fast ones', () => {
    const chooser = new Chooser();
    expect(chooser.choose('a', 500, 0)).toBeUndefined();
    expect(chooser.choose('a', MIB, 0)).toBe(3);
    for (const [megabytes, level] of [
      [0.1, 3],
      [5, 3],
      [40, 1],
      [1000, undefined],
    ] as const) {
      chooser.packed(3, MIB, MIB / 2, 8);
      const pace = Math.floor(Math.log2(megabytes * 1000) * 8);
      expect(chooser.choose('a', MIB, pace), `${megabytes} MB/s`).toBe(level);
    }
  });

  it('leaves files alone that do not shrink and looks at them again', () => {
    const chooser = new Chooser();
    let tried = 0;
    for (let i = 0; i < 170; i++) {
      const level = chooser.choose('a', MIB, 80);
      if (level === undefined) continue;
      tried += 1;
      expect(chooser.packed(level, MIB, MIB - 100, 3)).toBe(false);
    }
    expect(tried).toBeGreaterThanOrEqual(10);
    expect(tried).toBeLessThan(25);
    expect(chooser.choose('b', MIB, 80)).toBe(3);
  });
});

describe('batches', () => {
  it('stay in order and within their bounds', async () => {
    const store = new MemoryStore();
    const big = Array.from({ length: 6 }, (_, i) => new Uint8Array(400_000).fill(i));
    const ids = await put(store, [...big, new Uint8Array(0)]);
    const [large] = (await put(store, [new Uint8Array(MIB + 1)])) as [string];
    const server = await startServer(store);
    const ask = await dial(server.port);
    const item = (i: number): Uint8Array => concat(be32(400_000), big[i]!);
    const absent = be32(0xffff_ffff);
    // As many as fit
    const { codec, payload } = await ask(batch(...ids));
    expect(codec).toBe(0);
    expect(Buffer.compare(payload, concat(item(0), item(1)))).toBe(0);
    const some = await ask(batch('07'.repeat(32), ids[6]!, ids[3]!, large, ids[2]!));
    const expected = concat(absent, be32(0), item(3), absent, item(2));
    expect(Buffer.compare(some.payload, expected)).toBe(0);
    expect((await ask(batch(...Array<string>(512).fill(ids[6]!)))).payload).toHaveLength(2048);

    const body = new Uint8Array(16_416);
    for (const length of [0, 31, 33, 16_416]) {
      const ask = await dial(server.port);
      const data = request(new Uint8Array(32), BATCH, length, body.subarray(0, length));
      await expect(ask(data), `${length} bytes`).rejects.toMatchObject({ code: 'NETWORK' });
    }

    // A reader asks again for what did not fit.
    const { requests } = watchTraffic().client;
    const found = await collect(library([server.address]).objects(ids));
    expect(found.map((object) => toHex(hash(object)))).toEqual(ids);
    expect(requests.map((request) => request.start)).toEqual([BATCH, BATCH, BATCH]);
  });

  it('bring what several peers have and name what nobody has', async () => {
    const [all, some] = [new MemoryStore(), new MemoryStore()];
    const records = Array.from({ length: 1200 }, (_, i) => record(i));
    const ids = await put(all, records);
    await put(
      some,
      records.filter((_, i) => i % 3 === 0),
    );
    const servers = await Promise.all([some, new MemoryStore(), all].map((s) => startServer(s)));
    const { requests } = watchTraffic().client;
    const shared = library(servers.map((server) => server.address));
    const found = await collect(shared.objects([...ids, ids[5]!]));
    expect(found.map((object) => toHex(hash(object)))).toEqual([...ids, ids[5]]);
    expect(requests.length).toBeLessThan(15);

    const missing = toHex(hash(utf8('nobody has this')));
    const read: Uint8Array[] = [];
    const reading = async (): Promise<void> => {
      for await (const object of shared.objects([...ids.slice(0, 9), missing, ids[9]!])) {
        read.push(object);
      }
    };
    await expect(reading()).rejects.toMatchObject({ code: 'UNAVAILABLE' });
    expect(read).toHaveLength(9);
  });

  it('are refused as a whole if one object is false', async () => {
    const store = new MemoryStore();
    const records = Array.from({ length: 5 }, (_, i) => record(i));
    const ids = await put(store, records);
    const good = await startServer(store);
    const body = concat(...records.flatMap((data) => [be32(data.length), data]));
    const wrong = body.slice();
    wrong[wrong.length - 1]! ^= 1;
    for (const [name, bad] of Object.entries({
      'a false object': wrong,
      'a cut object': body.subarray(0, -1),
      'a cut size': concat(body.subarray(0, 4 + records[0]!.length), Uint8Array.of(0, 0)),
      'more than asked for': concat(body, be32(0)),
    })) {
      const peer = await liar(reply(0, bad));
      const pool = library([peer]).peers!;
      expect((await pool.batch(ids)).size, name).toBe(0);
      await expect(collect(library([peer]).objects(ids)), name).rejects.toThrow();
      const found = await collect(library([peer, good.address]).objects(ids));
      expect(found.map((object) => toHex(hash(object)))).toEqual(ids);
    }
    expect((await library([await liar(reply(0, body))]).peers!.batch(ids)).size).toBe(5);
  });

  it('carry the entries of an index', async () => {
    const store = new MemoryStore();
    const draft = Draft.create(store, 'Index', { schema: { year: 'integer' } });
    for (let i = 0; i < 700; i++) {
      await draft.addFile(utf8(`${i}`), { name: `file ${i}`, fields: { year: 1900 + (i % 99) } });
    }
    const { indexId } = await draft.publish(owner);
    const server = await startServer(store);
    const mine = new MemoryStore();
    const index = await newClient({ peers: [server.address], store: mine }).open(indexId);
    const { requests } = watchTraffic().client;
    const entries = await collect(index.entries());
    expect(entries.map((entry) => entry.id).sort((a, b) => a - b)).toEqual(
      Array.from({ length: 700 }, (_, i) => i + 1),
    );
    // The root, its 16 leaves, and groups of 32, 64, 128, 256 and 220 records
    expect(requests).toHaveLength(7);
    // They stay in the store of the client.
    expect(await collect(index.entries())).toHaveLength(700);
    expect(requests).toHaveLength(7);

    // Entries before one that is missing still arrive.
    const { library, directory } = index.internals;
    const root = await library.object(directory.metadata.root);
    const fresh = await newClient({ peers: [server.address] }).open(indexId);
    expect(toHex(hash(root))).toBe(directory.metadata.root);
    const seen: Entry[] = [];
    const objects = fresh.internals.library.objects.bind(fresh.internals.library);
    let records = 0;
    fresh.internals.library.objects = async function* (ids, signal) {
      for await (const object of objects(ids, signal)) {
        if (ids.length > 16 && ++records === 10) throw new Error('gone');
        yield object;
      }
    };
    const reading = async (): Promise<void> => {
      for await (const entry of fresh.entries()) seen.push(entry);
    };
    await expect(reading()).rejects.toThrow('gone');
    expect(seen).toHaveLength(9);
  });

  it('carry the small files of a folder', async () => {
    const files: Record<string, Uint8Array> = { 'empty.txt': new Uint8Array(0), large: noise(MIB) };
    for (let i = 0; i < 60; i++) files[`small/${i}.txt`] = record(i);
    files['small/copy.txt'] = record(7);
    for (let i = 0; i < 6; i++) files[`medium/${i}.bin`] = noise(250_000);
    const keys = { peering: SecretKey.generate(), encryption: SecretKey.generate() };
    const { requests } = watchTraffic().client;
    for (const options of [undefined, keys]) {
      const store = new MemoryStore();
      const draft = Draft.create(store, 'Index', options);
      const id = await draft.addFolder(files, { name: 'Folder' });
      await draft.publish(owner);
      const server = await startServer(store, {
        peeringKeys: options ? [options.peering] : [],
      });
      const index = await newClient({ peers: [server.address] }).open(draft.invite());
      const folder = (await index.entry(id)) as FolderEntry;
      const out = await temporaryDirectory();
      requests.length = 0;
      let done = 0;
      await index.download(folder, out, { onProgress: (bytes) => (done = bytes) });
      for (const [path, data] of Object.entries(files)) {
        expect(Buffer.compare(await readFile(join(out, path)), data), path).toBe(0);
      }
      expect(done).toBe(Object.values(files).reduce((sum, data) => sum + data.length, 0));
      expect(await readdir(out)).toHaveLength(4);
      // The list, the large file, and two batches of one MiB at most
      expect(requests.map((request) => request.start === BATCH)).toEqual([
        false,
        false,
        true,
        true,
      ]);
    }
  });
});
