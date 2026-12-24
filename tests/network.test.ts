import { readFile, writeFile, mkdir, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  Client,
  DirectoryStore,
  Draft,
  Identity,
  MemoryStore,
  SecretKey,
  SigningKey,
  quorum,
  singleKeyPolicy,
  type FolderEntry,
  type FileEntry,
} from '../src/index.js';
import { newClient, startServer } from './helpers.js';
import { collect, largeFile, readAll, temporaryDirectory } from './support.js';

const text = (value: string): Uint8Array => new TextEncoder().encode(value);
const owner = SigningKey.generate();

describe('client and server', () => {
  it('publishes, follows, reads, searches and downloads', async () => {
    const dir = await temporaryDirectory();
    const store = new DirectoryStore(join(dir, 'store'));
    const draft = Draft.create(store, 'Album', { schema: { year: 'integer' } });
    const large = largeFile();
    await mkdir(join(dir, 'in', 'sub'), { recursive: true });
    await writeFile(join(dir, 'in', 'sub', 'track one.txt'), 'one');
    await writeFile(join(dir, 'in', 'cover.bin'), large);
    const id = await draft.addFile(large, { name: 'large.bin', fields: { year: 2026 } });
    await draft.addFile(new Uint8Array(0), { name: 'empty' });
    const folder = await draft.addFolder(join(dir, 'in'), { name: 'Folder' });
    const first = await draft.publish(owner);
    await expect(draft.publish(owner)).rejects.toMatchObject({ code: 'CONFLICT' });

    const server = await startServer(store);
    const client = newClient({ peers: [server.address] });
    const index = await client.open(first.indexId, { trustedSigner: owner.publicKey });
    expect([index.name, index.count, index.sequence]).toEqual(['Album', 3, 0]);
    const file = (await index.entry(id)) as FileEntry;
    expect(file.fields).toEqual({ year: 2026 });
    expect(Buffer.compare(await readAll(index.read(file)), large)).toBe(0);
    const part = await readAll(index.read(file, { start: 1_048_000, end: 1_050_000 }));
    expect(Buffer.compare(part, large.subarray(1_048_000, 1_050_000))).toBe(0);
    expect(await index.entry(999)).toBeUndefined();
    expect((await collect(index.search('fold tra'))).map((entry) => entry.id)).toEqual([folder]);

    const entry = (await index.entry(folder)) as FolderEntry;
    await index.download(entry, join(dir, 'out'));
    expect(await readFile(join(dir, 'out', 'sub', 'track one.txt'), 'utf8')).toBe('one');
    expect(Buffer.compare(await readFile(join(dir, 'out', 'cover.bin')), large)).toBe(0);
    expect((await readdir(join(dir, 'out'))).sort()).toEqual(['cover.bin', 'sub']);

    // A later version, from a reopened store, never reuses the ID of a removed entry.
    const again = await Draft.open(store, first.indexId);
    again.remove(folder);
    await again.publish(owner);
    const third = await Draft.open(store, first.indexId);
    expect(await third.addFile(text('x'), { name: 'x' })).toBe(folder + 1);
    await third.publish(owner);
    await new Promise((resolve) => setTimeout(resolve, 600));
    const newer = await client.open(first.indexId, { since: index.version });
    expect(newer.sequence).toBe(2);
    expect(await collect(newer.history())).toHaveLength(3);
    // An older version is refused only by the reader who accepted a newer one.
    await expect(client.open(index.versionUrl(id), { since: newer.version })).rejects.toMatchObject(
      { code: 'CONFLICT' },
    );
  });

  it('refuses a different founder', async () => {
    const store = new MemoryStore();
    const version = await Draft.create(store, 'Index').publish(owner);
    const server = await startServer(store);
    const client = newClient({ peers: [server.address] });
    await expect(
      client.open(version.indexId, { trustedSigner: SigningKey.generate().publicKey }),
    ).rejects.toMatchObject({ code: 'PERMISSION' });
  });

  it('keeps private indexes behind their keys', async () => {
    const store = new MemoryStore();
    const keys = { peering: SecretKey.generate(), encryption: SecretKey.generate() };
    const draft = Draft.create(store, 'Secret', keys);
    const large = largeFile();
    await draft.addFile(large, { name: 'large.bin' });
    await draft.addFolder({ 'a/b.txt': text('hidden') }, { name: 'Folder' });
    const version = await draft.publish(owner);
    expect(await store.size(version.hash)).toBeUndefined();
    const open = await startServer(store);
    const closed = await startServer(store, { peeringKeys: [keys.peering] });

    await using reader = new Client({ peers: [closed.address], timeout: 3000 });
    const index = await reader.open(draft.invite());
    expect(index.isPrivate).toBe(true);
    const [file, folder] = (await collect(index.entries())).sort((a, b) => a.id - b.id);
    expect(Buffer.compare(await readAll(index.read(file as FileEntry)), large)).toBe(0);
    const [inner] = await index.files(folder as FolderEntry);
    expect(new TextDecoder().decode(await readAll(index.read(inner!)))).toBe('hidden');

    await expect(reader.open(version.indexId)).rejects.toMatchObject({ code: 'UNAVAILABLE' });
    await expect(newClient({ peers: [open.address] }).open(draft.invite())).rejects.toMatchObject({
      code: 'UNAVAILABLE',
    });
    await expect(reader.open(draft.invite({ storageOnly: true }))).rejects.toMatchObject({
      code: 'PERMISSION',
    });
  });

  it('finds peers through a seed', async () => {
    const store = new MemoryStore();
    const version = await Draft.create(store, 'Index').publish(owner);
    const seed = await startServer(new MemoryStore());
    await startServer(store, { seeds: [`127.0.0.1:${seed.udpPort}`] });
    // The seed has to see the server first, which takes two registrations.
    await new Promise((resolve) => setTimeout(resolve, 2500));
    const client = newClient({ seeds: [`127.0.0.1:${seed.udpPort}`] });
    expect((await client.open(version.indexId)).name).toBe('Index');
    expect(client.peers).toHaveLength(2);
  });

  it('checks the identity of a peer and supports cancellation', async () => {
    const store = new MemoryStore();
    const version = await Draft.create(store, 'Index').publish(owner);
    const identity = new Identity();
    const server = await startServer(store, { identity });
    const at = { host: '127.0.0.1', port: server.port };
    const good = newClient({ peers: [{ ...at, peerId: identity.peerId }] });
    expect((await good.open(version.indexId)).count).toBe(0);
    const bad = newClient({ peers: [{ ...at, peerId: new Identity().peerId }] });
    await expect(bad.open(version.indexId)).rejects.toMatchObject({ code: 'UNAVAILABLE' });
    await expect(good.open(version.indexId, { signal: AbortSignal.abort() })).rejects.toThrow(
      /abort/i,
    );
  });
});

describe('forks', () => {
  const bob = SigningKey.generate();

  async function shared() {
    const stores = [new MemoryStore(), new MemoryStore()] as const;
    const draft = Draft.create(stores[0], 'Index');
    await draft.addFile(text('first'), { name: 'first' });
    const policy = { ...singleKeyPolicy(owner.publicKey), publish: quorum([owner, bob]) };
    const first = await draft.publish(owner, { policy });
    const source = await startServer(stores[0]);
    const index = await newClient({ peers: [source.address] }).open(first.indexId);
    const other = await Draft.checkout(stores[1], index);
    const open = async (order: readonly MemoryStore[], since?: string) => {
      const servers = await Promise.all(order.map((store) => startServer(store)));
      const client = newClient({ peers: servers.map((server) => server.address) });
      return client.open(first.indexId, since === undefined ? {} : { since });
    };
    return { stores, draft, other, open };
  }

  it('is not confused by a peer that is behind', async () => {
    const { stores, draft, open } = await shared();
    await draft.addFile(text('a'), { name: 'a' });
    await draft.publish(owner);
    await draft.addFile(text('b'), { name: 'b' });
    const newest = await draft.publish(owner);
    expect((await open(stores)).version).toBe(newest.hash);
    expect((await open([...stores].reverse())).version).toBe(newest.hash);
  });

  it('refuses a fork of the same length', async () => {
    const { stores, draft, other, open } = await shared();
    await draft.addFile(text('a'), { name: 'a' });
    const mine = await draft.publish(owner);
    await other.addFile(text('b'), { name: 'b' });
    await other.publish(bob);
    await expect(open(stores)).rejects.toMatchObject({ code: 'CONFLICT' });
    await expect(open([...stores].reverse(), mine.hash)).rejects.toMatchObject({
      code: 'CONFLICT',
    });
  });

  it('refuses a longer fork, also one that does not continue the known version', async () => {
    const { stores, draft, other, open } = await shared();
    await draft.addFile(text('a'), { name: 'a' });
    const mine = await draft.publish(owner);
    for (const name of ['b', 'c', 'd']) {
      await other.addFile(text(name), { name });
      await other.publish(bob);
    }
    await expect(open(stores)).rejects.toMatchObject({ code: 'CONFLICT' });
    // Only the fork is online, and only the first store has the known version.
    const local = await startServer(stores[1]);
    const client = newClient({ peers: [local.address], store: stores[0] });
    await expect(client.open(mine.indexId, { since: mine.hash })).rejects.toMatchObject({
      code: 'CONFLICT',
    });
  });
});
