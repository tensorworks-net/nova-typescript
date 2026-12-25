// Exchanges with the real Nova. Set NOVA_CLI to the path of nova-cli to run it.
import { execFile, spawn } from 'node:child_process';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it, onTestFinished } from 'vitest';
import {
  Draft,
  MemoryStore,
  SecretKey,
  SigningKey,
  quorum,
  singleKeyPolicy,
  type FileEntry,
  type FolderEntry,
  type NovaIndex,
} from '../src/index.js';
import { BATCH } from '../src/channel.js';
import { CODECS, ZSTD } from '../src/compression.js';
import { newClient, startServer, watchTraffic } from './helpers.js';
import { collect, largeFile, readAll, temporaryDirectory } from './support.js';

const cli = process.env['NOVA_CLI'];
const run = promisify(execFile);
const text = (value: string): Uint8Array => new TextEncoder().encode(value);
const print = (data: Uint8Array): string => new TextDecoder().decode(data);

async function freePort(): Promise<number> {
  const socket = createSocket('udp4');
  socket.bind(0, '127.0.0.1');
  await once(socket, 'listening');
  const { port } = socket.address();
  socket.close();
  return port;
}

/** A Nova profile of its own. */
async function profile() {
  const root = await temporaryDirectory();
  const env = { PATH: process.env['PATH'], HOME: root, NOVA_KEYSTORE: '0' };
  const seed = await freePort();
  const base = ['--data-dir', join(root, 'data'), '--no-lan', '--no-internet'];
  const nova = async (...args: string[]): Promise<Record<string, unknown>> => {
    const network = args.includes('--bootstrap')
      ? ['--wait', '4']
      : ['--wait', '0', '--seed-port', `${seed}`];
    const invite = args.findIndex((arg) => arg.startsWith('nova-invite-'));
    // Nova takes invites only from its input, as others can see the arguments of a process.
    const shown = args.map((arg, i) => (i === invite ? '-' : arg));
    const started = run(cli!, [...base, ...network, ...shown], { env, timeout: 40_000 });
    started.child.stdin?.end(args[invite] ?? '');
    const { stdout } = await started;
    return (stdout.trim() === '' ? {} : JSON.parse(stdout)) as Record<string, unknown>;
  };
  let stop = async (): Promise<void> => Promise.resolve();
  const serve = () => {
    const child = spawn(cli!, [...base, '--seed-port', `${seed}`, 'serve'], {
      env,
      stdio: 'ignore',
    });
    stop = async () => {
      child.kill('SIGKILL');
      if (child.exitCode === null && child.signalCode === null) await once(child, 'exit');
    };
    onTestFinished(stop);
    return `127.0.0.1:${seed}`;
  };
  return { root, nova, serve, stop: () => stop() };
}

async function check(index: NovaIndex, large: Uint8Array) {
  const entries = await collect(index.entries());
  const named = (name: string) => entries.find((entry) => entry.name === name)!;
  expect(print(await readAll(index.read(named('hello.txt') as FileEntry)))).toBe('hello nova');
  const file = named('large.bin') as FileEntry;
  expect(Buffer.compare(await readAll(index.read(file)), large)).toBe(0);
  const part = await readAll(index.read(file, { start: 1_000_000, end: 1_100_000 }));
  expect(Buffer.compare(part, large.subarray(1_000_000, 1_100_000))).toBe(0);
  const files = await index.files(named('folder') as FolderEntry);
  expect(files.map((item) => item.path)).toEqual(['a.txt', 'sub/b.txt']);
  expect(print(await readAll(index.read(files[1]!)))).toBe('two');
}

/** Text that shrinks to so little that the pace of the line stays unknown, and every reply gets compressed. */
const story = (length: number): Uint8Array =>
  text('It rained in Oslo, and nobody had an umbrella. '.repeat(length / 40)).subarray(0, length);

/** How much of some replies there was, and whether any of them were compressed. */
const sum = (replies: readonly { codec: number; length: number }[]) => ({
  bytes: replies.reduce((sum, reply) => sum + reply.length, 0),
  packed: replies.some((reply) => reply.codec === ZSTD),
});

describe.skipIf(!cli)('with nova-cli', () => {
  for (const kind of ['v3', 'v4', 'private'] as const) {
    it(`reads what it serves (${kind})`, { timeout: 60_000 }, async () => {
      const { root, nova, serve } = await profile();
      const large = largeFile();
      await mkdir(join(root, 'folder', 'sub'), { recursive: true });
      await writeFile(join(root, 'hello.txt'), 'hello nova');
      await writeFile(join(root, 'large.bin'), large);
      await writeFile(join(root, 'folder', 'a.txt'), 'one');
      await writeFile(join(root, 'folder', 'sub', 'b.txt'), 'two');
      const owner = (await nova('keygen', 'owner', '--unprotected'))['public_key'] as string;
      const writer = SigningKey.generate();
      const flags = kind === 'private' ? ['--private', '--encrypted'] : [];
      const id = (await nova('create', 'From Nova', ...flags))['id'] as string;
      await nova('add', id, join(root, 'hello.txt'), join(root, 'large.bin'), join(root, 'folder'));
      const publish = ['publish', id, 'owner'];
      if (kind === 'v4') {
        const policy = join(root, 'policy.json');
        const roles = { ...singleKeyPolicy(owner), publish: quorum([owner, writer]) };
        await writeFile(policy, JSON.stringify(roles));
        publish.push('--policy', policy);
      }
      const published = await nova(...publish);
      const reference =
        kind === 'private'
          ? ((await nova('invite', id))['invite'] as string)
          : (published['index_id'] as string);
      const client = newClient({ seeds: [serve()], discoveryTime: 15_000 });
      const index = await client.open(reference, { trustedSigner: owner });
      expect(index.name).toBe('From Nova');
      await check(index, large);

      if (kind === 'v4') {
        // Continue the index here with the key that Nova allowed, and let another Nova follow it.
        const store = new MemoryStore();
        const draft = await Draft.checkout(store, index);
        await draft.addFile(text('from here'), { name: 'new.txt' });
        const version = await draft.publish(writer);
        const server = await startServer(store);
        const other = await profile();
        const at = ['--bootstrap', `127.0.0.1:${server.udpPort}`];
        await other.nova(...at, 'follow', index.id, '--trust', owner, '--light');
        const [followed] = (await other.nova('indexes'))['followed'] as [Record<string, unknown>];
        expect(JSON.stringify(followed)).toContain(version.hash);
      }
    });

    it(`serves what it reads (${kind})`, { timeout: 60_000 }, async () => {
      const [owner, writer] = [SigningKey.generate(), SigningKey.generate()];
      const store = new MemoryStore();
      const large = largeFile();
      const keys =
        kind === 'private'
          ? { peering: SecretKey.generate(), encryption: SecretKey.generate() }
          : {};
      const draft = Draft.create(store, 'From TypeScript', {
        ...keys,
        schema: { year: 'integer' },
      });
      await draft.addFile(text('hello nova'), { name: 'hello.txt', fields: { year: 2026 } });
      const big = await draft.addFile(large, { name: 'large.bin' });
      const folder = await draft.addFolder(
        { 'a.txt': text('one'), 'sub/b.txt': text('two') },
        { name: 'folder' },
      );
      const publish = quorum([owner, writer]);
      const policy = { ...singleKeyPolicy(owner.publicKey), publish };
      await draft.publish(owner, kind === 'v4' ? { policy } : {});
      if (kind === 'v4') draft.rename('Renamed');
      if (kind === 'v4') await draft.publish(writer);
      const server = await startServer(store, {
        peeringKeys: keys.peering ? [keys.peering] : [],
      });
      const { root, nova } = await profile();
      const at = ['--bootstrap', `127.0.0.1:${server.udpPort}`];
      await nova(...at, 'follow', draft.invite(), '--trust', owner.publicKey);
      const out = join(root, 'out');
      await nova(...at, 'download', draft.id!, `${big}`, '-o', out);
      expect(Buffer.compare(await readFile(join(out, 'large.bin')), large)).toBe(0);
      await nova(...at, 'download', draft.id!, `${folder}`, '-o', out);
      const found = await run('find', [out, '-name', 'b.txt']);
      expect(await readFile(found.stdout.trim(), 'utf8')).toBe('two');
      const hits = JSON.stringify(await nova('search', '--index', draft.id!, 'year:2026'));
      expect(hits).toContain('hello.txt');
    });
  }

  // Without zstd in Node.js, the first of these settings is the same as the second.
  const settings = [
    { mine: true, theirs: true, packed: CODECS !== 0 },
    { mine: false, theirs: true, packed: false },
    { mine: true, theirs: false, packed: false },
  ] as const;
  const long = story(3_000_000);
  const pages = Array.from({ length: 80 }, (_, i) => text(`Page ${i}. ${print(story(2000 + i))}`));
  const total = [long, ...pages].reduce((sum, data) => sum + data.length, 0);

  it('reads what it compresses, in batches', { timeout: 110_000 }, async () => {
    const { root, nova, serve, stop } = await profile();
    await mkdir(join(root, 'pages'));
    await writeFile(join(root, 'long.txt'), long);
    for (const [i, page] of pages.entries()) {
      await writeFile(join(root, 'pages', `${i}.txt`), page);
      await writeFile(join(root, `entry ${i}.txt`), `entry ${i}`);
    }
    await nova('keygen', 'owner', '--unprotected');
    const id = (await nova('create', 'Compressed'))['id'] as string;
    const single = pages.map((_, i) => join(root, `entry ${i}.txt`));
    await nova('add', id, join(root, 'long.txt'), join(root, 'pages'), ...single);
    const { index_id: reference } = (await nova('publish', id, 'owner')) as { index_id: string };
    const { requests, replies } = watchTraffic().client;
    for (const { mine, theirs, packed } of settings) {
      await stop();
      await nova('compression', theirs ? 'on' : 'off');
      const client = newClient({ seeds: [serve()], discoveryTime: 15_000, compression: mine });
      const index = await client.open(reference);
      requests.length = replies.length = 0;
      const entries = await collect(index.entries());
      expect(entries).toHaveLength(82);
      expect(requests.filter((request) => request.start === BATCH).length).toBeGreaterThan(0);
      expect(requests.length).toBeLessThan(8);
      const file = entries.find((entry) => entry.name === 'long.txt') as FileEntry;
      expect(Buffer.compare(await readAll(index.read(file)), long)).toBe(0);
      requests.length = 0;
      const out = join(root, `out ${mine} ${theirs}`);
      await index.download(entries.find((entry) => entry.name === 'pages') as FolderEntry, out);
      for (const [i, page] of pages.entries()) {
        expect(Buffer.compare(await readFile(join(out, `${i}.txt`)), page)).toBe(0);
      }
      expect(requests.at(-1)?.start).toBe(BATCH);
      expect(requests).toHaveLength(2);
      const sent = sum(replies);
      expect(sent.packed).toBe(packed);
      if (packed) expect(sent.bytes).toBeLessThan(total / 10);
      else expect(sent.bytes).toBeGreaterThan(total);
    }
  });

  it('is read by it with compression, in batches', { timeout: 110_000 }, async () => {
    const owner = SigningKey.generate();
    const store = new MemoryStore();
    const draft = Draft.create(store, 'Compressed');
    const file = await draft.addFile(long, { name: 'long.txt' });
    const named = Object.fromEntries(pages.map((page, i) => [`${i}.txt`, page]));
    const folder = await draft.addFolder(named, { name: 'pages' });
    for (const i of pages.keys()) await draft.addFile(text(`entry ${i}`), { name: `entry ${i}` });
    const { indexId } = await draft.publish(owner);
    const { requests, replies } = watchTraffic().server;
    for (const { mine, theirs, packed } of settings) {
      const server = await startServer(store, { compression: mine });
      const { root, nova } = await profile();
      await nova('compression', theirs ? 'on' : 'off');
      const at = ['--bootstrap', `127.0.0.1:${server.udpPort}`];
      requests.length = replies.length = 0;
      await nova(...at, 'follow', indexId, '--trust', owner.publicKey);
      const out = join(root, 'out');
      await nova(...at, 'download', indexId, `${file}`, '-o', out);
      expect(Buffer.compare(await readFile(join(out, 'long.txt')), long)).toBe(0);
      await nova(...at, 'download', indexId, `${folder}`, '-o', out);
      for (const [i, page] of pages.entries()) {
        expect(Buffer.compare(await readFile(join(out, 'pages', `${i}.txt`)), page)).toBe(0);
      }
      expect(requests.some((request) => request.start === BATCH)).toBe(true);
      expect(requests.some((request) => request.codecs !== 0)).toBe(theirs);
      const sent = sum(replies);
      expect(sent.packed).toBe(packed);
      if (packed) expect(sent.bytes).toBeLessThan(total / 10);
      else expect(sent.bytes).toBeGreaterThan(total);
      await server.close();
    }
  });
});
