import { blake3 } from '@noble/hashes/blake3.js';
import { randomBytes } from 'node:crypto';
import { inspect } from 'node:util';
import { describe, expect, it } from 'vitest';
import { join } from 'node:path';
import { Outboard, decodeRange, encodeRange, hash, metadataKey } from '../src/blake3.js';
import { fromHex, toHex } from '../src/bytes.js';
import { Float, decode, encode } from '../src/cbor.js';
import {
  Client,
  Draft,
  MemoryStore,
  SecretKey,
  SigningKey,
  formatInvite,
  parseInvite,
  parseUrl,
  quorum,
  singleKeyPolicy,
  type FileEntry,
  type FolderEntry,
} from '../src/index.js';
import { verifySignature } from '../src/keys.js';
import { safePath } from '../src/nova-index.js';
import { Cipher, checkKeys } from '../src/secrets.js';
import { buildTree, decodeNode } from '../src/tree.js';
import { Version } from '../src/version.js';
import {
  collect,
  fixturePath,
  fixtures,
  largeFile,
  privateObjects,
  publicObjects,
  readAll,
  temporaryDirectory,
} from './support.js';

const load = async (objects: ReadonlyMap<string, Uint8Array>, store = new MemoryStore()) => {
  for (const data of objects.values()) await store.put(data);
  await store.put(largeFile());
  return store;
};

describe('fixtures of the reference implementation', () => {
  it('verifies all version chains', () => {
    for (const list of [fixtures.v3, fixtures.v4, fixtures.upgraded]) {
      let parent: Version | undefined;
      for (const expected of list) {
        const version = Version.decode(publicObjects.get(expected.id)!);
        expect(version.hash).toBe(expected.id);
        expect(version.indexId).toBe(expected.index_id);
        expect(version.sequence).toBe(expected.seq);
        expect(version.count).toBe(expected.count);
        if (parent) version.verifyParent(parent);
        parent = version;
      }
    }
  });

  it('reads the public index', async () => {
    await using client = new Client({ store: await load(publicObjects) });
    // There is no peer to ask, so this opens the version itself.
    const index = await client.open(fixtures.v3[1]!.id);
    expect(index.sequence).toBe(1);
    const entries = (await collect(index.entries())).sort((a, b) => a.id - b.id);
    expect(entries.map((entry) => [entry.kind, entry.name])).toEqual([
      ['file', 'hello.txt'],
      ['file', 'empty.bin'],
      ['file', 'large.bin'],
      ['folder', 'folder'],
    ]);
    expect(entries[0]!.fields).toMatchObject({
      year: 2026,
      ratio: 1.5,
      big: 18446744073709551615n,
      neg: -7,
      nested: { a: null, bb: 1 },
    });
    expect(entries[0]!.fields['whole']).toBeInstanceOf(Float);
    expect(Buffer.compare(await readAll(index.read(entries[2] as FileEntry)), largeFile())).toBe(0);
    const files = await index.files(entries[3] as FolderEntry);
    expect(files.map((file) => file.path)).toEqual(['a.txt', 'sub/b.txt']);
    expect((await collect(index.search('synth hel'))).map((entry) => entry.id)).toEqual([1]);
  });

  it('rebuilds the same trees and records', async () => {
    // Nova signed these directories, so building the same ones means that every byte agrees.
    await using client = new Client({ store: await load(publicObjects) });
    for (const published of [...fixtures.v3.slice(0, 2), fixtures.v4[2]!]) {
      const index = await client.open(published.id);
      const { directory } = index.internals.version;
      const draft = await Draft.checkout(await load(publicObjects), index);
      draft.rename('Renamed');
      const key = await SigningKey.load(
        fixturePath(`keys/${published === fixtures.v4[2] ? 'writer' : 'owner'}.json`),
      );
      const next = await draft.publish(key);
      expect(next.directory).toBe(directory);
      expect(next.sequence).toBe(published.seq + 1);
    }
  });

  it('reads the private index', async () => {
    const invite = parseInvite(fixtures.invite.invite);
    const store = new MemoryStore();
    const mark = Version.decode(privateObjects.get(fixtures.private.id)!).peering!;
    await load(privateObjects, store.realm(mark));
    await using client = new Client({ store });
    const index = await client.open(fixtures.invite.invite);
    const entries = await collect(index.entries());
    expect(entries).toHaveLength(fixtures.private.count);
    const hello = entries.find((entry) => entry.name === 'hello.txt') as FileEntry;
    expect(new TextDecoder().decode(await readAll(index.read(hello)))).toBe('hello nova');
    expect(formatInvite(invite.version, invite.keys)).toBe(fixtures.invite.invite);
    const storage = parseInvite(fixtures.invite_storage.invite);
    expect(storage.keys.encryption).toBeUndefined();
    expect(() => {
      checkKeys({ peering: SecretKey.generate() }, index.internals.version);
    }).toThrow();
    // Sealing is deterministic, so records come out as Nova stored them.
    const cipher = new Cipher(invite.keys.encryption!);
    let sealed = 0;
    for await (const entry of index.entries()) {
      const manifest = await privateRecord(index, entry.id);
      expect(toHex(hash(cipher.seal(cipher.open(manifest))))).toBe(toHex(hash(manifest)));
      sealed += 1;
    }
    expect(sealed).toBe(3);
  });

  it('opens key files', async () => {
    for (const name of ['owner', 'writer', 'second', 'issuer', 'remover']) {
      const key = await SigningKey.load(fixturePath(`keys/${name}.json`));
      expect(key.publicKey).toBe(fixtures.keys[name]!.public_key);
    }
    const locked = fixturePath('keys/locked.json');
    const key = await SigningKey.load(locked, fixtures.passphrase);
    expect(key.publicKey).toBe(fixtures.keys['locked']!.public_key);
    await expect(SigningKey.load(locked, 'wrong')).rejects.toMatchObject({ code: 'PERMISSION' });
    const path = join(await temporaryDirectory(), 'key.json');
    await key.save(path, 'mine', 'secret');
    expect((await SigningKey.load(path, 'secret')).publicKey).toBe(key.publicKey);
    await expect(key.save(path, 'mine')).rejects.toThrow();
  });
});

async function privateRecord(
  index: Awaited<ReturnType<Client['open']>>,
  id: number,
): Promise<Uint8Array> {
  const { library, directory } = index.internals;
  const { walk } = await import('../src/tree.js');
  for await (const item of walk(library, directory.metadata, false)) {
    if (item.kind === 'file' && item.id === id) return library.object(item.manifest);
  }
  throw new Error('missing');
}

describe('encodings', () => {
  it('accepts only canonical CBOR', () => {
    const bad = [
      '1817', // 23 in two bytes
      'a2616201616101', // keys out of order
      'a2616101616101', // a key twice
      '9fff', // no fixed length
      'f97e00', // not a number
      'fa3fc00000', // a short float
      'c100', // a tag
      '61ff', // invalid UTF-8
      '0000', // trailing bytes
      '9affffffff', // more items than bytes
      `${'81'.repeat(2000)}00`, // too deep
    ];
    for (const text of bad) {
      expect(() => decode(new Uint8Array(Buffer.from(text, 'hex'))), text.slice(0, 20)).toThrow();
    }
    const value = { a: 1, bb: [true, null, new Float(2), 1.5, 2n ** 63n, -5] };
    expect(toHex(encode(decode(encode(value))))).toBe(toHex(encode(value)));
  });

  it('proves ranges and refuses changed ones', async () => {
    for (const size of [0, 1, 1024, 1025, 16_384, 16_385, 50_000, 1_300_007]) {
      const data = new Uint8Array(randomBytes(size));
      const root = blake3(data);
      const read = (at: number, length: number) => Promise.resolve(data.subarray(at, at + length));
      const outboard = await Outboard.create(size, read);
      expect(outboard.matches(root)).toBe(true);
      for (const start of [0, 1024, 16_384, 40_960, 1_048_576]) {
        const length = Math.min(size - start, 20_000);
        if (length < 0 || (length === 0 && size > 0)) continue;
        const encoded = await encodeRange(outboard, read, start, length);
        const got = decodeRange(root, size, start, length, encoded);
        expect(Buffer.compare(got, data.subarray(start, start + length))).toBe(0);
        for (const at of [0, 40, encoded.length >> 1, encoded.length - 1]) {
          if (at < 0 || at >= encoded.length) continue;
          const forged = encoded.slice();
          forged[at]! ^= 1;
          expect(() => decodeRange(root, size, start, length, forged)).toThrow(/hash/);
        }
        const longer = new Uint8Array(encoded.length + 1);
        longer.set(encoded);
        expect(() => decodeRange(root, size, start, length, longer)).toThrow();
        if (encoded.length > 0) {
          expect(() => decodeRange(root, size, start, length, encoded.subarray(1))).toThrow();
          // A range in the middle does not prove the size, which is why records sign it.
          if (start + length === size) {
            expect(() => decodeRange(root, size + 1, start, length + 1, encoded)).toThrow();
          }
        }
      }
    }
  });

  it('refuses weak keys and signatures', () => {
    const weak = new Uint8Array(32);
    weak[0] = 1;
    expect(verifySignature(weak, new Uint8Array(1), new Uint8Array(64))).toBe(false);
    const key = SigningKey.generate();
    const signature = key.sign(new Uint8Array(3));
    expect(verifySignature(fromHex(key.publicKey), new Uint8Array(3), signature)).toBe(true);
    expect(verifySignature(fromHex(key.publicKey), new Uint8Array(4), signature)).toBe(false);
  });

  it('parses only valid invites and URLs', () => {
    const { invite } = fixtures.invite;
    const flipped = invite.slice(0, -1) + (invite.endsWith('0') ? '1' : '0');
    expect(() => parseInvite(flipped)).toThrow(/invite|check/i);
    expect(() => parseInvite('hello')).toThrow();
    const id = 'ab'.repeat(32);
    expect(parseUrl(`nova:index:${id}/entry/7`)).toEqual({ kind: 'index', index: id, entry: 7 });
    for (const bad of [`nova:index:${id}/entry/0`, `nova:version:${id}`, `nova:index:${id}/`]) {
      expect(parseUrl(bad)).toBeUndefined();
    }
    expect(inspect(SecretKey.generate(), { showHidden: true })).not.toMatch(/[0-9a-f]{32}/);
    expect(JSON.stringify(SigningKey.generate())).not.toMatch(/seed|secret/);
  });

  it('makes paths safe on every system', () => {
    const taken = new Set<string>();
    expect(safePath('CON.txt', taken)).toBe('_CON.txt');
    expect(safePath('a/b:c?.txt', taken)).toBe('a/b_c_.txt');
    expect(safePath('A/B:C?.txt', taken)).toBe('A/B_C_ (2).txt');
    expect(safePath('dot.', taken)).toBe('dot_');
    expect(safePath('C:\\x', taken)).toBe('C__x');
  });

  it('refuses malformed trees', async () => {
    const nodes = new Map<string, Uint8Array>();
    const items = Array.from({ length: 300 }, (_, i) => ({
      key: toHex(metadataKey(i + 1)),
      item: { file: { id: i + 1, added_at: 5, manifest: new Uint8Array(32) } },
    }));
    const link = await buildTree(items, 0, (bytes) => {
      const id = toHex(hash(bytes));
      nodes.set(id, bytes);
      return Promise.resolve(id);
    });
    const top = nodes.get(link.root)!;
    expect('branch' in decodeNode(top, link, '', false)).toBe(true);
    expect(() => decodeNode(top, { ...link, count: 301 }, '', false)).toThrow(/count/);
    const swapped = encode({
      leaf: [items[0]!, items[1]!].sort((a, b) => (a.key < b.key ? 1 : -1)).map((x) => x.item),
    });
    expect(() => decodeNode(swapped, { root: '', count: 2 }, '', false)).toThrow(/misplaced/);
    const one = encode({ leaf: [items[0]!.item] });
    const wrong = items[0]!.key.startsWith('0') ? '1' : '0';
    expect(() => decodeNode(one, { root: '', count: 1 }, wrong, false)).toThrow(/misplaced/);
    expect(() => decodeNode(one, { root: '', count: 1 }, '', true)).toThrow(/wrong kind/);
  });
});

describe('publishing keys', () => {
  const [owner, writer, thief] = [1, 2, 3].map(() => SigningKey.generate()) as [
    SigningKey,
    SigningKey,
    SigningKey,
  ];
  const text = (value: string) => new TextEncoder().encode(value);

  async function start() {
    const store = new MemoryStore();
    const draft = Draft.create(store, 'Shared');
    const id = await draft.addFile(text('a'), { name: 'a' });
    const policy = singleKeyPolicy(owner.publicKey);
    return { store, draft, id, policy, first: await draft.publish(owner, { policy }) };
  }

  it('adds and removes publishers, and keeps pending edits', async () => {
    const { draft, first, policy } = await start();
    await draft.addFile(text('b'), { name: 'b' });
    await expect(draft.publish(writer)).rejects.toMatchObject({ code: 'PERMISSION' });
    const wider = { ...policy, publish: quorum([owner, writer]) };
    await expect(
      draft.changePolicy(wider, owner, { parent: 'ab'.repeat(32) }),
    ).rejects.toMatchObject({ code: 'CONFLICT' });
    await expect(draft.changePolicy(wider, writer, { parent: first.hash })).rejects.toMatchObject({
      code: 'PERMISSION',
    });
    const second = await draft.changePolicy(wider, owner, { parent: first.hash });
    expect(second.directory).toBe(first.directory);
    expect(draft.changed).toBe(true);
    const third = await draft.publish(writer);
    expect(third.count).toBe(2);
    const both = { ...policy, publish: quorum([owner, writer], 2) };
    const fourth = await draft.changePolicy(both, owner, { parent: third.hash });
    draft.rename('Both');
    await expect(draft.publish(writer)).rejects.toMatchObject({ code: 'PERMISSION' });
    expect((await draft.publish([writer, owner])).signers).toHaveLength(2);
    expect(fourth.indexId).toBe(first.hash);
  });

  it('upgrades an index with one key', async () => {
    const store = new MemoryStore();
    const draft = Draft.create(store, 'Old');
    const first = await draft.publish(owner);
    const policy = { ...singleKeyPolicy(owner.publicKey), publish: quorum([owner, writer]) };
    const second = await draft.changePolicy(policy, owner, { parent: first.hash });
    expect(second.signer).toBe(owner.publicKey);
    await draft.addFile(text('b'), { name: 'b' });
    expect((await draft.publish(writer)).sequence).toBe(2);
  });

  it('refuses bad policies', async () => {
    const draft = Draft.create(new MemoryStore(), 'Shared');
    const base = singleKeyPolicy(owner.publicKey);
    const none = { keys: [], required: 1 };
    for (const policy of [
      { ...base, publish: quorum([owner], 2) },
      { ...base, publish: quorum([owner], 0) },
      { ...base, publish: quorum([owner, owner]) },
      { ...base, publish: quorum(['zz']) },
      { ...base, root: none },
    ]) {
      await expect(draft.publish(owner, { policy })).rejects.toMatchObject({
        code: 'INVALID_ARGUMENT',
      });
    }
    await draft.publish(owner, { policy: { ...base, mint: none, revoke: none } });
  });

  it('refuses forged successors', async () => {
    const { first, policy } = await start();
    const { directory, count } = first;
    const next = { name: 'Shared', directory, count, parent: first, nextId: 2 };
    // Every one of these signs itself correctly. Only the parent's policy tells.
    const strip = (version: Version) => Version.decode(version.bytes);
    const good = await Version.sign({ ...next, signers: [owner] });
    expect(() => {
      strip(good).verifyParent(first);
    }).not.toThrow();
    for (const options of [
      { ...next, signers: [thief] },
      { ...next, signers: [thief], policy: singleKeyPolicy(thief.publicKey) },
      { ...next, signers: [owner], policy: singleKeyPolicy(thief.publicKey), name: 'Other' },
      { ...next, signers: [owner], nextId: 1 },
      {
        ...next,
        signers: [owner],
        policy: { ...policy, publish: quorum([owner, thief]) },
        nextId: 3,
      },
    ]) {
      await expect(Version.sign(options)).rejects.toMatchObject({ code: 'PERMISSION' });
    }
    // Changing any byte of a signed version breaks it.
    for (let at = 0; at < good.bytes.length; at += 37) {
      const forged = good.bytes.slice();
      forged[at]! ^= 1;
      expect(() => Version.decode(forged)).toThrow();
    }
  });

  it('refuses to edit an index with entries beyond its counter', async () => {
    const { store, first, id } = await start();
    const { directory, count, policy } = first;
    // Readers accept this version, and only editing it would reuse an ID.
    const bad = await Version.sign({
      name: 'Bad',
      directory,
      count,
      signers: [owner],
      policy,
      nextId: id,
    });
    await store.put(bad.bytes);
    await store.advance({ index: bad.hash, version: bad.hash, sequence: 0, nextId: 9 });
    await expect(Draft.open(store, bad.hash)).rejects.toMatchObject({ code: 'CONFLICT' });
    await using client = new Client({ store });
    const index = await client.open(bad.hash);
    await expect(Draft.checkout(new MemoryStore(), index)).rejects.toMatchObject({
      code: 'CONFLICT',
    });
  });
});
