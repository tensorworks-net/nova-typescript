import { readdir, stat } from 'node:fs/promises';
import { basename, join, resolve } from 'node:path';
import { normalizePolicy, samePolicy, type Policy } from './authority.js';
import { RANGE, hasher } from './blake3.js';
import { toHex } from './bytes.js';
import { decode, encode } from './cbor.js';
import { ConflictError, InvalidArgumentError, NotFoundError, PermissionError } from './errors.js';
import type { Signer } from './keys.js';
import { Library, grouped, loadChain } from './library.js';
import { formatInvite } from './links.js';
import { NovaIndex } from './nova-index.js';
import {
  encodeEntry,
  encodeFiles,
  folderWords,
  prepareFiles,
  type Content,
  type Entry,
  type FolderFile,
} from './records.js';
import {
  createConfig,
  encodeConfig,
  isMetadata,
  metadataProblem,
  type Config,
  type Metadata,
  type Schema,
  type Semantics,
} from './schema.js';
import {
  Cipher,
  checkKeys,
  encryptionCommitment,
  peeringCommitment,
  type IndexKeys,
} from './secrets.js';
import { fileRanges, type Head, type Store } from './store.js';
import {
  buildTree,
  encodeDirectory,
  placeFile,
  placeRanges,
  walk,
  type Link,
  type Placed,
  type Catalog,
} from './tree.js';
import { Version, nameProblem } from './version.js';

export interface CreateOptions extends IndexKeys {
  readonly schema?: Schema;
  readonly semantics?: Semantics;
}

export interface EntryOptions {
  /** The name of the file by default. */
  readonly name?: string;
  readonly fields?: Metadata;
}

/** A file on disk by its path, or its bytes. */
export type FileSource = string | Uint8Array;

export interface PublishOptions {
  /** Publishing keys for the first version. Without them the index has one key, which signs everything. */
  readonly policy?: Policy;
}

export interface PolicyOptions {
  /** The version you looked at before deciding on the change. It has to be the newest. */
  readonly parent: string;
}

async function* pieces(source: FileSource): AsyncGenerator<Uint8Array, void, undefined> {
  if (typeof source === 'string') yield* fileRanges(source);
  else for (let at = 0; at < source.length; at += RANGE) yield source.subarray(at, at + RANGE);
}

/**
 * The working copy of an index that you publish. Changes stay here until {@link publish}.
 *
 * File contents go into the store when you add them. The list of entries is held in memory.
 */
export class Draft {
  #name: string;
  #config: Config;
  #base: Version | undefined;
  #nextId = 1;
  #changed = true;
  #busy = false;
  readonly #entries = new Map<number, Entry>();
  readonly #members = new Map<number, readonly FolderFile[]>();
  readonly #store: Store;
  readonly #keys: IndexKeys;
  readonly #cipher: Cipher | undefined;

  private constructor(store: Store, name: string, config: Config, keys: IndexKeys) {
    this.#store = keys.peering ? store.realm(peeringCommitment(keys.peering)) : store;
    this.#name = name;
    this.#config = config;
    this.#keys = { peering: keys.peering, encryption: keys.encryption };
    this.#cipher = keys.encryption && new Cipher(keys.encryption);
  }

  /** Start a new index. Its keys and its founding signer can never change. */
  static create(store: Store, name: string, options: CreateOptions = {}): Draft {
    const { schema, semantics, ...keys } = options;
    const problem = nameProblem(name);
    if (problem) throw new InvalidArgumentError(problem);
    return new Draft(store, name, createConfig({ schema, semantics }), keys);
  }

  /** Continue an index whose newest version is in the store. */
  static async open(store: Store, id: string, keys: IndexKeys = {}): Promise<Draft> {
    const realm = keys.peering ? store.realm(peeringCommitment(keys.peering)) : store;
    const head = (await realm.heads()).find((head) => head.index === id);
    if (!head) throw new NotFoundError('The store has no published version of this index');
    const library = new Library(realm, undefined);
    const version = Version.decode(await library.object(head.version));
    checkKeys(keys, version);
    await loadChain(library, version, undefined);
    return Draft.from(store, await NovaIndex.load({ version, keys, library }), head);
  }

  /**
   * Continue an index that you follow, to publish the next version with a key that its policy allows. The
   * store receives its signed records, but no file contents: peers keep getting those from the other publishers.
   */
  static async checkout(store: Store, index: NovaIndex): Promise<Draft> {
    const { keys } = index.internals;
    const realm = keys.peering ? store.realm(peeringCommitment(keys.peering)) : store;
    const head = (await realm.heads()).find((head) => head.index === index.id);
    if (head && head.sequence > index.sequence) {
      throw new ConflictError('The store has a newer version of this index. Open that one.');
    }
    if (head?.sequence === index.sequence && head.version !== index.version) {
      throw new ConflictError('The store has a different version with the same number');
    }
    // Serving the index needs its whole chain and the trees of this version.
    let last: string | undefined;
    for await (const version of index.history()) {
      if (version.sequence === head?.sequence) last = version.hash;
      await realm.put(version.bytes);
    }
    if (head && last !== head.version) {
      throw new ConflictError('The index does not continue the version in the store');
    }
    return Draft.from(store, index, head?.version === index.version ? head : undefined);
  }

  private static async from(
    store: Store,
    index: NovaIndex,
    head: Head | undefined,
  ): Promise<Draft> {
    const { version, keys, config, library, directory } = index.internals;
    const draft = new Draft(store, version.name, config, keys);
    let highest = 0;
    for await (const entry of index.entries()) {
      highest = Math.max(highest, entry.id);
      draft.#entries.set(entry.id, entry);
      if (entry.kind === 'folder' && !entry.source) {
        const files = await index.files(entry);
        draft.#members.set(entry.id, files);
        await draft.write(encodeFiles(files));
      }
    }
    draft.#base = version;
    draft.#changed = false;
    draft.#nextId = version.authority?.nextId ?? head?.nextId ?? (await unusedId(index, highest));
    if (highest >= draft.#nextId) {
      throw new ConflictError('The index has entries beyond its own ID counter');
    }
    if (!head) {
      // Copy the records themselves, so that this store can serve what it continues.
      for (const id of [version.directory, directory.schema]) {
        await draft.#store.put(await library.object(id));
      }
      const copy: Catalog = {
        async object(id) {
          const data = await library.object(id);
          await draft.#store.put(data);
          return data;
        },
        async *objects(ids) {
          for await (const data of library.objects(ids)) {
            await draft.#store.put(data);
            yield data;
          }
        },
      };
      for await (const items of grouped(walk(copy, directory.metadata, false))) {
        const records = items.flatMap((item) => (item.kind === 'file' ? [item.manifest] : []));
        for await (const _ of copy.objects(records));
      }
      for await (const _ of walk(copy, directory.content, true));
      await draft.#store.advance(draft.head(version));
    }
    return draft;
  }

  private head(version: Version): Head {
    const { indexId: index, hash, sequence } = version;
    return { index, version: hash, sequence, nextId: this.#nextId };
  }

  /** The permanent ID, once the first version is published. */
  get id(): string | undefined {
    return this.#base?.indexId;
  }

  /** The version that this draft continues, if any. */
  get version(): string | undefined {
    return this.#base?.hash;
  }

  get name(): string {
    return this.#name;
  }

  /** Who can sign the next version, once the first is published. */
  get policy(): Policy | undefined {
    return this.#base?.policy;
  }

  /** Whether there is anything to publish. */
  get changed(): boolean {
    return this.#changed;
  }

  /** The entries as the next version will have them, by ID. */
  entries(): Entry[] {
    return [...this.#entries.values()].sort((a, b) => a.id - b.id);
  }

  /** Store bytes and return where they are, encrypted if the index is. */
  private async write(source: FileSource): Promise<Content> {
    const cipher = this.#cipher;
    if (!cipher) {
      const { hash: root, size } = await this.#store.put(
        typeof source === 'string' ? fileRanges(source) : source,
      );
      return { root, size };
    }
    const first = hasher();
    for await (const piece of pieces(source)) first.update(piece);
    const plain = first.digest();
    const second = hasher();
    const seal = async function* (): AsyncGenerator<Uint8Array> {
      let at = 0;
      for await (const piece of pieces(source)) {
        second.update(piece);
        yield cipher.file(plain, at, piece);
        at += piece.length;
      }
      if (toHex(second.digest()) !== toHex(plain)) {
        throw new ConflictError('The file changed while it was being added');
      }
    };
    const { hash: root, size } = await this.#store.put(seal());
    return { root, size, plain: toHex(plain) };
  }

  private insert(entry: Entry): number {
    // Encoding it now reports metadata that Nova cannot store where it was added.
    this.check(entry);
    this.#entries.set(entry.id, entry);
    this.#nextId = Math.max(this.#nextId, entry.id + 1);
    this.#changed = true;
    return entry.id;
  }

  private check(entry: Entry): void {
    const bytes = Buffer.byteLength(entry.name);
    if (bytes < 1 || bytes > 4096 || entry.name.includes('\0')) {
      throw new InvalidArgumentError('An entry needs a name of at most 4096 bytes');
    }
    const problem = metadataProblem(this.#config, entry.fields);
    if (problem) throw new InvalidArgumentError(problem);
    encodeEntry(entry);
  }

  private base(name: string, size: number, fields: Metadata | undefined) {
    return {
      id: this.#nextId,
      name,
      size,
      addedAt: Math.floor(Date.now() / 1000),
      // A copy, so that later changes to the object do not change what is signed.
      fields: copy(fields ?? {}),
    };
  }

  /** Add a file from disk, or from bytes with a `name`. Returns the ID of its entry. */
  async addFile(source: FileSource, options: EntryOptions = {}): Promise<number> {
    const name = options.name ?? (typeof source === 'string' ? basename(source) : undefined);
    if (name === undefined) throw new InvalidArgumentError('Bytes need a name');
    this.check({ kind: 'file', ...this.base(name, 0, options.fields) });
    const content = await this.write(source);
    return this.insert({
      kind: 'file',
      ...this.base(name, content.size, options.fields),
      ...content,
    });
  }

  /**
   * Add a folder as one entry: a directory on disk with everything in it, or files by their path in the folder.
   * Symbolic links and empty directories are left out.
   */
  async addFolder(
    source: string | Readonly<Record<string, FileSource>>,
    options: EntryOptions = {},
  ): Promise<number> {
    const name =
      options.name ?? (typeof source === 'string' ? basename(resolve(source)) : undefined);
    if (name === undefined) throw new InvalidArgumentError('A folder of given files needs a name');
    const sources = typeof source === 'string' ? await listFiles(source) : Object.entries(source);
    prepareFiles(sources.map(([path]) => ({ path, size: 0 })));
    this.check({ kind: 'file', ...this.base(name, 0, options.fields) });
    const files: FolderFile[] = [];
    for (const [path, file] of sources) files.push({ path, ...(await this.write(file)) });
    const members = prepareFiles(files);
    const size = members.reduce((sum, file) => sum + file.size, 0);
    const list = await this.write(encodeFiles(members));
    const id = this.insert({
      kind: 'folder',
      ...this.base(name, size, options.fields),
      list,
      fileCount: members.length,
      words: folderWords(members),
    });
    this.#members.set(id, members);
    return id;
  }

  /** List another public index, so that readers can find and follow it. */
  addIndex(index: NovaIndex, options: { fields?: Metadata } = {}): number {
    if (index.isPrivate) {
      throw new PermissionError('Only public indexes can be listed, as an entry cannot hold keys');
    }
    return this.insert({
      kind: 'index',
      ...this.base(index.name, 0, options.fields),
      index: index.id,
      version: index.version,
    });
  }

  private get(id: number): Entry {
    const entry = this.#entries.get(id);
    if (!entry) throw new NotFoundError(`The index has no entry ${id}`);
    return entry;
  }

  /** Replace the metadata of an entry. */
  setFields(id: number, fields: Metadata): void {
    const entry = { ...this.get(id), fields: copy(fields) };
    this.check(entry);
    this.#entries.set(id, entry);
    this.#changed = true;
  }

  /** Remove an entry. Earlier versions keep it, and its ID is never used again. */
  remove(id: number): void {
    this.get(id);
    this.#entries.delete(id);
    this.#members.delete(id);
    this.#changed = true;
  }

  /** Rename the index. */
  rename(name: string): void {
    const problem = nameProblem(name);
    if (problem) throw new InvalidArgumentError(problem);
    this.#changed ||= name !== this.#name;
    this.#name = name;
  }

  /** Store all records and trees of the current entries. */
  private async build(entries: readonly Entry[]): Promise<string> {
    const put = async (bytes: Uint8Array): Promise<string> => (await this.#store.put(bytes)).hash;
    const seal = (bytes: Uint8Array): Uint8Array => this.#cipher?.seal(bytes) ?? bytes;
    const metadata: Placed[] = [];
    const content = new Map<string, Placed>();
    const cover = (file: { root?: string; size: number }): void => {
      if (file.root === undefined) return;
      for (const range of placeRanges(file.root, file.size)) content.set(range.key, range);
    };
    const members = new Map(this.#members);
    for (const entry of entries) {
      if (entry.source) {
        throw new InvalidArgumentError(
          `${JSON.stringify(entry.name)} comes from another network. Publish this index with Nova, or remove the entry.`,
        );
      }
      metadata.push(placeFile(entry.id, entry.addedAt, await put(seal(encodeEntry(entry)))));
      if (entry.kind === 'file') cover(entry);
      else if (entry.kind === 'folder') {
        cover(entry.list);
        members.get(entry.id)!.forEach(cover);
      }
    }
    const { depth } = this.#config;
    const tree = (items: readonly Placed[]): Promise<Link> => buildTree(items, depth, put);
    return put(
      encodeDirectory({
        schema: await put(seal(encodeConfig(this.#config))),
        metadata: await tree(metadata),
        content: await tree([...content.values()]),
        bridged: 0,
        externalOnly: 0,
      }),
    );
  }

  /** Sign, record and take over a new version. Nothing changes here or in the store if any step fails. */
  private async commit(
    signers: Signer | readonly Signer[],
    make: (signers: readonly Signer[]) => Promise<Version>,
    nextId: number,
    done?: () => void,
  ): Promise<Version> {
    if (this.#busy) throw new ConflictError('This draft is being published already');
    this.#busy = true;
    try {
      const base = this.#base;
      const heads = await this.#store.heads();
      const head = heads.find((head) => head.index === base?.indexId);
      if (base && head?.version !== base.hash) {
        throw new ConflictError('The store has another version of this index. Open it again.');
      }
      const version = await make('sign' in signers ? [signers] : signers);
      await this.#store.put(version.bytes);
      await this.#store.advance({ ...this.head(version), nextId });
      this.#base = version;
      done?.();
      return version;
    } finally {
      this.#busy = false;
    }
  }

  private get marks(): { peering: string | undefined; encryption: string | undefined } {
    const { peering, encryption } = this.#keys;
    return {
      peering: peering && peeringCommitment(peering),
      encryption: encryption && encryptionCommitment(encryption),
    };
  }

  /**
   * Sign and store the next version, and return it. Pass as many signers as the policy requires. A
   * {@link serve | server} on the same store offers the version from then on.
   *
   * The library checks only its own store for a newer version. If others publish the same index, open it with a
   * client and check it out first.
   */
  publish(signers: Signer | readonly Signer[], options: PublishOptions = {}): Promise<Version> {
    const [name, count, nextId] = [this.#name, this.#entries.size, this.#nextId];
    const before = [...this.#entries.values()];
    const make = async (list: readonly Signer[]): Promise<Version> => {
      if (options.policy && this.#base) {
        throw new InvalidArgumentError('Use changePolicy for an index that is published already');
      }
      if (!this.#changed) throw new ConflictError('Nothing has changed since the last version');
      return Version.sign({
        name,
        directory: await this.build(before),
        count,
        signers: list,
        parent: this.#base,
        ...this.marks,
        policy: options.policy && normalizePolicy(options.policy),
        nextId,
      });
    };
    return this.commit(signers, make, nextId, () => {
      // Edits made while a signer was thinking wait for the next version.
      const now = [...this.#entries.values()];
      this.#changed =
        name !== this.#name || now.length !== before.length || now.some((e, i) => e !== before[i]);
    });
  }

  /**
   * Publish a version that only changes who can sign. Pending changes to the contents stay in the draft.
   *
   * Root keys can change everything. Mint keys can add publishing keys, and revoke keys can remove them.
   */
  changePolicy(
    policy: Policy,
    signers: Signer | readonly Signer[],
    options: PolicyOptions,
  ): Promise<Version> {
    const nextId = this.#base?.authority?.nextId ?? this.#nextId;
    const make = async (list: readonly Signer[]): Promise<Version> => {
      const base = this.#base;
      if (!base) throw new InvalidArgumentError('Pass the policy to publish for the first version');
      if (options.parent !== base.hash) {
        throw new ConflictError('The index has changed. Look at its newest version first.');
      }
      const next = normalizePolicy(policy);
      if (samePolicy(base.policy, next)) throw new InvalidArgumentError('The policy is the same');
      return Version.sign({
        name: base.name,
        directory: base.directory,
        count: base.count,
        signers: list,
        parent: base,
        ...this.marks,
        policy: next,
        nextId,
      });
    };
    return this.commit(signers, make, nextId);
  }

  /** The invite for this index with its keys, once it is published. */
  invite(options: { storageOnly?: boolean } = {}): string {
    if (!this.#base) throw new NotFoundError('Publish the index first');
    const { peering, encryption } = this.#keys;
    return formatInvite(this.#base.indexId, {
      peering,
      encryption: options.storageOnly ? undefined : encryption,
    });
  }
}

/** Find an unused ID for an index without a counter, by looking at every version it ever had. */
async function unusedId(index: NovaIndex, highest: number): Promise<number> {
  const { library } = index.internals;
  let last = highest;
  const seen = new Set<string>();
  for await (const version of index.history()) {
    if (seen.has(version.directory)) continue;
    seen.add(version.directory);
    const earlier = await index.at(version.hash);
    for await (const item of walk(library, earlier.internals.directory.metadata, false)) {
      if (item.kind === 'file') last = Math.max(last, item.id);
    }
  }
  return last + 1;
}

/** Copy metadata through its signed form, which also refuses what that form cannot hold. */
function copy(fields: Metadata): Metadata {
  const value = decode(encode(fields));
  if (!isMetadata(value)) throw new InvalidArgumentError('Metadata cannot hold bytes');
  return value;
}

async function listFiles(root: string): Promise<[string, string][]> {
  if (!(await stat(root)).isDirectory()) throw new InvalidArgumentError('This is not a folder');
  const out: [string, string][] = [];
  const visit = async (folder: string, prefix: string): Promise<void> => {
    for (const item of await readdir(folder, { withFileTypes: true })) {
      const path = prefix + item.name;
      if (item.isDirectory()) await visit(join(folder, item.name), `${path}/`);
      else if (item.isFile()) out.push([path, join(folder, item.name)]);
    }
  };
  await visit(root, '');
  return out;
}
