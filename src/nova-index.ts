import { randomUUID } from 'node:crypto';
import { mkdir, open, rename, rm } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import type { Policy } from './authority.js';
import { RANGE, hash, hasher, metadataKey } from './blake3.js';
import { equal, fromHex, toHex } from './bytes.js';
import { decode } from './cbor.js';
import { MAX_BATCH } from './channel.js';
import {
  InvalidArgumentError,
  NotFoundError,
  UnavailableError,
  VerificationError,
} from './errors.js';
import { grouped, mapAhead, type Library } from './library.js';
import { formatInvite, indexUrl, versionUrl } from './links.js';
import {
  decodeEntry,
  decodeFiles,
  matches,
  type Content,
  type Entry,
  type FileEntry,
  type FolderEntry,
  type FolderFile,
  type Rules,
} from './records.js';
import { decodeConfig, type Config, type Schema, type Semantics } from './schema.js';
import { Cipher, checkKeys, type IndexKeys } from './secrets.js';
import { words } from './text.js';
import {
  decodeDirectory,
  findLeaf,
  walk,
  type Directory,
  type FileItem,
  type Item,
} from './tree.js';
import { Version } from './version.js';

/** Something whose bytes can be read: a file entry, or a file in a folder. */
export type Readable = FileEntry | FolderFile;

export interface ReadOptions {
  /** First byte to read. */
  readonly start?: number;
  /** Where to stop, before this byte. */
  readonly end?: number;
  readonly signal?: AbortSignal;
}

export interface DownloadOptions {
  /** Choose files of a folder. All of them by default. */
  readonly filter?: (file: FolderFile) => boolean;
  /** Called with the verified bytes so far, over all files. */
  readonly onProgress?: (bytes: number) => void;
  readonly signal?: AbortSignal;
}

const AHEAD = 4;
const GROUPS_AHEAD = 2;
/** Files up to this size gain from sharing a reply. */
const SMALL = 256 * 1024;

/** One verified version of an index. Its entries and files are checked as they are read. */
export class NovaIndex {
  readonly #rules: Rules;
  readonly #cipher: Cipher | undefined;

  private constructor(
    private readonly state: {
      readonly version: Version;
      readonly keys: IndexKeys;
      readonly library: Library;
      readonly directory: Directory;
      readonly config: Config;
    },
  ) {
    const { version, keys, config } = state;
    const encrypted = version.encryption !== undefined;
    this.#rules = { config, encrypted, isPrivate: encrypted || version.peering !== undefined };
    this.#cipher = keys.encryption && new Cipher(keys.encryption);
  }

  /** @internal The version and its chain are verified already. */
  static async load(options: {
    version: Version;
    keys: IndexKeys;
    library: Library;
    signal?: AbortSignal | undefined;
  }): Promise<NovaIndex> {
    const { version, keys, library, signal } = options;
    checkKeys(keys, version);
    const isPrivate = version.encryption !== undefined || version.peering !== undefined;
    const directory = decodeDirectory(
      await library.object(version.directory, signal),
      version.count,
      isPrivate,
    );
    const record = await library.object(directory.schema, signal);
    const cipher = keys.encryption && new Cipher(keys.encryption);
    const config = decodeConfig(decode(cipher ? cipher.open(record) : record));
    return new NovaIndex({ version, keys, library, directory, config });
  }

  /** The permanent ID, the same in all versions. */
  get id(): string {
    return this.state.version.indexId;
  }

  /** The hash of this version. Keep it for `since`. */
  get version(): string {
    return this.state.version.hash;
  }

  /** 0 for the first version, and one more for each after it. */
  get sequence(): number {
    return this.state.version.sequence;
  }

  get name(): string {
    return this.state.version.name;
  }

  /** The number of entries. A folder counts once. */
  get count(): number {
    return this.state.version.count;
  }

  /** The founding public key. Compare it with one you got from the publisher. */
  get signer(): string {
    return this.state.version.signer;
  }

  /** The public keys that signed this version. */
  get signers(): readonly string[] {
    return this.state.version.signers;
  }

  /** Who can sign the next version. */
  get policy(): Policy {
    return this.state.version.policy;
  }

  get schema(): Schema {
    return this.state.config.schema;
  }

  get semantics(): Semantics {
    const { source, ...rest } = this.state.config.semantics;
    return source === undefined ? rest : { ...rest, source };
  }

  /** Whether the index needs a peering key to fetch or an encryption key to read. */
  get isPrivate(): boolean {
    return this.#rules.isPrivate;
  }

  /** The address of the index or an entry. It follows the entry through later versions. */
  url(entry?: number): string {
    return indexUrl(this.id, entry);
  }

  /** The address of an entry exactly as this version has it. */
  versionUrl(entry: number): string {
    return versionUrl(this.version, entry);
  }

  /** An invite with the keys of a private index, which makes it a secret. */
  invite(options: { storageOnly?: boolean } = {}): string {
    const { peering, encryption } = this.state.keys;
    return formatInvite(this.id, {
      peering,
      encryption: options.storageOnly ? undefined : encryption,
    });
  }

  /** @internal */
  get internals(): typeof this.state {
    return this.state;
  }

  private decode(item: FileItem, record: Uint8Array): Entry {
    const data = this.#cipher ? this.#cipher.open(record) : record;
    return decodeEntry(data, item.id, item.addedAt, this.#rules);
  }

  /** The entries of these items, up to the first one that fails. */
  private async load(
    items: readonly Item[],
    signal: AbortSignal | undefined,
  ): Promise<{ entries: Entry[]; error?: unknown }> {
    const files = items.filter((item) => item.kind === 'file');
    const ids = files.map((item) => item.manifest);
    const entries: Entry[] = [];
    try {
      for await (const record of this.state.library.objects(ids, signal)) {
        entries.push(this.decode(files[entries.length]!, record));
      }
    } catch (error) {
      return { entries, error };
    }
    return { entries };
  }

  /** All entries, in no meaningful order. They load as you go, so stopping early is cheap. */
  async *entries(options: { signal?: AbortSignal } = {}): AsyncGenerator<Entry, void, undefined> {
    const { library, directory } = this.state;
    const { signal } = options;
    const groups = grouped(walk(library, directory.metadata, false, signal));
    const loaded = mapAhead(groups, GROUPS_AHEAD, (items) => this.load(items, signal));
    for await (const group of loaded) {
      yield* group.entries;
      if ('error' in group) throw group.error;
    }
  }

  /** One entry by its ID. Undefined means that the signed tree proves there is none. */
  async entry(id: number, options: { signal?: AbortSignal } = {}): Promise<Entry | undefined> {
    if (!Number.isSafeInteger(id) || id < 1) {
      throw new InvalidArgumentError('An entry ID is a whole number of 1 or more');
    }
    const { library, directory } = this.state;
    const key = toHex(metadataKey(id)).slice(0, 32);
    const items = await findLeaf(library, directory.metadata, key, false, options.signal);
    const item = items?.find((item): item is FileItem => item.kind === 'file' && item.id === id);
    return item && this.decode(item, await library.object(item.manifest, options.signal));
  }

  /**
   * Entries that contain a word starting with each word of the query, in their name, metadata or folder paths.
   * It reads every entry, so nothing can be left out. Filter {@link entries} for anything more specific.
   */
  async *search(
    query: string,
    options: { signal?: AbortSignal } = {},
  ): AsyncGenerator<Entry, void, undefined> {
    const terms = words(query);
    for await (const entry of this.entries(options)) if (matches(entry, terms)) yield entry;
  }

  /** The files of a folder, in the order of their paths. */
  async files(folder: FolderEntry, options: { signal?: AbortSignal } = {}): Promise<FolderFile[]> {
    const parts: Uint8Array[] = [];
    for await (const part of this.ranges(folder.list, options)) parts.push(part);
    const bytes = new Uint8Array(Buffer.concat(parts));
    if (!equal(hash(bytes), fromHex(folder.list.plain ?? folder.list.root))) {
      throw new VerificationError('The list of files does not match its hash');
    }
    return decodeFiles(bytes, folder);
  }

  private content(file: Readable | Content): Content {
    const { root, size, plain } = file;
    if (root === undefined) {
      throw new UnavailableError(
        'This file is only available from another network, which this library does not use',
      );
    }
    if ((plain !== undefined) !== this.#rules.encrypted) {
      throw new InvalidArgumentError('This file belongs to a different index');
    }
    return { root, size, ...(plain !== undefined && { plain }) };
  }

  /** `ready` has the bytes of a small file that arrived with others. */
  private ranges(
    file: Readable | Content,
    options: ReadOptions,
    ready?: Uint8Array,
  ): AsyncGenerator<Uint8Array> {
    const { root, size, plain } = this.content(file);
    const { start = 0, end = size, signal } = options;
    if (!(Number.isSafeInteger(start) && Number.isSafeInteger(end) && start >= 0 && end >= start)) {
      throw new InvalidArgumentError('The range to read is invalid');
    }
    const last = Math.min(end, size);
    const starts = function* (): Generator<number> {
      for (let at = Math.floor(start / RANGE) * RANGE; at < last; at += RANGE) yield at;
    };
    const { library } = this.state;
    return mapAhead(starts(), AHEAD, async (at) => {
      let data =
        ready?.length === size
          ? ready
          : await library.range(root, size, at, Math.min(RANGE, size - at), signal);
      if (plain !== undefined) data = this.#cipher!.file(fromHex(plain), at, data);
      return data.subarray(Math.max(0, start - at), last - at);
    });
  }

  /**
   * Read a file in pieces of at most 1 MiB. Each piece that a peer sends is checked against the signed hash
   * before you get it.
   *
   * Reading a whole file also checks the original file as a whole, after decryption, and throws at the end if
   * it is wrong. {@link download} does this before the file appears.
   */
  read(file: Readable, options: ReadOptions = {}): AsyncGenerator<Uint8Array, void, undefined> {
    return this.checked(file, options);
  }

  private async *checked(
    file: Readable,
    options: ReadOptions,
    ready?: Uint8Array,
  ): AsyncGenerator<Uint8Array, void, undefined> {
    const whole = (options.start ?? 0) === 0 && (options.end ?? file.size) >= file.size;
    const digest = whole ? hasher() : undefined;
    for await (const part of this.ranges(file, options, ready)) {
      digest?.update(part);
      yield part;
    }
    if (digest && toHex(digest.digest()) !== (file.plain ?? file.root)) {
      throw new VerificationError('The file does not match its signed hash');
    }
  }

  /**
   * Save a file, or a folder with its files, at `path`. A file appears there only once it is complete
   * and checked, and replaces one of the same name. Names that a system reserves are changed.
   */
  async download(
    item: Readable | FolderEntry,
    path: string,
    options: DownloadOptions = {},
  ): Promise<void> {
    const { filter = () => true, onProgress, signal } = options;
    let done = 0;
    const save = async (file: Readable, target: string, ready?: Uint8Array): Promise<void> => {
      // Fail before touching the disk if the file cannot be had.
      this.content(file);
      await mkdir(dirname(target), { recursive: true });
      const temporary = join(
        dirname(target),
        `.${basename(target).slice(0, 80)}.${randomUUID()}.part`,
      );
      const output = await open(temporary, 'wx');
      try {
        try {
          for await (const part of this.checked(file, signal ? { signal } : {}, ready)) {
            await output.writeFile(part);
            done += part.length;
            onProgress?.(done);
          }
        } finally {
          await output.close();
        }
        await rename(temporary, target);
      } finally {
        await rm(temporary, { force: true });
      }
    };
    if (!('kind' in item) || item.kind === 'file') {
      await save(item, path);
      return;
    }
    const files = await this.files(item, signal ? { signal } : {});
    const taken = new Set<string>();
    await mkdir(path, { recursive: true });
    const chosen = files
      .map((file) => ({ file, target: join(path, ...safePath(file.path, taken).split('/')) }))
      .filter(({ file }) => filter(file));
    for (const group of together(chosen)) {
      // Nobody has to send an empty file.
      const roots = group.flatMap(({ file }) => (file.size > 0 ? [file.root!] : []));
      const contents =
        roots.length > 1 ? this.state.library.objects(roots, signal, false) : undefined;
      for (const { file, target } of group) {
        const next = file.size > 0 ? await contents?.next() : undefined;
        await save(file, target, next?.value ?? undefined);
      }
    }
  }

  /** The signed versions, from this one back to the first. */
  async *history(options: { signal?: AbortSignal } = {}): AsyncGenerator<Version, void, undefined> {
    let current = this.state.version;
    yield current;
    while (current.previous !== undefined) {
      const bytes = await this.state.library.object(current.previous, options.signal);
      const parent = Version.decode(bytes);
      current.verifyParent(parent);
      current = parent;
      yield current;
    }
  }

  /** The index as an earlier version from {@link history} had it. */
  async at(version: string, options: { signal?: AbortSignal } = {}): Promise<NovaIndex> {
    for await (const candidate of this.history(options)) {
      if (candidate.hash === version) {
        const { keys, library } = this.state;
        return NovaIndex.load({ version: candidate, keys, library, signal: options.signal });
      }
    }
    throw new NotFoundError('This is not an earlier version of the index');
  }
}

/** Small files next to each other in groups that fit into one reply, and all others alone. */
function* together<T extends { file: FolderFile }>(files: readonly T[]): Generator<T[]> {
  let [group, size]: [T[], number] = [[], 0];
  for (const item of files) {
    const small = item.file.root !== undefined && item.file.size <= SMALL;
    if (
      group.length > 0 &&
      !(small && size + item.file.size <= RANGE && group.length < MAX_BATCH)
    ) {
      yield group;
      [group, size] = [[], 0];
    }
    group.push(item);
    size += small ? item.file.size : Infinity;
  }
  if (group.length > 0) yield group;
}

const RESERVED = /^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(\.|$)/i;

/** A path that any system can hold, different from those in `taken` even where case does not count. */
export function safePath(path: string, taken: Set<string>): string {
  const safe = path
    .split('/')
    .map((part) => {
      const name = part.replace(/[<>:"\\|?*\p{Cc}]/gu, '_').replace(/[. ]$/, '_');
      return RESERVED.test(name) ? `_${name}` : name;
    })
    .join('/');
  let result = safe;
  for (let n = 2; taken.has(result.toLowerCase()); n++) {
    result = safe.replace(/(\.[^./]*)?$/, (extension) => ` (${n})${extension}`);
  }
  taken.add(result.toLowerCase());
  return result;
}
