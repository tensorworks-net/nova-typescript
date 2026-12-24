import { compareText, concat, fromHex, toHex } from './bytes.js';
import { Fields, Float, decode, encode, isMap, MAX_OBJECT, type Cbor } from './cbor.js';
import { InvalidArgumentError, ProtocolError, VerificationError } from './errors.js';
import {
  isMetadata,
  metadataProblem,
  type Config,
  type FieldValue,
  type Metadata,
} from './schema.js';
import { words } from './text.js';
import { MAX_FILE_SIZE } from './tree.js';

const TYPE = 4;
export const MAX_FILE_LIST = 64 * 1024 * 1024;
const MAX_FILES = 250_000;
const MAX_WORDS = 16 * 1024;

/** Contents that peers can supply. */
export interface Content {
  /** Hash of the stored bytes, which are encrypted in an encrypted index. */
  readonly root: string;
  readonly size: number;
  /** Hash of the original file in an encrypted index. */
  readonly plain?: string;
}

interface EntryBase {
  /** Stays with the entry for good, across versions. */
  readonly id: number;
  readonly name: string;
  /** Bytes in the file or in all files of the folder. */
  readonly size: number;
  /** When the publisher added the entry, in Unix seconds. */
  readonly addedAt: number;
  readonly fields: Metadata;
  /** Where else the contents come from, as signed. This library does not use such sources. */
  readonly source?: { readonly kind: string; readonly value: Cbor };
}

export interface FileEntry extends EntryBase {
  readonly kind: 'file';
  /** Absent if only another network has the file, named in `source`. */
  readonly root?: string;
  readonly plain?: string;
}

export interface FolderEntry extends EntryBase {
  readonly kind: 'folder';
  /** The list of files is an object of its own. */
  readonly list: Content;
  readonly fileCount: number;
  /** Search terms from the paths. */
  readonly words: string;
}

/** Another public index that this one lists. Following it is up to you. */
export interface IndexEntry extends EntryBase {
  readonly kind: 'index';
  readonly index: string;
  readonly version: string;
}

export type Entry = FileEntry | FolderEntry | IndexEntry;

/** One file in a folder. */
export interface FolderFile {
  /** Path in the folder, with `/` between its parts. */
  readonly path: string;
  readonly size: number;
  readonly root?: string;
  readonly plain?: string;
}

export interface Rules {
  readonly config: Config;
  readonly encrypted: boolean;
  /** Whether the index has a peering or an encryption key. */
  readonly isPrivate: boolean;
}

const hashOf = (fields: Fields, key: string): string | undefined =>
  fields.has(key) ? toHex(fields.hash(key)) : undefined;

function decodeList(value: Cbor | undefined): Pick<FolderEntry, 'list' | 'fileCount' | 'words'> {
  const fields = Fields.of(value, 'The file list', ['root', 'size', 'count', 'words'], ['plain']);
  const plain = hashOf(fields, 'plain');
  const list = {
    root: toHex(fields.hash('root')),
    size: fields.uint('size', MAX_FILE_LIST),
    ...(plain !== undefined && { plain }),
  };
  const fileCount = fields.uint('count', MAX_FILES);
  const terms = fields.text('words');
  if (list.size < 1 || fileCount < 1 || Buffer.byteLength(terms) > MAX_WORDS) {
    throw new ProtocolError('The folder has an invalid file list');
  }
  return { list, fileCount, words: terms };
}

export function decodeEntry(bytes: Uint8Array, id: number, addedAt: number, rules: Rules): Entry {
  if (bytes[0] !== TYPE) throw new ProtocolError('This object is not a file manifest');
  const fields = Fields.of(
    decode(bytes.subarray(1)),
    'The entry',
    ['name', 'size', 'fields'],
    ['root', 'plain', 'source', 'files'],
  );
  const name = fields.text('name');
  const metadata = fields.get('fields');
  if (
    name === '' ||
    Buffer.byteLength(name) > 4096 ||
    name.includes('\0') ||
    !isMetadata(metadata)
  ) {
    throw new ProtocolError('The entry has an invalid name or fields');
  }
  const size = fields.uint('size', MAX_FILE_SIZE);
  const root = hashOf(fields, 'root');
  const plain = hashOf(fields, 'plain');
  let source: EntryBase['source'];
  if (fields.has('source')) {
    const value = fields.get('source');
    const kinds = isMap(value) ? Object.keys(value) : [];
    if (!isMap(value) || kinds.length !== 1)
      throw new ProtocolError('The entry has an invalid source');
    source = { kind: kinds[0]!, value: value[kinds[0]!]! };
  }
  const problem = metadataProblem(rules.config, metadata);
  if (problem) throw new VerificationError(problem);
  const base = { id, name, size, addedAt, fields: metadata, ...(source && { source }) };
  const mismatch = (): ProtocolError => new ProtocolError('The entry does not fit its index');

  if (source?.kind === 'index') {
    const listed = Fields.of(source.value, 'The listed index', ['id', 'version']);
    if (size !== 0 || root !== undefined || plain !== undefined || fields.has('files'))
      throw mismatch();
    const { source: _, ...rest } = base;
    return {
      kind: 'index',
      ...rest,
      index: toHex(listed.hash('id')),
      version: toHex(listed.hash('version')),
    };
  }
  if (source && rules.isPrivate) throw mismatch();
  if (fields.has('files')) {
    const list = decodeList(fields.get('files'));
    if (root !== undefined || plain !== undefined) throw mismatch();
    if ((list.list.plain !== undefined) !== rules.encrypted) throw mismatch();
    return { kind: 'folder', ...base, ...list };
  }
  if (root === undefined && (!source || rules.encrypted)) throw mismatch();
  if ((plain !== undefined) !== rules.encrypted) throw mismatch();
  return {
    kind: 'file',
    ...base,
    ...(root !== undefined && { root }),
    ...(plain !== undefined && { plain }),
  };
}

const optionalHash = (hash: string | undefined): Uint8Array | undefined =>
  hash === undefined ? undefined : fromHex(hash);

export function encodeEntry(entry: Entry): Uint8Array {
  const record: Record<string, Cbor | undefined> = {
    name: entry.name,
    size: entry.size,
    fields: entry.fields,
  };
  if (entry.kind === 'index') {
    record['source'] = { index: { id: fromHex(entry.index), version: fromHex(entry.version) } };
  } else if (entry.kind === 'folder') {
    record['files'] = {
      root: fromHex(entry.list.root),
      size: entry.list.size,
      count: entry.fileCount,
      words: entry.words,
      plain: optionalHash(entry.list.plain),
    };
  } else {
    record['root'] = optionalHash(entry.root);
    record['plain'] = optionalHash(entry.plain);
  }
  const bytes = concat(Uint8Array.of(TYPE), encode(record));
  if (bytes.length > MAX_OBJECT - 1024) {
    throw new InvalidArgumentError(`The metadata of ${JSON.stringify(entry.name)} is too large`);
  }
  return bytes;
}

export function pathProblem(path: string): string | undefined {
  if (
    Buffer.byteLength(path) > 4096 ||
    path.includes('\0') ||
    path.split('/').some((part) => part === '' || part === '.' || part === '..')
  ) {
    return `${JSON.stringify(path)} is not a valid path in a folder`;
  }
  return undefined;
}

/** Whether the files of a folder also have positions in a torrent. */
function hasTorrent(entry: FolderEntry): boolean {
  const { source } = entry;
  if (source?.kind === 'usenet' || source?.kind === 'mirrors') {
    return isMap(source.value) && source.value['torrent'] !== undefined;
  }
  return source !== undefined;
}

export function decodeFiles(bytes: Uint8Array, entry: FolderEntry): FolderFile[] {
  const value = decode(bytes, MAX_FILE_LIST);
  if (!Array.isArray(value) || value.length !== entry.fileCount) {
    throw new VerificationError('The list of files does not match its folder');
  }
  const torrent = hasTorrent(entry);
  const encrypted = entry.list.plain !== undefined;
  let last: string | undefined;
  let total = 0;
  const files = (value as readonly Cbor[]).map((item) => {
    const fields = Fields.of(item, 'The file', ['path', 'size'], ['root', 'plain', 'file']);
    const path = fields.text('path');
    const problem = pathProblem(path);
    if (problem) throw new ProtocolError(problem);
    if (last !== undefined && compareText(last, path) >= 0) {
      throw new ProtocolError('The files of the folder are out of order');
    }
    last = path;
    const root = hashOf(fields, 'root');
    const plain = hashOf(fields, 'plain');
    if (
      fields.has('file') !== torrent ||
      (plain !== undefined) !== encrypted ||
      (root === undefined && (!torrent || encrypted))
    ) {
      throw new ProtocolError('A file does not fit its folder');
    }
    const size = fields.uint('size', MAX_FILE_SIZE);
    total += size;
    return {
      path,
      size,
      ...(root !== undefined && { root }),
      ...(plain !== undefined && { plain }),
    };
  });
  if (total !== entry.size) throw new VerificationError('The size of the folder is wrong');
  return files;
}

/** Order and check the files of a new folder. */
export function prepareFiles(files: readonly FolderFile[]): FolderFile[] {
  if (files.length < 1 || files.length > MAX_FILES) {
    throw new InvalidArgumentError(`A folder holds 1 to ${MAX_FILES} files`);
  }
  const sorted = [...files].sort((a, b) => compareText(a.path, b.path));
  sorted.forEach((file, i) => {
    const problem = pathProblem(file.path);
    if (problem) throw new InvalidArgumentError(problem);
    if (i > 0 && sorted[i - 1]!.path === file.path) {
      throw new InvalidArgumentError(`The folder has ${JSON.stringify(file.path)} twice`);
    }
  });
  return sorted;
}

export function encodeFiles(files: readonly FolderFile[]): Uint8Array {
  const bytes = encode(
    files.map(({ path, size, root, plain }) => ({
      path,
      size,
      root: optionalHash(root),
      plain: optionalHash(plain),
    })),
  );
  if (bytes.length > MAX_FILE_LIST) {
    throw new InvalidArgumentError('The list of files in the folder is too large');
  }
  return bytes;
}

/** Search terms of a folder. Terms that do not fit are left out. */
export function folderWords(files: readonly FolderFile[]): string {
  const found = new Set<string>();
  let used = 0;
  for (const file of files) {
    for (const word of words(file.path)) {
      const length = Buffer.byteLength(word);
      if (length > 128 || found.has(word)) continue;
      if (used + length + 1 > MAX_WORDS) return [...found].sort(compareText).join(' ');
      used += length + 1;
      found.add(word);
    }
  }
  return [...found].sort(compareText).join(' ');
}

function json(value: FieldValue): string {
  if (typeof value === 'bigint') return value.toString();
  if (value instanceof Float) return `${value.value}.0`;
  if (Array.isArray(value)) return `[${(value as readonly FieldValue[]).map(json).join(',')}]`;
  if (typeof value === 'object' && value !== null) {
    const map = value as Metadata;
    const parts = Object.keys(map).map((key) => `${JSON.stringify(key)}:${json(map[key]!)}`);
    return `{${parts.join(',')}}`;
  }
  return JSON.stringify(value);
}

/** Whether every word starts some word of the name, the fields or the paths of the entry. */
export function matches(entry: Entry, query: readonly string[]): boolean {
  let text = `${entry.name} ${json(entry.fields)}`;
  if (entry.kind === 'folder') text += ` ${entry.words}`;
  const tokens = words(text);
  return query.every((word) => tokens.some((token) => token.startsWith(word)));
}
