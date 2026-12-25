import { hash, metadataKey, RANGE, rangeKey, derive } from './blake3.js';
import { compareText, equal, fromHex, toHex } from './bytes.js';
import { Fields, decode, encode, isMap, type Cbor, type CborMap } from './cbor.js';
import { NovaError, ProtocolError, VerificationError } from './errors.js';

/** Finds small objects by hash. What it returns has that hash. */
export interface Objects {
  object(hash: string, signal?: AbortSignal): Promise<Uint8Array>;
}

/** Also finds several small objects together, in the order of their hashes. */
export interface Catalog extends Objects {
  objects(hashes: readonly string[], signal?: AbortSignal): AsyncIterable<Uint8Array>;
}

export interface Link {
  readonly root: string;
  readonly count: number;
}

export interface Directory {
  readonly schema: string;
  readonly metadata: Link;
  readonly content: Link;
  readonly bridged: number;
  readonly externalOnly: number;
}

export interface FileItem {
  readonly kind: 'file';
  readonly id: number;
  readonly addedAt: number;
  readonly manifest: string;
}

export type Item =
  | FileItem
  | { readonly kind: 'range'; readonly root: string; readonly size: number; readonly start: number }
  | { readonly kind: 'block' };

type Node =
  | { readonly branch: readonly { readonly digit: number; readonly link: Link }[] }
  | { readonly leaf: readonly Item[] };

export const MAX_FILE_SIZE = 2 ** 56 - 1;
const MAX_LEAF = 128;
const MAX_NODE = 32_768;
const MAX_DEPTH = 32;

function decodeLink(value: Cbor | undefined): Link {
  const fields = Fields.of(value, 'The link', ['root', 'count']);
  return { root: toHex(fields.hash('root')), count: fields.uint('count') };
}

const encodeLink = (link: Link): CborMap => ({ root: fromHex(link.root), count: link.count });

export function decodeDirectory(bytes: Uint8Array, count: number, isPrivate: boolean): Directory {
  const fields = Fields.of(decode(bytes), 'The directory', [
    'format',
    'schema',
    'metadata',
    'content',
    'bridged',
    'external_only',
  ]);
  if (fields.uint('format') !== 3) throw new ProtocolError('The directory has an unknown format');
  const directory = {
    schema: toHex(fields.hash('schema')),
    metadata: decodeLink(fields.get('metadata')),
    content: decodeLink(fields.get('content')),
    bridged: fields.uint('bridged'),
    externalOnly: fields.uint('external_only'),
  };
  const foreign = directory.bridged + directory.externalOnly;
  if (
    directory.metadata.count !== count ||
    directory.content.count > 2 ** 52 ||
    foreign > count ||
    (isPrivate && foreign > 0)
  ) {
    throw new VerificationError('The directory does not match its signed version');
  }
  return directory;
}

export function encodeDirectory(directory: Directory): Uint8Array {
  return encode({
    format: 3,
    schema: fromHex(directory.schema),
    metadata: encodeLink(directory.metadata),
    content: encodeLink(directory.content),
    bridged: directory.bridged,
    external_only: directory.externalOnly,
  });
}

/** Validate a block of another network far enough to place it in the tree. */
function blockKey(value: Cbor | undefined): Uint8Array {
  const block = Fields.of(value, 'The block', ['algorithm', 'digest', 'size']);
  const algorithm = block.text('algorithm');
  const digest = block.bytes('digest');
  const size = block.uint('size', 64 * 1024 * 1024);
  const length = { sha1: 20, blake3: 32, 'sha256-tree': 33 }[algorithm] ?? digest.length;
  const tree = algorithm === 'sha256-tree';
  if (
    !/^[a-z0-9-]{1,24}$/.test(algorithm) ||
    digest.length < 1 ||
    digest.length > 64 ||
    digest.length !== length ||
    size < 1 ||
    (tree && (digest[0]! > 12 || size > 16_384 * 2 ** digest[0]!))
  ) {
    throw new ProtocolError('The tree has an invalid block');
  }
  return derive('nova block v3', encode(value!));
}

function decodeItem(value: Cbor, content: boolean): [Uint8Array, Item] {
  const tag = isMap(value) ? Object.keys(value) : [];
  const inner = isMap(value) && tag.length === 1 ? value[tag[0]!] : undefined;
  if (tag[0] === 'file' && !content) {
    const fields = Fields.of(inner, 'The entry', ['id', 'added_at', 'manifest']);
    const id = fields.uint('id');
    if (id < 1) throw new ProtocolError('An entry has an invalid ID');
    const manifest = toHex(fields.hash('manifest'));
    return [metadataKey(id), { kind: 'file', id, addedAt: fields.uint('added_at'), manifest }];
  }
  if (tag[0] === 'range' && content) {
    const fields = Fields.of(inner, 'The range', ['root', 'size', 'start']);
    const [root, size, start] = [fields.hash('root'), fields.uint('size'), fields.uint('start')];
    if (start >= size || start % RANGE !== 0)
      throw new ProtocolError('The tree has an invalid range');
    return [rangeKey(root, start), { kind: 'range', root: toHex(root), size, start }];
  }
  if (tag[0] === 'block' && content) {
    const fields = Fields.of(inner, 'The block', ['block', 'hint', 'hint_size', 'ordinal']);
    fields.hash('hint');
    if (fields.uint('hint_size', 65_536) < 1)
      throw new ProtocolError('The tree has an invalid hint');
    // An ordinal can be any 64-bit number, and nothing here uses it.
    const ordinal = fields.get('ordinal');
    if (!(typeof ordinal === 'bigint' || typeof ordinal === 'number') || ordinal < 0) {
      throw new ProtocolError('The tree has an invalid block');
    }
    return [blockKey(fields.get('block')), { kind: 'block' }];
  }
  throw new ProtocolError('The tree has an item of the wrong kind');
}

export function decodeNode(bytes: Uint8Array, link: Link, prefix: string, content: boolean): Node {
  if (bytes.length > MAX_NODE) throw new ProtocolError('A tree node is too large');
  const value = decode(bytes, MAX_NODE);
  const fields = Fields.of(value, 'The tree node', [], ['branch', 'leaf']);
  if (fields.has('branch') === fields.has('leaf'))
    throw new ProtocolError('A tree node is invalid');
  if (fields.has('branch')) {
    const children = fields.list('branch');
    if (prefix.length >= MAX_DEPTH || children.length < 1 || children.length > 16) {
      throw new ProtocolError('A tree node has an invalid number of branches');
    }
    let [last, total] = [-1, 0];
    const branch = children.map((child) => {
      const entry = Fields.of(child, 'The branch', ['digit', 'link']);
      const digit = entry.uint('digit', 15);
      const link = decodeLink(entry.get('link'));
      if (digit <= last || link.count < 1) throw new ProtocolError('A tree node is out of order');
      last = digit;
      total += link.count;
      return { digit, link };
    });
    if (total !== link.count) throw new VerificationError('A tree node has the wrong count');
    return { branch };
  }
  const items = fields.list('leaf');
  if (items.length > MAX_LEAF || items.length !== link.count) {
    throw new VerificationError('A tree node has the wrong count');
  }
  let last = '';
  const leaf = items.map((value) => {
    const [bytes, item] = decodeItem(value, content);
    const key = toHex(bytes);
    if (key <= last || !key.startsWith(prefix)) {
      throw new VerificationError('A tree node has a misplaced entry');
    }
    last = key;
    return item;
  });
  return { leaf };
}

/** Visit all items below a link in key order. Nodes next to each other are loaded together. */
export async function* walk(
  catalog: Catalog,
  link: Link,
  content: boolean,
  signal?: AbortSignal,
): AsyncGenerator<Item, void, undefined> {
  const visit = async function* (node: Node, prefix: string): AsyncGenerator<Item, void> {
    if ('leaf' in node) {
      yield* node.leaf;
      return;
    }
    const roots = node.branch.map((child) => child.link.root);
    let next = 0;
    for await (const bytes of catalog.objects(roots, signal)) {
      const { digit, link } = node.branch[next++]!;
      const path = prefix + digit.toString(16);
      yield* visit(decodeNode(bytes, link, path, content), path);
    }
  };
  const root = await catalog.object(link.root, signal);
  yield* visit(decodeNode(root, link, '', content), '');
}

/** The leaf reached along a prefix. Undefined proves that no key has it; a branch at its end is no leaf. */
export async function findLeaf(
  objects: Objects,
  link: Link,
  prefix: string,
  content: boolean,
  signal?: AbortSignal,
): Promise<readonly Item[] | undefined> {
  let current = link;
  for (let depth = 0; depth <= prefix.length; depth++) {
    const bytes = await objects.object(current.root, signal);
    const node = decodeNode(bytes, current, prefix.slice(0, depth), content);
    if ('leaf' in node) return node.leaf;
    const digit = parseInt(prefix[depth] ?? '', 16);
    const child = node.branch.find((c) => c.digit === digit);
    if (!child) return undefined;
    current = child.link;
  }
  throw new ProtocolError('The path does not end in a leaf');
}

/** An item with its place in the tree. */
export interface Placed {
  readonly key: string;
  readonly item: CborMap;
}

export const placeFile = (id: number, addedAt: number, manifest: string): Placed => ({
  key: toHex(metadataKey(id)),
  item: { file: { id, added_at: addedAt, manifest: fromHex(manifest) } },
});

/** One item for every MiB of a file. */
export function* placeRanges(root: string, size: number): Generator<Placed> {
  const bytes = fromHex(root);
  for (let start = 0; start < size; start += RANGE) {
    yield { key: toHex(rangeKey(bytes, start)), item: { range: { root: bytes, size, start } } };
  }
}

/** Build a tree from items without duplicates and pass every node to `put`. */
export async function buildTree(
  items: readonly Placed[],
  depth: number,
  put: (bytes: Uint8Array) => Promise<string>,
): Promise<Link> {
  const sorted = [...items].sort((a, b) => compareText(a.key, b.key));
  const build = async (from: number, to: number, prefix: string): Promise<Link> => {
    const count = to - from;
    if (count === 0 || (count <= MAX_LEAF && prefix.length >= depth)) {
      const bytes = encode({ leaf: sorted.slice(from, to).map((placed) => placed.item) });
      if (bytes.length <= MAX_NODE) return { root: await put(bytes), count };
    }
    const branch: CborMap[] = [];
    let start = from;
    while (start < to) {
      const digit = sorted[start]!.key[prefix.length]!;
      let end = start + 1;
      while (end < to && sorted[end]!.key[prefix.length] === digit) end += 1;
      const link = await build(start, end, prefix + digit);
      branch.push({ digit: parseInt(digit, 16), link: encodeLink(link) });
      start = end;
    }
    return { root: await put(encode({ branch })), count };
  };
  return build(0, sorted.length, '');
}

/** Check bytes against the hash that names them. */
export function verifyObject(id: string, bytes: Uint8Array): Uint8Array {
  if (!equal(hash(bytes), fromHex(id))) {
    throw new VerificationError('An object does not match its hash');
  }
  return bytes;
}

/** Keep the error of a damaged object apart from one that is only out of reach. */
export const isInvalid = (error: unknown): boolean =>
  error instanceof NovaError && (error.code === 'VERIFICATION' || error.code === 'PROTOCOL');
