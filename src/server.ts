import {
  connect,
  createServer,
  type AddressInfo,
  type Server as TcpServer,
  type Socket,
} from 'node:net';
import { GROUP, Outboard, RANGE, derive, encodeRange, hash, keyed } from './blake3.js';
import { be32, be64, concat, equal, fromHex, randomBytes, readBe64, toHex } from './bytes.js';
import { Fields, MAX_OBJECT, decode, encode, isMap, type Cbor } from './cbor.js';
import { ABSENT, BATCH, Channel, Identity, PRIVATE, RPC, TICKET } from './channel.js';
import { CODECS, Chooser, ZSTD } from './compression.js';
import { Discovery, type AnnouncedHead } from './discovery.js';
import { InvalidArgumentError, NetworkError, UnavailableError } from './errors.js';
import { mapAhead } from './library.js';
import {
  MAX_ENCODED,
  formatAddress,
  parseAddress,
  sealHead,
  topicOf,
  type PeerAddress,
} from './peers.js';
import { alias, peeringCommitment, type SecretKey } from './secrets.js';
import { readObject, type Store } from './store.js';
import { decodeDirectory, findLeaf, type Objects } from './tree.js';
import { Version } from './version.js';

export interface ServeOptions {
  /** Address to listen on. The default is `0.0.0.0`, all IPv4 interfaces. */
  readonly host?: string;
  /** TCP port. The default 0 picks a free one. */
  readonly port?: number;
  /** UDP port for discovery. The default 0 picks a free one. Give it a fixed port to be a seed for others. */
  readonly udpPort?: number;
  /** Announce this server on the local network. Off by default. */
  readonly lan?: boolean;
  /** UDP addresses of seeds that introduce this server to other peers. */
  readonly seeds?: readonly string[];
  /** Peering keys of the private indexes to serve. Without its key a private index stays unavailable. */
  readonly peeringKeys?: readonly SecretKey[];
  /** Compress replies for peers that accept it, where Node.js has zstd (22.15 and later). On by default. */
  readonly compression?: boolean;
  /** Who this server is to its peers. A new identity by default. */
  readonly identity?: Identity;
  /** Milliseconds after which an idle or stuck connection closes. The default is 10,000. */
  readonly timeout?: number;
}

const MAX_CONNECTIONS = 64;
const MAX_PER_HOST = 16;
const OUTBOARD_BYTES = 64 * 1024 * 1024;
const HEADS_FRESH = 500;
/** Milliseconds to spend on a batch. The reader asks again for the rest, before it gives up waiting. */
const GATHERING = 1000;
const EMPTY = new Uint8Array(0);
/** The length in a request header has 48 bits. */
const LENGTH = (1n << 48n) - 1n;

/** What one kind of session can see: the public store, or the realm of one peering key. */
class Scope {
  #outboards = new Map<string, Promise<Outboard | undefined>>();
  #used = 0;
  #heads = new Map<string, AnnouncedHead>();
  #versions = new Map<string, Version>();
  // Not by the time of day: after that is set back, old heads would count as fresh.
  #refreshed = -Infinity;
  #refreshing: Promise<void> | undefined;

  constructor(
    readonly store: Store,
    readonly key?: SecretKey,
  ) {}

  /** Look for versions published since the last time. */
  async refresh(): Promise<void> {
    if (performance.now() - this.#refreshed < HEADS_FRESH) return;
    this.#refreshing ??= this.load().finally(() => {
      this.#refreshed = performance.now();
      this.#refreshing = undefined;
    });
    await this.#refreshing;
  }

  private async load(): Promise<void> {
    const heads = new Map<string, AnnouncedHead>();
    const versions = new Map<string, Version>();
    const known = new Map(
      [...this.#versions].map(([token, version]) => [version.hash, [token, version]] as const),
    );
    for (const { index, version: id, sequence } of await this.store.heads()) {
      const topic = alias(fromHex(index), this.key);
      const sealed = toHex(sealHead(topic, sequence, fromHex(id)));
      heads.set(toHex(topicOf(topic)), { sequence, sealed });
      const same = known.get(id);
      if (same) {
        versions.set(same[0], same[1]);
        continue;
      }
      const bytes = await readObject(this.store, id, MAX_OBJECT);
      if (!bytes) continue;
      const token = derive('nova partitions v3', alias(fromHex(id), this.key));
      versions.set(toHex(token), Version.decode(bytes));
    }
    this.#heads = heads;
    this.#versions = versions;
  }

  head(topic: string): AnnouncedHead | undefined {
    return this.#heads.get(topic);
  }

  version(token: string): Version | undefined {
    return this.#versions.get(token);
  }

  /** The objects with these hashes in the same order, as many as fit into a reply. */
  async batch(hashes: Uint8Array): Promise<Uint8Array> {
    const ids = Array.from({ length: hashes.length / 32 }, (_, i) =>
      toHex(hashes.subarray(i * 32, i * 32 + 32)),
    );
    const parts: Uint8Array[] = [];
    const begun = performance.now();
    let size = 0;
    const read = (id: string) => readObject(this.store, id, RANGE).catch(() => undefined);
    for await (const object of mapAhead(ids, 8, read)) {
      const length = 4 + (object?.length ?? 0);
      if (size > 0 && (size + length > MAX_ENCODED || performance.now() - begun > GATHERING)) break;
      parts.push(be32(object?.length ?? ABSENT), object ?? EMPTY);
      size += length;
    }
    return concat(...parts);
  }

  async object(id: string): Promise<Uint8Array | undefined> {
    const data = await readObject(this.store, id, RANGE);
    return data && this.encode(id, data.length, 0, data.length);
  }

  async encode(
    id: string,
    size: number,
    start: number,
    length: number,
  ): Promise<Uint8Array | undefined> {
    const outboard = await this.outboard(id, size);
    if (!outboard) return undefined;
    return encodeRange(outboard, (at, count) => this.store.read(id, at, count), start, length);
  }

  private outboard(id: string, size: number): Promise<Outboard | undefined> {
    let found = this.#outboards.get(id);
    if (found) this.#outboards.delete(id);
    else {
      found = this.measure(id, size);
      found.catch(() => this.#outboards.delete(id));
    }
    // The last one in the map was used last.
    this.#outboards.set(id, found);
    return found;
  }

  private async measure(id: string, size: number): Promise<Outboard | undefined> {
    const root = fromHex(id);
    const outboard = await Outboard.create(size, (at, count) => this.store.read(id, at, count));
    const intact =
      size > GROUP ? outboard.matches(root) : equal(hash(await this.store.read(id, 0, size)), root);
    if (!intact) return undefined;
    this.#used += outboard.bytes;
    for (const [old, value] of this.#outboards) {
      if (this.#used <= OUTBOARD_BYTES) break;
      if (old === id) continue;
      this.#outboards.delete(old);
      this.#used -= (await value.catch(() => undefined))?.bytes ?? 0;
    }
    return outboard;
  }
}

/** A running server. Close it when you are done, or use `await using`. */
export class Server implements AsyncDisposable {
  readonly #public: Scope;
  readonly #private = new Map<string, Scope>();
  readonly #keys: readonly SecretKey[];
  readonly #identity: Identity;
  readonly #tcp: TcpServer;
  readonly #sockets = new Map<Socket, string>();
  readonly #secret = randomBytes(32);
  #identifying = 0;
  #discovery: Discovery | undefined;
  #timer: NodeJS.Timeout | undefined;
  #closed = false;

  private constructor(
    store: Store,
    private readonly options: ServeOptions,
  ) {
    this.#keys = options.peeringKeys ?? [];
    this.#identity = options.identity ?? new Identity();
    this.#public = new Scope(store);
    for (const key of this.#keys) {
      const mark = peeringCommitment(key);
      this.#private.set(mark, new Scope(store.realm(mark), key));
    }
    this.#tcp = createServer((socket) => {
      this.accept(socket);
    });
  }

  /** @internal */
  static async start(store: Store, options: ServeOptions): Promise<Server> {
    const { host = '0.0.0.0', port = 0, udpPort = 0, lan = false, seeds = [] } = options;
    if (lan && host.startsWith('127.')) {
      throw new InvalidArgumentError('A server on a loopback address cannot use the local network');
    }
    const server = new Server(store, options);
    try {
      await server.refresh();
      await new Promise<void>((resolve, reject) => {
        server.#tcp.once('error', (cause) => {
          reject(new NetworkError(`Cannot listen on ${host}:${port}`, { cause }));
        });
        server.#tcp.listen(port, host, resolve);
      });
      server.#discovery = await Discovery.start({
        session: server.#identity.session,
        tcpPort: server.port,
        udpPort,
        host,
        lan,
        seeds: seeds.map(parseAddress),
        onPeer: () => undefined,
        identify: (address) => server.identify(address),
        ticketKey: (name) => server.ticketKey(name),
        head: (topic) => server.announced(topic),
      });
      server.#timer = setInterval(() => {
        void server.refresh().catch(() => undefined);
      }, 2000);
      server.#timer.unref();
      return server;
    } catch (error) {
      await server.close();
      throw error;
    }
  }

  /** The TCP port that serves files. */
  get port(): number {
    return (this.#tcp.address() as AddressInfo).port;
  }

  /** The UDP port for discovery. Others can name it as their seed. */
  get udpPort(): number {
    return this.#discovery!.port;
  }

  /** The address it listens on, such as `127.0.0.1:4000`. */
  get address(): string {
    return formatAddress({ host: (this.#tcp.address() as AddressInfo).address, port: this.port });
  }

  get peerId(): string {
    return this.#identity.peerId;
  }

  private get scopes(): Scope[] {
    return [this.#public, ...this.#private.values()];
  }

  private async refresh(): Promise<void> {
    await Promise.all(this.scopes.map((scope) => scope.refresh()));
  }

  private announced(topic: string): AnnouncedHead | undefined {
    for (const scope of this.scopes) {
      const head = scope.head(topic);
      if (head) return head;
    }
    return undefined;
  }

  private ticketKey(name: Uint8Array): Uint8Array {
    return keyed(this.#secret, name);
  }

  /** Connect to a peer that registered here, to see that it is who it says. */
  private async identify(address: PeerAddress): Promise<boolean> {
    if (this.#identifying >= 16) return false;
    this.#identifying += 1;
    const socket = connect({ host: address.host, port: address.port });
    try {
      const channel = await Channel.connect(socket, this.#identity, 3000);
      return channel.announced === address.session && channel.peerId !== this.peerId;
    } catch {
      return false;
    } finally {
      socket.destroy();
      this.#identifying -= 1;
    }
  }

  private accept(socket: Socket): void {
    const host = socket.remoteAddress ?? '';
    const local = host.startsWith('127.') || host === '::1' || host.startsWith('::ffff:127.');
    const same = [...this.#sockets.values()].filter((other) => other === host).length;
    if (this.#sockets.size >= MAX_CONNECTIONS || (!local && same >= MAX_PER_HOST)) {
      socket.on('error', () => undefined);
      socket.destroy();
      return;
    }
    this.#sockets.set(socket, host);
    socket.on('close', () => {
      this.#sockets.delete(socket);
    });
    // A failed connection concerns only the peer at its other end.
    this.converse(socket)
      .catch(() => undefined)
      .finally(() => {
        socket.destroy();
      });
  }

  private async converse(socket: Socket): Promise<void> {
    const channel = await Channel.accept(socket, this.#identity, this.options.timeout ?? 10_000);
    const codecs = (this.options.compression ?? true) ? CODECS : 0;
    const chooser = new Chooser();
    let scope = this.#public;
    for (let first = true; ; first = false) {
      const header = await channel.read(48);
      const [key, start, length] = [
        header.subarray(0, 32),
        readBe64(header, 32),
        readBe64(header, 40) & LENGTH,
      ];
      const [accepted, pace] = [header[40]! & codecs, header[41]!];
      if (start === PRIVATE) {
        if (!first || length !== 0n) return;
        const admitted = await channel.admit(key, this.#keys);
        if (!admitted) return;
        if (!admitted.publicScope) scope = this.#private.get(peeringCommitment(admitted.key))!;
        continue;
      }
      let reply: Uint8Array | undefined;
      if (start === RPC || start === BATCH) {
        if (length < 1n || length > 16_384n) return;
        if (start === BATCH && length % 32n !== 0n) return;
        const body = await channel.read(Number(length));
        reply = await (start === RPC ? this.call(scope, key, body) : scope.batch(body));
      } else if (start === TICKET) {
        const name = randomBytes(16);
        reply = concat(name, this.ticketKey(name));
      } else reply = await this.supply(scope, toHex(key), start, length);
      reply ??= EMPTY;
      const packed = accepted ? await chooser.shrink(toHex(key), reply, pace) : undefined;
      const prefix = be32(packed ? ZSTD * 2 ** 24 + packed.length : reply.length);
      await channel.write(prefix, packed ?? reply);
    }
  }

  private async supply(
    scope: Scope,
    id: string,
    start: bigint,
    length: bigint,
  ): Promise<Uint8Array | undefined> {
    const size = await scope.store.size(id);
    if (size === undefined) return undefined;
    if (length === 0n) {
      if (start !== 0n || size > RANGE) return undefined;
      const data = await scope.object(id);
      return data && concat(be64(size), data);
    }
    if (length > BigInt(RANGE) || start % 1024n !== 0n || start + length > BigInt(size)) {
      return undefined;
    }
    return scope.encode(id, size, Number(start), Number(length));
  }

  private async call(
    scope: Scope,
    token: Uint8Array,
    body: Uint8Array,
  ): Promise<Uint8Array | undefined> {
    let request: Cbor;
    try {
      request = decode(body);
    } catch {
      return undefined;
    }
    await scope.refresh();
    if (request === 'Head') {
      const head = scope.head(toHex(token));
      return head && encode({ seq: head.sequence, sealed: head.sealed });
    }
    const version = scope.version(toHex(token));
    if (!version || !isMap(request) || !('Have' in request)) return undefined;
    try {
      const fields = Fields.of(request['Have'], 'The request', ['nonce', 'prefix', 'content']);
      const prefix = fields.text('prefix');
      if (fields.bytes('nonce').length !== 16 || !/^[0-9a-f]{0,32}$/.test(prefix)) return undefined;
      const positions = await this.inventory(scope, version, prefix, fields.bool('content'));
      return positions && encode({ positions, proof: keyed(fromHex(version.hash), body) });
    } catch {
      return undefined;
    }
  }

  /** Which items of a leaf are here. */
  private async inventory(
    scope: Scope,
    version: Version,
    prefix: string,
    content: boolean,
  ): Promise<Uint8Array | undefined> {
    const { store } = scope;
    const objects: Objects = {
      async object(id) {
        const data = await readObject(store, id, MAX_OBJECT);
        if (!data) throw new UnavailableError('This server does not have the object');
        return data;
      },
    };
    const isPrivate = version.peering !== undefined || version.encryption !== undefined;
    const bytes = await objects.object(version.directory);
    const directory = decodeDirectory(bytes, version.count, isPrivate);
    const link = content ? directory.content : directory.metadata;
    const leaf = await findLeaf(objects, link, prefix, content);
    if (!leaf) return undefined;
    const held: number[] = [];
    for (const [i, item] of leaf.entries()) {
      const id =
        item.kind === 'file' ? item.manifest : item.kind === 'range' ? item.root : undefined;
      if (id !== undefined && (await store.size(id)) !== undefined) held.push(i);
    }
    return Uint8Array.from(held);
  }

  /** Stop listening and close all connections. */
  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    clearInterval(this.#timer);
    this.#discovery?.close();
    const stopped = new Promise<void>((resolve) => {
      this.#tcp.close(() => {
        resolve();
      });
    });
    for (const socket of this.#sockets.keys()) socket.destroy();
    await stopped;
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

/**
 * Serve everything in a store to Nova peers, including versions published later.
 *
 * Everything in the public part of the store is available to anyone who can connect and knows a hash.
 */
export const serve = (store: Store, options: ServeOptions = {}): Promise<Server> =>
  Server.start(store, options);
