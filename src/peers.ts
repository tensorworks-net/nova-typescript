import { connect, isIPv6 } from 'node:net';
import { RANGE, decodeRange, derive, keyed } from './blake3.js';
import { fromHex, le64, parseHex, readBe32, readBe64, toHex } from './bytes.js';
import { Fields, decode, encode } from './cbor.js';
import { Channel, RPC, request, type Identity } from './channel.js';
import {
  InvalidArgumentError,
  NetworkError,
  NovaError,
  ProtocolError,
  UnavailableError,
  VerificationError,
} from './errors.js';
import { alias, type SecretKey } from './secrets.js';
import { MAX_SEQUENCE } from './version.js';
import { verifyObject } from './tree.js';

/** Where a peer serves files over TCP. */
export interface PeerAddress {
  readonly host: string;
  readonly port: number;
  /** Refuse to talk to any other peer at this address. */
  readonly peerId?: string;
  /** @internal The session announced in discovery. */
  readonly session?: bigint;
}

/** Parse `host:port` or `[ipv6]:port`. */
export function parseAddress(text: string): PeerAddress {
  const match = /^(?:\[([^\]]+)\]|([^:\s]+)):(\d{1,5})$/.exec(text.trim());
  const port = Number(match?.[3]);
  if (!match || port < 1 || port > 65_535) {
    throw new InvalidArgumentError(`${JSON.stringify(text)} is not an address like 192.0.2.1:4000`);
  }
  return { host: match[1] ?? match[2]!, port };
}

export const formatAddress = ({ host, port }: PeerAddress): string =>
  isIPv6(host) ? `[${host}]:${port}` : `${host}:${port}`;

const MAX_WHOLE = RANGE;
const MAX_ENCODED = RANGE + 65_536;
const PER_PEER = 4;
const HEAD_REQUEST = encode('Head');

export const topicOf = (id: Uint8Array): Uint8Array => derive('nova gossip topic v1', id);

/** Hide or reveal a version hash in an announcement. */
export function sealHead(id: Uint8Array, sequence: number, version: Uint8Array): Uint8Array {
  const pad = keyed(derive('nova gossip head v1', id), le64(sequence));
  return version.map((byte, i) => byte ^ pad[i]!);
}

class Peer {
  readonly idle: Channel[] = [];
  open = 0;
  readonly waiting: (() => void)[] = [];
  failures = 0;
  retryAt = 0;

  constructor(readonly address: PeerAddress) {}
}

/** Runs requests over a set of peers and only returns what it has checked. */
export class PeerPool {
  readonly #peers = new Map<string, Peer>();
  readonly #channels = new Set<Channel>();
  #turn = 0;
  #closed = false;

  constructor(
    private readonly options: {
      readonly identity: Identity;
      readonly timeout: number;
      readonly peering?: SecretKey | undefined;
    },
  ) {}

  add(address: PeerAddress): void {
    const key = formatAddress(address);
    const known = this.#peers.get(key);
    // A restarted peer announces a new session at the same address.
    if (!known || (address.session !== undefined && known.address.session !== address.session)) {
      if (known?.address.peerId !== undefined) return;
      this.#peers.set(key, new Peer(address));
    }
  }

  get addresses(): PeerAddress[] {
    return [...this.#peers.values()].map((peer) => peer.address);
  }

  /** The same peers under other keys. */
  withKey(peering: SecretKey | undefined): PeerPool {
    const pool = new PeerPool({ ...this.options, peering });
    for (const address of this.addresses) pool.add(address);
    return pool;
  }

  private get closing(): boolean {
    return this.#closed;
  }

  close(): void {
    this.#closed = true;
    for (const channel of this.#channels) channel.close();
  }

  private async dial(peer: Peer, signal: AbortSignal | undefined): Promise<Channel> {
    const { address } = peer;
    const { identity, timeout, peering } = this.options;
    const socket = connect({ host: address.host, port: address.port });
    const abort = (): void => {
      socket.destroy();
    };
    signal?.addEventListener('abort', abort, { once: true });
    try {
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => {
          reject(new NetworkError(`${formatAddress(address)} did not answer in time`));
        }, timeout);
        socket.once('connect', () => {
          clearTimeout(timer);
          resolve();
        });
        const fail = (cause?: Error): void => {
          clearTimeout(timer);
          reject(new NetworkError(`Cannot connect to ${formatAddress(address)}`, { cause }));
        };
        socket.once('error', fail);
        socket.once('close', () => {
          fail();
        });
      });
      const channel = await Channel.connect(socket, identity, timeout);
      if (
        (address.peerId !== undefined && address.peerId !== channel.peerId) ||
        (address.session !== undefined && address.session !== channel.announced)
      ) {
        throw new ProtocolError(`${formatAddress(address)} is a different peer now`);
      }
      if (peering) await channel.join(peering, false);
      return channel;
    } catch (error) {
      socket.destroy();
      throw error;
    } finally {
      signal?.removeEventListener('abort', abort);
    }
  }

  /** Send one request and return the reply. Empty means that the peer has no answer. */
  private async exchange(
    peer: Peer,
    data: Uint8Array,
    limit: number,
    signal: AbortSignal | undefined,
  ): Promise<Uint8Array> {
    signal?.throwIfAborted();
    while (peer.open >= PER_PEER) await new Promise<void>((resolve) => peer.waiting.push(resolve));
    peer.open += 1;
    try {
      for (;;) {
        signal?.throwIfAborted();
        if (this.#closed) throw new NetworkError('The client is closed');
        let channel = peer.idle.pop();
        const reused = channel !== undefined;
        if (channel?.closed) {
          this.#channels.delete(channel);
          continue;
        }
        const abort = (): void => {
          channel?.close();
        };
        try {
          channel ??= await this.dial(peer, signal);
          this.#channels.add(channel);
          // Closing marks this while the connection was being made.
          if (this.closing || signal?.aborted) channel.close();
          signal?.addEventListener('abort', abort, { once: true });
          await channel.write(data);
          const length = readBe32(await channel.read(4));
          if (length > limit) throw new ProtocolError('A peer sent a reply that is too long');
          const reply = await channel.read(length);
          peer.idle.push(channel);
          peer.failures = 0;
          peer.retryAt = 0;
          return reply;
        } catch (error) {
          channel?.close();
          if (channel) this.#channels.delete(channel);
          signal?.throwIfAborted();
          // Peers close idle connections, so that only counts on a new one.
          if (reused && error instanceof NetworkError) continue;
          this.penalize(peer);
          throw error;
        } finally {
          signal?.removeEventListener('abort', abort);
        }
      }
    } finally {
      peer.open -= 1;
      peer.waiting.shift()?.();
    }
  }

  private penalize(peer: Peer): void {
    peer.failures += 1;
    peer.retryAt = Date.now() + 1000 * 2 ** Math.min(peer.failures, 6);
  }

  /** Ask one peer after the other until an answer passes `check`. */
  private async first<T>(
    what: string,
    data: Uint8Array,
    limit: number,
    signal: AbortSignal | undefined,
    check: (reply: Uint8Array) => T,
  ): Promise<T> {
    const now = Date.now();
    const all = [...this.#peers.values()];
    const turn = all.length > 0 ? this.#turn++ % all.length : 0;
    // Take turns, so that several requests at once spread over the peers. Peers that failed come last.
    const order = [...all.slice(turn), ...all.slice(0, turn)].sort(
      (a, b) => Number(a.retryAt > now) - Number(b.retryAt > now),
    );
    const errors: unknown[] = [];
    for (const peer of order) {
      try {
        const reply = await this.exchange(peer, data, limit, signal);
        if (reply.length === 0) continue;
        try {
          return check(reply);
        } catch (error) {
          this.penalize(peer);
          throw error;
        }
      } catch (error) {
        signal?.throwIfAborted();
        if (!(error instanceof NovaError)) throw error;
        errors.push(error);
      }
    }
    const why =
      all.length === 0
        ? 'there are no peers to ask'
        : `${all.length} asked, ${errors.length} failed`;
    const cause = errors.length > 0 ? new AggregateError(errors) : undefined;
    const damaged = errors.find((error) => error instanceof VerificationError);
    if (damaged && errors.length === all.length) throw damaged;
    throw new UnavailableError(`No peer supplied ${what} (${why})`, { cause });
  }

  object(id: string, signal?: AbortSignal): Promise<Uint8Array> {
    const root = fromHex(id);
    return this.first(`object ${id}`, request(root, 0, 0), 8 + MAX_ENCODED, signal, (reply) => {
      const size = Number(readBe64(reply));
      if (reply.length < 8 || size > MAX_WHOLE) throw new ProtocolError('A peer sent a bad object');
      return verifyObject(id, decodeRange(root, size, 0, size, reply.subarray(8)));
    });
  }

  range(
    root: string,
    size: number,
    start: number,
    length: number,
    signal?: AbortSignal,
  ): Promise<Uint8Array> {
    const id = fromHex(root);
    const what = `bytes ${start} to ${start + length} of ${root}`;
    return this.first(what, request(id, start, length), MAX_ENCODED, signal, (reply) =>
      decodeRange(id, size, start, length, reply),
    );
  }

  /** What every peer says is the newest version of an index. These are hints until verified. */
  async heads(
    index: string,
    signal?: AbortSignal,
  ): Promise<{ version: string; sequence: number }[]> {
    const id = alias(fromHex(index), this.options.peering);
    const data = request(topicOf(id), RPC, HEAD_REQUEST.length, HEAD_REQUEST);
    const found = new Map<string, { version: string; sequence: number }>();
    const ask = async (peer: Peer): Promise<void> => {
      const reply = await this.exchange(peer, data, 16_384, signal);
      if (reply.length === 0) return;
      const fields = Fields.of(decode(reply), 'The head', ['seq', 'sealed']);
      const sequence = fields.uint('seq', MAX_SEQUENCE);
      const sealed = parseHex(fields.text('sealed'), 32);
      if (!sealed) return;
      const version = toHex(sealHead(id, sequence, sealed));
      // By both, so that a wrong number from one peer does not replace the right one from another.
      found.set(`${sequence} ${version}`, { version, sequence });
    };
    await Promise.allSettled([...this.#peers.values()].map(ask));
    signal?.throwIfAborted();
    return [...found.values()];
  }
}
