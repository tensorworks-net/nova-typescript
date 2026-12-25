// Discovery over UDP: introductions by a seed, and announcements on the local network.
import { createSocket, type RemoteInfo, type Socket } from 'node:dgram';
import { lookup } from 'node:dns/promises';
import { isIPv4 } from 'node:net';
import { networkInterfaces } from 'node:os';
import { be64, concat, parseHex, randomU64, toHex } from './bytes.js';
import { keyed } from './blake3.js';
import { NetworkError } from './errors.js';
import type { PeerAddress } from './peers.js';

const MAGIC = 'NOVA3';
const PORT = 47_474;
const GROUP = '239.255.42.99';
const INTERVAL = 2000;
const FRESH = 8000;
/** Before every time of `performance.now()`, which starts at 0 with the process. */
const NEVER = -Infinity;
const MAX_PEERS = 1024;
const MAX_CONTACTS = 8;

const hex64 = (n: bigint): string => n.toString(16).padStart(16, '0');
const U64 = 1n << 64n;

function parseU64(text: string | undefined): bigint | undefined {
  if (text === undefined || !/^\d{1,20}$/.test(text)) return undefined;
  const n = BigInt(text);
  return n < U64 ? n : undefined;
}

function parsePort(text: string | undefined): number | undefined {
  const port = text !== undefined && /^\d{1,5}$/.test(text) ? Number(text) : 0;
  return port >= 1 && port <= 65_535 ? port : undefined;
}

const parseSession = (text: string | undefined): bigint | undefined =>
  text !== undefined && /^[0-9a-fA-F]{16}$/.test(text) ? BigInt(`0x${text}`) : undefined;

/** How a peer proves in later answers that it is the one a connection identified. */
export function ticketSeal(key: Uint8Array, session: bigint, challenge: bigint): Uint8Array {
  return keyed(key, concat(be64(session), be64(challenge))).subarray(0, 16);
}

export interface AnnouncedHead {
  readonly sequence: number;
  readonly sealed: string;
}

export interface DiscoveryOptions {
  readonly session: bigint;
  /** Where this process serves, if it does. */
  readonly tcpPort?: number | undefined;
  /** 0 picks a free port. A fixed port lets others use this process as their seed. */
  readonly udpPort: number;
  readonly host: string;
  readonly lan: boolean;
  readonly seeds: readonly PeerAddress[];
  readonly interval?: number;
  onPeer(address: PeerAddress): void;
  onSeed?(): void;
  /** Check that a peer serves at an address before introducing it to others. */
  identify?(address: PeerAddress): Promise<boolean>;
  ticketKey?(name: Uint8Array): Uint8Array;
  head?(topic: string): AnnouncedHead | undefined;
}

interface Contact {
  readonly session: bigint;
  readonly port: number;
  readonly lan: boolean;
  challenge: bigint;
  challengedAt: number;
  answeredAt: number;
  joinedAt: number;
  nonce: string | undefined;
  verified: boolean;
  checking: boolean;
}

const isLocal = (host: string): boolean => host.startsWith('127.') || host.startsWith('169.254.');

export class Discovery {
  readonly #socket: Socket;
  #listener: Socket | undefined;
  #timer: NodeJS.Timeout | undefined;
  #turn = 0;
  #closed = false;
  readonly #contacts = new Map<string, Contact>();
  readonly #pending = new Map<string, { nonce: string; at: number }[]>();
  readonly #joined = new Set<string>();

  private constructor(private readonly options: DiscoveryOptions) {
    this.#socket = createSocket('udp4');
  }

  static async start(options: DiscoveryOptions): Promise<Discovery> {
    const discovery = new Discovery(options);
    try {
      await discovery.open();
    } catch (error) {
      discovery.close();
      throw new NetworkError('Cannot open the UDP port for discovery', { cause: error });
    }
    return discovery;
  }

  get port(): number {
    return this.#socket.address().port;
  }

  private async open(): Promise<void> {
    const { host, udpPort, lan, seeds, interval = INTERVAL } = this.options;
    await bind(this.#socket, udpPort, isIPv4(host) ? host : '0.0.0.0');
    this.#socket.on('message', (data, from) => {
      this.receive(data, from, false);
    });
    if (lan) {
      this.#socket.setBroadcast(true);
      this.#socket.setMulticastTTL(1);
      const listener = createSocket({ type: 'udp4', reuseAddr: true });
      this.#listener = listener;
      await bind(listener, PORT, '0.0.0.0');
      for (const { address } of interfaces()) {
        try {
          listener.addMembership(GROUP, address);
        } catch {
          // An interface without multicast still gets broadcasts.
        }
      }
      listener.on('message', (data, from) => {
        this.receive(data, from, true);
      });
    }
    const addresses: PeerAddress[] = [];
    for (const seed of seeds) {
      const { address } = await lookup(seed.host, 4).catch((cause: unknown) => {
        throw new NetworkError(`Cannot find the seed ${seed.host}`, { cause });
      });
      addresses.push({ host: address, port: seed.port });
    }
    const tick = (): void => {
      this.announce();
      for (const seed of addresses) this.join(seed);
      const old = performance.now() - 4 * FRESH;
      for (const [key, contact] of this.#contacts) {
        if (Math.max(contact.answeredAt, contact.challengedAt) < old) this.#contacts.delete(key);
      }
    };
    tick();
    this.#timer = setInterval(tick, interval);
  }

  /** Let the process end while this is still open. */
  unref(): void {
    this.#timer?.unref();
    this.#socket.unref();
    this.#listener?.unref();
  }

  close(): void {
    if (this.#closed) return;
    this.#closed = true;
    clearInterval(this.#timer);
    this.#socket.close();
    this.#listener?.close();
  }

  private send(message: string, port: number, host: string): void {
    if (this.#closed) return;
    this.#socket.send(message, port, host, () => {
      // UDP is best effort, and the next round tries again.
    });
  }

  private message(kind: string, ...rest: (string | number | bigint)[]): string {
    return [MAGIC, kind, hex64(this.options.session), ...rest].join(' ');
  }

  private announce(): void {
    const { lan, tcpPort } = this.options;
    if (!lan || tcpPort === undefined) return;
    const hello = this.message('HELLO', tcpPort);
    // By turns, for networks that drop one of the two.
    const turn = this.#turn++;
    for (const { address, broadcast } of interfaces()) {
      if (turn === 0 || turn % 2 === 1) {
        try {
          this.#socket.setMulticastInterface(address);
          this.send(hello, PORT, GROUP);
        } catch {
          // The interface went away.
        }
      }
      if (turn % 2 === 0) this.send(hello, PORT, broadcast);
    }
  }

  private join(seed: PeerAddress): void {
    const nonce = randomU64().toString();
    const key = `${seed.host}:${seed.port}`;
    const sent = this.#pending.get(key)?.filter((p) => p.at > performance.now() - INTERVAL) ?? [];
    this.#pending.set(key, [...sent, { nonce, at: performance.now() }]);
    // Without a server there is no port to name, and a seed then just cannot introduce this process.
    this.send(this.message('JOIN', this.options.tcpPort ?? this.port, nonce), seed.port, seed.host);
  }

  private receive(data: Buffer, from: RemoteInfo, shared: boolean): void {
    if (data.length > 2048) return;
    const [magic, kind, id, ...rest] = data.toString('latin1').trim().split(/\s+/);
    const session = parseSession(id);
    if (magic !== MAGIC || session === undefined || session === this.options.session) return;
    if (kind === 'WANT' && rest.length === 3) this.want(rest, from);
    else if (kind === 'HELLO' && shared && rest.length === 1) {
      const port = parsePort(rest[0]);
      if (port !== undefined) this.challenge(from, session, port, true, undefined);
    } else if (shared) return;
    else if (kind === 'PING' && (rest.length === 1 || rest.length === 2)) this.pong(rest, from);
    else if (kind === 'PONG' && (rest.length === 1 || rest.length === 2)) {
      this.answered(session, rest[0]!, from);
    } else if (kind === 'JOIN' && rest.length === 2) {
      const port = parsePort(rest[0]);
      const nonce = parseU64(rest[1])?.toString();
      if (port !== undefined && nonce !== undefined && this.options.identify) {
        this.challenge(from, session, port, false, nonce);
      }
    } else if (kind === 'PEERS') this.introduced(session, rest, from);
  }

  private pong([challenge, name]: readonly string[], from: RemoteInfo): void {
    const number = parseU64(challenge);
    if (number === undefined) return;
    const parts = [number.toString()];
    if (name !== undefined) {
      const ticket = parseHex(name, 16);
      if (!ticket) return;
      const key = this.options.ticketKey?.(ticket);
      if (key) parts.push(toHex(ticketSeal(key, this.options.session, number)));
    }
    this.send(this.message('PONG', ...parts), from.port, from.address);
  }

  private want([topic, seq, sealed]: readonly string[], from: RemoteInfo): void {
    const sequence = parseU64(seq);
    if (!parseHex(topic!, 32) || !parseHex(sealed!, 32) || sequence === undefined) return;
    const head = this.options.head?.(topic!.toLowerCase());
    if (head && BigInt(head.sequence) > sequence) {
      const reply = this.message('HAVE', topic!, head.sequence, head.sealed);
      this.send(reply, from.port, from.address);
    }
  }

  /** Check that an address is real before using or answering it. */
  private challenge(
    from: RemoteInfo,
    session: bigint,
    port: number,
    lan: boolean,
    nonce: string | undefined,
  ): void {
    const key = `${from.address}:${from.port}`;
    const now = performance.now();
    let contact = this.#contacts.get(key);
    if (contact?.session !== session || contact.port !== port) {
      if (!contact && this.#contacts.size >= MAX_PEERS) return;
      contact = {
        session,
        port,
        lan,
        challenge: 0n,
        challengedAt: NEVER,
        answeredAt: NEVER,
        joinedAt: NEVER,
        nonce: undefined,
        verified: false,
        checking: false,
      };
      this.#contacts.set(key, contact);
    }
    if (nonce !== undefined) {
      contact.nonce = nonce;
      contact.joinedAt = now;
      if (now - contact.answeredAt < FRESH) this.introduce(contact, from);
    }
    if (now - contact.answeredAt < INTERVAL || now - contact.challengedAt < 250) return;
    contact.challenge = randomU64();
    contact.challengedAt = now;
    this.send(this.message('PING', contact.challenge), from.port, from.address);
  }

  private answered(session: bigint, challenge: string, from: RemoteInfo): void {
    const contact = this.#contacts.get(`${from.address}:${from.port}`);
    if (
      contact?.session !== session ||
      contact.challengedAt === NEVER ||
      parseU64(challenge) !== contact.challenge ||
      performance.now() - contact.challengedAt > FRESH
    ) {
      return;
    }
    contact.challengedAt = NEVER;
    contact.answeredAt = performance.now();
    const address = { host: from.address, port: contact.port, session };
    if (contact.lan) this.options.onPeer(address);
    if (contact.joinedAt > NEVER) {
      this.introduce(contact, from);
      if (!contact.verified && !contact.checking && this.options.identify) {
        contact.checking = true;
        void this.options.identify(address).then((found) => {
          contact.verified = found;
          contact.checking = false;
        });
      }
    }
  }

  /** Answer a registration with other peers that registered here. */
  private introduce(contact: Contact, to: RemoteInfo): void {
    const { nonce } = contact;
    if (nonce === undefined || this.options.tcpPort === undefined) return;
    contact.nonce = undefined;
    const now = performance.now();
    const others = [...this.#contacts].filter(
      ([, other]) =>
        other !== contact &&
        other.verified &&
        now - other.answeredAt < FRESH &&
        now - other.joinedAt < FRESH,
    );
    others.sort(() => Math.random() - 0.5);
    const list = others
      .slice(0, MAX_CONTACTS)
      .map(([key, other]) => `${key}/${hex64(other.session)}/${other.port}`);
    const reply = this.message('PEERS', this.options.tcpPort, nonce, ...list);
    this.send(reply, to.port, to.address);
  }

  private introduced(session: bigint, rest: readonly string[], from: RemoteInfo): void {
    const key = `${from.address}:${from.port}`;
    const port = parsePort(rest[0]);
    const sent = this.#pending.get(key);
    const known = sent?.some((p) => p.nonce === rest[1] && p.at > performance.now() - INTERVAL);
    if (!known || port === undefined || rest.length > 2 + MAX_CONTACTS) return;
    this.#pending.delete(key);
    this.options.onPeer({ host: from.address, port, session });
    for (const text of rest.slice(2)) {
      const match = /^([\d.]+):(\d+)\/([0-9a-fA-F]{16})\/(\d+)$/.exec(text);
      const host = match?.[1] ?? '';
      const tcp = parsePort(match?.[4]);
      const theirs = parseSession(match?.[3]);
      if (!isIPv4(host) || tcp === undefined || theirs === undefined) continue;
      // A seed elsewhere has no business naming addresses of this machine.
      if ((isLocal(host) && !isLocal(from.address)) || theirs === this.options.session) continue;
      this.options.onPeer({ host, port: tcp, session: theirs });
    }
    this.#joined.add(key);
    if (this.#joined.size >= this.options.seeds.length) this.options.onSeed?.();
  }
}

function bind(socket: Socket, port: number, host: string): Promise<void> {
  return new Promise((resolve, reject) => {
    socket.once('error', reject);
    socket.bind(port, host, () => {
      socket.off('error', reject);
      socket.on('error', () => {
        // Such as a network that went away. Sending reports its own errors.
      });
      resolve();
    });
  });
}

function interfaces(): { address: string; broadcast: string }[] {
  const out: { address: string; broadcast: string }[] = [];
  for (const list of Object.values(networkInterfaces())) {
    for (const { family, internal, address, netmask } of list ?? []) {
      if (family !== 'IPv4' || internal || netmask === '255.255.255.255') continue;
      const mask = netmask.split('.').map(Number);
      const broadcast = address
        .split('.')
        .map((part, i) => Number(part) | (~mask[i]! & 255))
        .join('.');
      out.push({ address, broadcast });
    }
  }
  return out;
}
