import { Identity } from './channel.js';
import { Discovery } from './discovery.js';
import {
  ConflictError,
  InvalidArgumentError,
  NovaError,
  PermissionError,
  VerificationError,
} from './errors.js';
import { Library, ancestry, loadChain } from './library.js';
import { NovaIndex } from './nova-index.js';
import { parseInvite, parseUrl } from './links.js';
import { PeerPool, parseAddress, type PeerAddress } from './peers.js';
import { checkKeys, peeringCommitment, type IndexKeys, type SecretKey } from './secrets.js';
import type { Store } from './store.js';
import { Version } from './version.js';

export interface ClientOptions {
  /** Peers to ask, such as `192.0.2.1:4000`. */
  readonly peers?: readonly (string | PeerAddress)[];
  /** UDP addresses of seeds that introduce other peers. */
  readonly seeds?: readonly string[];
  /** Find peers on the local network. Off by default. */
  readonly lan?: boolean;
  /** Read objects from here before asking peers, and keep the small ones that peers supply. */
  readonly store?: Store;
  /** Milliseconds to wait for a peer that stopped answering. The default is 10,000. */
  readonly timeout?: number;
  /** Milliseconds to wait for the first peers from seeds and the local network. The default is 4,000. */
  readonly discoveryTime?: number;
  /** Let peers compress what they send, where Node.js has zstd (22.15 and later). On by default. */
  readonly compression?: boolean;
  /** Who this client is to its peers. A new identity by default. */
  readonly identity?: Identity;
}

export interface OpenOptions extends IndexKeys {
  /**
   * The founding public key that you expect, checked with the publisher over another channel. A valid
   * signature alone only says that somebody signed.
   */
  readonly trustedSigner?: string;
  /**
   * The hash of the last version you accepted. The result continues from it, so nobody can show you an
   * older version or another history.
   */
  readonly since?: string;
  readonly signal?: AbortSignal;
}

/**
 * Follows indexes and downloads from them. Close it when you are done, or use `await using`.
 *
 * The public internet search of the Nova app (its DHT) is not part of this library: name peers or seeds,
 * or turn on `lan`.
 */
export class Client implements AsyncDisposable {
  readonly #options: ClientOptions;
  readonly #identity: Identity;
  readonly #pool: PeerPool;
  readonly #pools = new Map<string, PeerPool>();
  #discovery: Promise<Discovery> | undefined;
  #ready: Promise<void> | undefined;
  #closed = false;

  constructor(options: ClientOptions = {}) {
    this.#options = options;
    this.#identity = options.identity ?? new Identity();
    this.#pool = new PeerPool({
      identity: this.#identity,
      timeout: options.timeout ?? 10_000,
      compression: options.compression ?? true,
    });
    for (const peer of options.peers ?? []) this.addPeer(peer);
  }

  /** Add a peer while the client runs. */
  addPeer(peer: string | PeerAddress): void {
    const address = typeof peer === 'string' ? parseAddress(peer) : peer;
    for (const pool of [this.#pool, ...this.#pools.values()]) pool.add(address);
  }

  /** The peers known so far. */
  get peers(): readonly PeerAddress[] {
    return this.#pool.addresses;
  }

  /** Wait until seeds and the local network had time to answer. `open` does this by itself. */
  ready(): Promise<void> {
    return (this.#ready ??= this.discover());
  }

  private async discover(): Promise<void> {
    const { seeds = [], lan = false, discoveryTime = 4000 } = this.#options;
    if (this.#closed || (seeds.length === 0 && !lan)) return;
    let found = (): void => undefined;
    const answered = new Promise<void>((resolve) => (found = resolve));
    this.#discovery = Discovery.start({
      session: this.#identity.session,
      udpPort: 0,
      host: '0.0.0.0',
      lan,
      seeds: seeds.map(parseAddress),
      // A seed answers the second registration at the latest, once it has seen a reply to its challenge.
      interval: 1100,
      onPeer: (address) => {
        this.addPeer(address);
      },
      onSeed: () => {
        if (!lan) found();
      },
    });
    const discovery = await this.#discovery;
    discovery.unref();
    let timer: NodeJS.Timeout | undefined;
    await Promise.race([
      answered,
      new Promise((resolve) => (timer = setTimeout(resolve, discoveryTime))),
    ]);
    clearTimeout(timer);
  }

  private pool(peering: SecretKey | undefined): PeerPool {
    if (!peering) return this.#pool;
    const mark = peeringCommitment(peering);
    let pool = this.#pools.get(mark);
    if (!pool) this.#pools.set(mark, (pool = this.#pool.withKey(peering)));
    return pool;
  }

  /**
   * Open an index by its ID, a `nova:` URL or an invite, and find its newest version.
   *
   * Every signature back to the first version is checked. A `nova:version:` URL opens exactly that version.
   * Fails with a {@link ConflictError} if peers have two signed histories that do not continue each other.
   */
  async open(reference: string, options: OpenOptions = {}): Promise<NovaIndex> {
    const { trustedSigner, since, signal } = options;
    if (this.#closed) throw new InvalidArgumentError('This client is closed');
    const url = parseUrl(reference);
    const exact = url?.kind === 'version';
    const invite = url
      ? { version: url.kind === 'index' ? url.index : url.version, keys: {} as IndexKeys }
      : parseInvite(reference);
    const keys: IndexKeys = {
      peering: options.peering ?? invite.keys.peering,
      encryption: options.encryption ?? invite.keys.encryption,
    };
    await this.ready();
    const { store } = this.#options;
    const realm = keys.peering ? store?.realm(peeringCommitment(keys.peering)) : store;
    const pool = this.pool(keys.peering);
    const library = new Library(realm, pool);

    const accept = (version: Version): void => {
      if (trustedSigner !== undefined && version.signer !== trustedSigner.toLowerCase()) {
        throw new PermissionError(
          'This index was founded with a different key than the trusted one',
        );
      }
      checkKeys(keys, version);
    };
    let version = Version.decode(await library.object(invite.version, signal));
    accept(version);
    if (url?.kind === 'index' && version.indexId !== url.index) {
      throw new VerificationError('The URL names a version where it should name an index');
    }
    if (exact) await loadChain(library, version, since, signal);
    else {
      if (since !== undefined && since !== version.hash) {
        const known = Version.decode(await library.object(since, signal));
        if (known.indexId !== version.indexId) {
          throw new InvalidArgumentError('`since` is a version of a different index');
        }
        // An invite can name a version after or before the accepted one.
        if (version.sequence > known.sequence) await loadChain(library, version, since, signal);
        else {
          await loadChain(
            library,
            known,
            version.index === undefined ? undefined : version.hash,
            signal,
          );
          version = known;
        }
      } else if (since === undefined) await loadChain(library, version, undefined, signal);
      version = await this.newest(library, pool, realm, version, signal);
    }
    return NovaIndex.load({ version, keys, library, signal });
  }

  /**
   * The newest version that continues `base`. Heads of peers are only hints, so one that does not hold up is
   * skipped. Two valid histories are a fork that only the publishers can resolve, and the longer one has no
   * better claim.
   */
  private async newest(
    library: Library,
    pool: PeerPool,
    store: Store | undefined,
    base: Version,
    signal: AbortSignal | undefined,
  ): Promise<Version> {
    const heads = await pool.heads(base.indexId, signal);
    const own = (await store?.heads())?.find((head) => head.index === base.indexId);
    if (own) heads.push(own);
    heads.sort((a, b) => b.sequence - a.sequence);
    let newest = base;
    // The chosen version and those before it, which other peers may still have as their newest.
    let known = new Set([base.hash]);
    for (const head of heads) {
      if (head.sequence < base.sequence || known.has(head.version)) continue;
      let version: Version;
      let chain: Set<string>;
      try {
        version = Version.decode(await library.object(head.version, signal));
        if (version.sequence !== head.sequence || version.indexId !== base.indexId) continue;
        chain = await ancestry(library, version, base.hash, signal);
      } catch (error) {
        signal?.throwIfAborted();
        if (!(error instanceof NovaError)) throw error;
        continue;
      }
      if (newest !== base || !chain.has(base.hash)) {
        throw new ConflictError(
          'Peers have two signed histories of this index. Its publishers have to agree on one',
        );
      }
      newest = version;
      known = chain;
    }
    return newest;
  }

  /** Close all connections. Indexes opened with this client stop working. */
  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    for (const pool of [this.#pool, ...this.#pools.values()]) pool.close();
    (await this.#discovery?.catch(() => undefined))?.close();
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}
