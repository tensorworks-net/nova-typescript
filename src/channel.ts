import type { Socket } from 'node:net';
import { hash, keyed } from './blake3.js';
import {
  be16,
  be64,
  concat,
  equal,
  randomBytes,
  randomU64,
  readBe16,
  readBe64,
  toHex,
  utf8,
} from './bytes.js';
import { NetworkError, PermissionError, ProtocolError } from './errors.js';
import { SigningKey, verifySignature } from './keys.js';
import { Handshake, type Session } from './noise.js';
import type { SecretKey } from './secrets.js';

const HELLO = utf8('NOVAID03');
const TAG = 16;
const MAX_FRAME = 65_535;
const PROOF = 104;
const EMPTY = new Uint8Array(0);

// Special values in the `start` field of a request.
const MAX = (1n << 64n) - 1n;
export const RPC = MAX;
export const BLOCK = MAX - 1n;
export const PRIVATE = MAX - 2n;
export const TICKET = MAX - 3n;
export const BATCH = MAX - 4n;
/** Objects in one batch, at most. */
export const MAX_BATCH = 512;
/** In place of the size of an object that a peer does not have. */
export const ABSENT = 0xffff_ffff;

/** Bytes that arrived in pieces and are taken out in others. */
class ByteQueue {
  #parts: Uint8Array[] = [];
  size = 0;

  push(part: Uint8Array): void {
    this.#parts.push(part);
    this.size += part.length;
  }

  take(length: number): Uint8Array {
    this.size -= length;
    const first = this.#parts[0];
    if (first && first.length > length) {
      this.#parts[0] = first.subarray(length);
      return first.subarray(0, length);
    }
    const taken: Uint8Array[] = [];
    let [count, left] = [0, length];
    while (left > 0) {
      const part = this.#parts[count]!;
      if (part.length > left) {
        taken.push(part.subarray(0, left));
        this.#parts[count] = part.subarray(left);
        break;
      }
      taken.push(part);
      left -= part.length;
      count += 1;
    }
    this.#parts.splice(0, count);
    return taken.length === 1 ? taken[0]! : concat(...taken);
  }
}

/** Reads a socket on demand and stops the sender while nobody reads. */
class Wire {
  readonly #inbox = new ByteQueue();
  #error: Error | undefined;
  #wake: (() => void) | undefined;

  constructor(
    readonly socket: Socket,
    private readonly timeout: number,
  ) {
    socket.setNoDelay(true);
    socket.on('data', (data: Buffer) => {
      this.#inbox.push(data);
      if (this.#inbox.size > 1 << 21) socket.pause();
      this.#wake?.();
    });
    const fail = (error?: Error): void => {
      this.#error ??= new NetworkError('The peer closed the connection', { cause: error });
      this.#wake?.();
    };
    socket.on('error', fail);
    socket.on('close', () => {
      fail();
    });
    socket.on('end', () => {
      fail();
    });
  }

  get closed(): boolean {
    return this.#error !== undefined || this.socket.destroyed;
  }

  get buffered(): number {
    return this.#inbox.size;
  }

  async read(length: number): Promise<Uint8Array> {
    const deadline = performance.now() + this.timeout + length / 8;
    let seen = this.#inbox.size;
    let quiet = performance.now() + this.timeout;
    while (this.#inbox.size < length) {
      if (this.#error) throw this.#error;
      if (this.#inbox.size > seen) {
        seen = this.#inbox.size;
        quiet = performance.now() + this.timeout;
      }
      this.socket.resume();
      const wait = Math.min(quiet, deadline) - performance.now();
      let timer: NodeJS.Timeout | undefined;
      const timely = await new Promise<boolean>((resolve) => {
        this.#wake = () => {
          resolve(true);
        };
        timer = setTimeout(
          () => {
            resolve(false);
          },
          Math.max(0, wait),
        );
      });
      clearTimeout(timer);
      this.#wake = undefined;
      if (!timely) {
        this.socket.destroy();
        throw new NetworkError('The peer did not answer in time');
      }
    }
    return this.#inbox.take(length);
  }

  async write(data: Uint8Array): Promise<void> {
    if (this.#error) throw this.#error;
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(
        () => {
          this.socket.destroy();
          reject(new NetworkError('The peer stopped reading'));
        },
        this.timeout + data.length / 8,
      );
      this.socket.write(data, (error) => {
        clearTimeout(timer);
        if (error) reject(new NetworkError('The peer closed the connection', { cause: error }));
        else resolve();
      });
    });
  }
}

const ROLES = { server: utf8('nova server v2'), reader: utf8('nova reader v2') };

/** Who a peer is on the network. It has nothing to do with the keys that sign indexes. */
export class Identity {
  /** Announced with the peer ID, and renewed with every start. */
  readonly session: bigint;

  constructor(
    readonly key: SigningKey = SigningKey.generate(),
    session?: bigint,
  ) {
    this.session = session ?? randomU64();
  }

  get peerId(): string {
    return peerId(Buffer.from(this.key.publicKey, 'hex'));
  }

  /** @internal */
  proof(role: keyof typeof ROLES, session: Uint8Array): Uint8Array {
    const head = concat(be64(this.session), Buffer.from(this.key.publicKey, 'hex'));
    return concat(head, this.key.sign(concat(ROLES[role], session, head)));
  }
}

const peerId = (publicKey: Uint8Array): string => toHex(hash(publicKey));

function checkProof(
  role: keyof typeof ROLES,
  session: Uint8Array,
  proof: Uint8Array,
): { peerId: string; session: bigint } {
  const key = proof.subarray(8, 40);
  const signed = concat(ROLES[role], session, proof.subarray(0, 40));
  if (!verifySignature(key, signed, proof.subarray(40))) {
    throw new ProtocolError('The peer could not prove its ID');
  }
  return { peerId: peerId(key), session: readBe64(proof) };
}

/** An encrypted connection whose peer has proved its ID. */
export class Channel {
  readonly #inbox = new ByteQueue();

  private constructor(
    private readonly wire: Wire,
    private session: Session,
    private peer: { peerId: string; session: bigint },
  ) {}

  get peerId(): string {
    return this.peer.peerId;
  }

  /** The session that the peer announces in discovery. */
  get announced(): bigint {
    return this.peer.session;
  }

  get closed(): boolean {
    return this.wire.closed;
  }

  /** About how many bytes have arrived that nobody has read. */
  get buffered(): number {
    return this.#inbox.size + this.wire.buffered;
  }

  close(): void {
    this.wire.socket.destroy();
  }

  static async connect(socket: Socket, identity: Identity, timeout: number): Promise<Channel> {
    const wire = new Wire(socket, timeout);
    const handshake = new Handshake(HELLO);
    await wire.write(concat(HELLO, handshake.start()));
    const session = handshake.finish(await wire.read(32 + TAG));
    const channel = new Channel(wire, session, { peerId: '', session: 0n });
    channel.peer = checkProof('server', session.id, await channel.read(PROOF));
    await channel.write(identity.proof('reader', session.id));
    return channel;
  }

  static async accept(socket: Socket, identity: Identity, timeout: number): Promise<Channel> {
    const wire = new Wire(socket, timeout);
    const hello = await wire.read(HELLO.length + 32);
    if (!equal(hello.subarray(0, HELLO.length), HELLO)) {
      throw new ProtocolError('This is not a Nova connection');
    }
    const { reply, session } = new Handshake(HELLO).answer(hello.subarray(HELLO.length));
    await wire.write(reply);
    const channel = new Channel(wire, session, { peerId: '', session: 0n });
    await channel.write(identity.proof('server', session.id));
    channel.peer = checkProof('reader', session.id, await channel.read(PROOF));
    return channel;
  }

  async read(length: number): Promise<Uint8Array> {
    while (this.#inbox.size < length) {
      const size = readBe16(await this.wire.read(2));
      if (size <= TAG) throw new ProtocolError('The peer sent an empty frame');
      this.#inbox.push(this.session.receive.decrypt(await this.wire.read(size)));
    }
    return this.#inbox.take(length);
  }

  /** Send bytes, with a new frame for each argument. */
  async write(...parts: readonly Uint8Array[]): Promise<void> {
    const out: Uint8Array[] = [];
    for (const data of parts) {
      for (let at = 0; at < data.length; at += MAX_FRAME - TAG) {
        const part = data.subarray(at, at + MAX_FRAME - TAG);
        out.push(be16(part.length + TAG), this.session.send.encrypt(part));
      }
    }
    await this.wire.write(concat(...out));
  }

  /** Prove that this side has the peering key and continue in a session that depends on it. */
  async join(key: SecretKey, publicScope: boolean): Promise<void> {
    const mine = randomBytes(32);
    await this.write(concat(mine, be64(PRIVATE), be64(0)));
    const prologue = privatePrologue(this.session.id, mine, await this.read(32));
    const handshake = new Handshake(prologue, key.toBytes());
    await this.write(
      concat(hint(key, prologue), handshake.start(Uint8Array.of(publicScope ? 1 : 0))),
    );
    let answer: Uint8Array;
    try {
      answer = await this.read(32 + TAG);
    } catch (error) {
      throw new PermissionError('This peer does not have the peering key', { cause: error });
    }
    this.session = handshake.finish(answer);
  }

  /** Let a reader into a private session. Undefined if it has none of the keys. */
  async admit(
    theirs: Uint8Array,
    keys: readonly SecretKey[],
  ): Promise<{ key: SecretKey; publicScope: boolean } | undefined> {
    const mine = randomBytes(32);
    // Answer before looking for a key, so that nobody learns whether there are any.
    await this.write(mine);
    const opening = await this.read(32 + 32 + 1 + TAG);
    const prologue = privatePrologue(this.session.id, theirs, mine);
    const key = keys.find((key) => equal(hint(key, prologue), opening.subarray(0, 32)));
    if (!key) return undefined;
    const handshake = new Handshake(prologue, key.toBytes());
    const { payload, reply, session } = handshake.answer(opening.subarray(32));
    const scope = payload[0]!;
    if (scope > 1) return undefined;
    await this.write(reply);
    this.session = session;
    return { key, publicScope: scope === 1 };
  }
}

const privatePrologue = (session: Uint8Array, client: Uint8Array, server: Uint8Array): Uint8Array =>
  concat(utf8('nova private session v2'), session, client, server);

const hint = (key: SecretKey, prologue: Uint8Array): Uint8Array =>
  keyed(key.derive('nova private session hint v2'), prologue);

/** A request header that accepts no codec, with the bytes of a procedure call or a batch after it. */
export const request = (
  key: Uint8Array,
  start: number | bigint,
  length: number | bigint,
  body: Uint8Array = EMPTY,
): Uint8Array => concat(key, be64(start), be64(length), body);
