import {
  approve,
  decodeAuthority,
  encodeAuthority,
  foundingKey,
  policyOf,
  requireAuthorized,
  verifyApprovals,
  verifyAuthorized,
  type Authority,
  type Policy,
} from './authority.js';
import { hash } from './blake3.js';
import { concat, fromHex, le32, le64, toHex, utf8 } from './bytes.js';
import { Fields, decode, encode, type CborMap } from './cbor.js';
import {
  ConflictError,
  InvalidArgumentError,
  PermissionError,
  ProtocolError,
  VerificationError,
} from './errors.js';
import { isPublicKey, verifySignature, type Signer } from './keys.js';
import { isDeceptive } from './text.js';

const TYPE = 2;
export const MAX_SEQUENCE = 100_000;
const MAX_ENTRIES = 1_000_000_000_000;
const EMPTY = new Uint8Array(32);

interface Body {
  readonly name: string;
  /** ID of the signed directory. */
  readonly directory: string;
  /** Number of entries. A folder counts once. */
  readonly count: number;
  /** 0 for the first version. */
  readonly sequence: number;
  /** Index ID, absent in the first version, whose hash it is. */
  readonly index: string | undefined;
  readonly previous: string | undefined;
  readonly peering: string | undefined;
  readonly encryption: string | undefined;
  /** The founding key, which stays the same in all versions. */
  readonly signer: string;
}

/** Why a name cannot be used for an index, or undefined. */
export function nameProblem(name: string): string | undefined {
  if (name === '' || name.trim() !== name)
    return 'An index name cannot be empty or padded with spaces';
  if (!name.isWellFormed() || isDeceptive(name)) {
    return 'An index name cannot contain control or text direction characters';
  }
  return [...name].length > 60 ? 'An index name has at most 60 characters' : undefined;
}

/** One signed version of an index. */
export class Version implements Body {
  readonly name!: string;
  readonly directory!: string;
  readonly count!: number;
  readonly sequence!: number;
  readonly index!: string | undefined;
  readonly previous!: string | undefined;
  readonly peering!: string | undefined;
  readonly encryption!: string | undefined;
  readonly signer!: string;
  /** Hash of this version, which names exactly this state of the index. */
  readonly hash: string;

  private constructor(
    body: Body,
    /** @internal */ readonly signature: Uint8Array,
    /** @internal */ readonly authority: Authority | undefined,
    /** @internal */ readonly bytes: Uint8Array,
  ) {
    Object.assign(this, body);
    this.hash = toHex(hash(bytes));
  }

  /** The permanent ID of the index. */
  get indexId(): string {
    return this.index ?? this.hash;
  }

  /** Who may sign the next version. An index without a policy has one key with every role. */
  get policy(): Policy {
    return policyOf(this);
  }

  /** The public keys that signed this version. */
  get signers(): readonly string[] {
    return this.authority?.signers ?? [this.signer];
  }

  /** Decode and check one version. The chain it belongs to is a separate check. */
  static decode(bytes: Uint8Array): Version {
    if (bytes[0] !== TYPE) throw new ProtocolError('This object is not a version of an index');
    const what = 'The version';
    const fields = Fields.of(
      decode(bytes.subarray(1)),
      what,
      [
        'kind',
        'name',
        'directory',
        'count',
        'seq',
        'index_id',
        'prev',
        'peering',
        'encryption',
        'signer',
        'sig',
      ],
      ['authority'],
    );
    if (fields.get('kind') !== 'index') throw new ProtocolError(`${what} is not of an index`);
    const optional = (key: string): string | undefined =>
      fields.get(key) === null ? undefined : toHex(fields.hash(key));
    const authority = fields.get('authority');
    const version = new Version(
      {
        name: fields.text('name'),
        directory: toHex(fields.hash('directory')),
        count: fields.uint('count', MAX_ENTRIES),
        sequence: fields.uint('seq'),
        index: optional('index_id'),
        previous: optional('prev'),
        peering: optional('peering'),
        encryption: optional('encryption'),
        signer: toHex(fields.hash('signer')),
      },
      fields.bytes('sig'),
      authority === undefined ? undefined : decodeAuthority(authority),
      bytes.slice(),
    );
    version.verify();
    return version;
  }

  private verify(): void {
    const problem = nameProblem(this.name);
    if (problem) throw new VerificationError(problem);
    const first = this.previous === undefined;
    if (first !== (this.sequence === 0) || first !== (this.index === undefined)) {
      throw new VerificationError('The version has an inconsistent place in its chain');
    }
    if (this.sequence > MAX_SEQUENCE) throw new VerificationError('The chain is too long');
    if (this.authority) {
      verifyApprovals(this, this.authority, manifest(this, this.signature, this.authority));
    } else if (!verifySignature(fromHex(this.signer), message(this), this.signature)) {
      throw new VerificationError('The version has an invalid signature');
    }
  }

  /** Check that this version may follow `parent`. Both are verified by themselves already. */
  verifyParent(parent: Version): void {
    if (
      this.previous !== parent.hash ||
      this.sequence !== parent.sequence + 1 ||
      this.indexId !== parent.indexId ||
      this.signer !== parent.signer ||
      this.peering !== parent.peering ||
      this.encryption !== parent.encryption
    ) {
      throw new VerificationError(`Version ${this.sequence} does not continue the one before it`);
    }
    verifyAuthorized(this, parent);
  }

  /** @internal Sign a new version. Checks it the way a reader would. */
  static async sign(options: {
    name: string;
    directory: string;
    count: number;
    signers: readonly Signer[];
    parent?: Version | undefined;
    peering?: string | undefined;
    encryption?: string | undefined;
    /** Omit to keep what the index has. */
    policy?: Policy | undefined;
    nextId: number;
  }): Promise<Version> {
    const { parent, signers, nextId } = options;
    const [only] = signers;
    if (!only) throw new InvalidArgumentError('Pass at least one signing key');
    const policy = options.policy ?? (parent?.authority ? parent.policy : undefined);
    const base = {
      name: options.name,
      directory: options.directory,
      count: options.count,
      sequence: parent ? parent.sequence + 1 : 0,
      index: parent?.indexId,
      previous: parent?.hash,
      peering: options.peering,
      encryption: options.encryption,
    };
    const problem = nameProblem(base.name);
    if (problem) throw new InvalidArgumentError(problem);
    if (base.sequence > MAX_SEQUENCE) throw new ConflictError('This index has too many versions');
    let version: Version;
    if (policy) {
      const body = { ...base, signer: parent?.signer ?? foundingKey(policy, signers) };
      requireAuthorized(body, policy, nextId, signers, parent);
      const unsigned = manifest(body, new Uint8Array(0), undefined);
      const authority = await approve(unsigned, policy, nextId, signers);
      version = build(body, new Uint8Array(0), authority);
    } else {
      if (signers.length > 1) {
        throw new InvalidArgumentError('An index without a publishing policy has one signing key');
      }
      if (parent && parent.signer !== only.publicKey) {
        throw new PermissionError('This index can only be signed with the key that founded it');
      }
      if (!isPublicKey(only.publicKey)) throw new InvalidArgumentError('Invalid public key');
      const body = { ...base, signer: only.publicKey };
      version = build(body, await only.sign(message(body)), undefined);
    }
    if (parent) version.verifyParent(parent);
    return version;
  }
}

function build(body: Body, signature: Uint8Array, authority: Authority | undefined): Version {
  return Version.decode(concat(Uint8Array.of(TYPE), encode(manifest(body, signature, authority))));
}

function manifest(body: Body, signature: Uint8Array, authority: Authority | undefined): CborMap {
  const optional = (value: string | undefined): Uint8Array | null =>
    value === undefined ? null : fromHex(value);
  return {
    kind: 'index',
    name: body.name,
    directory: fromHex(body.directory),
    count: body.count,
    seq: body.sequence,
    index_id: optional(body.index),
    prev: optional(body.previous),
    peering: optional(body.peering),
    encryption: optional(body.encryption),
    signer: fromHex(body.signer),
    sig: signature,
    authority: authority && encodeAuthority(authority),
  };
}

/** What the single key of an index without a policy signs. */
function message(body: Body): Uint8Array {
  const name = utf8(body.name);
  const mark = (value: string | undefined): Uint8Array =>
    value === undefined ? new Uint8Array(33) : concat(Uint8Array.of(1), fromHex(value));
  return concat(
    utf8('nova-index-v3'),
    le32(name.length),
    name,
    fromHex(body.directory),
    le64(body.count),
    le64(body.sequence),
    body.index === undefined ? EMPTY : fromHex(body.index),
    body.previous === undefined ? EMPTY : fromHex(body.previous),
    mark(body.peering),
    mark(body.encryption),
  );
}
