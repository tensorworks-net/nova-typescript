// Shared publishing: who may sign the next version of an index. Everything about version 4 signatures is here.
import { compareText, concat, fromHex, utf8 } from './bytes.js';
import { Fields, encode, type Cbor, type CborMap } from './cbor.js';
import {
  InvalidArgumentError,
  PermissionError,
  ProtocolError,
  VerificationError,
} from './errors.js';
import { isPublicKey, verifySignature, type Signer } from './keys.js';

/** A set of public keys, and how many of them have to sign. */
export interface Quorum {
  readonly keys: readonly string[];
  readonly required: number;
}

/** The publishing keys of an index. The version before decides who can sign the next one. */
export interface Policy {
  /** Signs changes to the contents. */
  readonly publish: Quorum;
  /** Adds publishing keys. Can be empty, which leaves that to root. */
  readonly mint: Quorum;
  /** Removes publishing keys. Can be empty, which leaves that to root. */
  readonly revoke: Quorum;
  /** Changes everything about the policy. */
  readonly root: Quorum;
}

/** The policy and signatures as a version carries them. */
export interface Authority {
  readonly policy: Policy;
  readonly nextId: number;
  readonly signers: readonly string[];
  readonly signatures: readonly Uint8Array[];
}

/** What the rules need to know about a version. */
interface Signed {
  readonly name: string;
  readonly directory: string;
  readonly count: number;
  readonly sequence: number;
  readonly signer: string;
  readonly authority: Authority | undefined;
}

const ROLES = ['publish', 'mint', 'revoke', 'root'] as const;
const MAX_KEYS = 64;
const MAX_SIGNERS = 128;
const MAX_MANIFEST = 65_536;

/** Write a quorum: `quorum([alice, bob], 2)`. */
export function quorum(keys: readonly (string | Signer)[], required = 1): Quorum {
  return { keys: keys.map((key) => (typeof key === 'string' ? key : key.publicKey)), required };
}

/** One key that holds every role, which is what an index without a policy has. */
export function singleKeyPolicy(publicKey: string): Policy {
  const only = { keys: [publicKey], required: 1 };
  return { publish: only, mint: only, revoke: only, root: only };
}

const ordered = (keys: readonly string[]): boolean =>
  keys.every((key, i) => i === 0 || compareText(keys[i - 1]!, key) < 0);

function problem(policy: Policy): string | undefined {
  for (const role of ROLES) {
    const { keys, required } = policy[role];
    if (keys.length > MAX_KEYS || !ordered(keys)) {
      return `The ${role} role takes up to ${MAX_KEYS} different keys`;
    }
    const empty = (role === 'mint' || role === 'revoke') && keys.length === 0 && required === 1;
    if (!empty && !(Number.isInteger(required) && required >= 1 && required <= keys.length)) {
      return `The ${role} role cannot require ${required} of ${keys.length} keys`;
    }
    if (!keys.every(isPublicKey)) return `The ${role} role has an invalid public key`;
  }
  return undefined;
}

/** Check a policy and put its keys in the signed order. */
export function normalizePolicy(policy: Policy): Policy {
  const role = ({ keys, required }: Quorum): Quorum => ({ keys: [...keys].sort(), required });
  const result = {
    publish: role(policy.publish),
    mint: role(policy.mint),
    revoke: role(policy.revoke),
    root: role(policy.root),
  };
  const wrong = problem(result);
  if (wrong) throw new InvalidArgumentError(wrong);
  return result;
}

const sameQuorum = (a: Quorum, b: Quorum): boolean =>
  a.required === b.required &&
  a.keys.length === b.keys.length &&
  a.keys.every((key, i) => key === b.keys[i]);

export const samePolicy = (a: Policy, b: Policy): boolean =>
  ROLES.every((role) => sameQuorum(a[role], b[role]));

const met = (role: Quorum, signers: readonly string[]): boolean =>
  role.keys.filter((key) => signers.includes(key)).length >= role.required;

export const policyOf = (version: Signed): Policy =>
  version.authority?.policy ?? singleKeyPolicy(version.signer);

function decodeQuorum(value: Cbor | undefined, role: string): Quorum {
  const fields = Fields.of(value, `The ${role} role`, ['keys', 'required']);
  const keys = fields.list('keys');
  if (!keys.every((key) => typeof key === 'string')) {
    throw new ProtocolError(`The ${role} role has an invalid public key`);
  }
  return { keys, required: fields.uint('required') };
}

export function decodeAuthority(value: Cbor): Authority {
  const fields = Fields.of(value, 'The authority', ['policy', 'next_id', 'signers', 'signatures']);
  const policy = Fields.of(fields.get('policy'), 'The policy', ROLES);
  const signers = fields.list('signers');
  const signatures = fields.list('signatures');
  if (
    !signers.every((key) => typeof key === 'string') ||
    !signatures.every((sig) => sig instanceof Uint8Array)
  ) {
    throw new ProtocolError('The authority has invalid signatures');
  }
  return {
    policy: {
      publish: decodeQuorum(policy.get('publish'), 'publish'),
      mint: decodeQuorum(policy.get('mint'), 'mint'),
      revoke: decodeQuorum(policy.get('revoke'), 'revoke'),
      root: decodeQuorum(policy.get('root'), 'root'),
    },
    nextId: fields.uint('next_id'),
    signers,
    signatures,
  };
}

export function encodeAuthority(authority: Authority): CborMap {
  const role = ({ keys, required }: Quorum): CborMap => ({ keys, required });
  const { publish, mint, revoke, root } = authority.policy;
  return {
    policy: { publish: role(publish), mint: role(mint), revoke: role(revoke), root: role(root) },
    next_id: authority.nextId,
    signers: authority.signers,
    signatures: authority.signatures,
  };
}

/** Every signer signs the whole version, including who signs it, but no signatures. */
function approvalMessage(manifest: CborMap, authority: Authority): Uint8Array {
  const blank = encodeAuthority({ ...authority, signatures: [] });
  return concat(
    utf8('nova-index-v4'),
    Uint8Array.of(2),
    encode({ ...manifest, sig: new Uint8Array(0), authority: blank }),
  );
}

/** Check the policy and signatures of one version by itself. */
export function verifyApprovals(
  version: Signed & { readonly signature: Uint8Array },
  authority: Authority,
  manifest: CborMap,
): void {
  const { policy, nextId, signers, signatures } = authority;
  const wrong = problem(policy);
  if (wrong) throw new VerificationError(wrong);
  if (
    nextId < 1 ||
    version.signature.length !== 0 ||
    signers.length < 1 ||
    signers.length > MAX_SIGNERS ||
    !ordered(signers) ||
    signers.length !== signatures.length ||
    encode(manifest).length + 1 > MAX_MANIFEST
  ) {
    throw new VerificationError('The version has an invalid list of signatures');
  }
  if (
    version.sequence === 0 &&
    !(
      policy.root.keys.includes(version.signer) &&
      signers.includes(version.signer) &&
      met(policy.root, signers) &&
      met(policy.publish, signers)
    )
  ) {
    throw new VerificationError(
      'The first version needs the root and publishing signatures, with the founding root key among them',
    );
  }
  const message = approvalMessage(manifest, authority);
  signers.forEach((key, i) => {
    if (!isPublicKey(key) || !verifySignature(fromHex(key), message, signatures[i]!)) {
      throw new VerificationError('The version has an invalid signature');
    }
  });
}

/** Why the version before does not allow this one, or undefined if it does. */
function refusal(version: Signed, parent: Signed): string | undefined {
  const { authority } = version;
  if (!authority) {
    return parent.authority && 'Publishing keys cannot be dropped from an index';
  }
  const old = policyOf(parent);
  const { policy, signers, nextId } = authority;
  const changed = !samePolicy(old, policy);
  if (
    parent.authority &&
    (nextId < parent.authority.nextId || (changed && nextId !== parent.authority.nextId))
  ) {
    return 'The version has an invalid file ID counter';
  }
  if (!changed) {
    if (met(old.publish, signers)) return undefined;
    return `Publishing needs ${old.publish.required} of the ${old.publish.keys.length} publishing keys`;
  }
  if (
    version.name !== parent.name ||
    version.directory !== parent.directory ||
    version.count !== parent.count
  ) {
    return 'A version that changes the publishing keys cannot change the contents';
  }
  if (met(old.root, signers)) return undefined;
  const adds = policy.publish.keys.some((key) => !old.publish.keys.includes(key));
  const removes = old.publish.keys.some((key) => !policy.publish.keys.includes(key));
  if (
    sameQuorum(old.root, policy.root) &&
    sameQuorum(old.mint, policy.mint) &&
    sameQuorum(old.revoke, policy.revoke) &&
    old.publish.required === policy.publish.required &&
    (!adds || met(old.mint, signers)) &&
    (!removes || met(old.revoke, signers))
  ) {
    return undefined;
  }
  return 'Adding publishing keys needs the mint keys and removing them the revoke keys. Root keys can change everything.';
}

/** Check a verified version against the policy of the version before it. */
export function verifyAuthorized(version: Signed, parent: Signed): void {
  const why = refusal(version, parent);
  if (why) throw new VerificationError(why);
}

/** Have all signers approve a version. `manifest` is encoded without its signatures. */
export async function approve(
  manifest: CborMap,
  policy: Policy,
  nextId: number,
  signers: readonly Signer[],
): Promise<Authority> {
  const sorted = [...signers].sort((a, b) => compareText(a.publicKey, b.publicKey));
  const keys = sorted.map((signer) => signer.publicKey);
  if (!ordered(keys)) throw new InvalidArgumentError('Pass each signing key once');
  if (keys.length > MAX_SIGNERS) {
    throw new InvalidArgumentError(`A version has at most ${MAX_SIGNERS} signatures`);
  }
  const draft: Authority = { policy, nextId, signers: keys, signatures: [] };
  const message = approvalMessage(manifest, draft);
  const signatures: Uint8Array[] = [];
  // One at a time: a signer may ask a person.
  for (const signer of sorted) signatures.push(await signer.sign(message.slice()));
  return { ...draft, signatures };
}

/** The key that names an index for good: the first signer with the root role. */
export function foundingKey(policy: Policy, signers: readonly Signer[]): string {
  const keys = signers.map((signer) => signer.publicKey).sort();
  const founder = keys.find((key) => policy.root.keys.includes(key));
  if (founder === undefined) throw new PermissionError('The first version needs a root key');
  return founder;
}

/** Refuse early, before anybody signs, what readers would refuse later. */
export function requireAuthorized(
  version: Omit<Signed, 'authority'>,
  policy: Policy,
  nextId: number,
  signers: readonly Signer[],
  parent: Signed | undefined,
): void {
  const keys = signers.map((signer) => signer.publicKey);
  const authority = { policy, nextId, signers: keys, signatures: [] };
  const why = parent
    ? refusal({ ...version, authority }, parent)
    : met(policy.root, keys) && met(policy.publish, keys)
      ? undefined
      : 'The first version needs enough root keys and enough publishing keys to sign';
  if (why) throw new PermissionError(why);
}
