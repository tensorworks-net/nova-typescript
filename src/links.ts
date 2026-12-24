import { derive } from './blake3.js';
import { fromHex, parseHex, toHex, utf8 } from './bytes.js';
import { InvalidArgumentError } from './errors.js';
import { SecretKey, type IndexKeys } from './secrets.js';

const INDEX = 'nova:index:';
const VERSION = 'nova:version:';
const INVITE = 'nova-invite-';

/** A parsed Nova address. */
export type NovaUrl =
  /** An index, or an entry in it across versions. */
  | { readonly kind: 'index'; readonly index: string; readonly entry?: number }
  /** An entry as one signed version has it. */
  | { readonly kind: 'version'; readonly version: string; readonly entry: number };

const checkId = (id: string): string => toHex(fromHex(id));

function checkEntry(entry: number): number {
  if (!Number.isSafeInteger(entry) || entry < 1) {
    throw new InvalidArgumentError('An entry ID is a whole number of 1 or more');
  }
  return entry;
}

/** The permanent address of an index, or of one of its entries. */
export function indexUrl(index: string, entry?: number): string {
  const base = INDEX + checkId(index);
  return entry === undefined ? base : `${base}/entry/${checkEntry(entry)}`;
}

/** The address of an entry exactly as one version has it. */
export function versionUrl(version: string, entry: number): string {
  return `${VERSION}${checkId(version)}/entry/${checkEntry(entry)}`;
}

/** Parse a `nova:` URL, or return undefined if it is not a valid one. */
export function parseUrl(text: string): NovaUrl | undefined {
  const match = /^nova:(index|version):([0-9A-Fa-f]{64})(?:\/entry\/([1-9][0-9]*))?$/.exec(
    text.trim(),
  );
  if (!match) return undefined;
  const id = match[2]!.toLowerCase();
  const entry = match[3] === undefined ? undefined : Number(match[3]);
  if (entry !== undefined && !Number.isSafeInteger(entry)) return undefined;
  if (match[1] === 'version') {
    return entry === undefined ? undefined : { kind: 'version', version: id, entry };
  }
  return entry === undefined ? { kind: 'index', index: id } : { kind: 'index', index: id, entry };
}

/** An index to follow, with the keys it needs. An invite with keys is a secret. */
export interface Invite {
  /** An index ID or the hash of one of its versions. */
  readonly version: string;
  readonly keys: IndexKeys;
}

const checksum = (body: string): string =>
  toHex(derive('nova invite checksum v1', utf8(body)).subarray(0, 4));

/** Write an invite. Leave the encryption key out for a peer that stores the index but must not read it. */
export function formatInvite(version: string, keys: IndexKeys = {}): string {
  const id = checkId(version);
  if (!keys.peering && !keys.encryption) return id;
  let body = id;
  if (keys.peering) body += `-p${toHex(keys.peering.toBytes())}`;
  if (keys.encryption) body += `-e${toHex(keys.encryption.toBytes())}`;
  return `${INVITE}${body}-${checksum(body)}`;
}

/** Read an invite, an index ID or a version hash. */
export function parseInvite(text: string): Invite {
  const trimmed = text.trim();
  if (!trimmed.startsWith(INVITE)) {
    const version = parseHex(trimmed, 32);
    if (!version) {
      throw new InvalidArgumentError('Use an invite, a Nova URL or an index ID of 64 hex digits');
    }
    return { version: toHex(version), keys: {} };
  }
  // The text is secret, so it stays out of the message.
  const damaged = (): InvalidArgumentError =>
    new InvalidArgumentError('This invite is incomplete or damaged. Copy the whole text again.');
  const parts = trimmed.slice(INVITE.length).split('-');
  const sum = parts.pop();
  if (sum !== checksum(parts.join('-'))) throw damaged();
  const version = parseHex(parts.shift() ?? '', 32);
  if (!version) throw damaged();
  const keys: { peering?: SecretKey; encryption?: SecretKey } = {};
  for (const part of parts) {
    const slot = part.startsWith('p') ? 'peering' : part.startsWith('e') ? 'encryption' : undefined;
    const value = parseHex(part.slice(1), 32);
    if (!slot || !value || keys[slot]) throw damaged();
    keys[slot] = new SecretKey(value);
  }
  return { version: toHex(version), keys };
}
