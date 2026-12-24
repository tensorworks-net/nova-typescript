import { Fields, Float, encode, isMap, MAX_OBJECT, type Cbor, type CborMap } from './cbor.js';
import { InvalidArgumentError, ProtocolError } from './errors.js';
import { isDeceptive, isIri } from './text.js';

const TYPES = [
  'text',
  'keyword',
  'integer',
  'unsigned',
  'number',
  'boolean',
  'date',
  'timestamp',
  'reference',
] as const;

export type FieldType = (typeof TYPES)[number];

/** Types of metadata fields by name. Fields that are not declared can hold anything. */
export type Schema = Readonly<Record<string, FieldType>>;

/** A value in the metadata of an entry. Whole floats are `Float`, integers beyond 2^53 are `bigint`. */
export type FieldValue =
  | null
  | boolean
  | number
  | bigint
  | string
  | Float
  | readonly FieldValue[]
  | { readonly [key: string]: FieldValue };

export type Metadata = Readonly<Record<string, FieldValue>>;

/** Gives a field a meaning that readers can use across indexes. */
export interface Property {
  /** RDF predicate, such as `dct:creator` or an absolute IRI. */
  readonly iri: string;
  readonly label?: string;
  readonly required?: boolean;
  readonly single?: boolean;
  /** The only permitted values of a text or reference field. */
  readonly allowed?: readonly string[];
}

export interface Semantics {
  /** RDF class of the entries. */
  readonly class?: string;
  /** Properties by field name. Each field has to be in the schema. */
  readonly properties?: Readonly<Record<string, Property>>;
  /** Statements about the index itself, by predicate. */
  readonly about?: Metadata;
  /** Version of a public index that the vocabulary comes from. */
  readonly source?: string;
}

/** The whole configuration record of an index. */
export interface Config {
  readonly schema: Schema;
  readonly semantics: {
    readonly class: string;
    readonly properties: Readonly<Record<string, Required<Property>>>;
    readonly about: Metadata;
    readonly source: string | undefined;
  };
  readonly depth: number;
}

const PREFIXES: Readonly<Record<string, string>> = {
  dct: 'http://purl.org/dc/terms/',
  schema: 'https://schema.org/',
  dcat: 'http://www.w3.org/ns/dcat#',
  skos: 'http://www.w3.org/2004/02/skos/core#',
  rdf: 'http://www.w3.org/1999/02/22-rdf-syntax-ns#',
  rdfs: 'http://www.w3.org/2000/01/rdf-schema#',
  xsd: 'http://www.w3.org/2001/XMLSchema#',
  sh: 'http://www.w3.org/ns/shacl#',
};

/** Write out a prefixed term such as `dct:creator`. Other text stays as it is. */
export function expandIri(term: string): string {
  const colon = term.indexOf(':');
  const prefix = term.slice(0, Math.max(0, colon));
  return Object.hasOwn(PREFIXES, prefix) ? PREFIXES[prefix]! + term.slice(colon + 1) : term;
}

const RESERVED = ['id', 'name', 'size', 'added_at'];
const size = (text: string): number => Buffer.byteLength(text);
const items = (value: FieldValue | undefined): readonly FieldValue[] =>
  value === undefined || value === null
    ? []
    : Array.isArray(value)
      ? (value as readonly FieldValue[])
      : [value];

const isPropertyKey = (name: string): boolean =>
  !name.startsWith('@') && !/[:.<>="\s]/u.test(name) && !isDeceptive(name);

function problem(config: Config): string | undefined {
  const { schema, semantics, depth } = config;
  if (!Number.isInteger(depth) || depth < 0 || depth > 6) return 'The tree depth is 0 to 6';
  const names = Object.keys(schema);
  if (names.length > 128) return 'A schema has at most 128 fields';
  for (const name of names) {
    if (name === '' || size(name) > 128 || RESERVED.includes(name)) {
      return `${JSON.stringify(name)} cannot be a field name`;
    }
    if (!TYPES.includes(schema[name]!)) return `The field ${name} has an unknown type`;
  }
  const isTerm = (term: string): boolean => isIri(expandIri(term));
  if (semantics.class !== '' && !isTerm(semantics.class)) return 'The class is not a valid IRI';
  if (semantics.source !== undefined && !/^[0-9a-fA-F]{64}$/.test(semantics.source)) {
    return 'The vocabulary source is not a version hash';
  }
  const seen = new Set<string>();
  for (const [name, property] of Object.entries(semantics.properties)) {
    if (!Object.hasOwn(schema, name)) return `The property ${name} needs a field type`;
    const type = schema[name]!;
    if (!isPropertyKey(name)) return `The property ${JSON.stringify(name)} needs a simpler name`;
    if (size(property.label) > 256 || isDeceptive(property.label)) {
      return `The label of ${name} is not one line of at most 256 bytes`;
    }
    const iri = expandIri(property.iri);
    if (!isIri(iri)) return `The property ${name} needs a valid IRI`;
    if (seen.has(iri)) return `${property.iri} is mapped to two fields`;
    seen.add(iri);
    if (
      property.allowed.length > 0 &&
      !(
        type === 'text' ||
        type === 'keyword' ||
        (type === 'reference' && property.allowed.every(isIri))
      )
    ) {
      return `The permitted values of ${name} need a text field, or valid references`;
    }
  }
  for (const [predicate, value] of Object.entries(semantics.about)) {
    if (!isTerm(predicate)) return `${JSON.stringify(predicate)} is not a valid IRI`;
    for (const item of items(value)) {
      if (item === null || Array.isArray(item)) return `Use simple values for ${predicate}`;
      if (typeof item === 'object' && !(item instanceof Float)) {
        const id = (item as Metadata)['@id'];
        if (Object.keys(item).length !== 1 || typeof id !== 'string' || !isIri(id)) {
          return `Use simple values or an @id reference for ${predicate}`;
        }
      }
    }
  }
  return undefined;
}

export function encodeConfig(config: Config): Uint8Array {
  const { semantics } = config;
  const properties: Record<string, Cbor> = Object.create(null) as Record<string, Cbor>;
  for (const [name, { label, ...rest }] of Object.entries(semantics.properties)) {
    properties[name] = { ...rest, label: label === '' ? undefined : label };
  }
  return encode({
    schema: config.schema,
    depth: config.depth,
    semantics: {
      class: semantics.class,
      properties,
      about: semantics.about,
      source: semantics.source ?? null,
    },
  });
}

export function createConfig(options: {
  schema?: Schema | undefined;
  semantics?: Semantics | undefined;
  depth?: number | undefined;
}): Config {
  const { schema = {}, semantics = {}, depth = 1 } = options;
  const properties: Record<string, Required<Property>> = {};
  for (const [name, p] of Object.entries(semantics.properties ?? {})) {
    const { iri, label = '', required = false, single = false, allowed = [] } = p;
    properties[name] = { iri, label, required, single, allowed: [...allowed] };
  }
  const config = {
    schema: { ...schema },
    semantics: {
      class: semantics.class ?? '',
      properties,
      about: { ...semantics.about },
      source: semantics.source,
    },
    depth,
  };
  const wrong = problem(config);
  if (wrong) throw new InvalidArgumentError(wrong);
  if (encodeConfig(config).length > MAX_OBJECT - 1024) {
    throw new InvalidArgumentError('The schema and semantics are too large');
  }
  return config;
}

/** Metadata holds what JSON can, so byte strings are out. */
export function isMetadata(value: Cbor | undefined): value is CborMap & Metadata {
  const plain = (item: Cbor | undefined): boolean =>
    item instanceof Uint8Array
      ? false
      : Array.isArray(item)
        ? (item as Cbor[]).every(plain)
        : !isMap(item) || Object.values(item).every(plain);
  return isMap(value) && plain(value);
}

export function decodeConfig(value: Cbor): Config {
  const fields = Fields.of(value, 'The configuration', ['schema', 'depth', 'semantics']);
  const schema = fields.get('schema');
  if (!isMap(schema)) throw new ProtocolError('The schema is not a map');
  const profile = Fields.of(fields.get('semantics'), 'The semantics', [
    'class',
    'properties',
    'about',
    'source',
  ]);
  const about = profile.get('about');
  const mapped = profile.get('properties');
  if (!isMetadata(about) || !isMap(mapped)) throw new ProtocolError('The semantics are invalid');
  const properties = Object.create(null) as Record<string, Required<Property>>;
  for (const [name, entry] of Object.entries(mapped)) {
    const what = `The property ${JSON.stringify(name)}`;
    const p = Fields.of(entry, what, ['iri', 'required', 'single', 'allowed'], ['label']);
    const allowed = p.list('allowed');
    if (
      !allowed.every((v) => typeof v === 'string') ||
      (p.has('label') && p.text('label') === '')
    ) {
      throw new ProtocolError(`${what} is invalid`);
    }
    properties[name] = {
      iri: p.text('iri'),
      label: p.has('label') ? p.text('label') : '',
      required: p.bool('required'),
      single: p.bool('single'),
      allowed,
    };
  }
  const config: Config = {
    schema: schema as Schema,
    depth: fields.uint('depth'),
    semantics: {
      class: profile.text('class'),
      about,
      properties,
      source: profile.get('source') === null ? undefined : profile.text('source'),
    },
  };
  const wrong = problem(config);
  if (wrong) throw new ProtocolError(wrong);
  return config;
}

const DATE = /^(\d{4})-(\d{2})-(\d{2})$/;
const TIMESTAMP =
  /^(\d{4}-\d{2}-\d{2})[Tt ]([01]\d|2[0-3]):[0-5]\d:([0-5]\d|60)(\.\d+)?([Zz]|[+-]([01]\d|2[0-3]):[0-5]\d)$/;

function isDate(text: string): boolean {
  const match = DATE.exec(text);
  if (!match) return false;
  const [year, month, day] = [Number(match[1]), Number(match[2]), Number(match[3])];
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
  return days !== undefined && day >= 1 && day <= days;
}

function isTimestamp(text: string): boolean {
  const match = TIMESTAMP.exec(text);
  return match !== null && isDate(match[1]!);
}

function fits(type: FieldType, value: FieldValue): boolean {
  const integer = typeof value === 'bigint' || Number.isSafeInteger(value);
  switch (type) {
    case 'text':
    case 'keyword':
      return typeof value === 'string';
    case 'reference':
      return typeof value === 'string' && isIri(value);
    case 'integer':
      return integer && BigInt(value as number) < 1n << 63n && !Object.is(value, -0);
    case 'unsigned':
      return integer && (value as number) >= 0 && !Object.is(value, -0);
    case 'number':
      return typeof value === 'number' || typeof value === 'bigint' || value instanceof Float;
    case 'boolean':
      return typeof value === 'boolean';
    case 'date':
      return typeof value === 'string' && isDate(value);
    case 'timestamp':
      return typeof value === 'string' && isTimestamp(value);
  }
}

function descend(value: FieldValue, path: readonly string[], out: FieldValue[]): void {
  if (Array.isArray(value)) {
    for (const item of value as readonly FieldValue[]) descend(item, path, out);
  } else if (path.length > 0) {
    if (typeof value !== 'object' || value === null || value instanceof Float) return;
    const map = value as Metadata;
    if (Object.hasOwn(map, path[0]!)) descend(map[path[0]!]!, path.slice(1), out);
  } else if (value !== null) out.push(value);
}

/** The values of a declared field: the exact key first, then a dotted path. */
function valuesOf(fields: Metadata, name: string): FieldValue[] {
  const key = name.startsWith('fields.') ? name.slice(7) : name;
  const out: FieldValue[] = [];
  if (Object.hasOwn(fields, key)) descend(fields[key]!, [], out);
  else {
    const [first, ...rest] = key.split('.');
    if (rest.length > 0 && Object.hasOwn(fields, first!)) descend(fields[first!]!, rest, out);
  }
  return out;
}

/** Why the metadata does not fit the index, or undefined. */
export function metadataProblem(config: Config, fields: Metadata): string | undefined {
  for (const [name, type] of Object.entries(config.schema)) {
    if (!valuesOf(fields, name).every((value) => fits(type, value))) {
      return `The field ${name} has a value that is not of type ${type}`;
    }
  }
  for (const [name, property] of Object.entries(config.semantics.properties)) {
    const values = items(Object.hasOwn(fields, name) ? fields[name] : undefined);
    if (property.required && values.length === 0) return `The field ${name} is required`;
    if (property.single && values.length > 1) return `The field ${name} takes one value`;
    for (const value of values) {
      if (value === null || (typeof value === 'object' && !(value instanceof Float))) {
        return `The field ${name} takes simple values`;
      }
      if (property.allowed.length > 0 && !property.allowed.includes(value as string)) {
        return `The field ${name} has a value that is not permitted`;
      }
    }
  }
  return undefined;
}
