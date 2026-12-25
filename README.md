# Nova for TypeScript

[![npm](https://img.shields.io/npm/v/@tensorworks-net/nova)](https://www.npmjs.com/package/@tensorworks-net/nova)

Read, publish and serve [Nova](https://github.com/tensorworks-net/nova) indexes from your own program. An index is a
signed catalog of files that peers share with each other. This is a library in plain TypeScript. It needs no native
modules and no installed Nova.

```sh
npm install @tensorworks-net/nova
```

It needs Node.js 20.19 or later, or Bun. It does not run in browsers, which cannot open the connections that Nova uses. The
API can still change before 1.0.

## Read an index

```ts
import { Client } from '@tensorworks-net/nova';

const client = new Client({ seeds: ['192.0.2.1:47480'] });
const index = await client.open('INDEX_ID');
for await (const entry of index.search('rain oslo')) {
  if (entry.kind !== 'index') await index.download(entry, `downloads/${entry.id}`);
}
await client.close();
```

Signatures, history and every byte of the files are checked before you get them, so you don't have to trust the peers.

## Publish an index

```ts
import { DirectoryStore, Draft, SigningKey, serve } from '@tensorworks-net/nova';

const key = SigningKey.generate();
await key.save('owner.json', 'owner', 'a passphrase');

const store = new DirectoryStore('nova-data');
const draft = Draft.create(store, 'Field recordings');
await draft.addFile('rain.flac', { fields: { place: 'Oslo' } });
const version = await draft.publish(key);
const server = await serve(store, { udpPort: 47480 });
console.log(version.indexId);
```

The [examples](examples) are complete programs. Try them on one computer, with Node.js 22.18 or later:

```sh
npm ci && npm run build
node examples/publish.ts README.md
node examples/read.ts INDEX_ID 127.0.0.1:47480
```

## What it does and what it doesn't

|                 |                                                                            |
| --------------- | -------------------------------------------------------------------------- |
| Read            | Entries, folders, history, links between indexes, files in full or in part |
| Search          | By words, locally, over all entries of an index                            |
| Publish         | Files, folders, metadata with a schema, and edits of an existing index     |
| Keys            | One key, or [several with separate roles](docs/publishing-keys.md)         |
| Private indexes | Peering keys, encryption and invites                                       |
| Transfer        | Compressed with zstd where that is faster, and small objects in batches    |
| Find peers      | By address, through a seed, or on the local network                        |

These parts of Nova are **not** included: finding peers through the public libp2p network, NAT traversal, bridges to
BitTorrent and others, preservation groups, search on remote peers, and SPARQL. To read a public index over the internet you
therefore need the address of a node or seed that has it.

## Guides

- [Get started](docs/getting-started.md)
- [Publish and edit](docs/publishing.md)
- [Publishing keys and roles](docs/publishing-keys.md)
- [Private indexes](docs/private-indexes.md)
- [Peers and servers](docs/networking.md)
- [Compatibility](docs/compatibility.md)

There are sister libraries for [Go](https://github.com/tensorworks-net/nova-go) and
[Python](https://github.com/tensorworks-net/nova-python). See [SECURITY.md](SECURITY.md) to report a vulnerability.
[MIT license](LICENSE).
