# Get started

## Connect

A `Client` needs to know at least one place to look for peers.

```ts
const client = new Client({
  peers: ['192.0.2.1:40000'], // TCP address of a node
  seeds: ['192.0.2.1:47480'], // UDP address of a node that introduces others
  lan: true, // listen on the local network
});
```

With `seeds` or `lan`, the first `open` waits for answers, for `discoveryTime` at most (4 seconds by default). With `lan` it
always waits that long, because it cannot know how many nodes there are. Keep the client for as long as you need it, and
close it with `client.close()` or `await using`. An index that you opened needs its client.

With `store`, the client reads what that store has before it asks peers, and keeps signed records there.

## Open

`open` takes an index ID, a `nova:` URL or an invite. It asks all peers for the newest version and checks the whole history.

```ts
const index = await client.open(id, {
  trustedSigner: publisher, // fails unless this key founded the index
  since: lastSeen, // fails unless the index continues this version
});
```

An index ID already fixes who founded the index. `trustedSigner` protects you if the ID itself came from someone you don't
trust. Save `index.version` and pass it as `since` next time. Then a peer cannot give you an older version without you
noticing. Peers can always withhold a new version, so no answer proves that you have the latest one.

A URL of a version, `nova:version:…`, opens exactly that version. `index.history()` lists the versions before the current
one, and `index.at(hash)` opens one of them.

## Entries

```ts
for await (const entry of index.entries()) {
  // ...
}
for await (const entry of index.search('synth 1984')) {
  // ...
}
const entry = await index.entry(12);
```

An entry has the `kind` `'file'`, `'folder'` or `'index'`, and TypeScript narrows its type by that. `entry.fields` holds the
metadata.

- Entry IDs, sizes and times are numbers. The library refuses an index where one is beyond 2^53, which is far more than any
  real file.
- Metadata can hold larger whole numbers. Those are a `bigint`, and all others a `number`.
- Nova tells the number 2.0 from 2. A fraction without a fractional part is therefore a `Float`, with its number in `value`.
  Write `new Float(2)` to publish one.

`search` reads all entries of the index on this side. It misses nothing, and is slow for very large indexes on distant peers.

## Files

```ts
await index.download(entry, 'song.flac'); // a file
await index.download(folder, 'Album'); // a folder with its files

for await (const part of index.read(entry, { start: 0, end: 65536 })) {
  // Uint8Array, at most 1 MiB
}
const files = await index.files(folder);
await index.download(files[0], 'a.txt');
```

You choose the path of a download. **Do not use `entry.name` for it unchecked:** the publisher chose the name, and it can hold
`../`. Paths inside a folder are made safe for you. A file appears under its name only once it is complete and checked.

`read` works with Node.js streams: `Readable.from(index.read(entry))`. Reading a whole file checks its hash once more at the
end, and throws there if it is wrong.

`entry.source` is set for files that also exist elsewhere, such as in a torrent. A file without `root` exists only there, and
this package cannot fetch it.

## Cancel

Everything that uses the network takes a `signal`.

```ts
const index = await client.open(id, { signal: AbortSignal.timeout(30_000) });
```

## Errors

Every error of the library is a `NovaError` with a `code`, and a class of its own.

| Class                  | `code`             | Meaning                                                                   |
| ---------------------- | ------------------ | ------------------------------------------------------------------------- |
| `UnavailableError`     | `UNAVAILABLE`      | No peer has it now. Try again later                                       |
| `NotFoundError`        | `NOT_FOUND`        | It does not exist                                                         |
| `VerificationError`    | `VERIFICATION`     | Signatures, hashes or signed records are wrong                            |
| `ProtocolError`        | `PROTOCOL`         | Data that Nova does not allow                                             |
| `ConflictError`        | `CONFLICT`         | Two signed histories, a newer version in the store, or nothing to publish |
| `PermissionError`      | `PERMISSION`       | A key is missing or wrong, or the signers may not make this change        |
| `InvalidArgumentError` | `INVALID_ARGUMENT` | An argument that Nova does not allow                                      |
| `NetworkError`         | `NETWORK`          | A port cannot be opened, or a seed has no address                         |

`index.entry(id)` returns `undefined` for an entry that does not exist in this version, which is proven. A bad peer does not
cause an error as long as another one has the data.
