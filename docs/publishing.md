# Publish and edit

## Stores

A store keeps published data. `DirectoryStore` keeps it in a folder and `MemoryStore` in memory. You can implement `Store`
for others, such as a database or S3.

A server shares everything in the public part of a store. Data of a private index with a peering key goes to a separate part,
which the server offers only under that key. A `DirectoryStore` is not a Nova profile, so do not use the folder of the app.
Files are copied to the store, and old versions stay in it.

## Signing keys

```ts
const key = SigningKey.generate();
await key.save('owner.json', 'owner', 'a passphrase');
const same = await SigningKey.load('owner.json', 'a passphrase');
```

These are the key files of Nova itself. Keep a backup: nobody can publish a new version of the index without its key. Without
a passphrase, anyone who can read the file can sign. Keys that Nova protects with the system keystore, Windows Hello or
Touch ID open only in Nova. Export them there with a passphrase.

`publish` takes any `Signer`, so the key can stay in a hardware module or another service.

```ts
const signer: Signer = {
  publicKey: '…', // 64 hexadecimal digits
  sign: (message) => kms.signEd25519(message),
};
```

## A new index

```ts
const draft = Draft.create(store, 'Songs', { schema: { year: 'integer', genre: 'keyword' } });
const song = await draft.addFile('song.flac', { fields: { year: 1984, genre: 'synth' } });
const album = await draft.addFolder('album', { name: 'Album' });
await draft.addFile(new TextEncoder().encode('hello'), { name: 'hello.txt' });
const version = await draft.publish(key);
```

The schema is optional. It applies to fields that it names, and others can hold anything that JSON can. `addFile` and
`addFolder` return the ID of the entry. `addIndex` lists another public index. Nobody sees the changes before `publish`.

## A new version

```ts
const draft = await Draft.open(store, id);
draft.setFields(song, { year: 1985 });
draft.remove(album);
await draft.publish(key);
```

Old versions stay readable for everyone who has them, and removed entries stay in them. **You cannot take back what you
published.** IDs of removed entries are not used again.

You can also edit an index that you opened from peers, for example on a second computer.

```ts
const draft = await Draft.checkout(store, await client.open(id));
```

`checkout` copies the records and the history to your store, but no files. Your server then shares only what is in your store,
so keep a peer online that has the files, or download and add them again.

If someone else published to the store in the meantime, `publish` throws a `ConflictError`. Start a new draft from the newest
version then. Two computers that publish at the same time without seeing each other create two histories. Readers refuse such
an index with a `ConflictError` until one of the histories is gone, so agree on who publishes.

Entries with an outside source, such as torrents, can only be published by Nova itself. `publish` refuses to change an index
that has any.
