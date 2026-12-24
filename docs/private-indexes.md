# Private indexes

Two independent keys make an index private.

- The **peering key** decides who can exchange it. Other peers don't even learn that you have it.
- The **encryption key** decides who can read names, metadata and files. Peers without it can still store the data for you.

```ts
const keys = { peering: SecretKey.generate(), encryption: SecretKey.generate() };
const draft = Draft.create(store, 'Family photos', keys);
// ... add files and publish
const server = await serve(store, { peeringKeys: [keys.peering] });
const invite = draft.invite();
```

A reader opens the invite like an index ID: `client.open(invite)`. To edit the index later, pass the keys again:
`Draft.open(store, id, keys)`.

**An invite is a secret.** It contains the keys. Printing a `SecretKey` hides it, and only `toBytes`, `toPeeringText` and
`toEncryptionText` show it. An invite is plain text, so keep it out of logs and command arguments. To let someone store the
index without reading it, leave out the encryption key:

```ts
const invite = draft.invite({ storageOnly: true });
```

This library reads and does not only store, so such an invite is for the Nova app. Here, `open` throws a `PermissionError`.

Keep a backup of the keys. Without the encryption key nobody can read the index again. The keys cannot be changed: to shut
someone out, make a new index. What they have already stays with them.

The index's name, sizes, times, entry count, signing keys and roles are not encrypted. Equal files in one index look equal to
those who store them. Data in the store on your disk is encrypted if the index is, but not if it only has a peering key.
