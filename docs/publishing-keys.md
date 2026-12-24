# Publishing keys and roles

An index normally has one key, and only that key can publish. With a policy, several keys can. The index ID stays the same.

**Versions of Nova without shared publishing cannot read an index with a policy**, and there is no way back to one key without
a policy. Everybody who reads the index has to update first.

| Role      | What it allows                                   |
| --------- | ------------------------------------------------ |
| `publish` | Publish files, folders, names and metadata       |
| `mint`    | Add keys to `publish`                            |
| `revoke`  | Remove keys from `publish`                       |
| `root`    | Change every role and every number of signatures |

A role is a `Quorum`: up to 64 keys, and how many of them have to sign. `quorum([a, b, c], 2)` needs two of three. `mint` and
`revoke` can be empty, `quorum([])`. Then only `root` can do it.

## Start with a policy

```ts
const policy: Policy = {
  publish: quorum([owner, writer]),
  mint: quorum([issuer]),
  revoke: quorum([remover]),
  root: quorum([owner]),
};
const version = await draft.publish(ownerKey, { policy });
```

`quorum` takes public keys as text, or signers. The signers must meet both `root` and `publish`. `singleKeyPolicy(owner)` gives
one key all roles, as a start.

## Change it

```ts
const policy = { ...index.policy, publish: quorum([owner, writer, newWriter]) };
await draft.changePolicy(policy, issuerKey, { parent: index.version });
```

This also works for an index that has one key and no policy yet. Its key has all roles until then. A change publishes a version
that has the same contents, and leaves unpublished edits in the draft. `parent` is the version whose policy you looked at. If it
is no longer the current one, you get a `ConflictError` and can look again.

With more than one signature, pass all signers at once: `draft.publish([alice, bob])`. Nova does not collect signatures over the
network. A signer can be your own [`Signer`](publishing.md#signing-keys) that asks another machine.

## Good to know

- Removing a key affects later versions. What it signed before stays valid.
- A key can have several roles. Remove a stolen key from all of them.
- `mint` can add any key, also one that its holder controls. `root` can do everything.
- If you lose so many root keys that the rest cannot meet `root`, nobody can repair the roles.
- `index.signer` is the key that founded the index, and readers check it with `trustedSigner`. `index.signers` lists who signed
  this version.
- Everyone who stores the index can see its keys and roles, also if the contents are encrypted.
- Roles have nothing to do with peering and encryption keys, which control who can fetch and read.
