// Let two people publish the same index, each with a key of their own.
// node examples/shared.ts
import {
  Client,
  Draft,
  MemoryStore,
  SigningKey,
  quorum,
  serve,
  singleKeyPolicy,
} from '@tensorworks-net/nova';

const bytes = (text: string): Uint8Array => new TextEncoder().encode(text);
const [alice, bob] = [SigningKey.generate(), SigningKey.generate()];

// Alice keeps every role, and Bob can publish.
const aliceStore = new MemoryStore();
const draft = Draft.create(aliceStore, 'Shared');
await draft.addFile(bytes('from Alice'), { name: 'alice.txt' });
const policy = { ...singleKeyPolicy(alice.publicKey), publish: quorum([alice, bob]) };
const first = await draft.publish(alice, { policy });
const aliceServer = await serve(aliceStore, { host: '127.0.0.1' });

// Bob follows the index, continues it in a store of his own and serves it as well.
const client = new Client({ peers: [aliceServer.address] });
const bobStore = new MemoryStore();
const copy = await Draft.checkout(bobStore, await client.open(first.indexId));
await copy.addFile(bytes('from Bob'), { name: 'bob.txt' });
const second = await copy.publish(bob);
const bobServer = await serve(bobStore, { host: '127.0.0.1' });

// Readers accept the new version, because the one before it allows the key.
client.addPeer(bobServer.address);
const index = await client.open(first.indexId, { trustedSigner: alice.publicKey });
console.log(index.version === second.hash, index.signers[0] === bob.publicKey);
for await (const entry of index.entries()) console.log(entry.name);

await Promise.all([client.close(), aliceServer.close(), bobServer.close()]);
