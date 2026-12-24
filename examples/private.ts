// Publish an index that only holders of its invite can find and read.
// node examples/private.ts
import { Client, Draft, MemoryStore, SecretKey, SigningKey, serve } from '@tensorworks-net/nova';

const store = new MemoryStore();
const peering = SecretKey.generate();
const draft = Draft.create(store, 'Private', { peering, encryption: SecretKey.generate() });
await draft.addFolder(
  { 'notes/today.txt': new TextEncoder().encode('for us only') },
  { name: 'Notes' },
);
await draft.publish(SigningKey.generate());
const server = await serve(store, { host: '127.0.0.1', peeringKeys: [peering] });

// The invite holds both keys. Send it over a channel you trust.
const invite = draft.invite();
const client = new Client({ peers: [server.address] });
const index = await client.open(invite);
for await (const entry of index.entries()) {
  if (entry.kind !== 'folder') continue;
  for (const file of await index.files(entry)) {
    for await (const part of index.read(file)) {
      console.log(file.path, new TextDecoder().decode(part));
    }
  }
}
await Promise.all([client.close(), server.close()]);
