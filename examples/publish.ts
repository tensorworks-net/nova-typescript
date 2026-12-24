// Publish files and serve them until Ctrl+C. Run it again with other files to publish the next version.
// node examples/publish.ts <file> ...
import { existsSync } from 'node:fs';
import { DirectoryStore, Draft, SigningKey, serve } from '@tensorworks-net/nova';

const files = process.argv.slice(2);
const store = new DirectoryStore('.nova/store');
const keyPath = '.nova/owner.json';

// Keep a backup of this file. Without the key nobody can update the index.
if (!existsSync(keyPath))
  await SigningKey.generate().save(keyPath, 'owner', process.env['NOVA_PASSPHRASE']);
const key = await SigningKey.load(keyPath, process.env['NOVA_PASSPHRASE']);

const [head] = await store.heads();
const draft = head ? await Draft.open(store, head.index) : Draft.create(store, 'Example');
for (const file of files) await draft.addFile(file);
if (draft.changed) await draft.publish(key);

// Only this computer can connect. Leave `host` out to serve others.
const server = await serve(store, { host: '127.0.0.1', udpPort: 47_480 });
console.log(`Index  ${draft.id}`);
console.log(`Key    ${key.publicKey}`);
console.log(`Seed   127.0.0.1:${server.udpPort}`);
process.once('SIGINT', () => void server.close());
