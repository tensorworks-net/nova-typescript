// Follow an index and download everything in it.
// node examples/read.ts <index ID, nova: URL or -> <seed> [folder]
import { join } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { Client } from '@tensorworks-net/nova';

const [argument, seed, folder = 'downloads'] = process.argv.slice(2);
if (!argument || !seed) throw new Error('Usage: read.ts <index ID or -> <host:port> [folder]');

let reference = argument;
if (argument === '-') {
  // Other users can see the arguments of a process, so an invite with keys comes from the input.
  const input = createInterface({ input: process.stdin, output: process.stderr });
  reference = await input.question('Invite: ');
  input.close();
}

const client = new Client({ seeds: [seed] });
try {
  const index = await client.open(reference);
  console.log(`${index.name}, version ${index.sequence}, ${index.count} entries`);
  console.log(`Founded with the key ${index.signer}`);
  for await (const entry of index.entries()) {
    if (entry.kind === 'index') {
      console.log(`Lists another index: ${entry.name} (${entry.index})`);
      continue;
    }
    // The name comes from the publisher, so it does not choose where the file goes.
    await index.download(entry, join(folder, String(entry.id)));
    console.log(`${entry.id}: ${entry.name}, ${entry.size} bytes`);
  }
} finally {
  await client.close();
}
