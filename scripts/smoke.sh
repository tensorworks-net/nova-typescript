#!/bin/sh
# Install the packed package in an empty project, check its types there and run it.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$root"
npm pack --silent --pack-destination "$work" >/dev/null
mkdir "$work/project"
cd "$work/project"
cat > package.json <<'JSON'
{ "name": "smoke", "private": true, "type": "module" }
JSON
npm install --silent --no-audit --no-fund "$work"/*.tgz
npm install --silent --no-audit --no-fund --no-save \
  "typescript@$(node -p "require('$root/node_modules/typescript/package.json').version")" \
  "@types/node@$(node -p "require('$root/node_modules/@types/node/package.json').version")"
cat > index.ts <<'TS'
import { Client, Draft, MemoryStore, SigningKey, serve, type FileEntry } from '@tensorworks-net/nova';

const store = new MemoryStore();
const draft = Draft.create(store, 'Smoke test');
const id = await draft.addFile(new TextEncoder().encode('it works'), { name: 'hello.txt' });
const version = await draft.publish(SigningKey.generate());
await using server = await serve(store, { host: '127.0.0.1' });
await using client = new Client({ peers: [server.address] });
const index = await client.open(version.indexId);
const file = (await index.entry(id)) as FileEntry;
for await (const part of index.read(file)) console.log(new TextDecoder().decode(part));
TS
npx tsc --strict --target es2022 --lib es2023,esnext.disposable --module nodenext --types node index.ts
node index.js | grep -x 'it works'
if command -v bun >/dev/null; then bun index.js | grep -x 'it works'; fi
