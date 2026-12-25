# Compatibility

This package implements the wire format in Nova's
[protocol specification](https://github.com/tensorworks-net/nova/blob/main/PROTOCOL.md). Its tests read indexes that Nova made,
and run against the Nova command-line client in both directions.

| Index                    | Older versions of Nova | Nova with shared publishing |
| ------------------------ | ---------------------- | --------------------------- |
| One key (the default)    | Yes                    | Yes                         |
| With a publishing policy | No, they reject it     | Yes                         |

The table is about the signed records. To exchange them, both sides need the `NOVAID03` handshake, which came with compression
and batches. Versions of Nova with the earlier `NOVAID02` handshake cannot connect.

Requests for search, aggregation and routing on remote peers are optional in the protocol. This server answers them as "not
available", and Nova then does the work itself.

It is an ES module for Node.js 20.19 and later, and Bun. `require` works too where Node.js can load ES modules with it. The
types need TypeScript 5.2 or later and `@types/node`.

Compression uses the zstd of Node.js, which it has since 22.15 and 23.8. With an older version of Node.js the
package sends and accepts everything uncompressed, and works with the same peers.

## Versions of this package

Before 1.0 a minor version can change the API. The changes are in the [changelog](../CHANGELOG.md).

## Run the tests

```sh
npm test
NOVA_CLI=/path/to/nova-cli npm test   # also with the real client
npm run smoke                         # installs the packed package in an empty project
```

`tests/fixtures` has indexes that Nova made. Its keys are public and only for tests.
