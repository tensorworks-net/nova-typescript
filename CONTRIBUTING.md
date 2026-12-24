# Contributing

The development tools need Node.js 22.13 or 24.

Run `npm run format`, `npm run lint`, `npm run typecheck` and `npm test` before you open a pull request. Changes to the format
or the network code also need `NOVA_CLI=/path/to/nova-cli npm test`, and come after a change of the
[specification](https://github.com/tensorworks-net/nova/blob/main/PROTOCOL.md).

## Release

1. Update `CHANGELOG.md` and run `npm version --no-git-tag-version 0.1.0`. Commit and wait for CI.
2. `git tag v0.1.0 && git push origin v0.1.0`

The workflow tests the tag and publishes to npm with provenance and without a stored token. For that, npm needs a trusted
publisher for the package: this repository, the workflow `ci.yml` and the environment `npm`. If npm does not offer that before a
package exists, publish the first version by hand with `npm publish`.
