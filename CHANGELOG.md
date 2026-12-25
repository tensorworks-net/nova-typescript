# Changelog

## 0.1.0 (2026-12-25)

First version: read, search, download, publish and serve Nova indexes, with publishing policies, private indexes, and discovery
through seeds and the local network.

- It uses the `NOVAID03` handshake. Peers with the earlier `NOVAID02` handshake, including older versions of Nova, cannot
  connect to it, nor it to them.
- Peers compress what they send with zstd where that is faster. It needs Node.js 22.15, 23.8 or later. Turn it off with
  `compression: false` in the options of `Client` and `serve`.
- Records, tree nodes and the small files of a folder travel in batches instead of one round trip each.
