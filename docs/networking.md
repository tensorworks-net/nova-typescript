# Peers and servers

## Serve

```ts
const server = await serve(store, {
  port: 47481, // TCP, for data
  udpPort: 47480, // UDP, for discovery
  lan: true,
});
// ...
await server.close();
```

New versions are served about a second after they are published to the store. Without ports the system picks free ones, and
`server.port` and `server.udpPort` tell which. The server listens on all IPv4 addresses unless you set `host`. For readers on
the internet, open both ports in the firewall. A server accepts 64 connections, and 16 from one address.

The first request for a part of a large file makes the server read all of it, at about 100 MB per second, to prove the part.
For files of more than about 1 GB, readers can time out and try again until that is done. The proofs stay in memory, up to
64 MB, which covers about 16 GB of files.

## Compression

Peers compress what they send with zstd where that gets it to the reader sooner. The reader names the pace of its line, and the
sender leaves data alone that does not shrink. It is on by default on both sides, and needs Node.js 22.15, 23.8 or later.
Files and hashes stay the same, and so does what a store keeps.

```ts
const client = new Client({ peers, compression: false }); // ask for everything as it is
const server = await serve(store, { compression: false }); // send everything as it is
```

The size of a compressed reply says a little about its contents to someone who watches the encrypted connection. Turn it off if
that matters to you. Files of an index with an encryption key do not shrink.

## How others find it

- **By address:** `peers` of the client with the TCP address.
- **As a seed:** `seeds` of the client with the UDP address, or `nova-cli --bootstrap 192.0.2.1:47480`. A seed also introduces
  the nodes that registered with it to each other: give a server `seeds` to register it. It uses IPv4.
- **On the local network:** with `lan` on both sides. Nova apps on the network find it too. The system may ask for permission,
  and on Windows the firewall can block it.

The Nova apps also find each other through a public libp2p network. This package has no part in it. An app can still read from
your server if it knows it as a seed.

## Trust

Connections are encrypted, and peers prove an identity. By default that is a new one each time. Set `identity` to keep one, with
`new Identity(key)`, and a `peerId` in an entry of `peers` to accept only that peer. Reads from a public index are visible to the
peers that serve it.

`timeout` applies to each step with one peer. Use a `signal` for a limit on the whole call. If a peer fails or sends wrong data,
the client asks the next one.
