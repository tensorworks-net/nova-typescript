import { once } from 'node:events';
import { connect, createServer, type AddressInfo } from 'node:net';
import { onTestFinished, vi } from 'vitest';
import { readBe32, readBe64 } from '../src/bytes.js';
import { BATCH, Channel, RPC } from '../src/channel.js';
import {
  Client,
  Identity,
  serve,
  type ClientOptions,
  type ServeOptions,
  type Store,
} from '../src/index.js';

export async function startServer(store: Store, options: ServeOptions = {}) {
  const server = await serve(store, { host: '127.0.0.1', ...options });
  onTestFinished(() => server.close());
  return server;
}

export function newClient(options: ClientOptions = {}): Client {
  const client = new Client({ timeout: 3000, ...options });
  onTestFinished(() => client.close());
  return client;
}

/** Sends requests and returns the replies as they are on the wire. */
export async function dial(port: number) {
  const socket = connect(port, '127.0.0.1');
  onTestFinished(() => {
    socket.destroy();
  });
  await once(socket, 'connect');
  const channel = await Channel.connect(socket, new Identity(), 2000);
  return async (data: Uint8Array, codecs = 0, pace = 0) => {
    data.set([codecs, pace], 40);
    await channel.write(data);
    const prefix = readBe32(await channel.read(4));
    return { codec: prefix >>> 24, payload: await channel.read(prefix & 0xff_ffff) };
  };
}

/** The address of a peer that answers every request with these bytes. */
export async function liar(reply: Uint8Array): Promise<string> {
  const server = createServer((socket) => {
    const answer = async (): Promise<void> => {
      const channel = await Channel.accept(socket, new Identity(), 2000);
      for (;;) {
        const header = await channel.read(48);
        const start = readBe64(header, 32);
        if (start === RPC || start === BATCH) await channel.read(readBe32(header, 44));
        await channel.write(reply);
      }
    };
    answer().catch(() => socket.destroy());
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  onTestFinished(() => {
    server.close();
  });
  return `127.0.0.1:${(server.address() as AddressInfo).port}`;
}

/** What the connections of this process carry from now on, seen by clients and by servers. */
export function watchTraffic() {
  interface Header {
    start: bigint;
    codecs: number;
    pace: number;
  }
  interface Prefix {
    codec: number;
    length: number;
  }
  const seen = {
    client: { requests: [] as Header[], replies: [] as Prefix[] },
    server: { requests: [] as Header[], replies: [] as Prefix[] },
  };
  const header = (data: Uint8Array): Header => ({
    start: readBe64(data, 32),
    codecs: data[40]!,
    pace: data[41]!,
  });
  const prefix = (data: Uint8Array): Prefix => ({
    codec: data[0]!,
    length: readBe32(data) & 0xff_ffff,
  });
  /* eslint-disable @typescript-eslint/unbound-method */
  const { read, write } = Channel.prototype;
  const spies = [
    vi.spyOn(Channel.prototype, 'write').mockImplementation(function (
      this: Channel,
      ...parts: Uint8Array[]
    ) {
      const data = parts[0]!;
      // Servers send the four bytes before a reply by themselves. What is left are steps of the handshake.
      if (parts.length === 2) seen.server.replies.push(prefix(data));
      else if (data.length === 48 || (data.length > 48 && readBe64(data, 32) >= BATCH)) {
        seen.client.requests.push(header(data));
      }
      return write.apply(this, parts);
    }),
    vi.spyOn(Channel.prototype, 'read').mockImplementation(async function (
      this: Channel,
      length: number,
    ) {
      const data = await read.call(this, length);
      if (length === 4) seen.client.replies.push(prefix(data));
      if (length === 48) seen.server.requests.push(header(data));
      return data;
    }),
  ];
  /* eslint-enable */
  onTestFinished(() => {
    for (const spy of spies) spy.mockRestore();
  });
  return seen;
}
