import { connect } from 'node:net';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import { describe, expect, it, onTestFinished, vi } from 'vitest';
import { derive, keyed } from '../src/blake3.js';
import { fromHex, toHex } from '../src/bytes.js';
import { Fields, decode, encode } from '../src/cbor.js';
import { RPC, TICKET, request } from '../src/channel.js';
import { Draft, MemoryStore, SigningKey, type FileEntry } from '../src/index.js';
import { topicOf } from '../src/peers.js';
import { dial, newClient, startServer } from './helpers.js';
import { collect, largeFile, readAll } from './support.js';

const owner = SigningKey.generate();

/** Serves changed bytes once it is told to. */
class LyingStore extends MemoryStore {
  lying = false;
  override async read(hash: string, offset: number, length: number): Promise<Uint8Array> {
    const data = await super.read(hash, offset, length);
    if (this.lying && data.length > 0) data[data.length >> 1]! ^= 1;
    return data;
  }
}

describe('server', () => {
  it('answers requests and refuses the rest', async () => {
    const store = new MemoryStore();
    const draft = Draft.create(store, 'Index');
    await draft.addFile(largeFile(), { name: 'large.bin' });
    const version = await draft.publish(owner);
    const server = await startServer(store);
    const send = await dial(server.port);
    const ask = async (data: Uint8Array) => (await send(data)).payload;
    const root = fromHex((draft.entries()[0] as FileEntry).root!);
    expect((await ask(request(root, 1024, 100))).length).toBeGreaterThan(1024);
    for (const [start, length] of [
      [1, 100], // not aligned
      [0, 2 ** 21], // too long
      [1_299_456, 4096], // beyond the end
      [0, 0], // a large file as a whole
      [2n ** 60n, 5],
    ] as const) {
      expect(await ask(request(root, start, length))).toHaveLength(0);
    }
    expect(await ask(request(new Uint8Array(32), 0, 0))).toHaveLength(0);

    const call = (token: Uint8Array, body: Uint8Array) =>
      ask(request(token, RPC, body.length, body));
    const topic = topicOf(fromHex(version.indexId));
    const head = Fields.of(decode(await call(topic, encode('Head'))), 'Head', ['seq', 'sealed']);
    expect(head.uint('seq')).toBe(0);
    expect(await call(topic, encode('Nothing'))).toHaveLength(0);
    expect(await call(topic, Uint8Array.of(255))).toHaveLength(0);
    const token = derive('nova partitions v3', fromHex(version.hash));
    let held = 0;
    for (const prefix of ['', ...'0123456789abcdef'.split('')]) {
      const body = encode({ Have: { nonce: new Uint8Array(16), prefix, content: true } });
      const answer = await call(token, body);
      // The tree starts with a branch, so only some prefixes of one digit end in a leaf.
      if (answer.length === 0) continue;
      const reply = Fields.of(decode(answer), 'Have', ['positions', 'proof']);
      held += reply.bytes('positions').length;
      expect(toHex(reply.bytes('proof'))).toBe(toHex(keyed(fromHex(version.hash), body)));
    }
    expect(held).toBe(2);

    // A refusal does not affect the next request.
    expect(await ask(request(root, 1, 100))).toHaveLength(0);
    // A ticket lets the server prove itself over UDP.
    const ticket = await ask(request(new Uint8Array(32), TICKET, 0));
    const socket = createSocket('udp4');
    onTestFinished(() => {
      socket.close();
    });
    const name = toHex(ticket.subarray(0, 16));
    socket.send(`NOVA3 PING 00000000000000ff 7 ${name}`, server.udpPort, '127.0.0.1');
    const [answer] = (await once(socket, 'message')) as [Buffer];
    const [, kind, session, challenge, seal] = answer.toString().split(' ');
    expect([kind, challenge]).toEqual(['PONG', '7']);
    const signed = fromHex(`${session!}0000000000000007`, 16);
    expect(seal).toBe(toHex(keyed(ticket.subarray(16), signed).subarray(0, 16)));
  });

  it('is not trusted by clients, which use another peer', async () => {
    const lying = new LyingStore();
    const draft = Draft.create(lying, 'Index');
    const large = largeFile();
    await draft.addFile(large, { name: 'large.bin' });
    const { indexId } = await draft.publish(owner);
    const bad = await startServer(lying);
    const client = newClient({ peers: [bad.address] });
    const index = await client.open(indexId);
    const [file] = (await collect(index.entries())) as [FileEntry];
    await readAll(index.read(file));
    lying.lying = true;
    await expect(readAll(index.read(file))).rejects.toMatchObject({ code: 'VERIFICATION' });

    const honest = new MemoryStore();
    await honest.put(large);
    const good = await startServer(honest);
    client.addPeer(good.address);
    expect(Buffer.compare(await readAll(index.read(file)), large)).toBe(0);
  });

  it('serves new versions after the clock is set back', async () => {
    const store = new MemoryStore();
    const first = await Draft.create(store, 'Index').publish(owner);
    const server = await startServer(store);
    const client = newClient({ peers: [server.address] });
    const now = Date.now.bind(Date);
    const clock = vi.spyOn(Date, 'now').mockImplementation(() => now() - 3_600_000);
    onTestFinished(() => {
      clock.mockRestore();
    });
    const draft = await Draft.open(store, first.indexId);
    await draft.addFile(new Uint8Array(1), { name: 'new' });
    await draft.publish(owner);
    await new Promise((resolve) => setTimeout(resolve, 600));
    expect((await client.open(first.indexId)).sequence).toBe(1);
  });

  it('survives garbage', async () => {
    const store = new MemoryStore();
    const { indexId } = await Draft.create(store, 'Index').publish(owner);
    const server = await startServer(store, { timeout: 300 });
    for (const data of ['GET / HTTP/1.1\r\n\r\n', `NOVAID03${'\0'.repeat(32)}`, 'x'.repeat(5000)]) {
      const socket = connect(server.port, '127.0.0.1');
      socket.on('error', () => undefined);
      socket.write(data);
      socket.resume();
      await once(socket, 'close');
    }
    const udp = createSocket('udp4');
    for (const data of ['', 'NOVA3', 'NOVA3 PING zz 1', 'NOVA3 JOIN 00000000000000ff 0 0']) {
      udp.send(data, server.udpPort, '127.0.0.1');
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
    udp.close();
    expect((await newClient({ peers: [server.address] }).open(indexId)).name).toBe('Index');
  });
});
