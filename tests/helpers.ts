import { onTestFinished } from 'vitest';
import { Client, serve, type ClientOptions, type ServeOptions, type Store } from '../src/index.js';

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
