// The same relay behind `wrangler dev`, over real TCP sockets, from Node. The
// in-runtime suite cannot show real framing, headers or close codes on the wire.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { request as httpRequest } from 'node:http';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const HUB = '00000000000000aa';
const SECRET = 'wire test secret';

let port;
let dev;
let state;
let output = '';

async function freePort() {
  const server = createServer().listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  server.close();
  return port;
}

before(async () => {
  port = await freePort();
  state = await mkdtemp(join(tmpdir(), 'bch-relay-'));
  dev = spawn(join(root, 'node_modules/.bin/wrangler'), [
    'dev', '--ip', '127.0.0.1', '--port', String(port), '--inspector-port', '0',
    '--persist-to', state, '--var', `RELAY_SECRET_${HUB}:${SECRET}`,
  ], { cwd: root, detached: true, env: { ...process.env, WRANGLER_SEND_METRICS: 'false', CI: 'true' } });
  dev.stdout.on('data', (chunk) => { output += chunk; });
  dev.stderr.on('data', (chunk) => { output += chunk; });
  const deadline = Date.now() + 60_000;
  while (Date.now() < deadline && dev.exitCode === null) {
    try {
      await fetch(`http://127.0.0.1:${port}/`);
      return;
    } catch {
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
  }
  throw new Error(`wrangler dev did not start:\n${output}`);
}, { timeout: 70_000 });

after(async () => {
  if (dev && dev.exitCode === null) {
    const exited = once(dev, 'exit');
    process.kill(-dev.pid, 'SIGTERM');
    await exited;
  }
  if (state) await rm(state, { recursive: true, force: true });
});

function headers(path) {
  const time = String(Math.floor(Date.now() / 1000));
  return {
    'X-BCH-Time': time,
    'X-BCH-Auth': createHmac('sha256', SECRET).update(`${HUB}\n${path}\n${time}`).digest('hex'),
  };
}

async function open(path, query = '') {
  const ws = new WebSocket(`ws://127.0.0.1:${port}${path}${query}`, {
    headers: path.endsWith('/c') ? {} : headers(path),
  });
  ws.binaryType = 'arraybuffer';
  const queue = [];
  const waiting = [];
  ws.addEventListener('message', ({ data }) => (waiting.length ? waiting.shift()(data) : queue.push(data)));
  const closed = new Promise((resolve) => ws.addEventListener('close', ({ code }) => resolve(code)));
  await new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve);
    ws.addEventListener('error', () => reject(new Error(`could not open ${path}`)));
  });
  return {
    ws,
    closed,
    next: () => (queue.length ? Promise.resolve(queue.shift()) : new Promise((r) => waiting.push(r))),
  };
}

// WebSocket hides the status of a refused handshake, so ask with plain HTTP.
function upgradeStatus(path) {
  return new Promise((resolve, reject) => {
    const req = httpRequest({
      host: '127.0.0.1',
      port,
      path,
      headers: {
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Version': '13',
        'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==',
      },
    });
    req.on('response', (res) => { res.resume(); resolve(res.statusCode); });
    req.on('upgrade', (res, socket) => { socket.destroy(); resolve(res.statusCode); });
    req.on('error', reject);
    req.end();
  });
}

test('over TCP: refusals, piping, size cap, text frames and close', { timeout: 30_000 }, async () => {
  assert.equal(await upgradeStatus(`/h/${HUB}/c?svc=chat`), 503);
  assert.equal(await upgradeStatus(`/h/${HUB}/control`), 401);

  const control = await open(`/h/${HUB}/control`);
  control.ws.send('ping');
  assert.equal(await control.next(), 'pong');

  async function stream() {
    const client = await open(`/h/${HUB}/c`, '?svc=file');
    const incoming = JSON.parse(await control.next());
    assert.equal(incoming.t, 'incoming');
    assert.equal(incoming.svc, 'file');
    client.ws.send(Buffer.from('early'));
    const server = await open(`/h/${HUB}/s/${incoming.id}`);
    assert.equal(Buffer.from(await server.next()).toString(), 'early');
    return { client, server };
  }

  const first = await stream();
  const big = Buffer.alloc(256 * 1024, 7);
  first.client.ws.send(big);
  assert.ok(Buffer.from(await first.server.next()).equals(big));
  first.server.ws.send(big);
  assert.ok(Buffer.from(await first.client.next()).equals(big));
  control.ws.send('ping');
  assert.equal(await control.next(), 'pong');
  first.client.ws.send(Buffer.alloc(256 * 1024 + 1));
  assert.equal(await first.client.closed, 1009);
  assert.equal(await first.server.closed, 1009);

  const second = await stream();
  second.client.ws.send('ping');
  assert.equal(await second.client.closed, 1003);
  assert.equal(await second.server.closed, 1003);

  const third = await stream();
  third.server.ws.send(Buffer.from('last words'));
  third.server.ws.close(1000);
  assert.equal(Buffer.from(await third.client.next()).toString(), 'last words');
  assert.equal(await third.client.closed, 1000);
  assert.equal(await third.server.closed, 1000);

  control.ws.send('ping');
  assert.equal(await control.next(), 'pong');
  control.ws.close(1000);
  assert.equal(await control.closed, 1000);
});

// A laptop that sleeps or loses its network sends no Close frame.
function rawEnd(path, extra = {}) {
  return new Promise((resolve, reject) => {
    const req = httpRequest({
      host: '127.0.0.1',
      port,
      path,
      headers: {
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Version': '13',
        'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==',
        ...extra,
      },
    });
    req.on('upgrade', (res, socket) => resolve(socket));
    req.on('response', (res) => reject(new Error(`status ${res.statusCode}`)));
    req.on('error', reject);
    req.end();
  });
}

// Resolves with the code of the Close frame the relay sends, then drops the socket.
// Node's WebSocket only reports a close once TCP is torn down, which local workerd
// does about 10 s after the frame, so the frame itself is read here.
function closeFrame(socket) {
  return new Promise((resolve, reject) => {
    socket.on('error', reject);
    socket.once('data', (frame) => {
      assert.equal(frame[0], 0x88, 'expected a Close frame');
      resolve(frame.readUInt16BE(2));
      socket.destroy();
    });
  });
}

test('over TCP: a dropped connection closes the other end at once', { timeout: 30_000 }, async () => {
  const control = await open(`/h/${HUB}/control`);

  async function pair() {
    const client = await rawEnd(`/h/${HUB}/c?svc=chat`);
    const { id } = JSON.parse(await control.next());
    const path = `/h/${HUB}/s/${id}`;
    return { client, server: await rawEnd(path, headers(path)) };
  }

  for (const [dropped, survivor] of [['client', 'server'], ['server', 'client']]) {
    const ends = await pair();
    const code = closeFrame(ends[survivor]);
    const started = Date.now();
    ends[dropped].destroy();
    assert.equal(await code, 1000);
    assert.ok(Date.now() - started < 2000, `${survivor} told after ${Date.now() - started} ms`);
  }

  control.ws.send('ping');
  assert.equal(await control.next(), 'pong');
  control.ws.close(1000);
});
