import { env, exports } from 'cloudflare:workers';
import { evictDurableObject, runInDurableObject } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import { hubId, secretOf } from './hubs.js';

const KiB = 1024;
const encoder = new TextEncoder();
const now = () => Math.floor(Date.now() / 1000);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

let lastHub = 0;
function newHub() {
  const n = ++lastHub;
  return { id: hubId(n), secret: secretOf(n) };
}

async function sign(secret, id, path, time) {
  const key = await crypto.subtle.importKey(
    'raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
  );
  const mac = await crypto.subtle.sign('HMAC', key, encoder.encode(`${id}\n${path}\n${time}`));
  return new Uint8Array(mac).toHex();
}

async function authHeaders(secret, id, path, time = now()) {
  return { 'X-BCH-Time': String(time), 'X-BCH-Auth': await sign(secret, id, path, time) };
}

// A test socket that records what it receives, in order.
function wrap(ws) {
  const queue = [];
  const waiting = [];
  ws.binaryType = 'arraybuffer';
  ws.accept();
  const closed = new Promise((resolve) => {
    ws.addEventListener('close', ({ code, reason }) => resolve({ code, reason }));
  });
  ws.addEventListener('message', ({ data }) => {
    if (waiting.length) waiting.shift()(data);
    else queue.push(data);
  });
  return {
    ws,
    closed,
    queue,
    send: (data) => ws.send(data),
    close: (code = 1000) => ws.close(code),
    next: () => (queue.length ? Promise.resolve(queue.shift()) : new Promise((r) => waiting.push(r))),
  };
}

async function request(path, headers = {}, upgrade = true) {
  const response = await exports.default.fetch(`https://relay.test${path}`, {
    headers: upgrade ? { Upgrade: 'websocket', ...headers } : headers,
  });
  return {
    status: response.status,
    socket: response.webSocket ? wrap(response.webSocket) : null,
    body: response.webSocket ? '' : await response.text(),
  };
}

async function hubRequest(hub, path, { secret = hub.secret, time, signedPath = path, query = '' } = {}) {
  return request(path + query, await authHeaders(secret, hub.id, signedPath, time));
}

async function control(hub) {
  const { status, socket } = await hubRequest(hub, `/h/${hub.id}/control`);
  expect(status).toBe(101);
  return socket;
}

async function connectClient(hub, ctl, svc = 'chat') {
  const { status, socket } = await request(`/h/${hub.id}/c?svc=${svc}`);
  expect(status).toBe(101);
  const message = JSON.parse(await ctl.next());
  expect(message).toEqual({ t: 'incoming', id: expect.stringMatching(/^[0-9a-f]{32}$/), svc });
  return { client: socket, id: message.id };
}

const attach = (hub, id) => hubRequest(hub, `/h/${hub.id}/s/${id}`);

async function stream(hub, ctl, svc = 'chat') {
  const { client, id } = await connectClient(hub, ctl, svc);
  const { status, socket } = await attach(hub, id);
  expect(status).toBe(101);
  return { client, server: socket, id };
}

const bytes = (length, seed = 0) => Uint8Array.from({ length }, (_, i) => (i + seed) % 251);
const received = async (socket) => new Uint8Array(await socket.next());
// Byte comparison without toEqual, which is slow on large arrays.
const same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
const stubOf = (hub) => env.HUBS.getByName(hub.id);
const autoResponse = (hub) => runInDurableObject(stubOf(hub), (_, state) => {
  const pair = state.getWebSocketAutoResponse();
  return pair ? [pair.request, pair.response] : null;
});
const earlyRows = (hub) => runInDurableObject(stubOf(hub), (_, state) =>
  state.storage.sql.exec('SELECT COUNT(*) AS n FROM early').one().n);

async function pingPong(ctl) {
  ctl.send('ping');
  expect(await ctl.next()).toBe('pong');
}

describe('hub authentication', () => {
  it('accepts a correctly signed control and stream request', async () => {
    const hub = newHub();
    const ctl = await control(hub);
    await stream(hub, ctl);
  });

  it('ignores the query string when checking the signature', async () => {
    const hub = newHub();
    const { status } = await hubRequest(hub, `/h/${hub.id}/control`, { query: '?x=1' });
    expect(status).toBe(101);
  });

  it('rejects missing, malformed and wrong signatures', async () => {
    const hub = newHub();
    const path = `/h/${hub.id}/control`;
    const good = await authHeaders(hub.secret, hub.id, path);
    const flipped = (good['X-BCH-Auth'][0] === '0' ? '1' : '0') + good['X-BCH-Auth'].slice(1);
    const cases = [
      {},
      { 'X-BCH-Time': good['X-BCH-Time'] },
      { 'X-BCH-Auth': good['X-BCH-Auth'] },
      { ...good, 'X-BCH-Auth': flipped },
      { ...good, 'X-BCH-Auth': good['X-BCH-Auth'].toUpperCase() },
      { ...good, 'X-BCH-Auth': good['X-BCH-Auth'].slice(2) },
      { ...good, 'X-BCH-Time': `${good['X-BCH-Time']}.0` },
      { ...good, 'X-BCH-Time': String(Number(good['X-BCH-Time']) - 1) },
    ];
    for (const headers of cases) expect((await request(path, headers)).status).toBe(401);
  });

  it('rejects a signature made for another path', async () => {
    const hub = newHub();
    const ctl = await control(hub);
    const { id } = await connectClient(hub, ctl);
    const path = `/h/${hub.id}/s/${id}`;
    const wrong = await hubRequest(hub, path, { signedPath: `/h/${hub.id}/control` });
    expect(wrong.status).toBe(401);
    expect((await attach(hub, id)).status).toBe(101);
  });

  it('allows clock skew within 300 s and rejects more, both ways', async () => {
    const hub = newHub();
    const path = `/h/${hub.id}/control`;
    for (const offset of [-298, 298]) {
      expect((await hubRequest(hub, path, { time: now() + offset })).status).toBe(101);
    }
    for (const offset of [-302, 302]) {
      expect((await hubRequest(hub, path, { time: now() + offset })).status).toBe(401);
    }
  });

  it('answers an unknown hub exactly like a bad signature, without creating an object', async () => {
    const hub = newHub();
    const unknown = { id: 'ffffffffffffffff', secret: 'anything' };
    const bad = await hubRequest(hub, `/h/${hub.id}/control`, { secret: 'wrong' });
    const none = await hubRequest(unknown, `/h/${unknown.id}/control`);
    expect(bad.status).toBe(401);
    expect({ status: none.status, body: none.body }).toEqual({ status: bad.status, body: bad.body });
    // Including the placeholder the Worker signs with when there is no secret.
    const placeholder = await hubRequest(unknown, `/h/${unknown.id}/control`, { secret: 'no secret' });
    expect(placeholder.status).toBe(401);
    expect((await request(`/h/${unknown.id}/c?svc=chat`)).status).toBe(503);
  });

  it("refuses another hub's secret on control and on a stream", async () => {
    const first = newHub();
    const second = newHub();
    const ctl = await control(first);
    const { id } = await connectClient(first, ctl);
    const secret = second.secret;
    expect((await hubRequest(first, `/h/${first.id}/control`, { secret })).status).toBe(401);
    expect((await hubRequest(first, `/h/${first.id}/s/${id}`, { secret })).status).toBe(401);
    // The second hub, correctly authenticated, cannot reach the first hub's stream.
    expect((await attach(second, id)).status).toBe(404);
    await pingPong(ctl);
  });
});

describe('routing', () => {
  it('answers 503 to a client when no control socket is connected', async () => {
    const hub = newHub();
    expect((await request(`/h/${hub.id}/c?svc=chat`)).status).toBe(503);
    const ctl = await control(hub);
    await connectClient(hub, ctl);
    ctl.close();
    await ctl.closed;
    expect((await request(`/h/${hub.id}/c?svc=chat`)).status).toBe(503);
  });

  it('rejects bad paths, services, non-upgrades and unknown streams', async () => {
    const hub = newHub();
    await control(hub);
    expect((await request('/')).status).toBe(404);
    expect((await request(`/h/${hub.id.toUpperCase()}x/c?svc=chat`)).status).toBe(404);
    expect((await request('/h/123/c?svc=chat')).status).toBe(404);
    expect((await request(`/h/${hub.id}/c`)).status).toBe(400);
    expect((await request(`/h/${hub.id}/c?svc=admin`)).status).toBe(400);
    expect((await request(`/h/${hub.id}/c?svc=chat`, {}, false)).status).toBe(426);
    expect((await attach(hub, '0'.repeat(32))).status).toBe(404);
  });

  it('announces chat and file streams with distinct ids', async () => {
    const hub = newHub();
    const ctl = await control(hub);
    const a = await connectClient(hub, ctl, 'chat');
    const b = await connectClient(hub, ctl, 'file');
    expect(a.id).not.toBe(b.id);
  });

  it('lets only one hub end attach to a stream', async () => {
    const hub = newHub();
    const ctl = await control(hub);
    const { client, server, id } = await stream(hub, ctl);
    expect((await attach(hub, id)).status).toBe(404);
    client.send(bytes(4));
    expect(await received(server)).toEqual(bytes(4));
  });

  it('replaces the control socket and keeps existing streams', async () => {
    const hub = newHub();
    const first = await control(hub);
    const { client, server } = await stream(hub, first);
    const second = await control(hub);
    expect(await first.closed).toEqual({ code: 1000, reason: 'replaced' });
    await connectClient(hub, second);
    client.send(bytes(3));
    expect(await received(server)).toEqual(bytes(3));
    expect(first.queue).toEqual([]);
  });

  it('keeps the old control socket when the replacement fails to authenticate', async () => {
    const hub = newHub();
    const ctl = await control(hub);
    expect((await hubRequest(hub, `/h/${hub.id}/control`, { secret: 'wrong' })).status).toBe(401);
    await connectClient(hub, ctl);
  });
});

describe('piping', () => {
  it('forwards binary messages both ways, in order, with boundaries intact', async () => {
    const hub = newHub();
    const ctl = await control(hub);
    const { client, server } = await stream(hub, ctl);
    const sizes = [1, 0, 7, 64 * KiB, 3, 100 * KiB, 2];
    for (let i = 0; i < 200; i++) sizes.push((i % 17) + 1);
    sizes.forEach((size, i) => {
      client.send(bytes(size, i));
      server.send(bytes(size, i + 100));
    });
    for (const [i, size] of sizes.entries()) {
      expect(same(await received(server), bytes(size, i)), `client message ${i}`).toBe(true);
      expect(same(await received(client), bytes(size, i + 100)), `hub message ${i}`).toBe(true);
    }
  });

  it('keeps concurrent streams apart', async () => {
    const hub = newHub();
    const ctl = await control(hub);
    const a = await stream(hub, ctl);
    const b = await stream(hub, ctl);
    a.client.send(bytes(5, 1));
    b.client.send(bytes(5, 2));
    b.server.send(bytes(5, 3));
    a.server.send(bytes(5, 4));
    expect(await received(a.server)).toEqual(bytes(5, 1));
    expect(await received(b.server)).toEqual(bytes(5, 2));
    expect(await received(b.client)).toEqual(bytes(5, 3));
    expect(await received(a.client)).toEqual(bytes(5, 4));
  });
});

describe('early data', () => {
  it('buffers client data until the hub attaches, then delivers it first', async () => {
    const hub = newHub();
    const ctl = await control(hub);
    const { client, id } = await connectClient(hub, ctl);
    client.send(bytes(10, 1));
    client.send(bytes(20, 2));
    client.send(bytes(30, 3));
    await sleep(100);
    expect(await earlyRows(hub)).toBe(3);
    const { socket: server } = await attach(hub, id);
    client.send(bytes(40, 4));
    for (const [size, seed] of [[10, 1], [20, 2], [30, 3], [40, 4]]) {
      expect(await received(server)).toEqual(bytes(size, seed));
    }
    expect(await earlyRows(hub)).toBe(0);
  });

  it('holds exactly 64 KiB', async () => {
    const hub = newHub();
    const ctl = await control(hub);
    const { client, id } = await connectClient(hub, ctl);
    client.send(bytes(32 * KiB, 1));
    client.send(bytes(32 * KiB, 2));
    const { status, socket: server } = await attach(hub, id);
    expect(status).toBe(101);
    expect(same(await received(server), bytes(32 * KiB, 1))).toBe(true);
    expect(same(await received(server), bytes(32 * KiB, 2))).toBe(true);
  });

  it('closes the stream on the first byte past 64 KiB', async () => {
    const hub = newHub();
    const ctl = await control(hub);
    const { client, id } = await connectClient(hub, ctl);
    client.send(bytes(64 * KiB));
    client.send(bytes(1));
    client.send(bytes(1));
    expect((await client.closed).code).toBe(1009);
    expect((await attach(hub, id)).status).toBe(404);
    expect(await earlyRows(hub)).toBe(0);
  });

  it('holds 8 messages and closes the stream on the ninth, writing no more rows', async () => {
    const hub = newHub();
    const ctl = await control(hub);
    const held = await connectClient(hub, ctl);
    for (let i = 0; i < 8; i++) held.client.send(bytes(1, i));
    await sleep(100);
    expect(await earlyRows(hub)).toBe(8);
    const { status, socket: server } = await attach(hub, held.id);
    expect(status).toBe(101);
    for (let i = 0; i < 8; i++) expect(await received(server)).toEqual(bytes(1, i));

    const flood = await connectClient(hub, ctl);
    // Empty messages count too.
    for (let i = 0; i < 9; i++) flood.client.send(bytes(0));
    for (let i = 0; i < 100; i++) flood.client.send(bytes(1));
    expect((await flood.client.closed).code).toBe(1009);
    expect((await attach(hub, flood.id)).status).toBe(404);
    expect(await earlyRows(hub)).toBe(0);
  });

  it('closes the stream for one early message over 64 KiB', async () => {
    const hub = newHub();
    const ctl = await control(hub);
    const { client } = await connectClient(hub, ctl);
    client.send(bytes(64 * KiB + 1));
    expect((await client.closed).code).toBe(1009);
  });

  it('forgets a client that leaves before the hub attaches', async () => {
    const hub = newHub();
    const ctl = await control(hub);
    const { client, id } = await connectClient(hub, ctl);
    client.send(bytes(10));
    client.close();
    await client.closed;
    expect((await attach(hub, id)).status).toBe(404);
    expect(await earlyRows(hub)).toBe(0);
  });
});

describe('close propagation', () => {
  for (const [closer, other] of [['client', 'server'], ['server', 'client']]) {
    const name = closer === 'client' ? 'client' : 'hub end';

    it(`closing the ${name} closes the other end and completes both handshakes`, async () => {
      const hub = newHub();
      const ctl = await control(hub);
      const ends = await stream(hub, ctl);
      ends[closer].close();
      expect((await ends[other].closed).code).toBe(1000);
      expect((await ends[closer].closed).code).toBe(1000);
    });

    it(`delivers data the ${name} sent just before closing`, async () => {
      const hub = newHub();
      const ctl = await control(hub);
      const ends = await stream(hub, ctl);
      for (let i = 0; i < 50; i++) ends[closer].send(bytes(100, i));
      ends[closer].close();
      await ends[other].closed;
      expect(ends[other].queue.length).toBe(50);
      for (let i = 0; i < 50; i++) expect(await received(ends[other])).toEqual(bytes(100, i));
    });
  }
});

describe('attach timeout', () => {
  it('closes an unattached stream after 10 s by alarm, and leaves attached ones alone', async () => {
    const hub = newHub();
    const ctl = await control(hub);
    const attached = await stream(hub, ctl);
    const started = Date.now();
    const first = await connectClient(hub, ctl);
    first.client.send(bytes(10));
    await sleep(2000);
    const second = await connectClient(hub, ctl);
    const alarm = await runInDurableObject(stubOf(hub), (_, state) => state.storage.getAlarm());
    expect(alarm - started).toBeGreaterThan(9000);
    expect(alarm - started).toBeLessThan(11_000);
    // The alarm and the pending streams must outlive the instance.
    await evictDurableObject(stubOf(hub));

    expect((await first.client.closed).code).toBe(1008);
    const firstAfter = Date.now() - started;
    expect(firstAfter).toBeGreaterThanOrEqual(9900);
    expect(firstAfter).toBeLessThan(13_000);
    expect((await second.client.closed).code).toBe(1008);
    expect(Date.now() - started).toBeGreaterThanOrEqual(11_900);
    expect((await attach(hub, first.id)).status).toBe(404);
    expect((await attach(hub, second.id)).status).toBe(404);
    expect(await earlyRows(hub)).toBe(0);

    attached.client.send(bytes(5));
    expect(await received(attached.server)).toEqual(bytes(5));
    expect(await runInDurableObject(stubOf(hub), (_, state) => state.storage.getAlarm())).toBeNull();
  });
});

describe('limits', () => {
  it('allows 64 concurrent streams and frees a slot when one closes', async () => {
    const hub = newHub();
    const ctl = await control(hub);
    const streams = [];
    for (let i = 0; i < 64; i++) streams.push(await stream(hub, ctl));
    expect((await request(`/h/${hub.id}/c?svc=chat`)).status).toBe(429);
    streams[0].client.close();
    await streams[0].server.closed;
    await connectClient(hub, ctl);
    // Pending streams count towards the limit.
    expect((await request(`/h/${hub.id}/c?svc=file`)).status).toBe(429);
  });

  for (const [from, to] of [['client', 'server'], ['server', 'client']]) {
    const name = from === 'client' ? 'client' : 'hub end';
    it(`passes 256 KiB from the ${name} and closes the stream above it`, async () => {
      const hub = newHub();
      const ctl = await control(hub);
      const ends = await stream(hub, ctl);
      ends[from].send(bytes(256 * KiB));
      expect(same(await received(ends[to]), bytes(256 * KiB))).toBe(true);
      ends[from].send(bytes(256 * KiB + 1));
      expect((await ends[from].closed).code).toBe(1009);
      expect((await ends[to].closed).code).toBe(1009);
      expect(ends[to].queue).toEqual([]);
    });

    for (const text of ['hello', 'ping']) {
      it(`closes the stream on a text "${text}" from the ${name}`, async () => {
        const hub = newHub();
        const ctl = await control(hub);
        const ends = await stream(hub, ctl);
        ends[from].send(text);
        expect((await ends[from].closed).code).toBe(1003);
        expect((await ends[to].closed).code).toBe(1003);
        expect(ends[from].queue).toEqual([]);
        expect(ends[to].queue).toEqual([]);
      });
    }
  }

  it('closes a pending stream on a text "ping" from the client', async () => {
    const hub = newHub();
    const ctl = await control(hub);
    const { client, id } = await connectClient(hub, ctl);
    client.send('ping');
    expect((await client.closed).code).toBe(1003);
    expect(client.queue).toEqual([]);
    expect((await attach(hub, id)).status).toBe(404);
  });
});

describe('control keepalive', () => {
  it('answers ping with pong with and without streams, using the auto-response only without', async () => {
    const hub = newHub();
    const ctl = await control(hub);
    expect(await autoResponse(hub)).toEqual(['ping', 'pong']);
    await pingPong(ctl);

    const { client, id } = await connectClient(hub, ctl);
    expect(await autoResponse(hub)).toBeNull();
    await pingPong(ctl);

    const { socket: server } = await attach(hub, id);
    expect(await autoResponse(hub)).toBeNull();
    await pingPong(ctl);

    client.close();
    await server.closed;
    await client.closed;
    expect(await autoResponse(hub)).toEqual(['ping', 'pong']);
    await pingPong(ctl);
    expect(ctl.queue).toEqual([]);
  });

  it('completes the closing handshake on the control socket', async () => {
    const hub = newHub();
    const ctl = await control(hub);
    ctl.close();
    expect((await ctl.closed).code).toBe(1000);
  });
});

describe('hibernation', () => {
  it('keeps pending and attached streams across eviction', async () => {
    const hub = newHub();
    const ctl = await control(hub);
    const attached = await stream(hub, ctl);
    const pending = await connectClient(hub, ctl);
    pending.client.send(bytes(10, 1));
    await sleep(100);
    await evictDurableObject(stubOf(hub));

    pending.client.send(bytes(10, 2));
    const { status, socket: server } = await attach(hub, pending.id);
    expect(status).toBe(101);
    expect(await received(server)).toEqual(bytes(10, 1));
    expect(await received(server)).toEqual(bytes(10, 2));

    await evictDurableObject(stubOf(hub));
    attached.client.send(bytes(8, 3));
    expect(await received(attached.server)).toEqual(bytes(8, 3));
    attached.server.send(bytes(8, 4));
    expect(await received(attached.client)).toEqual(bytes(8, 4));

    await evictDurableObject(stubOf(hub));
    await pingPong(ctl);
    attached.server.send('ping');
    expect((await attached.client.closed).code).toBe(1003);
  });

  it('keeps the auto-response setting across eviction', async () => {
    const hub = newHub();
    const ctl = await control(hub);
    await evictDurableObject(stubOf(hub));
    await pingPong(ctl);
    expect(await autoResponse(hub)).toEqual(['ping', 'pong']);
  });
});
