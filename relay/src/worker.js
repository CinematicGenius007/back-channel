// backchannel relay: one Durable Object per hub id, piping bytes between a client
// WebSocket and a hub WebSocket. Payloads are never inspected.
//
// The object hibernates, so nothing lives in instance fields. State is in:
//   tags         'control' | 'client' + id | 'hub' + id
//   attachments  { role, id } plus, on a client socket,
//                { deadline, buffered, messages, done }
//   SQLite       early(id, data): client messages received before the hub attached
//   alarm        the nearest attach deadline

import { DurableObject } from 'cloudflare:workers';

const ROUTE = /^\/h\/([0-9a-f]{16})\/(?:(control)|(c)|s\/([0-9a-f]{32}))$/;
const MAX_SKEW_SECONDS = 300;
const ATTACH_TIMEOUT_MS = 10_000;
const MAX_STREAMS = 64;
const MAX_EARLY_BYTES = 64 * 1024;
// Each early message is a row written, and anyone with the hub id can send them. bch
// sends one (its TLS ClientHello) and then waits for the hub, so this leaves margin.
const MAX_EARLY_MESSAGES = 8;
const MAX_MESSAGE_BYTES = 256 * 1024;

const encoder = new TextEncoder();

const reply = (status, text) => new Response(`${text}\n`, { status });

function secretFor(env, hubId) {
  const secret = env[`RELAY_SECRET_${hubId}`];
  return typeof secret === 'string' && secret.length > 0 ? secret : null;
}

async function authorized(request, env, hubId, path) {
  const time = request.headers.get('X-BCH-Time') ?? '';
  const mac = request.headers.get('X-BCH-Auth') ?? '';
  if (!/^\d{1,12}$/.test(time) || !/^[0-9a-f]{64}$/.test(mac)) return false;
  if (Math.abs(Math.floor(Date.now() / 1000) - Number(time)) > MAX_SKEW_SECONDS) return false;

  // A hub with no secret does the same work as a wrong signature, then fails.
  const secret = secretFor(env, hubId);
  const key = await crypto.subtle.importKey(
    'raw', encoder.encode(secret ?? 'no secret'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
  );
  const expected = await crypto.subtle.sign('HMAC', key, encoder.encode(`${hubId}\n${path}\n${time}`));
  const matches = crypto.subtle.timingSafeEqual(expected, Uint8Array.fromHex(mac));
  return matches && secret !== null;
}

export default {
  // Everything that can be refused is refused here, so that it never creates or
  // wakes a Durable Object.
  async fetch(request, env) {
    const url = new URL(request.url);
    const route = ROUTE.exec(url.pathname);
    if (request.method !== 'GET' || !route) return reply(404, 'not found');
    const [, hubId, , client] = route;

    if (client) {
      const svc = url.searchParams.get('svc');
      if (svc !== 'chat' && svc !== 'file') return reply(400, 'svc must be chat or file');
    } else if (!await authorized(request, env, hubId, url.pathname)) {
      return reply(401, 'unauthorized');
    }
    if (request.headers.get('Upgrade')?.toLowerCase() !== 'websocket') {
      return reply(426, 'websocket required');
    }
    // A hub id with no secret can never have a control socket.
    if (client && secretFor(env, hubId) === null) return reply(503, 'hub not connected');

    return env.HUBS.getByName(hubId).fetch(request);
  },
};

const isOpen = (ws) => ws.readyState === WebSocket.OPEN;

function upgrade(client) {
  return new Response(null, { status: 101, webSocket: client });
}

export class Hub extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS early (id TEXT NOT NULL, data BLOB NOT NULL)');
  }

  // Only the Worker calls this, after routing and authentication.
  async fetch(request) {
    const url = new URL(request.url);
    const [, , control, client, streamId] = ROUTE.exec(url.pathname);
    if (control) return this.openControl();
    if (client) return this.openClient(url.searchParams.get('svc'));
    return this.openHubEnd(streamId);
  }

  accept(tags, attachment) {
    const [client, server] = Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(server, tags);
    server.serializeAttachment(attachment);
    return [client, server];
  }

  openControl() {
    for (const old of this.ctx.getWebSockets('control')) old.close(1000, 'replaced');
    const [client] = this.accept(['control'], { role: 'control' });
    this.refreshKeepalive();
    return upgrade(client);
  }

  async openClient(svc) {
    const control = this.ctx.getWebSockets('control').find(isOpen);
    if (!control) return reply(503, 'hub not connected');
    if (this.ctx.getWebSockets('client').filter(isOpen).length >= MAX_STREAMS) {
      return reply(429, 'too many streams');
    }

    const id = crypto.getRandomValues(new Uint8Array(16)).toHex();
    const [client] = this.accept(['client', id], {
      role: 'client', id, deadline: Date.now() + ATTACH_TIMEOUT_MS, buffered: 0, messages: 0, done: false,
    });
    this.refreshKeepalive();
    control.send(JSON.stringify({ t: 'incoming', id, svc }));
    await this.scheduleAlarm();
    return upgrade(client);
  }

  async openHubEnd(id) {
    // A pending stream is an open client socket that still has a deadline.
    const waiting = this.ctx.getWebSockets(id).find((ws) => {
      const state = ws.deserializeAttachment();
      return isOpen(ws) && state.role === 'client' && state.deadline !== null && !state.done;
    });
    if (!waiting) return reply(404, 'no such stream');
    const state = waiting.deserializeAttachment();
    if (state.deadline <= Date.now()) {
      await this.closeStream(id, 1008, 'attach timeout');
      return reply(404, 'no such stream');
    }

    const [client, server] = this.accept(['hub', id], { role: 'hub', id });
    // No await between the flush and clearing the deadline, so a later client
    // message cannot overtake an early one.
    const { sql } = this.ctx.storage;
    for (const { data } of sql.exec('SELECT data FROM early WHERE id = ? ORDER BY rowid', id).toArray()) {
      server.send(data);
    }
    sql.exec('DELETE FROM early WHERE id = ?', id);
    waiting.serializeAttachment({ ...state, deadline: null, buffered: 0, messages: 0 });
    this.refreshKeepalive();
    await this.scheduleAlarm();
    return upgrade(client);
  }

  // The auto-response answers "ping" without waking the object, but it applies to
  // every socket on the object, and a text frame on a stream socket has to close
  // that stream. So it is set only while no stream socket is open. While streams
  // are open, a control "ping" wakes the object and webSocketMessage answers it.
  refreshKeepalive() {
    const streaming = this.ctx.getWebSockets()
      .some((ws) => isOpen(ws) && ws.deserializeAttachment()?.role !== 'control');
    if (streaming) this.ctx.setWebSocketAutoResponse();
    else this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }

  async scheduleAlarm() {
    const deadlines = this.ctx.getWebSockets('client')
      .filter(isOpen)
      .map((ws) => ws.deserializeAttachment())
      .filter((state) => state.deadline !== null && !state.done)
      .map((state) => state.deadline);
    const current = await this.ctx.storage.getAlarm();
    if (deadlines.length === 0) {
      if (current !== null) await this.ctx.storage.deleteAlarm();
    } else {
      const next = Math.min(...deadlines);
      if (current !== next) await this.ctx.storage.setAlarm(next);
    }
  }

  // Closes both ends and forgets the stream. Safe to call more than once.
  //
  // `source` is the socket whose event led here. A hibernatable socket does not
  // finish the closing handshake by itself, and once its Close frame has arrived
  // getWebSockets() no longer lists it, so the reply must go through `source`.
  async closeStream(id, code, reason, source) {
    const sockets = new Set(this.ctx.getWebSockets(id));
    if (source) sockets.add(source);
    for (const ws of sockets) {
      const state = ws.deserializeAttachment();
      if (state?.role === 'client') ws.serializeAttachment({ ...state, done: true });
      ws.close(code, reason);
    }
    this.ctx.storage.sql.exec('DELETE FROM early WHERE id = ?', id);
    this.refreshKeepalive();
    await this.scheduleAlarm();
  }

  async webSocketMessage(ws, message) {
    const state = ws.deserializeAttachment();
    if (state.role === 'control') {
      if (message === 'ping' && isOpen(ws)) ws.send('pong');
      return;
    }
    if (typeof message === 'string') {
      return this.closeStream(state.id, 1003, 'binary only', ws);
    }
    if (message.byteLength > MAX_MESSAGE_BYTES) {
      return this.closeStream(state.id, 1009, 'message too large', ws);
    }
    if (state.role === 'client' && state.deadline !== null) {
      return this.bufferEarly(ws, state, message);
    }

    // The sender's own readyState is not checked: data sent just before a Close
    // frame must still be delivered. If the other end is already closing, drop
    // the message; that end's close event finishes the stream.
    const peer = this.ctx.getWebSockets(state.id)
      .find((other) => isOpen(other) && other.deserializeAttachment().role !== state.role);
    peer?.send(message);
  }

  async bufferEarly(ws, state, message) {
    if (state.done) return;
    const buffered = state.buffered + message.byteLength;
    const messages = state.messages + 1;
    if (buffered > MAX_EARLY_BYTES || messages > MAX_EARLY_MESSAGES) {
      return this.closeStream(state.id, 1009, 'early data too large', ws);
    }
    this.ctx.storage.sql.exec('INSERT INTO early (id, data) VALUES (?, ?)', state.id, message);
    ws.serializeAttachment({ ...state, buffered, messages });
  }

  async webSocketClose(ws) {
    const state = ws.deserializeAttachment();
    if (state.role === 'control') ws.close(1000);
    else await this.closeStream(state.id, 1000, 'stream closed', ws);
  }

  async webSocketError(ws) {
    const state = ws.deserializeAttachment();
    if (state.role === 'control') ws.close(1011, 'socket error');
    else await this.closeStream(state.id, 1011, 'socket error', ws);
  }

  async alarm() {
    const now = Date.now();
    for (const ws of this.ctx.getWebSockets('client')) {
      const state = ws.deserializeAttachment();
      if (isOpen(ws) && state.deadline !== null && !state.done && state.deadline <= now) {
        await this.closeStream(state.id, 1008, 'attach timeout');
      }
    }
    // Sockets dropped without a close event (a forced code update) leave rows behind.
    const { sql } = this.ctx.storage;
    for (const { id } of sql.exec('SELECT DISTINCT id FROM early').toArray()) {
      if (this.ctx.getWebSockets(id).length === 0) sql.exec('DELETE FROM early WHERE id = ?', id);
    }
    await this.scheduleAlarm();
  }
}
