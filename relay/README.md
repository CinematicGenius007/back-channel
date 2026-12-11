# bch relay

A Cloudflare Worker that connects `bch` clients to a hub that cannot accept
connections from the internet. The hub keeps one outbound WebSocket open to the
relay. When a client connects, the hub opens a second WebSocket and the relay
copies bytes between the two. You deploy it to your own Cloudflare account.

This directory is the relay only. The hub and client side are in `code/`; running a hub
with it is PUBLIC-SERVER.md §8 at the repo root.

## Deploy

Needs Node 22.12 or newer and a Cloudflare account (the free plan is enough).

Deploy once:

```sh
cd relay
npm ci
npx wrangler login
npx wrangler deploy
```

Wrangler prints the URL, `https://bch-relay.<your-subdomain>.workers.dev`.

Then, for each hub, on the machine that runs it:

```sh
bch relay init                      # add -dir D if the hub uses one
```

It writes a hub id to `<hub dir>/relay.id` and a secret to `<hub dir>/relay.secret`, and
prints the next two steps with your values filled in. Give the Worker the secret, from
this `relay/` directory:

```sh
npx wrangler secret put RELAY_SECRET_<hubid> < /path/to/relay.secret
# PowerShell: Get-Content C:\path\to\relay.secret | npx wrangler secret put RELAY_SECRET_<hubid>
```

Then start the hub with the Worker's address:

```sh
bch serve -public -relay wss://bch-relay.<your-subdomain>.workers.dev
```

`-relay` takes `wss://HOST` only, with no path: the hub adds `/h/<hubid>` itself, and
that longer form is what invite links carry. The relay needs TLS on the hub (`-public` or
`-tls`). If the hub is on another machine from this directory, copy the secret across by
a private channel, or paste it at the `wrangler secret put` prompt.

- One deployment serves any number of hubs. Each has its own secret and its own
  Durable Object; one hub's secret is refused on another's id.
- `wrangler secret put` deploys a new version immediately. A deploy can disconnect
  open WebSockets
  ([code updates](https://developers.cloudflare.com/durable-objects/deployments/durable-objects-code-updates/)),
  so hubs and clients have to reconnect.
- To remove a hub: `npx wrangler secret delete RELAY_SECRET_<hubid>`. To change a
  secret, put it again, then give the hub the new value.

## What the relay can and cannot see

The relay does not encrypt anything itself. Privacy comes from the TLS session
that the client runs with the hub *inside* the relayed bytes, with the hub's
certificate fingerprint pinned. **Only relay a hub that serves TLS**: without it
the relay can read everything.

With TLS to the hub, the relay (your Worker, and Cloudflare which runs it) sees:

- IP addresses of the hub and of each client
- the hub id, whether a stream is for chat or files, and the number of streams
- when connections open and close, and the size and timing of every message
- TLS ciphertext, including the unencrypted parts of the TLS handshake
- the hub's secret (it is stored as a Worker secret) and its signed headers

It cannot read messages, files, passwords or session tokens, and cannot
impersonate the hub, because it does not have the hub's private key. It can drop,
delay or cut connections.

The Worker logs nothing, and `wrangler.jsonc` turns Workers Logs off. That does
not control what Cloudflare itself records. The only payload it writes to
storage is client data that arrives before the hub end attaches (ciphertext, at most
8 messages and 64 KiB per stream), deleted when the hub attaches or the stream closes.

### Who can use it

A client needs no credentials: anyone who knows the relay URL and a hub id can
open streams to that hub. The hub's own login still applies. Such a person can
also occupy all 64 stream slots or use up the account's daily quota. The relay has
no per-IP rate limit, and it does not pass the client's IP address to the hub.
Treat the hub id as something to share only in invites.

A hub signature is valid for 300 s either side of the relay's clock and can be
replayed within that window by anyone who can read it, which requires reading
inside the TLS connection to Cloudflare. Keep the hub's clock correct.

## Known risk: no backpressure (not verified)

The relay passes each message on as it arrives and does not wait for the other end to
take it. If one end sends much faster than the other receives (a large file to a device
on a slow link), the unsent bytes may queue inside the Durable Object and grow its
memory until Cloudflare restarts it, which would drop every stream of that hub. This has
not been measured or reproduced, locally or on Cloudflare, and nothing in the relay or
in `bch` limits it.

## Protocol

`<hubid>` is 16 lowercase hex characters, `<id>` is 32.

| Request (GET, WebSocket) | Auth | Use |
|---|---|---|
| `/h/<hubid>/control` | hub | The hub's control socket. A new authenticated one replaces the old, which is closed with 1000 `replaced`. Existing streams stay |
| `/h/<hubid>/c?svc=chat\|file` | none | A client |
| `/h/<hubid>/s/<id>` | hub | The hub's end of one stream |

Hub auth is two headers:

```
X-BCH-Time: <unix seconds>
X-BCH-Auth: <lowercase hex HMAC-SHA256(secret, "<hubid>\n<url path>\n<time>")>
```

The secret is used as its UTF-8 bytes. The path is the URL path only, for example
`/h/0123456789abcdef/control`, with no query string.

For each client the relay sends one text message on the control socket:

```json
{"t":"incoming","id":"<32 hex>","svc":"chat"}
```

Stream sockets carry binary messages, forwarded in order with their boundaries.
Client data sent before the hub attaches is held, then delivered first.

| HTTP status | When |
|---|---|
| 400 | `svc` is not `chat` or `file` |
| 401 | Bad or expired signature, or a hub id with no secret (same answer) |
| 404 | Unknown path, or a stream that does not exist, has closed or already has its hub end |
| 426 | Not a WebSocket upgrade |
| 429 | The hub already has 64 streams |
| 503 | No control socket is connected, including unknown hub ids |

| Close code | When |
|---|---|
| 1000 | The other end closed or dropped |
| 1003 | A text message on a stream socket |
| 1008 | No hub end within 10 s |
| 1009 | A message over 256 KiB, or more than 8 messages or 64 KiB sent before the hub attached |
| 1011 | Socket error |

Either end closing closes both. Treat a Close frame as the end of the stream and
close your TCP connection; do not wait for the server to do it. Local `workerd`
closes TCP about 10 s after the frame.

A client that vanishes without any TCP close (power loss, a network that goes
silent) is noticed only when Cloudflare gives up on the connection. Its stream
counts towards the 64 until then. The relay has no idle timeout. The `bch` hub ends a
relayed chat connection that has sent nothing for 12 hours, which frees the slot; a
client that is still there connects again.

A client cannot tell from the socket that the hub has gone: its connection to Cloudflare
stays healthy. `bch` therefore sends its own `{"t":"ping"}` inside the TLS stream after
2 minutes without hearing from the hub, and reconnects if nothing answers in 30 s.

If the control socket drops, established streams keep running and pending ones
time out. If the hub disappears silently, the relay still accepts clients and
closes them after 10 s.

Every early message is one row written to SQLite, so their number is capped as well as
their size; empty messages count. `bch` sends one before the hub attaches (its TLS
ClientHello) and then waits. The cap bounds what one stream can write, not how many
streams someone with the hub id can open one after another.

### Keepalive and hibernation

The hub sends the text `ping` on the control socket and receives `pong`.

The object uses WebSocket hibernation, so it is not billed while idle. Cloudflare
can answer a fixed text for a sleeping object without waking it
(`setWebSocketAutoResponse`), but that setting applies to **every** socket on the
object, and a text `ping` on a stream socket must close the stream. So:

- **No stream open:** the auto-response is on. Keepalives do not wake the object.
- **Any stream open or pending:** the auto-response is off. Each control `ping`
  wakes the object, which replies itself, and a `ping` on a stream socket closes
  that stream like any other text.

The cost of the second case is one incoming message per keepalive: at one every
30 s, 2,880 a day, billed as 144 requests. Stream sockets should use WebSocket
protocol ping frames, which Cloudflare answers without waking the object and does
not bill. Those do not reach the other end, so `bch`'s check that the hub is alive is an
ordinary binary message each way: two incoming messages per idle device every 2 minutes.

## Free plan limits

Checked on Cloudflare's pages on 2026-12-04. Limits change; follow the links.

| Limit (Workers Free) | Value | Source |
|---|---|---|
| Worker requests | 100,000 a day. A WebSocket counts once, when it opens | [Workers pricing](https://developers.cloudflare.com/workers/platform/pricing/), [Workers limits](https://developers.cloudflare.com/workers/platform/limits/) |
| Worker CPU time | 10 ms per request | [Workers limits](https://developers.cloudflare.com/workers/platform/limits/) |
| Durable Object requests | 100,000 a day. 20 incoming WebSocket messages count as 1; outgoing messages are free | [DO pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/) |
| Durable Object duration | 13,000 GB-s a day; none while hibernated | [DO pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/) |
| SQLite rows | 5 million read, 100,000 written a day | [DO pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/) |
| SQLite storage | 5 GB per account | [DO limits](https://developers.cloudflare.com/durable-objects/platform/limits/) |
| Received WebSocket message | 32 MiB (the relay's own limit is 256 KiB) | [DO limits](https://developers.cloudflare.com/durable-objects/platform/limits/) |

The limits are per account, shared by every hub and any other Workers you run. On
the free plan, going over one makes further operations of that type fail until
00:00 UTC.

## Estimated daily use, ten people

**This is an estimate from assumptions, not a measurement.**

Assumed: 10 people with 2 devices each, all 20 connected through the relay; each
device reconnects 20 times a day; each person sends 50 chat messages a day; one
chat message causes about 100 incoming WebSocket messages across all streams
(the message, its delivery to 20 devices, read markers and typing indicators);
30 incoming messages to set up a connection (TLS and replay); 20 files of 5 MB a
day, each uploaded once and downloaded 5 times, in 64 KiB messages; one control
`ping` every 30 s; 10 control reconnects; every device quiet enough to ping the hub every
2 minutes all day (an upper bound).

| Incoming WebSocket messages | Per day |
|---|---|
| Chat: 500 × 100 | 50,000 |
| Connection setup: 400 × 30 | 12,000 |
| Files: 600 MB ÷ 64 KiB | about 9,600 |
| Control keepalive | 2,880 |
| Hub check: 20 devices × 720 pings × 2 | 28,800 |
| Total | about 103,300 |

| Quota | Estimated use | Of the free limit |
|---|---|---|
| Worker requests | 520 streams (400 chat, 120 file) × 2 upgrades, plus 10 control = 1,050 | about 1 % |
| Durable Object requests | 103,300 ÷ 20 = 5,165, plus 1,050 upgrades = about 6,200 | about 6 % |
| Rows written | under 10 per stream, about 5,000 | about 5 % |
| Duration | at most 11,100 GB-s even if one hub's object never slept (86,400 s × 0.128 GB) | under 13,000 |

Expected duration is lower than that ceiling when the object can sleep between
messages; with many devices pinging, it sleeps less. Two hubs on one account that both never slept would exceed it.

File traffic is what grows. 1 GB relayed in 64 KiB messages is about 16,000
messages, or 820 requests. Smaller messages cost proportionally more, so senders
should use large ones. If a group outgrows the free plan, the options are the
Workers Paid plan or a direct connection to the hub.

## Develop and test

```sh
npm ci
npm test        # no Cloudflare account or login needed
npm run dev     # local relay; put RELAY_SECRET_<hubid>=... in .dev.vars
```

`npm test` (run on macOS; the second suite starts and stops `wrangler dev` in a
way that has not been made to work on Windows) runs two suites:

- `test/conformance.test.js`, inside the Workers runtime: auth, skew, routing,
  piping, early data, close propagation, attach timeout (real 10 s), limits, text
  frames, keepalive, and state surviving eviction.
- `test/wire.test.mjs`, from Node against `wrangler dev` over TCP: refusal status,
  piping, size cap, close codes and dropped connections.

Not covered locally: behaviour on Cloudflare's network (edge timeouts, deploys,
latency), real hibernation timing (tests force eviction), quota exhaustion, and
interoperation with the Go hub and client.
