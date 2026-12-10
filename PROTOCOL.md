# backchannel — Wire Protocol v3

Everything a script, bot or alternative client needs. The protocol is newline-delimited
JSON over TCP (TLS 1.3 when the hub runs `-tls`/`-public`), plus a tiny HTTP/1.1 server for
files. One frame type, `Msg`; `t` says what it is. Frames are **flat and additive**: new
fields never break old clients. Only `hello` is versioned.

Conventions: `→` client to hub, `←` hub to client. Times are unix milliseconds UTC.
Message ids are hub-assigned and monotonic **across all channels**.

---

## 1. Connect and authenticate

Open TCP to `HOST:7777` (TLS if the hub says so) and send exactly one `hello` line within 10 s.

```jsonc
→ {"t":"hello","v":3,"caps":["dm","typing","prefs","me"],"device":"mac","auth":{"session":"<64 hex>"}}  // resume a saved session
→ {"t":"hello","v":2,"device":"mac","auth":{"user":"alice","pass":"…"}}           // password login → new session
→ {"t":"hello","v":2,"device":"mac","auth":{"invite":"k7Qz-9mPd2","user":"newguy","pass":"…"}}  // sign up via invite
→ {"t":"hello","v":2,"device":"mac","auth":{"user":"x","pass":"…","register":true}} // open registration (if allowed)
→ {"t":"hello","v":2,"name":"oldpc","token":"<legacy token>"}                      // guest (if guest_access is on)
→ {"t":"hello","name":"oldpc","token":"<legacy token>","since":0}                  // v1 client (no "v")
```
Any `hello` may also carry `"pub":"<base64 X25519 public key>"` — this device's identity
for end-to-end encrypted channels (§3a). It is optional and has nothing to do with
authentication; the hub just remembers it against (account, device) so other devices can
find it later.

`v` is 3 for a client that knows this document's §6.2 and sends `caps`; 2 still works
and is what older clients send. `"caps":["dm","typing","prefs","me","relay","peers","keybackup","re"]` lists the optional features the client
handles. The hub keeps each session's list and answers with its own in `ok`. A client
uses a feature only when the hub listed it, and a hub without `caps` in `ok` has none.

| cap | meaning |
|---|---|
| `dm` | direct messages: `cmd dm`, `cmd dmlink`, channels of `kind` `"dm"`, `bch://dm` links (§6.2) |
| `typing` | typing indicators: the `typing` frame (§3b). The hub sends it only to sessions that listed this cap |
| `re` | message replies: optional `msg.re` (§3) |
| `prefs` | profile sync: `cmd prefs` and the `prefs` push (§6.3). The hub pushes only to sessions that listed this cap |
| `me` | your data: `cmd me`, `cmd export`, `cmd deleteaccount`, `GET /export/TOKEN` and `POST /restore` (§6.4) |
| `relay` | `ok.addrs` and `ok.relay`, the other ways to reach this hub (§1.1). The hub lists the cap only while it uses a relay |
| `peers` | peer-stored channels: `ok.hub_pub`, `ChanInfo.store`/`seq`, signed `msg`/`fileoffer` headers, `histreq`/`histdata`/`peerjoin`, `filehave`/`filepull`/`filenack` (§3c) |
| `keybackup` | encrypted account key backup via `cmd keybackup`, with `ok.hub_pub` as the hub identity (§6.6) |

Replies:
```jsonc
← {"t":"ok","v":3,"caps":["dm","typing","prefs","me","peers","keybackup","re"],"hub_pub":"<base64 Ed25519 pub>","user":"alice","role":"user","session":"<only after password/invite login>",
   "channels":[{"name":"general","role":"member","unread":12,"last":1301,"topic":"…","members":9,"store":"hub"},
               {"name":"design","role":"mod","expire":3600,"readonly":false,"store":"hub"},
               {"name":"incident-room","role":"mod","e2e":true,"epoch":3,"store":"peers","seq":14},
               {"name":"@alice+bob","role":"member","kind":"dm","e2e":true,"epoch":1,"store":"peers"}],
   "limits":{"max_msg":65536,"max_file":2147483648,"quota_left":5368709120},"text":"backchannel hub 2.1.0"}
← {"t":"err","code":"auth","text":"bad username or password"}
← {"t":"err","code":"banned","text":"you are banned from this hub: spam"}
← {"t":"err","code":"ratelimit","text":"too many login attempts — wait a minute"}
← {"t":"err","code":"limit","text":"too many simultaneous connections (max 5) …"}
```
Store `session`; never store the password. Sessions are revocable (`/sessions`, `/logout`,
admin reset) — on `code:"auth"` at hello, forget the session and ask for a login again.

A client that listed `relay` and connected over TLS also gets, whether or not the hub
uses a relay:
```jsonc
"addrs":["hub.example.com:7777","192.168.1.20:7777"],          // as in invite links (§6.1)
"relay":"wss://bch-relay.example.workers.dev/h/0123456789abcdef" // only while the hub uses a relay
```
`addrs` is the list described for `a` in §6.1, at most eight entries; each names the chat
port, and the file port is that port plus one. The client saves these as its candidates.
It also keeps public addresses it had that are now missing, since a hub that has just
restarted may not know its mapped address yet: at most four, each for 7 days after it was
first left out. `relay` absent while `addrs` is
present means the hub no longer uses one. A hub that sends neither (older, or plain TCP)
leaves what the client learned from its invite link.

v1 clients receive a v1-shaped `ok` (`{"t":"ok","name":…,"users":[…]}`) after a replay of
the default channel, and are subscribed to the default channel only.

`ok.ext_policy` is the hub policy for local process extensions. Values are
`"any"` (also the default when absent), `"none"`, or a comma-separated list of
extension IDs. Changes are sent in a `policy` frame with `ext_policy` and the
current `typing_off` value (omitted when typing is on). The Go client enforces
this policy locally. See [EXTENSIONS.md](EXTENSIONS.md).

### 1.1 Paths to the hub, and the relay

**Choosing a path.** A client that has the hub's fingerprint may hold several candidates:
the last one that worked, LAN addresses, other addresses and a relay URL. It starts them
in that order, 250 ms apart (the next one at once when one fails), and uses the first
that **completes a TLS handshake presenting the pinned certificate**. It closes the
others. Nothing but the handshake is sent before that, so no password or token reaches a
host that fails the pin. A client without a fingerprint, or on a plain-TCP hub, uses only
the configured address, and never a relay.

**The relay contract.** A relay is a WebSocket server that pipes bytes between a client
and a hub that cannot be reached directly. The one `bch` is built for is the Cloudflare
Worker in `relay/`. TLS runs end to end inside the pipe, between client and hub, exactly
as over TCP; the relay carries TLS records and cannot read them.

| request | who | |
|---|---|---|
| `GET /h/<hubid>/control` | hub, authenticated | held open. The relay sends text `{"t":"incoming","id":"<32 hex>","svc":"chat\|file"}` |
| `GET /h/<hubid>/c?svc=chat\|file` | client, no authentication | HTTP 503 when the hub has no control socket |
| `GET /h/<hubid>/s/<id>` | hub, authenticated | the hub's end of the stream announced as `<id>` |

All three are WebSocket upgrades. `<hubid>` is 16 lowercase hex characters.

- `svc=chat` is the JSON-lines service (port 7777 on TCP); `svc=file` is the HTTP file
  service (port 7778). A client that is on the relay opens `svc=file` streams for files.
- Stream sockets carry the byte stream in binary messages of at most 256 KiB. Message
  boundaries mean nothing. A text message on a stream closes it.
- Hub authentication is two headers: `X-BCH-Time`, unix seconds, and `X-BCH-Auth`, the
  lowercase hex HMAC-SHA256 of `"<hubid>\n<url path>\n<time>"`. The key is the bytes of
  the hub's relay secret as written in its secret file, surrounding white space removed.
- Control keepalive: the hub sends the text `ping` every 30 s and expects `pong`. Silence
  for about a minute closes the socket. The hub reconnects with a doubling, jittered delay
  capped at one minute.
- The hub ignores an announcement whose `id` is not 32 lowercase hex characters or whose
  `svc` is neither `chat` nor `file`.

**A hub that disappears.** The relay does not tell a client that the hub has gone silent,
and a WebSocket ping is answered by the relay, not the hub. On a relayed chat connection
that has delivered nothing for 2 minutes, `bch` sends `{"t":"ping"}`; the hub answers
`{"t":"pong"}` (every hub version does). If no frame at all arrives within 30 s, `bch`
closes the connection and tries every path again. It sends no such ping while frames are
arriving, or on a direct connection. File requests have no such check.

**Idle relayed sessions.** The hub closes a relayed chat connection that has sent no
line for 12 hours, because a client that vanished silently would otherwise hold a stream
for as long as the relay takes to notice. A client reconnects as after any drop, or can
send `{"t":"ping"}` to stay. An idle `bch` stays connected through its ping above; one
that has only received frames, and sent nothing, for 12 hours is closed and reconnects.
Direct connections have no idle limit.

**Message sizes.** Relays bill by the message. `bch` and its hub send the TLS records of
one write together and copy files in 60 KiB pieces, so a 100 MB file is about 1,700
messages. An implementation that sends one record per message works, at about four times
the count.

## 2. Channels: subscribe, replay, presence

After `ok` you are subscribed to nothing. Subscribe to what you want to see:
```jsonc
→ {"t":"sub","ch":"design","since":1234}      // replay messages with id > 1234 (cap 400 per sub)
← {"t":"msg","ch":"design","id":1235,"ts":…,"from":"bob","text":"…","hist":true}
← {"t":"deleted","ch":"design","id":1240,"by":"mod1","hist":true}     // tombstone of a deleted message
← {"t":"synced","ch":"design","last":1301}
→ {"t":"unsub","ch":"design"}
```
- With `since` > 0, a v3 client also gets `{"t":"purged","ch":…,"ids":[…],"hist":true}`
  before `synced`, listing messages with id ≤ `since` that have been deleted. Drop them
  from anything stored; there is no `by` and nothing to announce. Only deletions among the
  messages the hub still keeps (`-history`) can be listed.
- Each channel in `ok.channels`, `invited` and command replies carries `uid`. It differs
  when a name is deleted and used again; discard anything stored under the old one.
- bch sends `since` = the newest id it has received this run or holds in its local
  archive (§10), or lower when an encrypted message is still waiting for its key
  (`pending_enc` in `config.json`). With neither it sends 0. It does not use `last` from
  `ok`, which says what the hub has, not what the device has.
- `since:0` replays the last 400 messages. No `sub` replays more than the newest 400. Messages past a self-destruct channel's expiry
  are never replayed.
- Subscribing to a channel that doesn't exist **or** that you aren't a member of returns
  the identical frame `{"t":"err","code":"nochan","text":"no such channel","ch":"…"}`.
  Do not try to distinguish them; the hub is built so you can't.
- Presence: the first session of a user subscribing to a channel triggers
  `{"t":"join","ch":…,"from":"bob"}` to the channel; the last one leaving triggers `part`.
- In a peer-stored channel (`store:"peers"`, §3c), `sub` replays no peer-stored message
  bodies. To sessions that listed `peers`, the hub sends `purged` (with `ids`, `seqs`,
  `hist:true`) for known deletions, then `synced` carrying `seq` (the channel's current
  sequence number) and `after` (the lowest `after` floor the caller may request, omitted
  when 0), and pushes `{"t":"peerjoin","ch":…}` to other subscribed `peers`-capable
  sessions so devices with missing ranges can retry catch-up.
- `→ {"t":"who","ch":"design"}` `← {"t":"who","ch":"design","users":["alice","bob"]}`

## 3. Messages

```jsonc
→ {"t":"msg","ch":"design","text":"hello","rid":"a1"}
← {"t":"msg","ch":"design","id":1302,"ts":…,"from":"alice","text":"hello"}     // to every subscriber, sender included
← {"t":"err","code":"ratelimit","rid":"a1","ch":"design","text":"slow down — rate limited"}
← {"t":"err","code":"toolong","rid":"a1","text":"message too long (max 64 KB)"}
← {"t":"err","code":"muted","rid":"a1","until":1730000000000,"text":"you are muted in #design for another 4m"}
← {"t":"err","code":"readonly","rid":"a1","text":"#design is read-only for you"}
← {"t":"err","code":"perm"|"nochan",…}
```
`rid` is optional and echoed on errors so you can match them. A missing `ch` means the
default channel (that is how v1 clients work).

When the hub advertises `re`, a client can send a reply with the optional integer
`re` set to the earlier text message's hub-assigned `id`.

```jsonc
→ {"t":"msg","ch":"design","text":"I got it.","re":1302,"rid":"a2"}
← {"t":"msg","ch":"design","id":1304,"ts":…,"from":"alice","text":"I got it.","re":1302}
```

Omit `re` or send zero for a standalone message. The hub checks the target against
retained history or peer headers in the destination channel only. Negative IDs,
deleted or expired targets, file announcements and IDs outside that retained history
all get `badarg` with `no such reply target in this channel`. The normal channel
access checks apply first. The hub keeps `re` on live and replayed replies. Clients
look up the first line locally and show `reply to a message you don't have` when the
target is unavailable. There are no threads. File announcements carry no `re`.

Marking read (syncs unread counts across your devices):
```jsonc
→ {"t":"read","ch":"design","id":1302}
← {"t":"read","ch":"design","id":1302}        // to your *other* sessions
```

In an end-to-end channel (`e2e:true` on its `ChanInfo`), `text` is ciphertext the hub
cannot read, and the frame carries an extra field:
```jsonc
→ {"t":"msg","ch":"incident-room","text":"<base64 nonce+ciphertext>","epoch":3}
← {"t":"msg","ch":"incident-room","id":1500,"ts":…,"from":"alice","text":"<same ciphertext>","epoch":3}
```
`epoch` says which of the channel's keys this was sealed with — the hub only stores and
forwards it, never interprets it. See §3a for how a client gets that key in the first
place, and `ENCRYPTION.md` for the full design.

## 3a. End-to-end encryption: keyreq / keyshare

Two frame types, both relayed live and never persisted or replayed — a device that
doesn't hold a channel's key asks for it, and a device that does holds the only copy
that matters (the hub never sees the key, wrapped or otherwise, at rest):
```jsonc
→ {"t":"keyreq","ch":"incident-room","epoch":3}
```
The hub broadcasts this to every *other* session currently subscribed to that channel,
filling in who's asking:
```jsonc
← {"t":"keyreq","ch":"incident-room","epoch":3,"from_user":"bob","from_dev":"bobpc","from_pub":"<base64>"}
```
Any device that holds epoch 3's key wraps it to `from_pub` (ECDH + AES-256-GCM, see
`ENCRYPTION.md` §4) and answers directly:
```jsonc
→ {"t":"keyshare","ch":"incident-room","epoch":3,"to_user":"bob","to_device":"bobpc",
   "from_pub":"<answering device's own pub>","wrapped":"<base64 nonce+ciphertext>"}
```
The hub relays this **only** to sessions of `to_user`/`to_device`, and only if both the
asker and the answerer are currently members of the channel — otherwise it is dropped
silently, the same "never forward, never explain why" rule as everywhere else in this
protocol.

## 3b. Typing indicators

```jsonc
→ {"t":"typing","ch":"design"}
← {"t":"typing","ch":"design","from":"alice"}
```
A client sends `typing` while the person is composing a message in `ch`. The hub relays
it to every session currently subscribed to that channel that listed the `typing` cap in
`hello`, except the sender's own sessions (all devices of the same account). It works the
same in DMs.

The hub drops the frame, with no reply, when any of these is true:
- the server setting `typing` is `off` (`/admin set typing off`; stored as `no_typing`);
- `ch` does not exist or the sender is not a member (the same silence as `keyreq`, so
  nothing leaks);
- the sender could not post a message there (read-only, or muted);
- the same session sent a `typing` frame for the same channel less than 2 s earlier.

`typing` frames are never written to the log, never replayed on `sub`, and do not count
toward unread counts, presence, the message rate limit or automatic muting.

What the bch client does with them: it sends at most one every 3 s per channel, and only
from a keystroke or paste that changes a non-empty message in the input line (never for a
`/command`, a password prompt, or an idle or cleared line). A received indicator is shown
for 5 s, or until a message from that person arrives. Only the full-screen interface
sends; the classic one cannot see keystrokes before Enter, so it only shows them.
`/typing off` stops both sending and showing on that device.

Hub policy: with `typing=off` the hub still lists the `typing` cap, and adds
`"typing_off":true` to `ok` (v3). When the setting changes, sessions that listed the cap
get `{"t":"policy","typing_off":true}`; `typing_off` is absent when it is on again. bch
then sends nothing and `/typing` says the hub has indicators off.

## 3c. Peer storage: signed headers, histreq / histdata, fileoffer / piped streams

A channel with `store:"peers"` (`ChanInfo.store`) relays messages and file offers live
without ever writing message bodies, file names, or file bytes to hub disk
(`messages.jsonl`, `files/`, `state.json`, `audit.jsonl`, or any other file). Devices
keep history in their local archive (§10) — or in memory when archiving is off — and
replay missed ranges and stream files to each other on demand.

**Mode and switching.**
- `/create NAME store=peers` creates a peer-stored channel. Hub-wide `/admin set store
  peers` (or `bch serve -store peers`) makes `peers` the only choice for new channels and
  refuses `store=hub` on `/create` and `/settings`.
- `/settings store=peers` (channel owner or server admin) switches an existing channel
  going forward; any older hub-stored messages remain until explicitly removed with
  `/settings store=peers purge=on` (never automatic). `/settings store=hub` switches back
  going forward when hub policy permits.
- The default channel cannot be `store=peers` while `guest_access` is on (and
  `guest_access` cannot be turned on while the default channel is `store=peers`), so v1
  guests keep working unchanged.
- `PUT /up` (§5) to a `store=peers` channel is refused with HTTP 400; nothing is written
  to `files/`. Peer-stored channels use `fileoffer` and hub-piped streams instead.

**Hub signing key (`ok.hub_pub`).** The hub generates an Ed25519 key pair once and stores
the private key in `<hub dir>/sign.key` (PKCS#8 PEM, mode `0600`). Sessions that listed
the `peers` cap receive `"hub_pub":"<base64 raw std, 32 bytes>"` in `ok`. Clients pin
`hub_pub` per hub (`hub_sign_pubs` in `config.json`, keyed by the hub id from §10): over
TLS it is learned inside the pinned TLS connection; over plaintext it is trust-on-first-use.
A changed `hub_pub` is refused loudly until the user explicitly resets it (`bch -hub-key
reset` or `bch -hub-key <base64>`).
On desktop, use **Settings → Hubs** to reset the pin or enter the confirmed public key.

**Signed headers (`msg` and `fileoffer`).** Every live `msg` or `fileoffer` relayed in a
`store=peers` channel carries a consecutive per-channel sequence number `seq` (starting
at 1) and an Ed25519 signature `sig` (base64 standard encoding without padding, 64 raw
bytes):
```jsonc
← {"t":"msg","ch":"priv","id":42,"seq":7,"ts":1700000001234,"from":"ann","text":"…","sig":"<base64>"}
← {"t":"fileoffer","ch":"priv","id":43,"seq":8,"ts":1700000002345,"from":"ann","device":"mac","fid":"a3b1…","name":"report.pdf","size":65536,"sha256":"<64 hex>","sig":"<base64>"}
```
The signed input is a fixed-order, length-prefixed, big-endian byte sequence with domain
separation. Common prefix (fields 1–9):

| offset / order | encoding | field |
|---|---|---|
| 1 | 15 raw bytes: `bch-msg-sig-v1\x00` (`6263682d6d73672d7369672d763100`) | domain separation |
| 2 | `u32be(len)` \|\| UTF-8 bytes | channel `uid` (`ChanInfo.uid`) |
| 3 | `u64be` | `seq` (must be > 0) |
| 4 | `u64be` | `id` (must be > 0) |
| 5 | `u64be` | `ts` (unix ms UTC, must be > 0) |
| 6 | `u32be(len)` \|\| UTF-8 bytes | `t` (`"msg"` or `"fileoffer"`) |
| 7 | `u32be(len)` \|\| UTF-8 bytes | `from` (sender username) |
| 8 | 1 byte (`0x01` if `bot:true`, else `0x00`) | `bot` flag |
| 9 | `u32be` | `epoch` (e2e key epoch; `0` if not e2e) |

Suffix for `t == "msg"`:

| offset / order | encoding | field |
|---|---|---|
| 10 | 32 raw bytes | `SHA-256(UTF-8 bytes of text as relayed)` (ciphertext for e2e) |
| 11 (optional) | `u64be` | `re` when nonzero (positive and smaller than `id`) |

When `re` is absent or zero, field 11 contributes no bytes. The `re` field is present
on signed replies in live delivery and `histdata`. For e2e replies, `re` is visible
metadata and clients use the locally decrypted text for the quoted line.

Suffix for `t == "fileoffer"`:

| offset / order | encoding | field |
|---|---|---|
| 10 | `u32be(len)` \|\| UTF-8 bytes | `fid` (hub-assigned file id) |
| 11 | `u32be(len)` \|\| UTF-8 bytes | `name` (ciphertext filename for e2e) |
| 12 | `u64be` | `size` (wire byte length; ciphertext length for e2e) |
| 13 | `u32be(len)` \|\| ASCII bytes | `sha256` (64 lowercase hex chars of wire bytes) |

Reference test vectors for both `msg` and `fileoffer` (seed, public key, exact hex
payload, signature): `code/testdata/peers-sig-vectors.json`.

**Catch-up: `histreq`, `histdata`, `peerjoin`.** All three are relayed live and never
persisted or replayed by the hub. Both `msg` and `fileoffer` frames are replayed through
`histreq`/`histdata` and verified with the same hub signature check.
```jsonc
→ {"t":"histreq","ch":"priv","rid":"h1","after":5,"before":13}   // before is optional (0 = latest)
← {"t":"histreq","ch":"priv","rid":"h1","after":5,"before":13,"from_user":"ann","from_dev":"linux"}
→ {"t":"histdata","ch":"priv","rid":"h1","to_user":"ann","to_device":"linux","msgs":[{…}]}
← {"t":"histdata","ch":"priv","rid":"h1","after":5,"before":13,"msgs":[{…}]}
← {"t":"histdata","ch":"priv","rid":"h1","after":5,"before":13,"done":true}  // no online peer had the range
← {"t":"peerjoin","ch":"priv"}                                                // another peers-capable device subscribed
```
- **Hub coordination.** For each `(session, channel)` request, the hub asks one other
  currently subscribed `peers`-capable member at a time (rotated across requests so one
  peer does not carry all load). A peer answers with up to 50 messages and 48 KiB JSON
  (or one single message up to `max_msg + 4 KiB`), or an empty `msgs` array when it holds
  nothing in `(after, before)`. If a peer returns empty, disconnects, or does not reply
  within 4 s, the hub advances to the next online peer; when none remain, it sends
  `histdata` with `done:true` and empty `msgs`.
- **No unsolicited pushes, no oracle.** Non-members, non-peers channels, and clients
  without the `peers` cap get a silent no-op on both `histreq` and `histdata`. A
  `histdata` frame is forwarded only to the single `(user, device)` whose outstanding
  request is currently assigned to the sender; any other `histdata` is dropped silently.
  `histreq` is rate-limited per user with the hub's `msg_rate` / `msg_burst`. A request
  over the limit is not dropped: the hub keeps the newest one per session and channel and
  forwards it when the limit allows. A batch in which no entry carries a valid hub
  signature counts as empty, and the hub asks the next peer.
- **Replay window.** When a member joins a channel at `seq = J`, the hub clamps their
  `histreq.after` to at least `max(peer_del_base, J - 400)` (matching hub-storage
  `replayCap = 400`). The hub sends that floor in `synced.after`.
- **Verification, ordering, gaps.** The receiver verifies `sig` (and `uid`, `seq`,
  `SHA-256(text)` and `re`, or `fid`/`name`/`size`/`sha256`, expiry, and deletion lists) on every
  replayed entry before showing or archiving it. Tampered entries are dropped and reported
  once; duplicates are dropped by `id`; entries are ordered by `seq`. When no online
  device holds a missing range, the client reports `"N messages are not on any online
  device"` and retries automatically on `peerjoin` / `join` (no client timer).
- **Deletions and expiry.** The hub retains no bodies, filenames, or file bytes, only
  bounded per-channel metadata in `state.json`: up to 2,000 recent headers `(id, seq,
  from, ts)` (plus `(fid, size, sha256)` for `fileoffer`s) for `/del`, `/purge`, `expire`,
  and stream verification, plus up to 2,000 deleted `(id, seq)` pairs and a `peer_del_base`
  watermark (when deletions exceed 2,000 or messages expire, `peer_del_base` advances so
  evicted entries can never be resurrected or treated as gaps). `deleted`, `purged`, and
  `expired` carry `seq` / `seqs` alongside `id` / `ids`. The hub strips deleted and
  expired entries from relayed `histdata` and immediately stops serving deleted/expired
  file offers; peers drop them from memory, rewrite them out of their local `.bcha` files
  on deletion, drop them from their serveable file table, and reject expired items on
  receipt.

**Peer-stored files: `fileoffer`, `filehave`, `filepull`, `filenack`, `PUT /pf/<tid>`.**
None of `filehave`, `filepull`, or `filenack` is ever persisted or replayed; holder sets
live in hub memory only.
```jsonc
// Offer a file (no bytes uploaded; sender keeps the file locally)
→ {"t":"fileoffer","ch":"priv","rid":"fo1","name":"report.pdf","size":65536,"sha256":"<64 hex>","device":"mac","epoch":0}
← {"t":"fileoffer","ch":"priv","id":43,"seq":8,"ts":…,"from":"ann","device":"mac","fid":"a3b1…","name":"report.pdf","size":65536,"sha256":"<64 hex>","sig":"<base64>"}
← {"t":"res","rid":"fo1","ok":true,"ch":"priv","id":43,"seq":8,"fid":"a3b1…","size":65536,"sha256":"<64 hex>"}

// Announce holding one or more live peer files (after a download, or on subscribe)
→ {"t":"filehave","ch":"priv","fid":"a3b1…"}                  // or "fids":["a3b1…", …] (max 256 per frame)

// Hub asks one online holder to stream a file to a waiting GET /f/<fid> receiver
← {"t":"filepull","ch":"priv","fid":"a3b1…","rid":"<32-hex tid>","size":65536,"sha256":"<64 hex>"}
→ {"t":"filenack","ch":"priv","fid":"a3b1…","rid":"<32-hex tid>"}  // holder declines; hub tries next holder immediately
→ {"t":"filenack","ch":"priv","fid":"a3b1…","rid":"<32-hex tid>","code":"busy"}  // same, but it stays a holder
```
- **Offering.** `fileoffer` requires posting permission in the channel (`canOfferFile`),
  checks mute, `max_file_mb`, and `upload_rate` (`code:"ratelimit"` returned immediately).
  Non-members get `code:"nochan"` (identical to an unknown channel). The hub assigns `fid`,
  signs and broadcasts the `fileoffer`, registers the offering session as an online holder,
  and replies `res` to `rid`. In `e2e=on` channels, `name` is the encrypted filename,
  `size` and `sha256` describe the AES-256-GCM ciphertext, and `epoch` (> 0) is required.
- **Fetching and zero-disk piping.** The receiver requests `GET /f/<fid>` on the HTTP file
  port (§5; optional `?device=<name>` so the hub prefers other online holders first).
  Non-members, unknown ids, and deleted/expired offers all get the same `404 no such file`
  bytes. When no online holder exists, members get `503 no online device holds this file`.
  Otherwise the hub asks one online `peers`-capable holder at a time with `filepull`
  (fresh 32-hex single-use token `rid`, 15 s hub-side timeout per holder). On `filenack`,
  disconnect, wrong `Content-Length`, or timeout, the hub advances to the next holder.
  When a holder sends `PUT /pf/<tid>` (with `Authorization`, exact `Content-Length`, and
  `Expect: 100-continue`), the hub streams the bytes straight to the waiting `GET /f/<fid>`
  connection in 32 KiB chunks — never writing to hub disk and never buffering the whole
  file in memory. The hub computes SHA-256 on the fly and withholds the final byte until
  the digest matches the hub-signed offer; on mismatch or truncation, the final byte is
  never sent (forcing `Content-Length` short read on the receiver) and the bad holder is
  dropped. The receiver also verifies `Content-Length` and `sha256` before saving (or
  decrypting), and announces `filehave` after a good download.
- **Bounds and client safety.** Hub holder tables are bounded (up to 2,000 files per
  session; only live `PeerMeta` files tracked; cleared on unsubscribe/disconnect/delete).
  Concurrent hub-piped streams are capped per user (`max_uploads`) and globally (64), and
  fetches are rate-limited (`upload_rate`, HTTP 429 on excess). Clients never take a file
  path from the hub and serve only files the user themselves sent or downloaded for that
  channel. The Go client rediscovers files solely inside `<dir>/inbox/<ch>/` by size and
  SHA-256. Desktop uses a private cache of exact wire bytes scoped to the hub, account,
  and channel UID. It checks those bytes against the signed offer before serving them.

## 4. Clipboard sync

```jsonc
→ {"t":"clip","text":"…"}                     // ≤ max_msg bytes, rate-limited like messages
← {"t":"clip","from":"mac","text":"…"}        // to the sender's other sessions only; never stored
```

## 5. Files (HTTP on port+1)

Auth header: `Authorization: Bearer <session>` (or `X-Session: …`, or `?session=…`).
Guests: `X-Token: <legacy token>` (or `?token=…`) plus `&from=NICK`.

```sh
# upload into #design — refused before the body is sent if the hub says no
curl -T spec.pdf -H "Authorization: Bearer $S" -H "Expect: 100-continue" \
     "http://hub:7778/up?ch=design&name=spec.pdf&device=mac"
# → {"fid":"a3b1acb38b0c3398","size":1234,"name":"spec.pdf","sha256":"…"}
#
# into an end-to-end channel: name and body are ciphertext the client sealed itself, and
# &epoch=N says which key. The sealed name is base64 with every '/' written as '_'. The hub does not know or care; it is one more query parameter.
#
# into a store=peers channel: refused with HTTP 400 — use `fileoffer` and hub-piped streams (§3c).

# download (you must be a member of a channel containing a message/fileoffer that references the file)
# for peer-stored files, optional ?device=NAME lets the hub prefer other online holders first
curl -H "Authorization: Bearer $S" http://hub:7778/f/a3b1acb38b0c3398 -o spec.pdf

# peer-stored file stream push: only in answer to a hub `filepull` token `rid` (§3c)
curl -T spec.pdf -H "Authorization: Bearer $S" -H "Expect: 100-continue" \
     "http://hub:7778/pf/<32-hex-tid>"

# your account export, once, with the token from `cmd export` (§6.4)
curl -H "Authorization: Bearer $S" http://hub:7778/export/<token> -o export.zip

# server admins: recreate an account from an export (§6.4)
curl -T export.zip -X POST -H "Authorization: Bearer $S" -H "Expect: 100-continue" http://hub:7778/restore

# public one-line status (no auth)
curl http://hub:7778/
```
With `-public`, use `https://` and `curl -k` (the certificate is self-signed; `bch` pins
its fingerprint instead of trusting a CA).

| status | meaning |
|---|---|
| 200 | ok |
| 401 | no / bad credentials |
| 400 | `/up` into a `store=peers` channel · `/pf/<tid>`: size or sha256 mismatch · `/restore`: the body is not an export zip |
| 403 | you can't post here (read-only, muted) · `/restore`: not a server admin, or the user limit is reached |
| 404 | `no such channel` (or not a member) · `no such file` (or not yours to see, or deleted/expired) · `no such transfer` (unknown, expired, or someone else's `/pf/` token) · `no such export` (unknown, expired, used, or someone else's token) — identical on purpose |
| 405 | wrong method (`/up` and `/restore` take PUT or POST; `/pf/<tid>` takes PUT) |
| 409 | `/restore`: the username is taken |
| 411 | `Content-Length` required |
| 413 | file too large for this channel, or storage quota exceeded · `/restore`: zip over 4 × `max_file_mb` |
| 429 | upload/download rate or concurrent-transfer limit |
| 503 | peer-stored file: `no online device holds this file` (returned only to authorized members) |

**Lengths are exact.** Every request with a body and every reply carries `Content-Length`.
A body that ends before that many bytes is a failure, never a short file: the hub discards
a cut-off upload or restore, and `bch` removes a cut-off download and refuses a reply with
no `Content-Length`. Check it in your own client too: a relayed stream (§1.1) can end
without any transport error.

After a successful upload the hub broadcasts to the channel:
```jsonc
← {"t":"file","ch":"design","id":1303,"ts":…,"from":"alice","device":"mac","name":"spec.pdf","size":1234,"fid":"a3b1…","sha256":"…"}
```
Identical bytes uploaded again (by anyone, anywhere) reuse the same `fid`; only the first
uploader's quota is charged.

## 6. Commands

Every moderation/administration action is one frame type:
```jsonc
→ {"t":"cmd","rid":"c9","name":"ban","ch":"design","args":{"user":"troll","days":"30","reason":"spam"}}
← {"t":"res","rid":"c9","ok":true,"text":"troll banned from #design"}
← {"t":"res","rid":"c9","code":"perm","text":"you need mod in #design"}
← {"t":"res","rid":"c9","ok":true,"lines":["…","…"]}          // tabular output
← {"t":"res","rid":"c9","ok":true,"channels":[{…}]}            // channels / create / join / e2erotate
← {"t":"res","rid":"c9","ok":true,"peers":[{"user":"bob","device":"bobpc","pub":"<base64>"}]}  // e2epeers
```
`args` values are always strings. `ch` scopes channel commands. Guests may only run `channels`;
`dm` and `dmlink` refuse them with `code:"perm"`, everything else with `code:"guest"`.

| name | scope | args | minimum role |
|---|---|---|---|
| `channels` | server | – | any |
| `create` | server | `name`, `topic`?, `readonly`=on?, `expire`?, `e2e`=on?, `store`=hub\|peers? (§3c) | server admin, or user if `allow_user_channels` |
| `delete` | channel | `confirm`=channel name | ch owner |
| `topic` | channel | `text` | mod |
| `invite` | channel | `uses` (n / inf), `hours` (0 = never), `role`, `signup`=off? (reply carries `link`, §6.1) | mod |
| `invites` / `revoke` | channel | – / `code` | mod (revoke others': admin) |
| `join` | server | `code` (a code; clients extract it from a link first) | any account |
| `leave` | channel | – | member (owner must transfer) |
| `members` | channel | – | readonly |
| `add` | channel | `user` | mod |
| `kick` / `ban` | channel | `user`, `reason`?, `days`? (ban) | mod, target lower-ranked |
| `unban` / `bans` | channel | `user` / – | mod |
| `mute` | channel | `user`, `minutes` (0 = unmute), `reason`? | mod, target lower-ranked |
| `role` | channel | `user`, `role` (readonly/member/mod/admin) | admin; role below own |
| `transfer` | channel | `user` | ch owner |
| `del` | channel | `id` | own message; mod for others |
| `purge` | channel | `user` \| `last` \| `before` | ch owner |
| `settings` | channel | `expire`, `readonly`, `max_file_mb`, `msg_rate`, `store`=hub\|peers, `purge`=on? (none → show) | ch admin (`store` and `purge`: ch owner) |
| `e2erotate` | channel | – (e2e channels only; bumps the epoch) | ch mod; either member in a DM |
| `e2epeers` | channel | – (e2e channels only; returns `peers`: online members' devices + public keys) | readonly |
| `dm` | server | `name` or `link`, `e2e`=off? (§6.2) | any account |
| `dmlink` | server | – (reply carries `link`, §6.2) | any account |
| `prefs` | self | `op`=get\|set, `part`?, `parts`? (§6.3) | any account |
| `me` | self | – (reply carries `lines`, §6.4) | any account |
| `export` | self | – (reply carries `args.token`, `args.size`, §6.4) | any account |
| `deleteaccount` | self | `confirm`=account name (§6.4) | any account; the last server owner is refused |
| `passwd` | self | `old`, `new`, `keep`=on? (without it, the account's other sessions are revoked) | – |
| `sessions` | self | `revoke`=id prefix? | – |
| `logout` | self | `all`=on? | – |
| `users` | server | – | server admin |
| `useradd` | server | `name`, `pass`?, `bot`=on\|off? (§6.5) | server admin |
| `userban` / `userunban` | server | `user`, `days`?, `reason`? | server admin, target lower |
| `usermod` | server | `user` + `role` / `pass` / `bot`=on\|off (§6.5) / `quota_mb` / `msg_rate` / `upload_rate` / `status` | server admin (`role`: owner) |
| `audit` | server | `n`?, `user`?, `ch`? | server admin |
| `stats` / `prune` | server | – | server admin |
| `set` | server | `KEY`=`VALUE` … (none → show) | server owner |

New passwords in `passwd`, `useradd`, `usermod pass=` and invite sign-up must be 10 or
more characters, not on the hub's common-password list, not contain the username and not
be one repeated character. A refusal is `code:"badarg"` with a `text` that says which rule.

### 6.1 Invite links

The `res` to `invite` has a `link` field alongside `text`:
```jsonc
← {"t":"res","rid":"c4","ok":true,"lines":["invite code:  k7Qz-9mPd2   (#ops · …)", "…"],
   "link":"bch://join?c=k7Qz-9mPd2&fp=DC:CB:53:…&a=hub.example.com:7777&a=192.168.1.20:7777&r=wss://bch-relay.example.workers.dev/h/0123456789abcdef"}
```

| parameter | meaning |
|---|---|
| `c` | the invite code |
| `fp` | SHA-256 fingerprint of the hub's TLS certificate. Present only on a TLS hub; its presence means "connect with TLS and pin this" |
| `a` | an address, `HOST:PORT` (an IPv6 literal in brackets, which are percent-encoded). Repeated, at most eight: the hub's `public_addr` setting, the router-mapped address, LAN addresses, then up to two global IPv6 addresses. The mapped and IPv6 ones come from a TLS hub only. The file port is `PORT+1` |
| `r` | the hub's relay URL, `wss://HOST/h/<hub id>` (§1.1). Present only while the hub uses a relay. A link with `r` and no `fp` is refused |

Parameters are always written in that order. Clients ignore parameters they don't know.
With `fp`, a client picks a path as in §1.1, over every `a` and `r`. Without it (a
plain-TCP hub) it tries every `a`, starting one every 250 ms, and uses the first that
completes a TCP connect.

### 6.2 Direct messages

A DM is a channel with `"kind":"dm"` and exactly two members, named `@` plus both
usernames sorted and joined by `+`: `@alice+bob`. Channel names can't contain `@` or `+`,
so `create` can never make one. In every other way it is a channel: `sub`, `msg`, `del`,
`read`, files, replay and e2e work as above, with `ch` set to the DM's name.

These rules differ:
- Only the two members can see a DM. Everyone else, the server owner and admins included,
  gets `nochan` (and file `404`) for every frame and command that names it, the same bytes
  as for a channel that doesn't exist. A DM is not in anyone else's `channels` reply.
- Both members are plain members. No `topic`, `invite`, `add`, `kick`, `ban`, `mute`,
  `role`, `settings`, `purge`, `transfer` or `delete` passes, for either of them.
- `e2erotate` passes for either member of an e2e DM.
- `leave` works; `dm` puts the caller back in with the history intact.

Open or create a DM by name:
```jsonc
→ {"t":"cmd","rid":"d1","name":"dm","args":{"name":"bob"}}            // "@bob" works too
← {"t":"res","rid":"d1","ok":true,"text":"direct messages with bob","args":{"created":"on"},
   "channels":[{"name":"@alice+bob","role":"member","kind":"dm","e2e":true,"epoch":1,"store":"peers"}]}
← {"t":"res","rid":"d1","code":"notfound","text":"no such user"}
```
- Allowed when the two share a channel (not a DM), or a DM link connected them once.
  Otherwise the reply is `notfound` / `no such user`, byte-identical to the reply for a
  username that doesn't exist.
- DMs are end-to-end encrypted unless `"e2e":"off"` is passed when the DM is created.
  `args.created` is `"on"` only on the reply that created it: that device generates the
  epoch-1 key, as after `create` with `e2e=on`. A reopen never sets it.
- A new DM is `store=peers` (§3c) when the creating session has the `peers` cap, and
  `store=hub` otherwise, unless the hub-wide policy is `peers`. `"store":"hub"` or
  `"store":"peers"` chooses at creation; `hub` is refused with `badarg` when the policy is
  `peers`. Reopening a DM never changes its storage.
- The other person gets `invited` with `by` set; the caller's other devices get `invited`
  without `by`, on creation and when the caller rejoins.
- Your own name is `badarg`.

A DM link connects two people who share no channel:
```jsonc
→ {"t":"cmd","rid":"d2","name":"dmlink"}
← {"t":"res","rid":"d2","ok":true,"lines":["DM link (works once, expires in 24h):","…"],
   "link":"bch://dm?c=Q4TZ-8KD2M&fp=DC:CB:53:…&a=hub.example.com:7777"}
→ {"t":"cmd","rid":"d3","name":"dm","args":{"link":"Q4TZ-8KD2M"}}     // the code, dash optional
```
- The link has the same parameters as an invite link (§6.1), `r` included while the hub
  uses a relay, under the path `dm`. Clients send only the code; the hub never sees the
  rest. It is redeemed from a device already signed in to the hub, over whatever path
  that device is using.
- Redeeming it records the pair, deletes the link and opens the DM as above. From then on
  either person can `dm` the other by name.
- A link works once and expires after 24 h. An unknown, used or expired code gets the
  `no such user` bytes; your own link is `badarg`. `dmlink` is limited by `invite_rate`,
  counted separately from invites.
- The hub stores only a SHA-256 of each code.

### 6.3 Profile sync

An account's profile is one JSON object the hub keeps for the account and hands to each
of its devices. The hub checks that it is an object and otherwise does not read it.
Guests get `code:"guest"`.

```jsonc
→ {"t":"cmd","rid":"p1","name":"prefs","args":{"op":"get"}}
← {"t":"res","rid":"p1","ok":true,"text":"{\"theme\":\"amber\",\"watch\":[\"ops\"]}"}   // "{}" when nothing is stored
→ {"t":"cmd","rid":"p2","name":"prefs","args":{"op":"set"},"text":"{\"theme\":\"telex\",\"watch\":[\"ops\"]}"}
← {"t":"res","rid":"p2","ok":true}
← {"t":"prefs","text":"{\"theme\":\"telex\",\"watch\":[\"ops\"]}"}               // to the account's other sessions
← {"t":"res","rid":"p2","code":"badarg","text":"prefs must be a JSON object"}
```
- `set` replaces the whole profile. Clients send every key back, including ones they do
  not understand.
- After a `set` the hub pushes `{"t":"prefs","text":…}` to the account's other sessions
  that listed the `prefs` cap. The session that sent the `set` gets only the `res`.
- **Splitting.** A text longer than the hub's `max_msg_kb` travels as several frames,
  each with `args.part` = `"1"`…`"n"` and `args.parts` = `"n"`, cut at UTF-8 character
  boundaries. Concatenating the `text` of parts 1 to n gives the profile byte for byte.
  This applies to the `get` reply (every part carries the same `rid`), to the `prefs`
  push, and to `set`: the client sends parts in order, each as its own `cmd` with its own
  `rid`. Every part before the last gets an empty `ok`; the reply to the last part says
  whether the profile was stored. The hub assembles per session, and a part out of order
  is `badarg` and discards what it had.
- **Limits.** The assembled profile is at most 16 MB, in at most 4096 parts; going over
  is `toolong` and discards what the hub had. The stored profile counts toward the
  account's storage quota (`limit` when it would not fit). Each `set` (not each part)
  takes one token from a bucket of `msg_rate`/`msg_burst` (`ratelimit`).

Keys the client reads: `theme` (theme id), `notify` (`on`/`desktop`/`off`), `watch`
(array of channel names), `mouse` (`on`/`off`), `typing` (`on`/`off`), and `archive`
(object: channel → `forever`/`90d`/`30d`/`off`). `keys`, `aliases` and `packs` are
reserved. A client looks a setting up in its device overrides, then the profile, then
uses the default; device overrides stay on the device and are never sent.

### 6.4 Your data: me, export, delete, restore

```jsonc
→ {"t":"cmd","rid":"m1","name":"me"}
← {"t":"res","rid":"m1","ok":true,"lines":[
    "account   alice · server role user · since 2026-03-02",
    "devices",
    "  laptop           online now",
    "  workpc           last seen 3h ago",
    "storage   41.2 MB of 5.0 GB",
    "channels  #general member · #design mod · @bob"]}
```
Devices come from the account's saved sessions, live sessions and E2E device keys. The
channel list shows memberships only, so a server admin does not see every channel here.
A DM is shown as `@peer`. The client adds lines of its own about how it is connected.

**Export.**
```jsonc
→ {"t":"cmd","rid":"m2","name":"export"}
← {"t":"res","rid":"m2","ok":true,"size":48213,"text":"export ready (47.1 KB) — download within 10 minutes",
   "args":{"token":"<32 hex>","size":"48213"}}
```
The hub builds the zip before it replies. Then `GET /export/<token>` with the same
account's session returns it as `application/zip`, `size` bytes long. Both clients
save the original ZIP only if its length is `size`, each entry passes its CRC check,
and `account.json`, `messages.jsonl`, `files.json` and `signature` are present.
Desktop caps the download at four times `ok.limits.max_file`, the restore size rule.
The terminal client's export-first delete flow calls `deleteaccount` only after the
export is saved.
- The token works once and expires after 10 minutes. A hub restart drops it.
- It works only for the account that asked. Any other account gets `404 no such export`,
  the same bytes as for an unknown token, and the token stays valid for its owner.
- A new `export` replaces the account's waiting one. A second `export` while one is being
  built is `ratelimit`. Guests get `guest`.

The zip holds:

| entry | contents |
|---|---|
| `account.json` | `name`, `pass` (the PBKDF2 hash the hub stores), `role`, `created_at`, `quota_mb`, `msg_rate`, `upload_rate`, `prefs`, `memberships` (`channel`, `kind`, `role`, `joined`, `peer` and `e2e` for DMs), `dm_peers`, `exported`, optional encrypted `key_backup` (§6.6) |
| `messages.jsonl` | the account's own `msg` and `file` messages that the hub still holds (the last `-history` per channel), one per line with their `ch` and original `ts`. In an e2e channel or DM, `text` and file names are the ciphertext the hub stored |
| `files.json` | `sha256`, `name`, `size`, `at` for each file in the zip |
| `files/<sha256>` | the bytes of every file the account uploaded or posted |
| `signature` | hex HMAC-SHA256, under a random key only this hub holds, over the name and SHA-256 of every other entry |

Messages come from every channel the account posted in, including ones it has left, and
from DMs it is one of the two people of.

No session token, invite code, DM link or device key is ever in the zip. The hub has no
E2E private keys or channel keys to put there.

**Delete.**
```jsonc
→ {"t":"cmd","rid":"m3","name":"deleteaccount","args":{"confirm":"alice"}}
← {"t":"res","rid":"m3","ok":true,"text":"account alice deleted · 37 messages removed · 1 channels handed over · 2 channels and 1 DMs deleted"}
← {"t":"res","rid":"m3","code":"perm","text":"you own this hub: transfer ownership first (/admin mod NAME role=owner)"}
← {"t":"res","rid":"m3","code":"badarg","text":"type your account name to confirm: /me delete"}
```
`confirm` must equal the account name (case-insensitive). The hub does these steps in
order:
1. Writes `deleteaccount` to the audit log.
2. Takes every live session of the account out of its channels (`part` to each). The
   other sessions get `{"t":"err","code":"auth","text":"this account was deleted"}`.
   All of them, the requester included, are closed 300 ms later.
3. Removes saved sessions, E2E device keys, invites the account created, its DM links and
   its DM pairings.
4. Goes through each channel the account is in. A channel it owns passes to the
   highest-ranked other member, ties to whoever joined first. Members get a `role` event
   and the audit log a `transfer`. If nobody else is in the channel, it is deleted
   (`removed`), except the default channel. Elsewhere the membership goes (`part`), and
   so does any ban on the account.
5. Deletes every DM the account is in.
6. Tombstones the account's messages in every remaining channel and sends `purged` with
   their ids to each channel that had any.
7. Deletes files the account uploaded that no message refers to any more. A file someone
   else also posted stays.
8. Deletes the account and rewrites `messages.jsonl` so the text is gone from disk.

The name is free again afterwards.

**Restore** is HTTP only, for server admins (owner and admins):
```sh
curl -T alice-export.zip -X POST -H "Authorization: Bearer $S" http://hub:7778/restore
# 200
# restored alice (user) · 37 messages · 4 files
#   channels: #general member · #design member · @bob
#   skipped: #ops (channel gone)
#   they sign in with their old password; device keys and sessions do not come back
```
- The zip may be at most 4 × `max_file_mb`. The hub parses it without holding its lock.
- **Verification.** The `signature` must match every entry. An unsigned or altered zip,
  or one from another hub, still restores, but the reply says `NOT VERIFIED` and: the
  account is a server `user`; every membership is `member`, joined now, in channels the
  admin could invite to; quota, rate fields and creation date are ignored; DMs and DM
  pairings are skipped; messages are stamped with the time of the restore, and those for
  read-only channels or over `max_msg_kb` are skipped, as are files over `max_file_mb`.
  The remaining points describe a verified zip.
- The name must be free (409 `exists`). The account comes back with the same password
  hash, creation date, quota and rate fields, and profile.
- Server role: `admin` only when the server owner restores an admin. Everyone else comes
  back as `user`.
- Memberships are restored only for channels that still exist. A channel role at or above
  the restoring admin's own rank in that channel becomes `member`. So does `owner` when
  the channel already has an owner.
- DMs come back only with people who still exist and have no DM with the account. The
  other person gets `invited`.
- Messages are appended with new ids and their original `ts`, without being sent to
  anyone live. They are visible on the next `sub`. Account exports retain `re`.
  Restore drops it because the restored messages get new ids.
- Files go through the same dedup and quota as an upload. A file over the quota is
  skipped.
- Each line of the reply after the first is a list of what came back or what was
  skipped and why.

A restored e2e DM still holds ciphertext under the old key. Only a device that kept that
key can read it.

### 6.5 Bot accounts

A server admin can create a bot with `useradd` and `args.bot:"on"`, or change a
lower-ranked account with `usermod` and `args.bot:"on"` or `"off"`. Bots log in
with a password or session (§1). The hub only creates bot accounts through
`useradd` or restores the flag from a verified export. Sign-up creates ordinary
accounts.

Bots may be readonly members, members, or moderators in channels. Server and
channel admin and owner roles are refused, as are channel creation, invite
creation, and opening or linking a DM in either direction. Turning the flag on
ends any active DM subscriptions for that account. An admin can turn the flag
off to restore ordinary account permissions. Turn it off before granting a
privileged role in a separate command.

`ok.bot` and each `channels[].bot` describe the receiving account.
`members` replies include `peers` entries with `user` and the optional bot flag.
`e2epeers` entries can also carry the flag. `who.bot_users` lists the bot
usernames in `who.users`, which retains its existing string format. A bot flag
change may push a `who` frame with `args.refresh:"on"` to current subscribers.
`join.bot` marks a joining bot and `msg.bot` and `file.bot` mark a bot sender.
False values and empty lists are omitted. The hub sets the sender flag when
delivering frames and uses the sender's current account flag when replaying
history. The sender's username stays in `from`.

### 6.6 Encrypted account key backup

`keybackup` acts on the authenticated account. Guests get a `res` with the request's
`rid` and `code:"guest"`. A new account starts at revision 0 with no blob.

```jsonc
→ {"t":"cmd","rid":"kb1","name":"keybackup","args":{"op":"get"}}
← {"t":"res","rid":"kb1","ok":true,"args":{"account_id":"7","exists":"false","rev":"0"}}
→ {"t":"cmd","rid":"kb2","name":"keybackup","args":{"op":"set","v":"1","expected_rev":"0"},"text":"<base64 blob>"}
← {"t":"res","rid":"kb2","ok":true,"args":{"account_id":"7","v":"1","rev":"1","updated":"1760000000000","size":"120"}}
→ {"t":"cmd","rid":"kb3","name":"keybackup","args":{"op":"get"}}
← {"t":"res","rid":"kb3","ok":true,"args":{"account_id":"7","exists":"true","v":"1","rev":"1","updated":"1760000000000","size":"120"},"text":"<base64 blob>"}
→ {"t":"cmd","rid":"kb4","name":"keybackup","args":{"op":"delete"}}
← {"t":"res","rid":"kb4","ok":true,"args":{"account_id":"7","rev":"2","deleted":"true"},"text":"e2e key backup deleted from the hub"}
```

`set` checks `expected_rev` and writes the blob at the next revision atomically. A
stale revision returns `code:"conflict"` with the current `rev` and `exists`. Read again,
authenticate the new blob, merge missing keys, and retry with its revision. `delete`
increments the revision when it removes a blob, and leaves it unchanged if absent.
Automatic sync stops if the blob has been deleted. Per account, each operation has
its own token bucket with a burst of 20 and a refill of one token every two seconds.
`ratelimit` replies carry the request's `rid` like other failures. The blob limit is
256 KiB of padded standard base64, counted toward the account's storage quota.

Version 1 uses the following format.

- The canonical recovery code is 56 characters from
  `0123456789ABCDEFGHJKMNPQRSTVWXYZ`. Base32 encodes 32 random bytes followed by the
  first three bytes of SHA-256 over `"bch-keybackup-phrase-v1\0"` and those random
  bytes. The clients display groups of four, separated by hyphens.
- The binding consists of three strings in order, each prefixed with its byte length
  as a big-endian uint32. The strings are `ok.hub_pub` (unpadded standard base64
  Ed25519 public key), `account_id` (decimal), and the lowercase account name.
  The salt is SHA-256 over `"bch-keybackup-salt-v1\0"` followed by the binding.
  PBKDF2-HMAC-SHA256 derives 32 bytes from the canonical code and salt in 600,000
  iterations.
- AES-256-GCM associated data is `"bch-keybackup-aad-v1\0"`, big-endian uint32
  version, the binding, and big-endian uint64 revision. Here `\0` denotes one NUL
  byte. The blob is padded standard base64 of the 12-byte nonce followed by the
  ciphertext and its 16-byte tag. The plaintext is a JSON object of the shape
  `{"v":1,"rev":1,"keys":{"channel|uid":{"1":"<32-byte key, unpadded base64>"}}}`.
  The client matches keys by full slot and epoch and preserves keys already on
  the device.

An account export includes the opaque blob as `account.json.key_backup`, with `v`,
`rev`, `blob`, `updated`, `account_id`, and `hub_pub`. Account restore creates a new
account ID and skips that field. Deleting the live account removes its stored blob.

## 7. Events pushed to clients

| `t` | fields | meaning |
|---|---|---|
| `msg`, `file`, `fileoffer` | see §3, §3c, §5 | new content (`hist:true` when replayed) |
| `deleted` | `ch`, `id`, `seq`?, `by` | one message tombstoned (`seq` present on peer-stored channels) |
| `purged` | `ch`, `ids`, `seqs`?, `by`? | bulk delete (`seqs` present on peer-stored channels) |
| `expired` | `ch`, `ids`, `seqs`? | self-destruct sweep removed these |
| `join`, `part` | `ch`, `from` | presence |
| `kicked`, `banned` | `ch`, `from` (target), `by`, `text` (reason), `until` | sent to the room and to the target |
| `muted` | `ch`, `from`, `by`, `until` (0 = unmuted), `text` | |
| `role` | `ch`, `from`, `role`, `by` | role change |
| `topic` | `ch`, `from`, `text` | |
| `settings` | `ch`, `by`, `channels[0]` (`topic`, `readonly`, `expire`, `store`) | channel settings changed |
| `invited` | `ch`, `by`?, `channels[0]` | you were added to a channel, or created or joined one on another of your devices, or someone opened a DM with you (§6.2) — `sub` to it. `by` is absent when it was your own device |
| `removed` | `ch`, `text`, `by`? | channel deleted, or you left from another device |
| `read` | `ch`, `id` | your other device read up to here |
| `clip` | `from`, `text` | clipboard from your other device |
| `policy` | `typing_off`? | the hub's `typing` setting changed (§3b); only to sessions with the `typing` cap |
| `quota` | `text` | you crossed 80 % / 100 % of storage |
| `err` with `code:"auth"`/`"banned"` (no `rid`) | | session revoked / banned mid-connection; the hub closes the socket |
| `pong` | | reply to `{"t":"ping"}` |
| `keyreq`, `keyshare` | see §3a | end-to-end key exchange; relayed live, never persisted |
| `histreq`, `histdata`, `peerjoin`, `filepull` | see §3c | peer-storage catch-up and file transfer requests; relayed live only to `peers`-capable members, never persisted |
| `typing` | `ch`, `from` | `from` is composing a message in `ch` (§3b); only to sessions with the `typing` cap, never persisted |
| `prefs` | `text`, `args`? (`part`, `parts`) | another device of yours changed the account profile (§6.3); only to sessions with the `prefs` cap |

## 8. Error codes

`auth` `banned` `nochan` `perm` `ratelimit` `toolong` `muted` `readonly` `badarg` `limit`
`exists` `notfound` `guest` `busy` `conflict`. Rule for implementers: anywhere the answer would differ based
on secret state (does the channel exist? is that a username?), return the same code **and
text**. `nochan` and file `404` follow this rule.

## 9. Compatibility

- v1 (`dropchan`) clients: `hello` without `v`, legacy `token`. Accepted only while
  `guest_access` is on; they live in the default channel and ignore frames they don't know.
- A v2 client talking to a v1 hub gets an `ok` without `v` and falls back to a single
  channel called `main`.
- A v2 client (no `caps`) on a v3 hub works as before. It receives DMs in `ok` and
  `invited` like any channel and can use them; it just has no way to start one and shows
  the `@a+b` name as is.
- A v3 client on a v2 hub sees no `caps` in `ok` and offers no DMs and sends no `typing`.
- A v2 client never receives `typing` or `prefs`, because it lists no caps.
- A v3 client on a hub without the `prefs` cap keeps its settings on the device and uses
  the last profile it received, if any.
- A client on a hub without the `me` cap shows only its own connection lines for `/me`,
  and offers no export, delete or restore.
- A client that does not list `relay` gets no `addrs` or `relay` in `ok` and keeps using
  the address it was given. A link's `r` is a parameter older clients ignore, so they
  join by the `a` addresses.
- Older clients ignore `re` in hub-stored history and show the reply as ordinary
  text. Peer-stored replies require a client that understands the extended signature.
  Older peer verifiers skip those replies and still verify messages without `re`.
- A client gets `hub_pub` in `ok` only if it lists `peers` or `keybackup`. A client
  that does not list `peers` gets no `histreq`,
  `histdata`, or `peerjoin` frames. In a `store=peers` channel it still receives live
  `msg` frames (ignoring `seq` and `sig`) and gets no hub replay on `sub`.
- Unknown frame types and fields must be ignored, not treated as errors.

## 10. Appendix: local archive format

Not part of the wire protocol. Another client that shares a data directory with bch needs
it.

```
<data dir>/archive/key.id                        first 8 bytes of SHA-256(archive key), hex
<data dir>/archive/<hubid>/<channel>/index.json  cache, rebuilt by scanning
<data dir>/archive/<hubid>/<channel>/<yyyy-mm>.bcha  one file per UTC month of the message's ts
<data dir>/archive/<hubid>/<channel>/deleted.bcha    tombstones
```
- `<hubid>`: the first 16 hex digits of the pinned certificate fingerprint; without one,
  `addr-` and the first 12 hex digits of SHA-256 of the lowercased `host:port`.
- `<channel>`: the name lowercased, DM names unchanged (`@alice+bob`). `%` is appended to
  Windows device names (`con`, `nul`, `com1` …) and to names ending in a dot. The real
  name is in `index.json`.
- **Records.** A file is a sequence of `u32 n (big-endian) | 12-byte nonce | ciphertext`,
  where `n` is the length of nonce plus ciphertext. AES-256-GCM, with associated data =
  the lowercased channel name followed by the record's byte offset in the file as a `u64`
  big-endian.
- **Plaintext.** One frame as JSON: `t`, `ch`, `id`, `ts`, `from`, `device`, `bot`?,
  `seq`?, `sig`?, then `text` and optional `re` for a `msg`, or `name`, `size`, `fid`, `sha256`, `epoch` for
  a `file`. E2E content is stored decrypted; a hub-stored `msg` has no `epoch`, while a
  peer-stored e2e `msg` also keeps `epoch` and `wire_text` (the hub-signed ciphertext) so
  the device can serve `histreq` without losing local plaintext search/export (`wire_text`
  is stripped from exports and never sent on the wire). A record in `deleted.bcha` is
  `{"t":"deleted","ids":[…]}`.
- **Key.** 32 random bytes, `archive_key` (hex) in the sealed `secrets.bin`.
- **Desktop peer records.** Desktop places the archive under
  `<data dir>/accounts/<account hash>/`. It stores encrypted peer text and file names
  in `wire_text` and `wire_name`, respectively, and decrypts them for display.
- **`index.json`.** `name`, `kind`, `e2e`, `uid` (the channel the records belong to),
  `last_id`, and `months`: month → `count`, `max_id`, `size`. A month whose file size
  differs from `size` is scanned again.
- **Writing.** Records are appended. A sweep (app start, or a retention change) rewrites
  months without tombstoned ids, drops months past retention and removes channels set to
  `off`. An incomplete record at the end of a file is cut off. A record that fails to
  authenticate ends the read of that file, and a damaged file is never rewritten.
