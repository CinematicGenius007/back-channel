# Plan: Phase 5 onwards

This is the build plan for everything after the app TUI (Phase 4). It records what the
owner decided on 2026-12-04, the research behind each choice, the architecture, every
change to the hub and the clients, and the order of work with a test for "done" at each
step. §15 records what has shipped, including Go terminal packs in Phase 5.4b,
and what still needs verification.

External facts (prices, limits, versions) were checked on 2026-12-04. They change, so each
one names where to check it again.

Contents:

1. Decisions
2. Architecture
3. Connectivity
4. Secrets and passwords
5. Configuration: layers and sharing
6. Local archive
7. New hub features
8. Peer storage
9. Extensions
10. Clients: Go TUI, Rust desktop, Windows
11. Distribution at zero cost
12. Setup prompts for LLMs
13. Protocol changes
14. Rule changes for CLAUDE.md
15. Phases
16. Open questions

---

## 1. Decisions

| Topic | Decision |
|---|---|
| Languages | The hub stays in Go, standard library only. New graphical clients are Rust. The Go TUI stays (see §10). |
| Platforms | macOS and Windows laptops first. Linux comes with the same builds. Android is nice to have. iOS only if it costs nothing, which today it does not. |
| Money | Zero. No Apple or Microsoft developer account, no signing, no notarization, no store fees. A paid server only if something is truly blocked without one. |
| Distribution | Own Homebrew tap, own Scoop bucket, GitHub Releases. Open source (MIT). Users unlock Gatekeeper and SmartScreen themselves, with docs and LLM prompts to help. |
| Connectivity | LAN discovery, then direct connection with automatic port mapping, then a Cloudflare Worker relay the hub owner deploys on their own free account. Tailscale is supported as an extension, not built in. |
| Extensions | Planned in tiers, from data-only packs to separate processes. No in-process plugins in the hub. |
| Features | Not a WhatsApp clone. No message edits. Replies are optional and come last. DMs, typing indicators and a local archive are in. |
| Peer storage | A per-channel option where the hub keeps no messages or files. |
| Leaving a hub | A person can export their account or delete it permanently. An export is enough to bring the account back later (§7). |
| DM reach | You can DM people you share a channel with, and people who connected with you once through a link you sent them some other way. Not anyone on the hub (§7). |
| Relay sharing | One Cloudflare account may serve several hubs, provided each hub's traffic and secrets are isolated from the others' (§3.4). |
| DM storage | DMs use peer storage by default once it exists (§7, §8). |
| Profile size | No size cap on the account profile (§5). |

## 2. Architecture

```
            ┌──────────────── Go: bch (one binary, stdlib only) ────────────────┐
            │  bch serve        the hub                                          │
            │  bch              the TUI client (app + classic)                   │
            │  bch send         scripted sends                                   │
            └────────────────────────────────────────────────────────────────────┘
                     ▲  JSON lines over TLS (pinned), :7777 and :7778
                     │
   ┌─────────────────┴───────────── Rust: client/ (Cargo workspace) ─────────────┐
   │  bch-core     protocol, TLS pinning, e2e, sync, archive, secrets, transports │
   │  bch-desktop  Tauri 2 shell: macOS, Windows, Linux (later Android)           │
   └─────────────────────────────────────────────────────────────────────────────┘

   relay/        Cloudflare Worker + Durable Object (TypeScript), deployed by the hub owner
   packaging/    GoReleaser config, cask and Scoop templates
   docs/prompts/ setup prompts for local and cloud LLMs
```

The hub is the only component that must interoperate with everything, so it stays the
small, dependency-free part. Every hub change in this plan is additive: new frames, new
fields, new settings. A client built today keeps working against the new hub.

The wire protocol (PROTOCOL.md) is the contract between Go and Rust. A conformance test
suite in `code/` drives a real hub with scripted frames. The Rust client runs the same
scripts in CI against a hub built from the same commit (§15, phase 3).

Repository layout after this plan:

```
code/          Go module (hub + TUI). Name unchanged.
client/        Rust workspace: bch-core, bch-desktop
relay/         Worker source, wrangler.toml, its own README
packaging/     .goreleaser.yaml, cask and Scoop templates
docs/prompts/  LLM setup prompts
```

Rust dependencies are allowed in `client/` only. Each one is listed with its reason in
`client/DEPENDENCIES.md`, pinned in `Cargo.lock`, and checked by `cargo deny` and
`cargo audit` in CI. The intended set:

| Crate | Why |
|---|---|
| `tokio` | async runtime for sockets and timers |
| `rustls` with the `ring` provider | TLS 1.3 with a custom verifier for fingerprint pinning. `ring` over `aws-lc-rs` because it cross-compiles to Windows without CMake or NASM |
| `serde`, `serde_json` | frames |
| `x25519-dalek`, `aes-gcm`, `sha2`, `hkdf`, `ed25519-dalek` | the same primitives `e2e.go` uses, byte-compatible |
| `keyring` 3.6.x with `apple-native`, `windows-native`, `sync-secret-service` | OS secret stores (§4). 4.x renamed its store features, so pin 3.x until a deliberate upgrade |
| `tokio-tungstenite` | WebSocket to the relay |
| `tauri` 2.x | desktop shell. 2.12 is the newest seen on 2026-12-04 |

---

## 3. Connectivity

Today a client reaches a hub on the same LAN (UDP discovery on :7779) or by an address
typed by hand. Across networks the owner has to forward ports or run a VPN. The goal:
an invite works from anywhere, with nothing to configure and nothing to pay.

### 3.1 Layers

A client tries each layer in order and keeps the first that completes a TLS handshake
with the pinned fingerprint. The fingerprint check is what makes every layer safe to try:
a wrong host, a hijacked mapping or a hostile relay fails the pin and is dropped.

| Layer | How | Works when |
|---|---|---|
| 0. Last good | The address that worked last time | Nothing changed |
| 1. LAN | UDP discovery, unchanged | Same network |
| 2. Direct | Public IPv6 of the hub, or its public IPv4 with a port mapping the hub created | The hub's router allows UPnP-IGD, NAT-PMP or PCP, or the hub has a reachable IPv6 address |
| 3. Relay | WebSocket to the owner's Cloudflare Worker, which pipes bytes to the hub | Always, if the owner deployed the relay |
| 4. Extension | Addresses from an installed transport extension, e.g. a tailnet IP | The extension is installed (§9) |

Layers 1 to 4 are raced with a 250 ms stagger rather than tried one after another, so a
dead layer costs at most a quarter second. The client shows which path it is on
(`lan`, `direct`, `relay`, `tailscale`) in the status bar and in `/me`.

### 3.2 Invites carry the addresses

An invite today is a code (`K7QM-2XPWD`) plus an address the inviter passes along
separately. It becomes one string the invitee pastes:

```
bch://join?c=K7QM-2XPWD&fp=DC:CB:53:…&a=192.168.1.20:7777&a=[2a02:…]:7777&a=203.0.113.9:47777&r=wss://bch-relay.example.workers.dev/h/9f3c
```

- `c` the invite code, `fp` the hub certificate fingerprint, `a` each candidate address,
  `r` the relay URL. Unknown parameters are ignored, so extensions can add their own.
- The hub fills it in from what it knows: LAN addresses, its IPv6 addresses, the mapped
  public address, the relay URL from its settings.
- `/invite` prints the code and the link. The setup flow (TUI and desktop) accepts either.
  The fingerprint in the link replaces "compare the fingerprint by phone" for the first
  connection, because the link came from someone the invitee already trusts.

Built in 5.0: `c`, `fp` and `a`, in that fixed order, with `:` left unescaped so a link
can be checked by eye. `fp` is present only on a TLS hub and its presence means TLS. The
hub fills `a` from a new setting, `public_addr` (flag `-public-addr`), followed by its LAN
addresses; 5.1 added IPv6 and mapped addresses, and `r` with the relay (§15). The client
races the addresses, starting one every 250 ms, and takes the first TCP connect. `bch
join LINK`, the setup flow's address field and `/join` all accept a link.

### 3.3 Port mapping in the hub

The hub asks the router for a mapping at start and renews it before it expires.

- **NAT-PMP and PCP:** small UDP messages to the gateway on port 5351. Both fit in a few
  hundred lines of stdlib Go.
- **UPnP-IGD:** SSDP discovery over UDP multicast, then a SOAP request over HTTP. The SOAP
  request goes through `http_min.go`, so no `net/http` is needed.
- Off by default on a LAN-only hub, on by default with `-public`. Setting: `portmap=on|off`.
- The result goes into the banner and `/admin status`: mapped address, protocol used,
  expiry, or the reason it failed.

Many home routers have UPnP off and carrier-grade NAT defeats all three, so this layer is
a convenience. The relay is what makes cross-network connection dependable.

### 3.4 The Cloudflare relay

The hub owner deploys a Worker with a Durable Object to their own free Cloudflare account
(`wrangler deploy` from `relay/`). The hub keeps one outbound WebSocket open to it. A
client that cannot reach the hub directly connects to the Worker, which pipes the client's
bytes to the hub.

Flow:

1. The hub opens `wss://<relay>/h/<hub-id>/control`, authenticating with an HMAC of the
   hub id, path and a timestamp under that hub's relay secret. `bch relay init` writes
   the id and secret; the secret is set on the Worker with `wrangler secret put
   RELAY_SECRET_<hub-id>`, and the hub is started with `bch serve -relay wss://<relay>`.
2. A client opens `wss://<relay>/h/<hub-id>/c`. No relay-level auth: the client proves
   nothing to the relay, and the relay learns nothing from the client.
3. The Durable Object sends the text message `{"t":"incoming","id":"<stream-id>","svc":"chat"}`
   (`svc` is `chat` or `file`) on the control socket. The hub opens
   `wss://<relay>/h/<hub-id>/s/<stream-id>` (same HMAC). The object pipes the two sockets.
4. Inside the pipe the client runs the normal TLS handshake against the hub, with the
   fingerprint pinned. The relay sees ciphertext and timing only.

The relay never needs to be trusted with content. A malicious relay can drop or delay
traffic. It cannot read or alter it, and it cannot impersonate the hub.

Files use the same pipe: the client opens a second stream for the file port.

Free-plan budget, from Cloudflare's docs on 2026-12-04 (re-check at
developers.cloudflare.com/durable-objects/platform/pricing and /limits):

| Limit | Free plan | What it means here |
|---|---|---|
| Worker requests | 100,000 / day | One per WebSocket opened. Reconnects count. Messages over an open socket do not |
| Durable Object requests | 100,000 / day | Incoming WebSocket messages count at 20:1, so about 2 million incoming messages a day. Outgoing messages are free |
| Durable Object duration | 13,000 GB-s / day | Billed only while handlers run, if the object uses the WebSocket Hibernation API (`ctx.acceptWebSocket`). An idle chat costs nothing |
| Storage | 5 GB per account, SQLite-backed objects only | The relay stores nothing but a list of live streams |
| CPU | 30 s per invocation for Durable Objects | Copying one message is well under a millisecond |

For a group of ten people this is comfortably free. The binding limit is file transfer:
a 100 MB file in 64 KiB messages is 1,600 incoming messages, about 80 request units. The
client and hub chunk relay traffic at 64 KiB. If a group outgrows the free plan, the
Workers Paid plan is the fallback. That is the "pay only if blocked" case and the docs
will say so plainly.

What the hub needs: a WebSocket client in stdlib Go (RFC 6455 framing, masking, ping/pong,
about 300 lines), using `crypto/tls` for the connection to Cloudflare. The relay link
presents a `net.Conn` per stream, so the existing accept loop and TLS server handle relayed
clients exactly like direct ones.

**Several hubs on one account.** Decided: allowed, with isolation. One deployment serves
any number of hubs, each under its own `<hub-id>` path, each with its own relay secret
(stored per hub id, not one `BCH_RELAY_SECRET` for all) and its own Durable Object, so
nothing routes or is stored across hubs. A control socket authenticated for one hub id
can't open, list or see streams for another. The docs teach this form: deploy once, `bch
relay init` per hub. The conformance tests include a check that a second hub's secret is
refused on the first hub's id.

Rejected: Cloudflare Tunnel (`cloudflared`). Raw TCP through a tunnel needs `cloudflared`
on every client too, and named tunnels need a domain on the account. Quick tunnels have a
random URL that changes on restart.

### 3.5 Tailscale as an extension

People who already run Tailscale get a direct, NAT-traversed path for free. Built-in
Tailscale (`tsnet`) was rejected: it is a large dependency, it would break the stdlib
rule, every user would need a Tailscale account, and the Rust client would need the
`libtailscale` C library.

The hub operator advertises the address from `tailscale ip -4` in invites
(`a=100.x.y.z:7777`) using `public_addr`. The Go terminal client can run a
transport extension (§9) that reads `tailscale status --json` and matches
visible peers to known hub endpoints.
The Personal plan allows six users with unlimited devices, non-commercial use only
(tailscale.com/pricing, checked 2026-12-04). That is the extension's documented limit, not
the product's.

---

## 4. Secrets and passwords

### 4.1 What exists

| Secret | Where | Protection today |
|---|---|---|
| Account password | Hub `state.json` | PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte salt (`auth.go`, stdlib `crypto/pbkdf2`). Minimum 8 characters. 5 failed logins a minute per username |
| Session token | Client `config.json` | Plain text, file mode 0600. The hub stores only its hash |
| Device X25519 private key | Client `config.json` (`e2e_priv`) | Plain text, 0600 |
| E2E channel keys, every epoch | Client `config.json` (`e2e_keys`) | Plain text, 0600 |
| Hub TLS private key | `hub.key` | Plain text, 0600 |
| Invite codes | Hub `state.json` | Plain text. Single-use or counted, with an expiry |

Problems found while checking this:

1. Anyone who can read `config.json` (a backup, a synced folder, malware running as the
   user) gets the session and every channel key at once.
2. `config.json` is written in place with `os.WriteFile` (`main.go:173`). A crash mid-write
   loses the device identity, and with it the ability to read e2e history.
3. `/passwd` keeps every other session alive. Changing a password after a suspected leak
   does not log the attacker out.
4. No recovery: losing every device that holds a channel key loses that channel's history
   for good, by design, but there is no opt-in way to avoid that.

### 4.2 Changes

**OS secret stores for client secrets.** The session token, device private key, channel
keys and archive key (§6) move to the OS store. `config.json` keeps only a reference.

| Platform | Go TUI (stdlib only) | Rust desktop |
|---|---|---|
| macOS | `/usr/bin/security add-generic-password` / `find-generic-password` via `os/exec` | `keyring` (`apple-native`) |
| Windows | DPAPI `CryptProtectData` / `CryptUnprotectData` through `syscall` on `crypt32.dll`, the same way the clipboard code calls Win32. The protected blob is stored in `secrets.bin` beside the config | `keyring` (`windows-native`, Credential Manager) |
| Linux | `secret-tool` (libsecret) via `os/exec` if present | `keyring` (`sync-secret-service`) |
| None available | 0600 file, with a one-line warning at start | same |

Items are named `backchannel` / `<hub-fingerprint>/<user>/<device>/<item>`. The Go TUI and
the Rust desktop on the same machine are separate devices, each with its own session and
identity, so they never need to share an item. That keeps the two implementations
independent.

Channel keys are many small values. They are stored as one JSON blob per hub, encrypted
with AES-256-GCM under a 32-byte key that is itself the only keychain item, so the store
holds two items per hub (session, wrap key) instead of one per epoch.

`bch secrets status` shows where each secret lives. `bch secrets migrate` moves an
existing `config.json` into the store and rewrites the file without the secrets. The TUI
runs the migration automatically the first time and says so.

**Atomic config writes.** Write to `config.json.tmp`, `fsync`, rename over the old file.
`store.go` already does this for the hub's `state.json`. On Windows, rename-over needs
`MoveFileEx` with `MOVEFILE_REPLACE_EXISTING`, which `os.Rename` already uses.

**`/passwd` ends other sessions.** After a password change, every other session for that
account is revoked and its connection closed with "session revoked: password changed".
A flag keeps the old behaviour for people who want it: `/passwd old new keep=on`.

**Password rules on the hub.** Keep PBKDF2-SHA256 at 600,000 rounds, which matches OWASP's
current guidance for that function. Add:

- Minimum 10 characters for new passwords (existing ones keep working).
- A check against a short embedded list of the most common passwords (a few thousand
  entries, about 30 KB in the binary).
- A per-IP login limit beside the per-username one, so one address cannot try many names.
- Hash upgrade on login: if the stored iteration count is lower than the current one,
  rehash after a successful login. Argon2id would need `golang.org/x/crypto`, so it stays
  out unless the stdlib gains it.

**Built in 5.0, and how it differs from the above.**

- One wrap key per data directory, not items per hub/user/device. Session, guest token,
  device private key and every channel key are one JSON blob sealed with AES-256-GCM in
  `secrets.bin` (header `bchs1`, AAD names the item id). The wrap key is the only item in
  the OS store: keychain service `backchannel`, account `secrets-<id>`; Secret Service
  the same; on Windows the DPAPI-protected key is in `secrets.key`. `config.json` records
  only the backend (`secrets`) and the id (`secrets_id`).
- Copying a data directory to another machine therefore carries no working secrets. The
  copy signs in again, which is the intended result.
- If the key is gone (a reset keychain, a new Windows profile), `secrets.bin` is renamed
  `secrets.bin.unreadable-<time>` and the client says so at start and asks for a login.
- `BCH_SECRETS=keychain|dpapi|secret-tool|file` forces a backend. Tests use `file`.
- `bch secrets migrate` also moves a key that fell back to a file into an OS store that
  works now.
- `/passwd keep` (or `keep=on` in the frame) keeps other sessions.
- The common-password list is 4,000 entries from SecLists (MIT), about 46 KB. New
  passwords also may not contain the username or be one repeated character.
- The per-IP failed-login budget is four times the per-username one, so a household
  behind one NAT is not locked out by one person's typos.
- The Windows DPAPI and Linux `secret-tool` paths cross-compile but have not run on their
  platforms yet.

**Optional e2e key backup.** See §15 for the implemented format. The original plan:
off by default, `/e2e backup on` generates a 24-word recovery
phrase shown once, derives a key from it (PBKDF2-SHA256, 600,000 rounds, salt = account
id), encrypts the channel-key blob with it, and stores the ciphertext on the hub as an
opaque per-account blob (`keybackup` command). A new device with no other device online
can restore with the phrase. The hub cannot read the blob. Without the phrase nothing is
recoverable, and the docs say that in one sentence. This is a stored blob, not a
`keyshare`, so the never-persisted rule for `keyshare` still holds. It needs a new line in
CLAUDE.md (§14).

**Relay secret.** Generated by `bch relay init` (32 random bytes, base64), printed once,
written to a 0600 file for the hub, and set in Cloudflare with `wrangler secret put`. It
never goes into a URL, an invite or a log.

**Hub TLS key.** Stays a 0600 file. On Windows the docs add an `icacls` line that removes
inherited access, since mode bits are not enforced there.

---

## 5. Configuration: layers and sharing

Settings today are either hub settings (`/settings`, stored in `state.json`) or device
settings (`config.json`). Anything a person sets on one laptop must be set again on the
next. The plan adds a middle layer and a way to move settings around.

| Layer | Where it lives | Examples | Who changes it |
|---|---|---|---|
| 1. Hub policy | Hub `state.json` | limits, quota, guest access, signup, portmap, relay URL, storage mode, allowed extension ids | Hub owner and admins |
| 2. Account profile | Hub, per account (`prefs` blob) | theme, notification mode, watch list, keybindings, aliases, typing on/off, enabled packs | The person, from any of their devices |
| 3. Device | `config.json` | hub address, pinned fingerprint, device name, auto-download size, mouse, ui, path to secrets | The person, on that device |

A value is looked up device first, then account, then built-in default. Hub policy is not
part of that lookup: it limits what a value can be (for example a hub can disable typing
indicators), and the client shows when a hub policy overrides a choice.

The account profile is plain JSON and never holds secrets. It has no size cap (decided
in §16; as built it has transport limits, see §15, "5.2 built differences"). It still has to travel, so `prefs` frames larger than `max_msg_kb` are split
into parts the way file uploads already avoid the frame limit; that detail is settled when
5.2 is built. The hub stores
it like any other account field and pushes it to the account's other connected devices when
it changes, the way created channels are pushed today. In peer-storage mode (§8) it syncs
device to device like `clip`.

Sharing:

- `bch config export [-profile] [-device]` writes JSON with no secrets. `bch config import
  FILE` applies it and lists what changed.
- A **preset** is a data pack (§9) that bundles settings. The Go client applies
  the mouse and typing preferences on request, as described in §15.
- A hub can attach a recommended profile to its invites (`p=` parameter with a short hash).
  New members are asked once whether to apply it. Nothing is applied without asking.

---

## 6. Local archive

Clients keep history in memory today, so a restarted client knows only what the hub
replays. The archive is needed for offline reading, search beyond the replay window,
`/export` from the device, and peer storage (§8).

Format, shared by the Go TUI and the Rust client:

- Directory per (hub fingerprint, account, device):
  `<config dir>/archive/<hub-fp-short>/<channel>/<yyyy-mm>.bcha`.
- Each file is append-only. Each record is `u32 length | 12-byte nonce | AES-256-GCM
  ciphertext of one Msg as JSON`, with the channel name and the record's offset as
  associated data, so records cannot be moved between files unnoticed.
- The archive key is 32 random bytes in the OS secret store (§4).
- E2E messages are stored after decryption, re-encrypted under the archive key. A channel
  key rotation then never makes old archived messages unreadable.
- Deduplication by message id on write. A small sidecar `index.json` per channel holds the
  last id and file offsets. It can always be rebuilt by scanning.

Why not SQLite: Go's standard library has no SQLite driver, and the archive must be
readable by the stdlib-only TUI. Append-only files are also easy to back up and impossible
to corrupt with a partial write beyond the last record.

Search: the TUI scans files (fine to tens of thousands of messages). The desktop client
may build an in-memory index at start, which is cache, not format.

Retention: per channel, `keep=forever|90d|30d|off` in the account profile. Self-destruct
channels (`expire`) are never archived past their expiry. Deletions by moderators
(`/del`) are applied to the archive when the client sees them.

`/export [channel] [format=md|jsonl]` writes plain text from the archive to a file the
person chooses.

---

## 7. New hub features

All additive. Each is a slash command first, as CLAUDE.md requires, then a Manage entry and
a catalog line.

**Direct messages.** `/dm NAME` opens a two-person channel.

- Channel kind `dm`, name derived from the sorted pair (`@ayush+sam`), never shown in
  `/channels` to anyone else.
- Created on first use. Both people are members with equal rights. No roles, invites or
  moderation inside a DM. Hub admins can still `/admin` the accounts, not read the DM.
- E2E on by default for DMs. It is still chosen at creation, as with any channel.
- Who you can DM (decided in §16): people you share a channel with, and people who have
  connected with you once by link. There is no hub setting to allow DMs to anyone with an
  account.
- Connecting by link: `/dm link` makes a one-time `bch://dm?…` link (same address and
  fingerprint parameters as an invite). You send it through some other medium. When the
  other person opens it, the hub records the pair as connected and opens the DM. The
  link expires like an invite and works once.
- A DM to anyone else is refused with the same bytes as "no such user", so DMs cannot be
  used to find out who has an account.
- Storage (decided in §16): DMs are created with `store=peers` once peer storage exists
  (5.5). DMs built in 5.2 are stored on the hub, e2e, and move to peer storage as an
  offered switch when 5.5 lands. The default is built; the switch is not (§15).

**Typing indicators.** New frame `typing {chan}`.

- Sent at most once every 3 seconds while the input has text and the person typed in the
  last 3 seconds. Receivers show "sam is typing" for 5 seconds after the last frame.
- Live relay only: never stored, never replayed, sent only to current subscribers.
- Nothing is sent while idle, so the client's zero-traffic idle is unchanged.
- Off per person in the profile, and off per hub with `typing=off`.

**Replies.** An optional `re` field holding a message id. Terminal and desktop clients show
the first line of the quoted text above the reply. If the quoted message is gone or
unavailable on the device, they show "reply to a message you don't have". No threads.
See §15 for implementation details.

**Edits.** Not planned. `/del` stays the only way to change what was said.

**Your data.** `/me` shows account, devices and sessions, storage used against quota (today
only admins see usage), channels, and which connection path is in use. `/me export` asks
the hub for a zip of the person's own messages and files where the hub stores them.
Leaving (decided in §16) offers two things, and `/me delete` offers the first before
doing the second:

- **Export.** `/me export` writes a file holding the account record (name, password hash,
  profile, channel memberships and roles) with the person's messages and files where the
  hub stores them. An admin can bring the account back from it later with `/admin restore
  FILE`, on the same hub. Secrets in it are the ones the hub already holds (hashes, never
  session tokens); e2e keys are not in it because the hub never has them.
- **Permanent delete.** `/me delete` after typing the account name: sessions, device keys,
  memberships, invites, and the person's messages and files on the hub are removed.
  Other people's copies (their archives, their inboxes) are not reachable and stay.

**Push to desktop.** Native notifications come from the clients (TUI: existing `osascript`,
`notify-send`, Windows toast. Desktop: Tauri notification plugin). No push service is
involved, because the laptop is connected while it is awake.

---

## 8. Peer storage

A channel in peer storage mode is relayed by the hub but never written to its disk.

Mode:

- Per channel, chosen at creation: `/create NAME store=peers`. A hub-wide setting
  `store=peers` makes it the only option on that hub.
- Switching an existing channel to `peers` is allowed going forward and offers to purge
  the hub's copy. Switching back to `hub` is allowed, and stored history starts from that
  point.

**Messages.** The hub fans out as today but does not append to `messages.jsonl`. `since`
replay returns nothing for these channels. Each device keeps its own archive (§6).

Catching up after being offline:

1. The returning device sends `histreq {chan, after: <last seq it has>}`.
2. The hub forwards it to the channel's other current subscribers, like `keyreq`.
3. One or more answer with `histdata {chan, msgs}` sent through the hub to that device
   only. The first answer wins. Duplicates are dropped by id.

Peers could forge or drop messages in a replay. To prevent forgery, the hub signs a small
header for every message it relays: `{chan, seq, id, from, ts, sha256(body)}` with an
Ed25519 key (stdlib `crypto/ed25519`) whose public half is delivered with the hub
certificate fingerprint. Clients verify the signature on every replayed message. `seq` is
a per-channel counter, so gaps are visible ("12 messages from Tuesday are not on any
online device"). The hub keeps only the counter.

**Files.** The sender's device keeps the file. The channel sees a `fileoffer {id, name,
size, sha256}` instead of an upload. To fetch:

1. The receiver asks the hub for the file by id.
2. The hub asks each online device that announced the file to stream it.
3. The first one that answers streams through the hub's file port. The hub pipes it to the
   receiver without writing to disk, and checks the sha256 on the way through.
4. The receiver now holds the file and announces it, so it can serve the next person.

A file is available while at least one device that holds it is online. Direct transfers
between devices (without the hub in the path) are not in this plan: they need NAT
traversal, and the hub-piped stream works everywhere the chat does.

---

## 9. Extensions

Three tiers, from safest to most capable. None runs code inside the hub process.

| Tier | What | Runs code? | Where |
|---|---|---|---|
| 1. Packs | Data: themes, presets (§5), command aliases, snippets, notification sounds | No | Both clients |
| 2. Bots | Programs that log in as an account and use the normal protocol | Yes, outside the hub | Anywhere |
| 3. Process extensions | A local program the client starts and talks to over stdin/stdout | Yes, as the user | Client |

**Packs.** A directory or git repo with `pack.json` (id, version, kind, files). Themes use
the same token names as `theme.go`. Packs cannot do anything but change how the client
looks or what text a shortcut expands to.

**Bots.** Already possible: any program that speaks PROTOCOL.md can log in. The plan adds
documentation, a `bot` account flag (shown with a marker in member lists, cannot be made
admin), and small reference bots in Go (stdlib) and Python. Server-side features that
someone wants (a reminder bot, an RSS poster, a backup bot) are bots, so the hub never
grows a plugin interface.

**Process extensions.** For things that must run beside a client: a Tailscale address
provider, a custom file previewer, a command that calls a local LLM.

- Manifest `extension.json`: id, version, command to run per OS, and the capabilities it
  asks for.
- Capabilities: `commands` (adds slash commands), `read:<channel or *>`, `send:<channel or
  *>`, `files`, `transport` (supplies candidate addresses), `ui:panel`. The client sends an
  extension only the events its granted capabilities cover and refuses calls outside them.
- Protocol: line-delimited JSON on stdin/stdout, request/response with ids, in the same
  style as the wire protocol so it is easy to write in any language.
- Installation asks once, showing the capabilities. `/ext list|enable|disable|remove`.

This is a permission boundary, not a sandbox. An extension runs with the user's own rights
and could read their files. The docs say so directly: install extensions from people you
would run a script from.

WASM (Extism 1.30 on the Rust side) was considered for sandboxed extensions. It only fits
the Rust client, the Go TUI could not host it under the stdlib rule, and two extension
models would split the ecosystem. Revisit if the TUI is retired.

**Sharing and updates.** No registry and no store. An extension or pack is a git repo or a
release archive.

- `bch ext add github.com/someone/bch-tailscale@<commit or tag>` fetches it and records
  the resolved commit and the sha256 of every file in `extensions.lock`.
- Updates are explicit (`bch ext update NAME`) and show the diff of capabilities.
- `EXTENSIONS.md` in this repo lists known extensions. Listing is not endorsement.
- A hub can restrict which extension ids its members' clients may enable (hub policy, §5),
  enforced by the client. A modified client can ignore that, which the docs state.

---

## 10. Clients

### 10.1 The Go TUI stays

The TUI ships inside the same binary as the hub, works over SSH, has no dependencies and
already does everything the hub supports. Porting it to Rust (ratatui on `bch-core`) would
cost months and change nothing for users. Decision: keep it, and keep it at feature parity
for everything that is a slash command. Revisit only once the Rust core is stable and the
two clients' maintenance cost is clearly larger than one.

TUI work in this plan:

- Secrets in the OS store, atomic config (§4).
- Paste a `bch://join` link in setup instead of typing hub, code and fingerprint.
- Connection path in the status bar (`lan`, `direct`, `relay`, `tailscale`) and a
  "reconnecting via relay" line when it falls back.
- Archive-backed scrollback: scrolling past what is in memory reads the archive. Works
  offline with `bch -offline`.
- Search across the archive (`/find` gains `all` to search every channel).
- `/dm`, DM list in the channel bar, typing line under the log, `/me`, `/export`.
- Packs: themes and aliases from `pack.json`.
- Manage screens for profile sync, secrets status, extensions, and the hub's portmap and
  relay settings.

### 10.2 The Rust desktop client

`bch-core` is a library with no UI: connection management and the transport race (§3),
protocol, e2e (byte-compatible with `e2e.go`, tested against vectors generated by the Go
code), archive (§6), secrets (§4), profile sync (§5), extension host (§9). `bch-desktop`
is a Tauri 2 shell over it, with the screens already designed in Paper ("client app",
Application page).

Tauri's front end runs in the system web view (WebKit on macOS, WebView2 on Windows). That
is a UI renderer inside the app, not a browser client. ROADMAP's "not planned: a browser
or cloud client" stays true and its wording gets one clarifying sentence.

### 10.3 Windows

Windows gets the same app with platform conventions, designed on the Application page next
to the macOS boards:

- Title bar with minimize, maximize and close on the right, Segoe UI Variable, Mica
  backdrop, Fluent focus rings, Windows-style settings layout.
- WebView2 is built into Windows 11 and installed on supported Windows 10. The installer
  uses Tauri's bootstrapper mode so a missing runtime is fetched rather than bundled.
- Shortcuts use Ctrl where macOS uses ⌘. Notifications use the Tauri notification
  plugin, which maps to Windows toasts.
- Unsigned installers trigger SmartScreen ("More info", "Run anyway"). Scoop installs a
  portable build and usually avoids the prompt. Defender sometimes flags unsigned Go and
  Rust binaries. Each release is submitted to Microsoft's free false-positive portal, and
  the docs explain how to check a binary's sha256 against the release page.

---

## 11. Distribution at zero cost

Everything builds on free GitHub Actions runners (macOS, Windows and Linux runners are free
for public repositories).

| Artifact | Built by | Installed with |
|---|---|---|
| `bch` (hub + TUI), six targets | GoReleaser on a `v*` tag | `brew install CinematicGenius007/tap/bch`, `scoop install bch` from the project bucket, or the release archive |
| `bch-desktop` `.app` / `.dmg` | `tauri-action` | `brew install --cask CinematicGenius007/tap/bch-desktop` |
| `bch-desktop` `.msi` / portable `.exe` | `tauri-action` | `scoop install bch-desktop` |
| Linux `.AppImage` / `.deb` | `tauri-action` | release page |

Homebrew, checked 2026-12-04:

- GoReleaser deprecated `brews` (formulae) in v2.10 in favour of `homebrew_casks`, and
  since v2.16 `goreleaser check` fails on deprecated keys. Use `homebrew_casks`.
- Homebrew 5.0 removed `--no-quarantine`. Since 2026-09-01 casks in Homebrew's own
  repository must pass Gatekeeper, so an unsigned app cannot be there. A project tap
  (`CinematicGenius007/homebrew-tap`) is allowed to carry it.
- The casks do not remove the quarantine attribute (owner's decision, 2026-12-12): the
  tap's rule is that casks must not. The user approves each app once in Gatekeeper, and
  the cask's caveats say how. The 2.1.0 casks still remove it. Go binaries for darwin/arm64 are ad-hoc signed by the
  linker, which arm64 macOS requires to run at all.

Scoop: a bucket repo (`CinematicGenius007/scoop-bucket`) with JSON manifests that use
`checkver` and `autoupdate` against GitHub releases. GoReleaser writes the `bch` manifest.
A small workflow step writes the desktop one.

Every release page lists sha256 sums. Reproducible builds for the Go binary
(`-trimpath`, fixed `-ldflags`, `SOURCE_DATE_EPOCH`) let anyone confirm a download matches
the source.

Android (later): Tauri 2 mobile builds an APK on a free runner. Distribution through
GitHub releases and F-Droid. iOS needs a paid Apple account for anything beyond 7-day
sideloads, so it is out.

---

## 12. Setup prompts for LLMs

`docs/prompts/` holds one Markdown file per task. Each is meant to be pasted into a local
or cloud LLM that can run commands (or that guides the person through them). Each has the
same parts:

1. **Context**: what bch is, in five lines, and what the task will change on the machine.
2. **Steps**: exact commands per OS.
3. **Checks**: commands that prove each step worked, with the expected output.
4. **Never**: the things the assistant must not do. Always includes: do not print, paste or
   upload session tokens, recovery phrases, relay secrets or `hub.key`. Do not disable
   Gatekeeper or SmartScreen system-wide. Only remove quarantine from the bch files.
5. **If it fails**: the common errors and their fixes.

Files:

| File | Task |
|---|---|
| `install-macos.md` | Homebrew tap, first run past Gatekeeper (built in 5.0) |
| `install-windows.md` | Scoop bucket, SmartScreen and Defender (built in 5.0) |
| `run-a-hub.md` | Hub on a spare laptop or a Raspberry Pi, as a service; port mapping added in 5.1 (built in 5.0) |
| `deploy-relay.md` | Free Cloudflare account, `wrangler deploy`, relay secret, hub flag |
| `tailscale-extension.md` | Install and enable the Tailscale extension |
| `join-from-invite.md` | Paste an invite link on a new device (built in 5.0, in place of `deploy-relay.md`, which needs 5.1) |
| `move-to-new-laptop.md` | Profile export, recovery phrase restore, revoking the old device |
| `troubleshoot.md` | Can't connect, fingerprint mismatch, keychain prompts, e2e "waiting for key" |

The prompts are tested the same way as the docs: someone follows each one on a clean
machine before a release that changes it.

---

## 13. Protocol changes

All additive. `hello` uses `v: 3` and a `caps` list (`dm`, `typing`, `re`, `prefs`,
`peers`, `relay`, `keybackup`). A client uses a feature only if the hub lists it.

| Frame or field | Direction | Stored? | Section |
|---|---|---|---|
| `hello.v`, `hello.caps` | both | no | 13 |
| `ChanInfo.kind` (`dm`), `ChanInfo.store` (`hub`/`peers`) | hub to client | yes | 7, 8 |
| `cmd dm` | client to hub | channel is stored | 7 |
| `typing {chan}` | both | never | 7 |
| `msg.re` | both | in hub-stored messages and device archives | 7 |
| `msg.seq`, `msg.sig` (hub-signed header) | hub to client | `seq` counter only | 8 |
| `histreq`, `histdata` | both | never | 8 |
| `fileoffer`, `cmd filestream` | both | offer metadata only | 8 |
| `cmd prefs get/set`, `prefs` push | both | yes (per account) | 5 |
| `cmd keybackup get/set/delete` | both | yes (opaque blob) | 4 |
| `cmd me`, `cmd export`, `cmd deleteaccount` | client to hub | — | 7 |
| `invite.link` in the `/invite` reply (built in 5.0 as `res.link`) | hub to client | no | 3 |
| `passwd.keep` (built in 5.0) | client to hub | no | 4 |
| `cmd dm link`, `bch://dm` link | client to hub | the connection pair | 7 |
| `cmd me restore` / `admin restore` | client to hub | yes | 7 |
| `ok.ext_policy`, `policy.ext_policy` | hub to client | policy in hub settings | 5, 9 |
| `bot` in account commands, account and channel metadata, peers, join and delivered messages; `who.bot_users` | both | account flag only | 9 |

PROTOCOL.md gets a section per row, and the conformance suite (§2) gets a script per row.

---

## 14. Rule changes for CLAUDE.md

When the phases land, CLAUDE.md's working rules change as follows:

- The live-relay-only set grows from `clip`, `keyreq`, `keyshare` to also include
  `typing`, `histreq` and `histdata`.
- New rule: the hub may store an encrypted per-account `keybackup` blob it cannot read.
  It is not a `keyshare` and does not weaken that rule.
- ~~New rule: client secrets live in the OS secret store.~~ Added in 5.0.
- New rule: the stdlib-only rule covers `code/`. `client/` has its own dependency list,
  and adding a crate needs a line in `client/DEPENDENCIES.md` with the reason.
- New rule: DMs follow the identical-errors rule, including "no such user" versus "no
  shared channel".
- The orientation table gains `portmap.go`, `relay.go`, `ws.go`, `archive.go`,
  `prefs.go`, `ext.go`. (`secrets*.go`, `passwords.go` and `joinlink.go` were added in
  5.0.)

---

## 15. Phases

Each phase ends with every doc it touches updated (README, ADMIN-GUIDE, PROTOCOL,
PUBLIC-SERVER, ENCRYPTION, CLIPBOARD, ROADMAP and the site's roadmap array), `go test
./...` and `go test -race .` passing, and all six targets cross-compiling.

**Phase 5.0: foundations (Go).** Built 2026-12-04, version 2.1.0.
Secrets in the OS store with migration; atomic config writes; `/passwd` revokes other
sessions; password rules; `bch://join` links; the GoReleaser config and release workflow;
`docs/prompts/` first four files. Publishing through the tap and the bucket moved to
Phase 5.7.
Done when: a pasted invite link gets a person chatting on a machine with a fresh data
directory; `config.json` contains no token or key; a test asserts that.
Status: the test exists (`TestConfigJSONHoldsNoSecrets`), the keychain path was run on
macOS, and `goreleaser release --snapshot` builds the archives, cask and manifest. DPAPI
and `secret-tool` have not run on their platforms.

**Phase 5.1: connectivity (Go + relay).**
NAT-PMP, PCP and UPnP mapping; IPv6 candidates; the stdlib WebSocket client; the relay
Worker; the client's transport race; path shown in the status bar.
Done when: two laptops on different networks (one on a phone hotspot) connect through
each layer in turn with the others blocked; a test drives a hub through a fake relay and
asserts the relay saw only TLS records; the relay README states the measured daily
request use for a ten-person test group.

Status: built 2026-12-04, not complete. The first Done-when has not been run: no real
router, no Cloudflare deployment, no second network. The Go hub and client have not been
run against the Worker, only against a stand-in relay. The fake-relay test exists
(`relay_test.go`). The relay README gives an estimate of daily use, not a measurement.

5.1 built differences:

- **Relayed limits.** The hub sees no client address behind the relay, so all relayed
  connections share one pool named `relay`: 4× the per-address connection rate (80/min,
  burst 40), 2× each per-address login limit (40 failed logins/min, 10 sign-ups/min) and
  64 open connections. Someone flooding the relay can lock other relayed users out.
- **`ok.addrs` and `ok.relay`.** Over TLS, a client that lists cap `relay` is told the
  hub's addresses and relay URL at every hello, and keeps them. The hub lists the cap
  only while it uses a relay.
- **Record batching.** A relay bills by the message. The TLS records of one write go in
  one message, dynamic record sizing is off, and files are copied in 60 KiB pieces
  (§3.4 said 64 KiB chunks).
- **Path race.** The last good address is the first runner in the race, not tried alone.
  LAN discovery is not part of the race (§3.1 layer 1): it is used in setup only.
- **No HTTP proxy.** The client and hub dial the relay directly and ignore
  `HTTPS_PROXY`; a network that only allows a proxy cannot use it.
- **Idle relayed sessions** are closed by the hub after 12 hours without a line.
- **Dead relayed hub.** On a relayed connection silent for 2 minutes, `bch` sends
  `{"t":"ping"}` and drops the connection if nothing arrives within 30 s. No new frame or
  cap. The 12-hour close stays: a client that only receives sends nothing.
- **Relayed logins** have their own per-username failed-login counter, so a name gets
  2 × `login_rate` guesses a minute in total. The counters (name and address) are
  charged before the password is checked and refunded on success, so parallel guesses
  cannot overrun them.
- **Learned addresses** are not simply replaced by `ok.addrs`: public ones the hub stops
  listing are kept (at most 4, for 7 days), because a restarted hub does not know its
  mapped address until the router answers.
- **Early data on the relay** is capped at 8 messages as well as 64 KiB per stream.
- **Backpressure.** The relay has none; whether a slow receiver grows its memory is
  not verified.
- **Port mapping** needs TLS, whatever the setting says. Outside ports must equal the
  hub's own (the client derives the file port as chat port + 1), otherwise the mapping is
  removed. A private or carrier-NAT outside address is not advertised. A permanent UPnP
  lease is not renewed. Failures retry from 1 minute up to 1 hour. `-portmap` is a serve
  flag as well as a setting. The result is printed after the banner, because the hub does
  not wait for the router.
- **IPv6** addresses are listed (two at most) but no firewall hole is opened for them,
  and temporary addresses are not told apart from stable ones.

**Phase 5.2: archive, DMs, typing, `/me` (Go).**
The archive format with a spec in PROTOCOL.md's appendix; archive-backed scrollback,
offline mode, `/find all`, `/export`; DMs; typing; `/me`; profile sync.
Done when: a device restarted offline shows its last month of history; a DM is invisible
to a third account by every command (asserted byte for byte); an idle client sends zero
bytes over a minute with typing enabled.

Status: built 2026-12-04. The three Done-when conditions have tests
(`TestArchiveOfflineStartShowsLastMonth`, `TestDMInvisible`, and the idle-client test in
`typing_test.go`).

5.2 built differences:

- **Profile size.** §16 records the owner's answer as "no size cap". As built, an upload
  is at most 16 MB in at most 4096 parts, the stored profile counts toward the account's
  storage quota, and each save takes a message-rate token. Without a ceiling one account
  could fill the hub's memory. This changes a decision the owner made.
- **Handshake.** `hello.v` is 3 (there is no `proto` field). The caps are `dm`, `typing`,
  `prefs`, `me`. `cmd dm link` is `cmd dmlink`. Restore is `POST /restore`, not a `cmd`.
- **Signed exports.** The hub signs each export with an HMAC under `export_key` in
  `state.json`. An unsigned, edited or other-hub zip restores with reduced trust: plain
  user and member only, no quota or rate settings, no DMs, messages dated at the restore.
  A signed old export still restores roles removed since it was made.
- **DMs.** `e2e=off` is allowed at creation. Either member of an e2e DM may rotate its key
  (`canE2ERotate`); nobody else can.
- **Key rotation.** `e2erotate` needs channel mod, not channel admin, so a mod's kick or ban
  rotates the key, and a mod can run `/e2e rotate`. A device that misses two or more
  rotations does not ask for the keys of the epochs in between (ENCRYPTION.md §5).
- **Archive layout.** One directory per hub, not per hub, account and device.
  Self-destruct channels are never archived (§6 said "never past their expiry"). The
  format is PROTOCOL.md §10.
- **Channel identity.** Archives and saved e2e keys are bound to a channel `uid`, so a
  reused name does not inherit them.
- **Replay.** `sub` with `since` > 0 sends v3 clients `purged` with `hist:true` for older
  deletions. `config.json` holds `pending_enc` for encrypted messages still unread.
- **`/export`** writes to `exports/` in the data directory; the person does not choose the
  path.
- **Typing.** Only the app TUI sends. A hub with `typing=off` still advertises the cap and
  says so with `typing_off` in `ok`, and a `policy` frame when the setting changes.
- **Subscribe point.** The client sends the newest id it has received or archived, 0 when
  it has neither, so a new or restored device gets the hub's replay. A mention in replayed
  messages rings once per channel, and not at all on a first load.
- **Not built from §5:** presets as packs, and a recommended profile on invites (`p=`).
- **Known limits.** Only deletions of messages the hub still keeps are reported to a
  returning device. A held encrypted message more than 400 back is not recovered. A
  channel deleted while a device was offline, and not created again, stays in its
  archive.

**Phase 5.3: Rust core and desktop.**
`bch-core` with the conformance suite passing against the Go hub in CI; e2e vectors shared
with Go; `bch-desktop` for macOS and Windows from the Paper boards; cask and Scoop
manifest entries in the GoReleaser config (published in 5.7).
Done when: a Rust desktop client and a Go TUI client exchange messages, files and e2e keys
in both directions in CI; `goreleaser release --snapshot` builds the desktop app too.

Build order (set 2026-12-05):
1. The contract, in Go. `code/conformance/*.json` are scripted exchanges with a hub, run
   by `conformance_test.go`; the format is in `code/conformance/README.md`.
   `code/testdata/e2e-vectors.json` holds keys, a wrapped key, a sealed message and a
   sealed file, checked by `e2e_vectors_test.go`. Built.
2. `client/` as a Cargo workspace and `bch-core`, part 1: frames, plain and pinned-TLS
   connections, login and session resume, the conformance runner replaying every script
   against `bch serve`, and the e2e module checked against the vectors. CI builds the
   hub from the same commit and runs `cargo test`. Built. CI
   (`.github/workflows/client.yml`) has not run yet on Linux or Windows.
3. `bch-core`, part 2: files over HTTP (with e2e sealing), keyreq and keyshare, secrets
   through `keyring`, the local archive, the path race and the relay WebSocket, profile
   sync. Built. The two items left to the app are done in step 4: setup shows the
   fingerprint of a `tls://` address that came without one before pinning it, and the
   session reconnects with a back-off from 1 s doubling to 30 s.
4. `bch-desktop`: the Tauri 2 shell and its front end, from the Paper boards. The front
   end is Svelte 5 with TypeScript (decided 2026-12-05). Built: `bch-core`'s
   `client.rs` session, setup with LAN discovery, sign-on, the main window (rooms, DMs,
   messages, attachments, People, Files and Info), the New room, Invite and Verify
   sheets, DM pop-out windows, and settings. Clipboard settings include an opt-in
   device toggle and one-off Push and Pull. Desktop watches the clipboard only while
   connected with sync on. Settings → Account saves the original signed ZIP from the hub
   for `/admin restore`. The desktop streams the download, checks every ZIP entry, and
   saves to a new file at the chosen path. Remaining work includes the settings boards'
   extra controls (launch and reconnect options, saved hubs,
   notification rules, session management, diagnostics). Appearance and notifications
   are local to the device.
5. The cross-client test: the Go client and the Rust client exchange messages, files and
   e2e keys in both directions, in CI. Built: `client/bch-core/tests/cross_client.rs` drives the Go
   classic TUI over pipes against one hub with a Rust session: plain messages and files
   both ways, an e2e room created on each side whose key reaches the other through
   `keyreq`/`keyshare`, and a sealed file from Rust that Go decrypts. A separate
   Unix test exchanges clipboard text both ways through a Go hub using fake
   clipboards for the terminal and Rust clients.
6. Packaging: GoReleaser builds the desktop app; cask and Scoop entries (published in
   5.7). Built: a `desktop` job in `release.yml` builds the app natively on macOS arm64,
   macOS x86_64 and Windows x64 and passes the ZIPs to the GoReleaser job, which
   attaches and checksums them (`release.extra_files`). GoReleaser OSS cannot feed
   prebuilt files into `homebrew_casks` or `scoops` (that is a Pro feature), so
   `client/bch-desktop/scripts/release-manifests.py` writes the `backchannel` cask and
   Scoop manifest from the same ZIPs and the workflow commits them to the tap and bucket.
   The macOS app is ad hoc signed and the user approves it once in Gatekeeper; the
   Windows build is an unsigned portable exe. `goreleaser release --snapshot` builds the
   host's desktop ZIP and skips the others. The Intel and Windows jobs and the manifest
   commits run only on a real tag.

**Phase 5.4: extensions.**
Packs in both clients; `bot` accounts and the reference bots; process extensions with the
manifest, capabilities and lockfile; the Tailscale extension.

**5.4a built.** Bot accounts, Go TUI markers, additive Rust wire fields and Go and
Python reference bots. The hub marks senders on delivery and looks up the current
account flag on replay. The examples use plain TCP on trusted networks and ordinary
channels. The desktop interface does not display the marker.

**5.4b built.** The Go terminal client installs Tier 1 packs from local
directories or GitHub commits and tags. A pack can declare one `kind` or
several `kinds`, with one conventionally named JSON file per kind.
`packs.lock` is separate from `extensions.lock`. Aliases
target a small set of built-in commands, snippets go to the draft, and
presets explicitly apply mouse and typing preferences to the current device.
The Go client validates sound names and keeps their files for future desktop
support. See [EXTENSIONS.md](EXTENSIONS.md) for the format and examples.

**5.4c built.** The Go terminal client hosts local processes with verified files
and per-capability access to the client API. The hub announces and pushes
`ext_policy`; owners and server admins can set it. Process extensions wait for
the first successful hub connection before starting. Routes supplement later
pinned TLS attempts. Wildcard reads exclude encrypted text, and the host API
excludes DMs. File access lists visible message IDs and `ui:panel` is reserved.
The Python stand-in checks that `read:#a` never gets `#b` and that wildcard reads
exclude encrypted plaintext.
See [EXTENSIONS.md](EXTENSIONS.md).

**5.4d built.** The [Tailscale extension](examples/extensions/tailscale/README.md)
uses the local CLI to report status and supply peer IPs to the Go terminal
client's pinned connection race. The host adds `hub_addrs` to transport
requests and command events so the extension can identify matching peers and
reuse the hub's port. The existing `public_addr` setting already puts an
explicit tailnet IP in invites, so the hub needs only the operator setup in
[PUBLIC-SERVER.md](PUBLIC-SERVER.md#hosting-over-tailscale). The integration
test installs the local example and uses a fake CLI. A real tailnet and a
pinned Git distribution of the example remain unverified.

**5.4e built.** The Rust desktop client reviews and installs Tier 1 packs
from folders and GitHub commit or tag refs, verifies files against the shared
`packs.lock` format, and offers removal and Git updates in Settings. The
desktop applies pack themes over the selected built-in appearance, inserts
snippets from the composer, and applies the `typing` preset locally. Aliases
and the `mouse` preset are terminal-only. Sound files are validated and
stored without playback. Message rows and People show a bot marker.
Shared fixtures run against both pack loaders. See [EXTENSIONS.md](EXTENSIONS.md).

**5.4f built.** The desktop hosts Tier 3 process extensions and applies live
hub policy. Settings reviews folder and GitHub installs and capability changes,
and shows process status and logs. Registered commands run from the composer,
and extension output appears in the channel locally. The Rust suite uses the
Go Python fixture for message scope, replay, and request permissions. Desktop
child cleanup covers the process it starts. See [EXTENSIONS.md](EXTENSIONS.md#desktop-1).

Done when: a theme pack and the Tailscale extension install from git by pinned commit, and
a test extension asking for `read:#a` never receives an event from `#b`.

**Phase 5.5: peer storage.**
`store=peers` channels; hub-signed headers; `histreq`/`histdata`; `fileoffer` and piped
file streams; `keybackup`.
Done when: after a day of use, a peer-storage channel has no bytes in `messages.jsonl` or
`files/`; a returning device catches up from a peer and rejects a tampered replay; a gap
is reported when no online device has the missing range.

**5.5a built (Go hub and Go client, messages only).** Differences from §8:
- Scope is messages only: `fileoffer`/piped file streams (5.5b), `keybackup`, the Rust
  client, and changing the DM default to peer storage are not in 5.5a. Until 5.5b lands,
  file uploads to a `store=peers` channel are refused (HTTP 400) and never written to
  `files/`.
- Hub-coordinated single-peer probing replaces broadcast `histreq` ("first answer wins"):
  for each `(session, channel)` request, the hub asks one other subscribed `peers`-capable
  member at a time (rotated across requests), advancing automatically on empty reply,
  disconnect, or a 4 s hub-side timeout, and replying with `done:true` when no online
  peer has the range. Clients need zero timers and retry gaps automatically on `peerjoin`
  (sent to other `peers`-capable subscribers on every device subscribe, including a second
  device of the same user) or `join`.
- `histreq` adds optional `before` (exclusive upper `seq` bound) so middle gaps fetch only
  the missing slice, and batches are capped at 50 messages / 48 KiB JSON (or 1 max-size
  message), fetched in successive requests. Both `histreq` and `histdata` are rate-limited
  and silent no-ops for non-members; unsolicited `histdata` is dropped silently.
- Hub Ed25519 signing key lives in `<hub dir>/sign.key` (0600 PKCS#8 PEM), delivered in
  `ok.hub_pub` (cap `peers`) and pinned per hub (`hub_sign_pubs` in `config.json`: over
  pinned TLS, or TOFU on plaintext; changed key refused loudly; reset via `-hub-key`).
  The canonical signing payload (`bch-msg-sig-v1\x00`, `code/testdata/peers-sig-vectors.json`)
  binds channel `uid`, `seq`, `id`, `ts`, `t`, `from`, `bot`, `epoch`, and `sha256(text)`
  (ciphertext for e2e).
- To support `/del`, `/purge`, and `expire` without writing bodies or letting peers
  resurrect removed messages, the hub keeps bounded metadata per `peers` channel in
  `state.json` (up to 2,000 recent `(id, seq, from, ts)` headers, up to 2,000 deleted
  `(id, seq)` pairs, and a `peer_del_base` watermark). New members' catch-up is clamped to
  `max(peer_del_base, joined_seq - 400)` to match hub-storage `replayCap`.
- Switching an existing channel to `store=peers` (channel owner+) applies going forward
  and explicitly offers `/settings store=peers purge=on` (never auto-purged). The default
  channel cannot be `store=peers` while `guest_access` is on so v1 guests keep working.
- In `e2e=on store=peers` channels, the local encrypted archive keeps `wire_text` (the
  hub-signed ciphertext) alongside decrypted `text` so devices can serve `histreq` while
  preserving local search and `/export`. Devices with archiving off serve up to 500 recent
  wire-signed messages from memory.

**5.5b built (Go hub and Go client, peer files).** Differences from §8:
- Sending a file in a `store=peers` channel sends a `fileoffer` frame instead of `PUT /up`
  (which still returns HTTP 400 and writes nothing to `files/`). The hub assigns `fid`,
  `id`, `seq`, and signs the canonical payload (`bch-msg-sig-v1\x00`, extended for
  `t=="fileoffer"` to bind `fid`, `name`, `size`, and `sha256` without changing any `msg`
  vector in `code/testdata/peers-sig-vectors.json`). `fileoffer` is replayed through
  `histreq`/`histdata` and covered by `/del`, `/purge`, and `expire`. One-shot `bch send`
  refuses files in `store=peers` channels because it exits immediately and cannot stay
  online to serve them.
- Instead of broadcasting a fetch request to every holder at once ("first one that answers
  streams"), the hub coordinates `GET /f/<fid>` one online holder at a time via `filepull`
  with a single-use 32-hex transfer token (`PUT /pf/<tid>`), a 15 s hub-side timeout per
  holder, and immediate failover on `filenack`, disconnect, or `Content-Length` mismatch
  (zero client timers). Non-members get the same `404 no such file` bytes as an unknown
  id; authorized members get `503 no online device holds this file` when no holder is
  online.
- To check SHA-256 while piping in 32 KiB chunks with zero hub disk writes and zero
  whole-file buffering, the hub withholds only the final byte of the `Content-Length`
  response until the digest matches the signed offer; on mismatch or truncation, the final
  byte is never sent (forcing `io.ErrUnexpectedEOF` on the receiver) and the bad holder is
  evicted. Receivers also verify `Content-Length` and `sha256` before claiming `.part`
  files and announce `filehave` after a good download.
- Hub holder tables live in memory only (bounded to 2,000 files per session and live
  `PeerMeta` entries); concurrent hub-piped streams are capped per user (`max_uploads`)
  and globally (64), and fetches are rate-limited (`upload_rate`). `quota_mb` applies only
  to hub-stored bytes, not peer files.
- Clients never read paths supplied by the hub: they serve only files the user sent or
  downloaded for that channel, rediscovered after restart strictly inside
  `<dir>/inbox/<ch>/` by matching size and SHA-256 against archived `fileoffer`s. In
  `e2e=on store=peers` channels, only AES-256-GCM ciphertext traverses the hub: holders
  keep the offer's 12-byte GCM nonce (in memory and in archive `index.json` when archiving
  is on, plus `wire_name` in `.bcha` for `histdata` replay), re-seal the local plaintext,
  and verify ciphertext `size` and `sha256` before streaming.
- Still not in 5.5b: `keybackup`, the Rust client, and switching the DM default to
  `store=peers`.

**5.5 DM default built.** A DM created by a session with the `peers` cap is `store=peers`;
`/dm NAME store=hub` opts out, and older clients still create hub-stored DMs. The offered
switch of existing hub-stored DMs (§7) is not built: removing the hub's copy deletes
history both people share, so it needs both to agree, and no frame for that exists.

**5.5 desktop peer storage built.** The Rust session advertises `peers`, pins the hub
signing key per hub, verifies live and replayed headers, and requests missing ranges
when the hub synchronizes a channel or another peer joins. Desktop shows both missing
history and files with no online holder. The create-room sheet offers peer storage.
The desktop signing pin can be reset or replaced under Settings → Hubs after the hub
owner confirms the change.

Desktop keeps signed history in an encrypted archive scoped to the hub, account, and
channel UID. It keeps the original E2E ciphertext and uses memory for self-destructing
history. Desktop keeps a private copy of the exact file bytes it offered or downloaded,
including ciphertext for E2E offers. It can announce and serve these copies again after
restart when it has the signed offers. The desktop HTTP client buffers files locally.
The hub pipes them without writing the bytes to disk. The Go classic and Rust session
tests run both transfer directions, plain and E2E, and exercise catch-up across restarts.
A real-hub test sends a mixed replay batch to check that Rust discards the tampered entry.

**5.5 key backup built (Go hub, both Go TUIs, and Rust desktop).**
Differences from §4.2:

- The recovery code uses 256 random bits plus a 24-bit checksum in 14 groups of four
  Crockford base32 characters in place of 24 words. Restore uses a hidden prompt.
- PBKDF2-SHA256 uses 600,000 iterations with a salt bound to the hub signing key,
  account ID and name. AES-256-GCM also binds the format version and revision.
- Updates merge channel UID and epoch entries and compare the revision before writing.
  The hub stores up to 256 KiB of base64 ciphertext per account, counts it against
  storage quota, and includes it in account exports. Account deletion removes it.
  Account restore assigns a new ID and skips the original account's backup.
- Key changes and reconnects trigger sync. The Go clients support
  `/e2e backup on|restore|off|status`. Desktop offers the same controls in
  Settings → Devices & keys. Both clients restore each other's backups.

**Phase 5.6: replies.** Built for the Go hub, both Go terminal interfaces, and the Rust
desktop client. Android is deferred.

**5.6 replies built differences.**

- Both Go terminal interfaces use `/reply #ID TEXT`. Desktop adds a Reply action on text
  messages, a dismissible "Replying to" line above the composer (cleared on channel switch),
  and the local quote line above replies. The hub accepts only a retained text message in
  the same channel as the target. A peer-stored channel uses the hub's bounded header
  history for that check. File announcements have no reply support.
- The `re` cap advertises the optional ID. Peer replies append its eight big-endian
  bytes after the existing text hash in the signed payload. Messages without a reply
  keep the original signature format. Older clients show hub-stored replies as ordinary
  messages, and older peer verifiers skip signed replies.
- Clients resolve the quoted line locally from memory or (in the Go terminal) the
  encrypted archive, and never send quoted text to the hub. In e2e channels the hub sees
  the ID and ciphertext. Delete, purge and expiry make the quoted line unavailable when
  the client learns about them, and self-destruct channels do not show expired quote text.
- Local archives and exports preserve the reply reference. Account restore drops it
  because restored messages get new IDs. See PROTOCOL.md §3, §3c and §6.4.

**Phase 5.7: first release through Homebrew and Scoop.** Last, by the owner's choice
(2026-12-04). Published 2026-12-12 as `v2.1.0`: nine release assets, with `bch` and
`backchannel` in both the tap and the bucket. Clean-machine installs below are not yet
done. Setup was: create `CinematicGenius007/homebrew-tap` and `CinematicGenius007/scoop-bucket`, add the
`HOMEBREW_TAP_TOKEN` and `SCOOP_BUCKET_TOKEN` repository secrets, set `version` for the
tag, and push it. The config and workflow already exist (built in 5.0).
Done when: on a clean Mac and a clean Windows PC, `brew install` / `scoop install` and a
pasted invite link get a person chatting with no other step but the Gatekeeper or
SmartScreen prompt; the desktop app installs the same way; each `docs/prompts/` file has
been followed once on a clean machine.

Checked 2026-12-16 with the released `v2.1.1` archives (not an install): all nine match
`checksums.txt`; a hub from the Linux arm64 binary in Docker and two macOS arm64 clients
made an invite, joined with `bch join LINK`, chatted both ways and moved a file. It found
that both TUIs wrap a long invite link and that 2.1.1 rejects a copy carrying the line
breaks. The fix (white space is ignored inside links) is for the next release. Until then,
make the invite in a terminal window at least 200 columns wide so the link stays on one line.

Clean-machine checklist. Fill in Result with pass or fail and the date.

| # | Machine | Do | Pass when | Result |
|---|---|---|---|---|
| 1 | Mac | Follow `docs/prompts/install-macos.md` | `bch version` prints 2.1.1; the only extra step is the Gatekeeper approval | |
| 2 | Mac | Follow `docs/prompts/run-a-hub.md`, then `/invite` | the hub starts at login and the reply has a `bch://join` link | |
| 3 | Windows | Follow `docs/prompts/install-windows.md` | `bch version` prints 2.1.1; the only extra step, if any, is SmartScreen | |
| 4 | Windows | Follow `docs/prompts/join-from-invite.md` with the link from 2 | a message and a file arrive in both directions | |
| 5 | Mac | `brew install --cask CinematicGenius007/tap/backchannel`, open it, paste a new invite | the app opens after one Gatekeeper approval and the message arrives | |
| 6 | Windows | `scoop install backchannel` (bucket from 3), open it, paste a new invite | the app opens and the message arrives | |

**Intermittent upload EOF (2026-12-16), cause unknown.** `cross_client.rs` once failed with
`send failed: EOF` on a 10-byte upload and did not fail again in 70 single-process runs.
The client's HTTP errors now say which step failed, and the hub binds its HTTP port
before printing its banner, so a taken port stops it at once.

## 16. Open questions

The five questions first listed here were answered on 2026-12-04. The decisions are in
§1 and the sections they change:

1. **Deleting an account:** the person chooses between export and permanent delete. An
   export is enough to restore the account later (§7).
2. **DM reach:** people you share a channel with, and people you connected with once by a
   link sent through another medium. Not anyone on the hub (§7).
3. **Relay sharing:** one Cloudflare account may serve several hubs, with per-hub
   secrets and Durable Objects so their data stays isolated (§3.4).
4. **Peer storage for DMs:** yes, by default, once peer storage exists (§7, §8).
5. **Profile size:** no size cap (§5). Built with a 16 MB / 4096-part transport ceiling,
   the storage quota and a rate limit (§15, "5.2 built differences").

Still open:

- **Restore across hubs.** Settled by the 5.2 review: an export is signed by its hub.
  Another hub (or an edited file) restores it as unverified: plain user and member only,
  no DMs (ADMIN-GUIDE.md §10.1).
- **What permanent delete does to replies.** The same deletion events used by moderation
  make a deleted person's quoted message unavailable in both clients. Confirm that the
  fallback is enough.
