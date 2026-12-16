# backchannel (`bch`)

> A small, self-hosted relay for moving text, files, and clipboard data between trusted
> devices and groups. No cloud account. No browser. One binary.

A private, self-hosted set of chat channels for your own machines and a small group of
people you trust. Type text, paste your clipboard, or drag a file into the terminal — it
shows up on every other device in that channel and lands in their `inbox` folder. Your
clipboard can follow you from your Mac to your Windows PC. Channels can self-destruct,
or be end-to-end encrypted so even the hub can't read them.

One static ~6 MB binary (Go, standard library only — not even `net/http`). Idles at a few
MB of RAM with zero CPU. Runs on macOS, Windows and Linux. No cloud, no browser, no
runtime to install. Formerly `dropchan`; v2 adds accounts, many channels on one port,
roles and moderation, per-account abuse limits, clipboard sync, self-destruct channels
and optional end-to-end encryption.

```
┌ mac ─────────────────────────────────────┐        ┌ windows work PC ─────────────────────────┐
│ $ bch serve                  (the hub)   │        │ > bch                                     │
│ $ bch -user ayush            (client)    │◄──────►│  10:42 ayush  #12 meeting is 3pm          │
│  10:42 ayush  #12 meeting is 3pm         │  TCP   │  10:43 ayush  #13 📎 spec.pdf (1.2 MB)     │
│  10:43 ayush  #13 📎 spec.pdf (1.2 MB)    │  7777  │  — saved ~\backchannel\inbox\design\spec… │
│  — 📋 clipboard synced (42 B)            │  HTTP  │  — 📋 clipboard ← mac (42 B)              │
│  1:#general  2:#design(1)  3:#ops        │  7778  │  1:#general  2:#design  3:#ops(3)         │
│  connected · ayush@hub · #design (owner) │        │  connected · ayush@hub · #design (owner)  │
│ > _                                      │        │ > _                                       │
└──────────────────────────────────────────┘        └───────────────────────────────────────────┘
```

## Documentation map

| Read | When you want to |
|---|---|
| this file | install, connect two machines, everyday use |
| [ADMIN-GUIDE.md](ADMIN-GUIDE.md) | run a hub for other people: roles, invites, moderation, limits, self-destruct channels, audit |
| [PUBLIC-SERVER.md](PUBLIC-SERVER.md) | put the hub on the internet safely (TLS, pinning, VPS, firewall, backups) |
| [CLIPBOARD.md](CLIPBOARD.md) | clipboard sync: how it works, what it never does, platform notes |
| [ENCRYPTION.md](ENCRYPTION.md) | end-to-end encrypted channels: how the key exchange works, what it protects and what it doesn't |
| [PROTOCOL.md](PROTOCOL.md) | script against the hub (JSON frames, HTTP upload/download, curl) |
| [EXTENSIONS.md](EXTENSIONS.md) | install data packs and write local process extensions for the terminal client |
| [WINDOWS-SETUP.md](WINDOWS-SETUP.md) | step-by-step Windows client install |
| [docs/prompts/](docs/prompts/README.md) | prompts to paste into an AI assistant: install on macOS or Windows, run a hub, join from an invite link |
| [PHASE2-DESIGN.md](PHASE2-DESIGN.md) | the design spec and the reasoning behind it |
| [CONTRIBUTING.md](CONTRIBUTING.md) | code, tests, docs, and pull-request expectations |
| [ROADMAP.md](ROADMAP.md) | what is built, what is next, what is not planned |
| [LICENSE](LICENSE) | the terms (MIT) |
| [AGENTS.md](AGENTS.md) | concise instructions for coding agents working in this repository |

The public site is [backchannel.cinematicgenius007.com](https://backchannel.cinematicgenius007.com/). Its source lives in `site/`; see [CONTRIBUTING.md](CONTRIBUTING.md#the-site) to build it.

## Architecture

backchannel is a star: one **hub** process owns all state, and every **client** keeps one
persistent connection to it. Clients never talk to each other. Everything below is one
Go package built from the standard library.

### What runs where

```mermaid
flowchart LR
    subgraph devices["Your devices"]
        mac["bch client<br/>Mac"]
        win["bch client<br/>Windows PC"]
        ph["bch client<br/>phone terminal"]
    end
    subgraph hubbox["Hub machine: bch serve"]
        chat["chat :7777<br/>JSON lines over TCP"]
        files["files :7778<br/>HTTP/1.1"]
        disc["discovery :7779<br/>UDP broadcast"]
        core["hub core<br/>sessions, permissions,<br/>limits, fan-out"]
        disk[("state.json<br/>messages.jsonl<br/>audit.jsonl<br/>files/")]
    end
    mac <-->|"frames"| chat
    win <-->|"frames"| chat
    ph <-->|"frames"| chat
    win -->|"PUT /up, GET /f/id"| files
    mac -.->|"who is on my LAN?"| disc
    chat --- core
    files --- core
    core --- disk
```

Chat frames and file bytes use separate ports so a large upload never delays a message.
Both ports check the same session token against the same account table.

### Inside the hub

Every frame, from any connection, takes the same path:

```mermaid
flowchart TD
    conn["TCP connection"] --> hello["hello: authenticate<br/>password, session token, invite, or v1 guest"]
    hello --> sess["session<br/>(user, device, subscriptions)"]
    sess --> frame["frame: msg, sub, cmd, clip, keyreq, keyshare"]
    frame --> perm{"can() / canTarget() / canSend()<br/>perms.go"}
    perm -->|"no"| deny["error frame<br/>(unknown channel and non-member<br/>look identical)"]
    perm -->|"yes"| lim{"limits.go<br/>rate, quota, size, auto-mute"}
    lim -->|"over"| deny2["error frame"]
    lim -->|"ok"| act["handler<br/>hub.go, cmds.go, files.go"]
    act --> log[("append to messages.jsonl<br/>state.json via atomic rename")]
    act --> fan["fan out to the channel's<br/>subscribed sessions"]
```

Three frame types skip the log: `clip` goes only to the sender's other sessions,
`keyshare` only to the one device it names, `keyreq` only to the channel's current
subscribers. The hub decides *whether* to relay them (membership) and never reads the
payload.

### A message and a file

```mermaid
sequenceDiagram
    participant A as Client A (Mac)
    participant H as Hub
    participant B as Client B (Windows)
    A->>H: msg {ch: design, text}
    H->>H: check role, rate limit
    H->>H: assign id, append to log
    H-->>A: msg {id 12}
    H-->>B: msg {id 12}
    A->>H: PUT /up?ch=design (file bytes)
    H->>H: stream to disk, sha256, quota check
    H->>H: dedup: same hash, same file on disk
    H-->>A: file {id 13}
    H-->>B: file {id 13, name, size}
    B->>H: GET /f/13 (membership checked)
    H-->>B: file bytes, saved to inbox/design/
```

A client sends `sub` with the newest message id it has received (this run, or from its
local archive), and the hub sends what came after it (at most 400 messages) and which
older messages were deleted. A device with nothing for a channel sends 0 and gets the
newest 400. See
[What comes back from the hub](#what-comes-back-from-the-hub).

### How end-to-end channels exchange a key

In a channel created with `e2e=on` the hub relays ciphertext and wrapped keys. It never
has the channel key. The full threat model is in [ENCRYPTION.md](ENCRYPTION.md).

```mermaid
sequenceDiagram
    participant N as New device
    participant H as Hub (dumb relay)
    participant K as Device that has the key
    N->>H: sub #incident
    N->>H: keyreq {ch, epoch}
    H-->>K: keyreq + N's registered public key (current subscribers only)
    K->>K: ECDH(my private, N's public) gives a wrapping key
    K->>K: wrap the AES-256 channel key
    K->>H: keyshare {to: N, wrapped key}
    H-->>N: keyshare (only to N, never stored)
    N->>N: unwrap, store key
    N->>H: msg {ciphertext, epoch}
    H-->>K: msg {ciphertext, epoch}
    Note over H: sees who talks to whom and when,<br/>never plaintext or the key
```

### Inside the client

```mermaid
flowchart TD
    net["connect loop<br/>reconnect with backoff, replay"] --> ev["event queue"]
    ev --> core["client core<br/>per-channel state, e2e keys,<br/>decrypt, notifications, transfers"]
    core --> ui{{"ui interface (app.go)"}}
    ui --> app["app TUI<br/>raw mode, mouse and touch,<br/>setup, Manage, themes"]
    ui --> classic["classic TUI<br/>line mode fallback"]
    in["keyboard, mouse, paste"] --> app
    in --> classic
    app --> cmd["handleInput: slash commands"]
    classic --> cmd
    cmd --> net
    clip["clipboard sync"] --> core
    out["outbox folder watcher"] --> core
```

Both interfaces sit behind one `ui` interface, so the client core never knows which one
it is driving. Every screen in the app TUI (Manage, the command list, forms) ends in an
ordinary slash command, so the hub checks the same permissions whichever way you got there.

### Where the code is

| Area | Files |
|---|---|
| Wire types | `proto.go` |
| Hub | `hub.go`, `cmds.go`, `files.go`, `perms.go`, `limits.go`, `store.go`, `auth.go`, `tls.go`, `http_min.go`, `discovery.go`, `relay.go`, `portmap*.go` (router port mapping, IPv6 discovery) |
| Client | `client.go`, `client_cmds.go`, `clipboard*.go`, `notify*.go`, `e2e_client.go`, `peers_client.go`, `peers_files_client.go`, `account_client.go`, `archive.go`, `archive_client.go`, `secrets*.go`, `joinlink.go`, `transport.go` |
| Both sides | `dm.go`, `typing.go`, `peers.go`, `peers_files.go` (peer storage signing, history relay, and zero-disk file piping), `prefs.go` (profile sync), `account.go` (`/me`, export, delete, restore; hub side), `ws.go` (WebSocket client for the relay) |
| Encryption primitives | `e2e.go` |
| App TUI | `app*.go`, `input.go`, `editor.go`, `canvas.go`, `theme.go`, `catalog.go`, `rawterm_*.go` |
| Classic TUI | `tui.go`, `term_*.go` |

`CLAUDE.md` has the per-file description and the rules that keep these parts honest.

## Design in one table

| Concern | Decision | Why |
|---|---|---|
| Topology | One **hub** process (star). Clients keep a persistent TCP connection. | Persistence + history like an IRC bouncer; no NAT hole-punching; the hub is the single source of truth. |
| Channels | Many channels over **one port**; each connection has a subscription set. | A port identifies a process, not a conversation. One process, one TLS identity, one service file. |
| Chat protocol | Newline-delimited JSON over raw TCP (`:7777`), `TCP_NODELAY`. | Simplest thing that is instant. A message is one `write()`. |
| Files | Hand-rolled HTTP/1.1 (`PUT /up`, `GET /f/<id>` on `:7778`), streamed to disk, hashed on the way in. | Files move at line speed without blocking chat; `curl` works; skipping `net/http` keeps the binary small. |
| Accounts | Username + password (PBKDF2-SHA256, 600k rounds; 10+ characters, not on a 4,000-entry common-password list). Clients keep a **revocable session token**, never the password. | A stolen laptop leaks one session you can revoke, not the password. |
| Client secrets | The session token and E2E keys are sealed (AES-256-GCM) in `secrets.bin`; the key that opens it is in the OS store: macOS keychain, Windows DPAPI, Linux Secret Service. `config.json` holds no secret. | A copied `config.json` or a backup of the data folder doesn't carry a working session. |
| Roles | Server: owner › admin › user › guest. Per channel: owner › admin › mod › member › readonly. One `can()` function decides everything. | Access control scattered through handlers is where chat systems leak. |
| Secrecy | Channels are unlisted. "No such channel" and "not a member" are the **same bytes**. Invite codes are the only way in. | You cannot confirm a channel exists unless you are in it. |
| Abuse control | Limits keyed by **account**, at three levels (server → channel → user): message rate, upload rate, storage quota, size caps, auto-mute for flooding. Identical files stored once. | Sending the same file 1000 times costs one copy on disk and then hits the upload rate limit. |
| History | Hub: append-only `messages.jsonl`, deletions as tombstones. Device: an encrypted archive; the hub replays from the newest id the device has. | After a Wi-Fi drop or a restart a channel gets the gap, up to 400 messages, and learns about deletions; a new device gets the newest 400. |
| Self-destruct | Per-channel `expire` (10m … weeks). Hub removes messages and their files on a 15 s sweep and tells clients, which also expire locally. | Short-lived rooms without anyone doing housekeeping. |
| End-to-end encryption | Optional per channel (`e2e=on` at creation). Each device has its own X25519 identity; the channel's AES-256 key is generated client-side, wrapped to a device's public key, and relayed by the hub — which never sees the key or plaintext. | Some rooms shouldn't be readable by the hub operator, at all. See ENCRYPTION.md. |
| Clipboard sync | `clip` frames relayed only to *your other devices*, never stored or replayed. Opt-in per device. | Clipboards hold passwords. |
| Storage | One `state.json` (atomic rename) + `messages.jsonl` + `audit.jsonl`. No database. | Stays stdlib-only, cross-compiles in one command, is `grep`-able. Fine for hundreds of users. |
| Public hub | `bch serve -public`: TLS 1.3 with a self-signed cert, clients **pin the fingerprint** (SSH-style). | No domain or CA needed; a MITM is detected. See PUBLIC-SERVER.md. |
| Discovery | UDP broadcast `:7779`. | Zero-config on the same LAN. |
| UI | Full-screen raw-mode TUI with mouse and touch input, a setup flow, a command list, Manage screens and themes. Falls back to the original line-mode TUI (`-classic`) when the terminal can't do raw mode. | One parser for every OS: Windows 10 1809+ consoles speak the same escape sequences as macOS and Linux terminals. Every screen is a front for an existing slash command, so nothing behaves differently between the two. |

Data layout: `~/backchannel/{config.json, secrets.bin, archive/, exports/, inbox/<channel>/, outbox/, outbox/<channel>/, outbox/sent/}`
(plus `secrets.key` on Windows, or wherever no OS store was available) and on
the hub machine `~/backchannel/hub/{state.json, messages.jsonl, audit.jsonl, files/, cert.pem, key.pem}`.
Override with `BCH_DIR` or `-dir`.

## Install

Version 2.1.1 is published. Install the terminal client and hub with:

```sh
# macOS
brew install CinematicGenius007/tap/bch
# Windows
scoop bucket add bch https://github.com/CinematicGenius007/scoop-bucket
scoop install bch
```
The desktop app (macOS and Windows) installs the same way:

```sh
# macOS
brew install --cask CinematicGenius007/tap/backchannel
# Windows (after the bucket is added)
scoop install backchannel
```
These installs have not yet been checked on a clean machine (PLAN.md §15, Phase 5.7). To
build from source instead, see the next section.

You can also download an archive from the GitHub releases page and check it against
`checksums.txt`. The builds are not signed or notarized. On macOS the first run of `bch`
or the desktop app is blocked: approve it under System Settings → Privacy & Security →
**Open Anyway**. (The 2.1.0 casks remove the quarantine attribute themselves; later
releases do not.) On Windows, Scoop downloads don't usually trigger SmartScreen. [docs/prompts/install-macos.md](docs/prompts/install-macos.md) and
[install-windows.md](docs/prompts/install-windows.md) cover the first-run prompts if
they appear.

## Build

```sh
# needs Go 1.24+ (brew install go / winget install GoLang.Go)
cd code
go build -o bch .        # for this machine
chmod +x build.sh         # only needed if the checkout lost executable bits
./build.sh                # → six macOS, Windows, and Linux arm64/amd64 binaries in dist/
go test ./...            # permissions matrix, secrecy rule, moderation, files, expiry, guests, e2e crypto + key exchange
```

## Setup (5 minutes)

**1. Start the hub** on the machine that is always on (your Mac, or a VPS — see PUBLIC-SERVER.md):
```sh
bch serve
```
```
backchannel hub 2.1.0
  chat :7777   files :7778   discovery udp :7779   tls: false
  dir: /Users/you/backchannel/hub
  ★ owner account created —  username: owner   password: k3J9mQvT2xPb7n
    (shown once; change it with /passwd inside the app; recover with `bch serve -reset-owner`)
  guest access: off (accounts only)
  connect with:
    bch -hub 192.168.1.20:7777 -user owner
```
Leave it running (or install it as a service, below).

**2. Connect from the same machine** in a second tab:
```sh
bch
```
The first run opens **setup**: pick the hub (hubs on your network are listed), name this
device, sign in (`owner` and the password above), pick a theme. You are in `#general`.
Change the password now: `/passwd`. `bch setup` goes through it again later; the flags
below still work and skip the steps they answer:
```sh
bch -hub 192.168.1.20 -user owner
```

**3. Connect from the Windows PC** (details in WINDOWS-SETUP.md):
```powershell
bch -hub 192.168.1.20 -user owner -name work
```
Same account, second device. After the first run just type `bch`: the session is kept
in `secrets.bin`, sealed with a key in the OS secret store. Both devices see the same
channels and the same unread counts. `bch secrets status` shows where the key is.

**4. Bring in another person** (from inside the app, in the channel you want them in):
```
/invite
— invite code:  k7Qz-9mPd2   (#general · uses: 1 use · expires: 3d · role: member)
—   link:            bch://join?c=k7Qz-9mPd2&a=192.168.1.20:7777
—   new person:      bch join '<link>'   (or paste the link into setup)
—   existing member: /join k7Qz-9mPd2
```
Send them the link. It holds the code, the hub's addresses (and its relay, if it has
one) and, on a TLS hub, the certificate fingerprint, so they don't type any of it. `bch
join` tries each of them and uses the first that answers with that fingerprint; they pick their own username and password (10 or more
characters, not a common one). For people outside your network, set the address they
can reach once: `/admin set public_addr hub.example.com`, and it goes first in every link.
Everything about running a hub for other people — roles, bans, limits, settings — is in
**ADMIN-GUIDE.md**.

## Using it

| Action | How |
|---|---|
| Send text | type, Enter |
| Reply to a text message | `/reply #12 Thanks!` in either terminal interface, or **Reply** on a message on desktop |
| Send a file | drag it into the terminal window, Enter — or `/send C:\path\file.png` — or drop it in `~/backchannel/outbox` (→ active channel) or `~/backchannel/outbox/<channel>/` |
| Fetch a file that didn't auto-download | `/get 13` (or `/get` for the latest in this channel) |
| Open this channel's inbox folder | `/open` · the folder a saved file is in: `/open 13` |
| Switch channel | `/1` … `/9`, `/n` / `/p`, `/c design`, or just `/design` |
| List your channels | `/channels` |
| Join with an invite code or link | `/join k7Qz-9mPd2` or `/join bch://join?...` |
| Direct messages | `/dm sam` with someone you share a channel with; otherwise `/dm link` and send them the link, which they redeem with `/dm bch://dm?...`. Encrypted end to end and kept on your devices, not the hub (`store=hub` to change that); server admins can't see them (ADMIN-GUIDE.md §4.2) |
| Change my password | `/passwd` (signs out your other devices; `/passwd keep` doesn't) |
| Typing indicators | on by default; `/typing off` stops sending and showing them on your devices. Only the full-screen interface sends them |
| My account, devices and storage | `/me` · download everything: `/me export` · delete it: `/me delete` (ADMIN-GUIDE.md §10.1) |
| Who is online here | `/who` · all members and roles: `/members` |
| Clipboard → channel | `/paste` |
| Message → clipboard | `/copy 12` (or `/copy` for the latest) |
| Keep clipboards in sync across my devices | `/clip on` in the terminal or **Settings → Clipboard** on desktop |
| Mention someone | `@name` — rings their terminal bell even in a background channel |
| Delete my message | `/del 12` |
| Desktop notifications | `/notify desktop` (bell plus a system notification; `/notify test` to try it) |
| Quieter | `/notify off` |
| Leave | `/quit` or Ctrl-C |
| Everything | `/help` |

The **channel list** on the left shows unread counts and which channels are encrypted. Files
auto-download (≤ 50 MB, `-auto N` to change) in the channel you are looking at; for a channel
you want to receive files from in the background, `/watch design`.

Replies show the first line of the referenced message above the reply. When the
original is deleted, expires, or is missing from your device, you see “reply to a
message you don't have.” The hub accepts targets from its retained history or peer
headers in the current channel. Older clients can read replies as ordinary text in
hub-stored channels. Reading signed replies in peer-stored channels requires an
updated client.

### The interface

| Want to | Keyboard | Mouse / touch |
|---|---|---|
| Find a command | type `/` — matching commands appear above the input; ↑↓ pick, Tab completes | tap a suggestion |
| Everything in one list | Ctrl-K, then type to filter | **⌘ Commands** in the bottom bar |
| Switch channel | Alt+1…9, Ctrl-N / Ctrl-P, Ctrl-O for a list | tap it in the channel list, or **≡** on a narrow window |
| Read back | PgUp / PgDn; End or Esc returns to the latest | wheel or swipe in the messages |
| Channels, people, invites, devices, files, look | F2 or `/manage` | **⚙ Manage** |
| Change the theme | `/theme amber` (`/theme` alone opens Appearance); `/theme amber device` for this device only | Manage → Appearance |
| Keys | F1 | **? Help** |
| New line in a message | Alt+Enter | — |
| Complete a name or channel | Tab after `@mi`, `/kick s`, `/c de`, `/watch …`; Tab again for the next match | — |
| Find in this channel | Ctrl-F or `/find TEXT`; Enter/↑ older match, ↓ newer, Esc closes | **⌘ Commands** → Find |
| Fetch or open a file | `/get 13`, then `/open 13` | tap the file line: downloads it, or opens its folder once saved |
| Check the devices in an e2e channel | `/verify` with no name | Manage → Security → Verify devices |

Manage runs the same slash commands you would type and shows the exact command before it
runs, so it works for every role and the hub checks it like any other command. Password
prompts (`/passwd`, `/login`) hide what you type.

A message you started typing stays with its channel: switch away and back and it is still
in the input. Uploads and downloads show their progress in the status line.

**Notifications.** `/notify on` (the default) rings the terminal bell for a mention or a
message in another channel (for messages replayed after an absence: one ring per channel,
for mentions only). `/notify desktop` adds a system notification for those, and for
any message while the terminal window is in the background (the app asks the terminal for
focus reports; terminals that don't send them are treated as always focused). It uses
`osascript` on macOS, `notify-send` on Linux (from libnotify) and a Windows PowerShell toast
on Windows 10/11. In an end-to-end encrypted channel the notification only says that a
message arrived: notification centres keep a history and show it on the lock screen, so
the text stays inside bch. At most one notification every 4 seconds.

The layout follows the window: channel list and a "here now" panel on wide windows, the
channel list alone on medium ones, messages only (with **≡** for channels) on a phone-sized
terminal. Themes: `site-dark` (default), `site-light`, `phosphor`, `amber`, `telex`,
`blueprint`, and `terminal`, which uses your terminal's own colours (also the default when
`NO_COLOR` is set). Colours are 24-bit where the terminal says it supports them, 256 otherwise.

With mouse input on, most terminals select text when you hold **Shift** while dragging;
`/mouse off` turns mouse handling off entirely. The original line-mode interface is still
there: `bch -classic`, `BCH_CLASSIC=1`, or `"ui": "classic"` in `config.json`. It is also
used automatically when stdin isn't a terminal or the console can't do raw mode.

### Settings that follow you

`/theme`, `/mouse`, `/notify`, `/typing` and `/watch` save to your account. The hub keeps
them as your profile and sends a change to your other devices that are online; the others
pick it up when they next connect. Manage → Appearance changes the same settings.

Add `device` at the end to set something for this device only: `/theme telex device`,
`/notify off device`, `/watch #ops device`. A device setting wins over the account's.
`/theme reset device` drops it, so this device follows the account again; `/theme reset`
clears the account's value. The same `reset` works for the other four. Manage → Appearance
lists which settings this device overrides. To watch a channel called `device` or `reset`,
write it with `#`.

The setting stays on the device when there is no account to save it to: while offline, as
a guest, or on a hub older than 2.1. The confirmation line says where each change went.

The first time an upgraded device connects, the settings it already had move to your
account if the account has no value for them yet. If the account already has a different
value, the device keeps its own as a device setting.

**Export and import.** `bch config export` prints your settings as JSON: the account profile
(as last received) and this device's settings. `-profile` or `-device` limits it to one of
the two; `-o FILE` writes a file. `bch config import FILE` applies the device part at once
and uploads the profile part the next time the app connects. Neither ever contains your
session, guest token or keys; those stay in `secrets.bin`.

### Your data

`/me` shows your account, server role, the devices that have signed in and when they
were last seen, storage used against your quota, your channels with your role in each,
and how this device reaches the hub: address, TLS and pinned fingerprint, LAN or direct.

`/me export` saves a signed ZIP to `~/backchannel/exports/`. On desktop, use
**Settings → Account → Export account** and choose a new file. The ZIP contains your
account (including its password hash) and the messages and files the hub still holds
for you. Messages from encrypted channels stay encrypted in it. Both clients check the
download before saving it. A server admin can bring the account back from that file with
`/admin restore FILE`. The hub signs each export: the same hub restores roles and DMs
from an unchanged file, while an edited file or another hub's gets plain membership only
and no DMs.

`/me delete` deletes your account and everything you posted from the hub, after you type
your account name and choose whether to export first. Channels you own pass to the next
most senior member. Details: ADMIN-GUIDE.md §10.1.

### Archive and offline mode

Each device keeps its own archive of every message and file notice it has shown, in
`~/backchannel/archive/<hub>/<channel>/`, one file per month. `<hub>` is the first 16 hex
digits of the hub's pinned certificate fingerprint, or `addr-` and 12 hex digits of a hash
of its address for a hub without TLS. Records are encrypted with AES-256-GCM under a
32-byte archive key that is kept in `secrets.bin` with the other client secrets, so the
files are unreadable without this device's secret store. Files themselves are not
archived; the archive holds the file notice, and `/get` still downloads from the hub.

At start the app puts the last 500 archived messages of each channel in front of the
scrollback and asks the hub only for newer ones. In the full-screen interface, scrolling
up past them loads the previous 500; the classic interface shows the last 500.

#### What comes back from the hub

For each channel the app asks the hub only for messages newer than the newest one this
device has: received since the app started, or in its archive. This has consequences:

- The hub sends at most the newest 400 of them. If more arrived while you were away, the
  ones before those 400 are never fetched by this device.
- A device with nothing for a channel gets the newest 400 the hub keeps: a new install, a
  restored account, a channel you have just joined, and, after a restart, one set to
  `keep=off` or a self-destruct channel (only messages not yet expired).
- Replayed history is not counted again or notified. Unread counts come from your
  account's read position on the hub. A mention you missed rings the bell once per
  channel; a device loading a channel for the first time stays quiet.
- Replayed messages older than the channel's retention are shown but not archived.
- Only deletions of messages the hub still keeps (the last `-history`, 2000 per channel)
  are reported to a returning device. An older message deleted while you were away stays
  in your archive.
- A message from an encrypted channel that arrived before its key is asked for again
  after a restart (`pending_enc` in `config.json` records where), but not once it is more
  than 400 messages back.

**Offline.** If the hub can't be reached, the app still opens with your archived channels
and says `offline — showing archive` in the status line. You can read, scroll, `/find`,
`/find all` and `/export`. Sending is refused with a note; nothing is queued. The app keeps
retrying, and when the hub answers it goes live without a restart and shows only what
arrived meanwhile.

**What is archived.** Messages and file notices with an id, live or replayed. Not
clipboard sync, typing indicators, key exchange frames, presence or the app's own notes.
Messages in an end-to-end channel are archived once they are decrypted, so a message
waiting for its key is archived when the key arrives. Self-destruct channels are never
archived, and a channel's archive is deleted when it becomes one, or when the channel is
deleted (also noticed later, if the name is used again: each archive is bound to the
hub's `uid` for the channel). A channel deleted while this device was offline, and not
created again, stays in the archive. `/del` and `/purge` remove messages from the archive
too, within the limit above: they are hidden at once and removed from the files at the
next sweep.

**Retention.** `/archive keep=forever|90d|30d|off [channel]` sets how long this channel is
kept; without a channel it applies to the open one. The value is saved to your account
like the other settings (add `device` for this device only). `90d` and `30d` delete whole
month files older than that and hide older messages in the month that remains. `off` stops
archiving the channel and deletes its archive on this device. Old messages are swept when
the app starts and when the setting changes, never on a timer. `/archive` shows where the
archive is, how much each channel holds and its retention.

**Search and export.** `/find TEXT` (Ctrl-F) finds in the open channel. `/find all TEXT`
searches every archived channel of this hub, case-insensitive, newest first, up to 50
results with channel, time and sender; it works in both interfaces. `/export [channel]
[format=md|jsonl]` writes a channel's archive to
`~/backchannel/exports/<channel>-<yyyymmdd>.md` (or `.jsonl`) and prints the path.
Both formats preserve reply IDs. An export is plain text, including for end-to-end
channels. Account ZIP exports also keep reply IDs, and account restore drops them
when it assigns new message IDs.

Two accounts on the same hub signed in from the same data directory share one archive.
If `secrets.bin` is lost, the archive can't be opened; the app moves it aside to
`archive-unreadable-<time>` and starts a new one.

### Clipboard sync

On each device, run `/clip on` in the terminal or turn on **Sync clipboard** in
**Settings → Clipboard** on desktop. Clipboard text goes through the hub to your other
connected sessions, across both clients. The hub can read the text and never stores it.
Sync starts off. Use `/clip push` or **Push once** to send without enabling sync.
Use `/clip pull` or **Pull last received** to apply text received while sync was off.
See [CLIPBOARD.md](CLIPBOARD.md) for limits and platform details.

### Self-destruct channels

```
/create burn a room that forgets expire=1h
/settings expire=10m        # in an existing channel (channel admin+)
```
Messages older than the expiry disappear from the hub (and their files from the hub's
disk) on a 15-second sweep, and from every open client — even offline ones, which expire
locally by timestamp. Files the app auto-downloaded from such a channel are removed from
your inbox when their message expires; anything you moved elsewhere is yours. The status
bar shows `🔥 10m` while you are in one. Values: `10m`, `2h`, `7d`, `1w`, `off`.

### End-to-end encrypted channels

```
/create incident-room e2e=on
```
The hub only ever sees ciphertext in a channel created this way — not the messages, not
the file contents or names, not the key. A newly joined device asks for the key
automatically and gets it from any other device that's online and already holds it;
`/e2e status` shows whether yours does. `/e2e rotate` (channel mod+, or either person in
a DM) issues a new key, which also happens automatically after a `/kick` or `/ban` in such a
channel. `/verify` lists every
device online in the channel with its key fingerprint; once you have compared one with its
owner, mark it, and it shows as verified on this device from then on. Full design, the key
exchange, and what this does and doesn't protect against: **ENCRYPTION.md**.

On desktop, open Settings → Devices & keys → Encrypted key backup. In either Go TUI,
run `/e2e backup on`. Save the recovery code when it appears. On a new device, sign in
to the same hub and account, then choose Restore or run `/e2e backup restore` and enter
the code. Backups work across terminal and desktop, even with your other devices
offline. To check or delete a backup, use the desktop controls, `/e2e backup status`,
or `/e2e backup off`.

### Peer-stored channels

```
/create notes store=peers                 # messages stay on member devices, not hub disk
/create vault e2e=on store=peers          # combine both: off hub disk and unreadable in transit
/settings store=peers                     # switch an existing channel going forward (owner+)
/settings store=peers purge=on            # also delete the hub's older copy (explicit)
```
In a `store=peers` channel, the hub relays live messages and signed `fileoffer` frames
with its Ed25519 key (`hub/sign.key`), and never writes message bodies, file names, or
file bytes to disk. Each member's device keeps history in its local archive (or in memory
when `/archive keep=off` is set), so history survives only while at least one member's
device keeps a copy. When a device comes back online, it catches up from another online
member and checks the hub's signature on every message and file offer; tampered entries
are dropped. If no online device has a missing range, the client prints `N messages are
not on any online device` and retries automatically when another device joins.

Files in a `store=peers` channel are never uploaded to the hub. Sending a file posts a
signed `fileoffer` while the file stays on the sender's device; `/get` (or auto-download)
asks an online holder to stream it through the hub's file port directly to the receiver
without touching hub disk, checking size and SHA-256 on the way through. Once downloaded,
the receiver also serves the file to other members. A file is available while at least one
device holding it is online; when none is, `/get` reports `no online device holds this
file`. One-shot `bch send` refuses files in `store=peers` channels because it exits
immediately and cannot stay online to serve them.

In the desktop app, select **Peer storage** when creating a room. Use **Attach** and
**Download** to share files. Desktop keeps signed history in an encrypted local archive
and saves a private copy of the wire bytes for each file it sends or downloads. This lets
it serve the same bytes after a restart when the signed offer is still available.

The hub can read peer-stored messages and files in transit unless the channel also has
E2E encryption enabled. Clients pin the hub signing key and refuse to connect if it
changes. Once the hub owner confirms a replacement, reset the pin in **Settings → Hubs**
on desktop or with `bch -hub-key reset` in the terminal. See **ADMIN-GUIDE.md** §8a and
**PROTOCOL.md** §3c.

### Bots

Server admins can create a bot account with `/useradd NAME bot=on`. Bots use the
normal protocol and appear as `[bot]` in the Go TUIs. They can post and moderate
in their channels, subject to their channel role. See the
[Go echo bot and Python reminder bot](examples/bots/README.md).

### Process extensions

The Go terminal client can run local programs for slash commands, channel events,
and pinned TLS routes. Install with `bch ext add PATH` and manage them with
`/ext`. See [EXTENSIONS.md](EXTENSIONS.md) for the manifest and capability rules.
The [Tailscale example](examples/extensions/tailscale/README.md) adds
`/tailscale` and finds alternate addresses for the hub on your tailnet.

### From scripts / other terminals (no TUI)

```sh
bch send "deploy is done"                # text → your last active channel
bch send -ch ops ~/Desktop/shot.png      # file → #ops
pbpaste | bch send -ch notes             # stdin → channel
bch discover                             # list hubs on this LAN
```
The first `bch send` on a machine asks for your password once; the session is saved.

## Public hub (people outside your network)

```sh
bch serve -public -public-addr hub.example.com   # TLS + pinning + stricter limits
#   fingerprint: DC:CB:53:…
#   (public) bch -hub tls://<YOUR-PUBLIC-IP>:7777 -user NAME -fingerprint DC:CB:53:…
```
At home, behind a router, a `-public` hub also asks the router to forward TCP 7777–7778
to it (PCP, NAT-PMP or UPnP) and puts the mapped address in invite links. `-portmap off`
stops that; the banner and `/admin status` say what happened (PUBLIC-SERVER.md §9).

Invite links from this hub carry the fingerprint and put `hub.example.com` first, so
people who join by link are pinned from their first connection. Others connect with
`tls://` and ideally `-fingerprint`; without it the first certificate seen is pinned and
any later change is refused. Passing a different `-fingerprint` to replace a pin signs the
device out. VPS deployment, systemd unit, firewall,
backups and the threat model are in **PUBLIC-SERVER.md**.

## Different networks (home ↔ office)

The hub needs to be reachable from both machines. Pick one:

1. **Tailscale (recommended for your own devices).** Install on both machines, log in. Use
   the hub's Tailscale IP: `bch -hub 100.101.102.103 -user you`. WireGuard-encrypted,
   direct peer-to-peer, works through corporate NAT with no port forwarding. Any similar
   overlay (ZeroTier, NetBird, WireGuard) works the same way.
2. **Tiny VPS with `-public`.** Run `bch serve -public` on a $4 VM, open TCP 7777–7778.
   TLS + pinning + accounts make this safe for a group. See PUBLIC-SERVER.md.
3. **Port mapping or IPv6**, when the hub is at home. `bch serve -public` asks the router
   for the ports and lists the result, and any global IPv6 addresses, in invite links.
   Many routers have this off and carrier-grade NAT defeats it (PUBLIC-SERVER.md §9).
4. **Your own relay**, when the hub stays behind a router you can't open. Deploy the
   Worker in `relay/` to your Cloudflare account, run `bch relay init`, then
   `bch serve -public -relay wss://YOUR-WORKER.workers.dev`. Clients use it only when
   they can't reach the hub directly, and TLS runs end to end through it
   (PUBLIC-SERVER.md §8).
5. **SSH tunnel** if the office allows outbound SSH to a home box:
   `ssh -N -L 7777:localhost:7777 -L 7778:localhost:7778 user@home` then `-hub 127.0.0.1`.

On a TLS hub the client remembers every way to reach it that the invite link and the hub
listed, and picks one at each connection. The status bar and `/me` show which: `lan`,
`direct`, `relay` or `tailscale`.

The client reconnects automatically with backoff and fetches what it missed in archived
channels ([limits](#what-comes-back-from-the-hub)), so lid-close, a VPN flap or office
Wi-Fi need no action.

## Run it as a service

**macOS hub (launchd):** set the program path in `code/service/com.backchannel.hub.plist`
to the output of `command -v bch` (`/opt/homebrew/bin/bch` for a Homebrew install on
Apple silicon), then
```sh
cp code/service/com.backchannel.hub.plist ~/Library/LaunchAgents/
launchctl load ~/Library/LaunchAgents/com.backchannel.hub.plist
```
**Linux / VPS:** systemd unit in PUBLIC-SERVER.md.

**Windows client always open at logon:** `code\service\install-windows-startup.cmd` creates a
Start-menu Startup shortcut that opens `bch` in Windows Terminal.

## Upgrading from dropchan v1

1. Rename the data directory: `mv ~/dropchan ~/backchannel` (or pass `-dir ~/dropchan/hub`).
2. Start `bch serve` in it. It finds `history.jsonl` and `token`, imports the history into
   `#general`, turns **guest access on** with the old token so v1 clients keep working, and
   prints the new owner password.
3. Give people accounts (`/admin useradd` or `/invite`) and then `/admin set guest_access off`.

## Footprint

| | Size / usage |
|---|---|
| binary | ~6 MB, static, stripped, stdlib only (TLS included) |
| hub idle | a few MB RSS, 0 CPU; one goroutine per connection; state is a few hundred KB of JSON |
| client idle | a few MB RSS, 0 CPU; outbox polled with a cheap `stat()` once a second; clipboard polled only while `/clip on` (Windows: one syscall / 0.5 s; macOS/Linux: `pbpaste` / 1.5 s) |

Message latency on a LAN is one TCP round-trip; files move at whatever the link does.

## Ports / firewall

| Port | Proto | Purpose |
|---|---|---|
| 7777 | TCP | chat (JSON lines) |
| 7778 | TCP | files (HTTP) |
| 7779 | UDP | LAN discovery (keep closed on a public hub) |

`bch serve -port 9000` shifts all three (9000/9001/9002). With `portmap` on (the default
for `-public`) the hub asks the router to forward the two TCP ports. A relay (above) needs no open
port: the hub and clients make outbound HTTPS connections to it.

## Limits and honest caveats

- Ordinary channels are transport-encrypted only (`-tls`): **the hub operator can read
  everything in them**. Use `e2e=on` for a channel that shouldn't be — see ENCRYPTION.md
  for exactly what that does and doesn't cover.
- The hub knows who is online, who is in which channel, and when, for every channel
  including end-to-end ones. That metadata is inherent to a relay with server-side
  history and presence; it is not hidden by encrypting content.
- Self-destruct removes messages from the hub and from `bch` clients. It cannot remove
  what someone copied elsewhere or a file they moved out of the inbox.
- Each device's archive holds decrypted copies of end-to-end messages. It is sealed with a
  key from the OS secret store, which protects it from someone who copies the files but
  not from someone who can use the device as you. Use `/archive keep=off` for a channel
  that should not be kept.
- The hub keeps the last 2000 messages per channel (`-history N`) and replays at most 400
  per request, so a new device sees at most the newest 400 of each channel
  ([details](#what-comes-back-from-the-hub)). Files without any referencing message are
  removed by `/admin prune`.

## License

[MIT](LICENSE). Copyright (c) 2026 Ayush Saini.
