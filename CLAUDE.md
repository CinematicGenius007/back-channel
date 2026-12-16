# backchannel (bch) — project context for Claude

This file rebuilds context that was lost across chat-to-Claude-Code and session
transitions. Read it before touching anything.

## What this is

`backchannel` (binary `bch`, formerly `dropchan`) is a private, self-hosted multi-channel
"IRC" for moving text, clipboard contents and files between machines — the owner's Mac ↔
Windows work PC first, a small trusted group second. One static Go binary, **stdlib only**
(no `net/http`, no third-party modules), ~6 MB, idles at a few MB RSS with zero CPU. Runs
on macOS, Windows and Linux. No cloud, no browser.

Repo layout. `main` tracks `origin` (`git@github.com:CinematicGenius007/back-channel.git`).
Commit and push only when the owner asks.

```
code/            the Go module `backchannel` (package main, flat, `go build -o bch .`, Go 1.24+)
code/service/    launchd plist + Windows startup shortcut script
code/dist/       build.sh output (gitignored)
README.md        overview, setup, everyday use, upgrade from v1        ← canonical docs live at repo root
ADMIN-GUIDE.md   running a hub for people: roles, invites, moderation, limits, self-destruct, e2e, audit
PUBLIC-SERVER.md internet-facing hub: TLS/pinning, VPS, systemd, firewall, threat model
PROTOCOL.md      wire protocol v2 + HTTP file API, for scripting
CLIPBOARD.md     clipboard sync: behaviour, guarantees, platform notes
ENCRYPTION.md    end-to-end encrypted channels: design, key exchange, threat model
EXTENSIONS.md    data packs and local process extensions: commands, manifests, locks and examples
WINDOWS-SETUP.md Windows client install
PHASE2-DESIGN.md the design spec; §15 = what the built code does differently and why
PLAN.md          Phase 5 onwards: decisions, architecture, phases (5.0, 5.2 built; 5.1 built, not verified on real networks)
ROADMAP.md       shipped / next / planned; mirrored by the `roadmap` array in site/src/pages/index.astro
CONTRIBUTING.md  checks, docs rules, the release process
docs/prompts/    LLM setup prompts: install-macos, install-windows, run-a-hub, join-from-invite
.goreleaser.yaml release build: six targets, archives, checksums, Homebrew cask, Scoop manifest
.github/workflows/release.yml  runs GoReleaser on a v* tag
site/            the public site (Astro)
```

Owner: Ayush (GitHub `CinematicGenius007`). Builds/deploys themselves; wants **code +
thorough docs**, and to be taught the reasoning behind design choices. Also asked, when
reviewing documentation, for it to read as **plain and precise, not AI-generated filler**
— cut hedging, cut restated summaries, keep concrete detail over vague reassurance.

## History (what was decided and why)

**Phase 1 (dropchan v1.0.0):** star topology, one hub; JSON lines over TCP `:7777`;
hand-rolled HTTP/1.1 for files on `:7778`; UDP discovery `:7779`; append-only history with
`since` replay; shared token; cooked-mode VT100 TUI; drag-a-file / outbox / inbox;
public-hub hardening (`serve -public`: TLS 1.3 + SSH-style fingerprint pinning, per-IP
token buckets, size caps, `Expect: 100-continue`, dedup by sha256).

**Phase 2 (v2.0.0):** many channels on one port; accounts (PBKDF2) + revocable sessions;
server roles owner/admin/user/guest and channel roles owner/admin/mod/member/readonly;
unlisted channels with the identical-error rule; invites with sign-up; kick/ban/mute/
del/purge/transfer; per-account limits at three levels + quota + auto-mute + ref-counted
files; audit log; v1 clients as guests; TUI channel bar and per-channel scrollback;
clipboard sync between a user's devices; self-destruct channels (`expire`); admin password
reset. Committed as the repo's only commit so far. Deviations from the original spec are
in PHASE2-DESIGN.md §15 — read that before "fixing" something that looks off.

**Phase 3 (this session): end-to-end encrypted channels, built.** `/create NAME e2e=on`.
Each device has its own X25519 identity key pair; a channel's AES-256 key is generated
client-side and handed to other devices by ECDH-wrapping it to their public key and
relaying the wrapped bytes through the hub, which never sees plaintext or the key itself.
`keyreq`/`keyshare` are live-relay-only frames (like `clip`) — never persisted, never
replayed, delivered only between two currently-connected devices. `/e2e status|rotate|
reshare`, `/verify NAME`. Kick/ban in an e2e channel auto-rotates the key from whichever
device performed it, if it holds the key. Rotation needs channel mod; in a DM either of
the two members may rotate (`canE2ERotate`). Full design and honest limitations in
ENCRYPTION.md; deviations from the original PHASE2-DESIGN.md §11 sketch are appended to
its §15 table. This phase also did a documentation pass across every doc in the repo for
tone and precision, and deleted a stale `builds/` directory of pre-Phase-2 binaries.

**Phase 5.0 (2026-12-04, version 2.1.0-dev): foundations, built.** Client secrets
(session, guest token, device private key, channel keys) are sealed in `secrets.bin`
under one wrap key held in the OS store (keychain via `/usr/bin/security`, DPAPI via
`crypt32.dll` into `secrets.key`, `secret-tool`, or a 0600 `secrets.key` fallback);
`config.json` is written atomically and holds only `secrets`/`secrets_id`; old configs
migrate on load; `bch secrets status|migrate`. Password rules (10+, embedded
4,000-entry common list, no username, not one repeated char), per-IP failed-login limit
(4× the per-username one), PBKDF2 hash upgrade on login. `/passwd` revokes the account's
other sessions unless `keep`. `bch://join?c=&fp=&a=` links from `/invite` (`res.link`),
`public_addr` setting / `-public-addr` flag, `bch join LINK`, links accepted by setup and
`/join`, addresses raced 250 ms apart. `version` is a var set by ldflags. GoReleaser +
release workflow + `docs/prompts/`. Not yet done: running DPAPI/`secret-tool` on their
platforms. **Phase 5.7 published `v2.1.0`** (2026-12-12) to the `homebrew-tap` and `scoop-bucket`
repos, and `v2.1.1` followed (2026-12-16); clean-machine installs are still unchecked. Tagging or publishing needs the owner's
go-ahead each time. PLAN.md §3.2, §4.2 and §15 record what differs from the plan.

**Phase 5.2 (2026-12-04): archive, DMs, typing, your data (Go), built.** Protocol v3 with
`hello`/`ok` caps (`dm`, `typing`, `prefs`, `me`). DMs are channels of `kind` `dm`,
`@a+b`, e2e by default, with one-time `bch://dm` links. Typing indicators. Profile sync
with device overrides, and `bch config export|import`. `/me`, signed account export,
delete, `/admin restore`. Encrypted local archive, offline start, `/find all`,
`/archive`, `/export`. Archives and e2e keys are bound to a channel `uid`. PLAN.md §15
("5.2 built differences") records what differs from the plan, including the profile
ceiling. The client subscribes from the newest id it has received or archived (0 when it has
neither), so a new device gets the hub's replay.

**Phase 5.1, Go side (2026-12-04): relay connectivity, built; the phase is not complete.**
`bch relay init`, `serve -relay`, `r=` in invite links, `ok.addrs`/`ok.relay` (cap
`relay`), the client's path race and labels. Relayed connections have no client IP, so
they share one limit pool (PUBLIC-SERVER.md §8). The tests use a stand-in relay on
loopback (`relay_test.go`); it has not been run against Cloudflare or the Worker. Port
mapping is wired in (`portmap=on|off`, `-portmap`; default on with `-public`, needs TLS),
tested against fake gateways only, never a real router. PLAN.md §15 ("5.1 built
differences") records what differs from the plan.

**Phase 5.3 (2026-12-05): Rust core and desktop, built.**
`client/` is a Cargo workspace: `bch-core` (wire types, pinned TLS, HTTP files, e2e
`KeyRing`, sealed secrets via `keyring`, the Go-compatible archive, path race, relay
WebSocket, profile sync, LAN discovery, join and DM links, and `client.rs`, a UI-agnostic
session with events and a `ClientHandle`) and `bch-desktop` (Tauri 2, Svelte 5 + TS,
screens from `client/bch-desktop/design/`). Tests replay `code/conformance/*.json`, check
`code/testdata/e2e-vectors.json`, drive real hubs, and `tests/cross_client.rs` runs the Go
classic TUI over pipes against a Rust session (messages, files, e2e keys, both ways). The
desktop app keeps its own data dir; its secrets sit sealed in `private/`. Sealed file
names write '/' as '_' in both clients (the hub keeps only what follows the last '/').
`release.yml` builds the desktop ZIPs natively and a script writes the `backchannel` cask
and Scoop manifest, because GoReleaser OSS cannot feed prebuilt files into those.
Desktop clipboard sync uses the same live relay as the Go terminal, with a device-local
toggle and one-off Push and Pull in Settings → Clipboard. Settings → Account saves the
hub's signed account ZIP for `/admin restore`. The settings boards' extra controls
remain open. The main window, sheets and pop-outs have
not been checked by eye because synthetic input could not drive the app. PLAN.md 5.3
has the details.

**Phase 5.4, built.** Bot accounts and examples, data packs in both clients,
and local process extensions in the Go terminal and Rust desktop. The clients
check installed files and enforce hub policy. The Tailscale extension supplies
candidate addresses for the pinned TLS race. See EXTENSIONS.md and PLAN.md §15.

**Phase 5.5a, built (Go hub and Go client, messages only).** `store=peers` per channel
and hub-wide (`-store peers`, `/admin set store peers`), switching existing channels with
explicit `purge=on`, hub Ed25519 key (`sign.key`, 0600, `ok.hub_pub` pinned per hub with
`-hub-key` reset), canonical signed message headers (`code/testdata/peers-sig-vectors.json`),
hub-coordinated single-peer `histreq`/`histdata` + `peerjoin` with zero client timers,
gap reporting and event-driven retry, bounded hub metadata for `/del`/`/purge`/`expire`
and `JoinedSeq - replayCap` replay floor, and file uploads refused (HTTP 400) until 5.5b.
See PROTOCOL.md §3c, ADMIN-GUIDE.md §8a, and PLAN.md §15 ("5.5a built").

**Phase 5.5b, built (Go hub and Go client, peer files).** In `store=peers` channels,
sending a file posts a hub-signed `fileoffer` (`fid`, `name`, `size`, `sha256`, `epoch`)
instead of uploading (`PUT /up` remains HTTP 400). `fileoffer` replays via
`histreq`/`histdata` and honours `/del`, `/purge`, and `expire`. Fetching `GET /f/<fid>`
probes one online holder at a time (`filepull` / `filenack` / `PUT /pf/<tid>`, 15 s hub
timeout, zero client timers) and pipes bytes directly to the receiver in 32 KiB chunks
with zero hub disk writes and zero whole-file buffering, verifying size and SHA-256 on
the fly via final-byte withholding. Receivers verify size/SHA-256 and announce `filehave`.
Non-members get byte-identical `404 no such file`; members get `503 no online device holds
this file` when no holder is online. `e2e=on store=peers` streams ciphertext only (holders
re-seal with the offer's 12-byte GCM nonce and check SHA-256 before transmitting). Clients
serve only files this user sent or downloaded for that channel (rediscovered on restart
solely inside `inbox/<ch>/`). See PROTOCOL.md §3c, ADMIN-GUIDE.md §8a, ENCRYPTION.md §6,
and PLAN.md §15 ("5.5b built").

**Phase 5.5 key backup, built (Go hub, both Go TUIs, and Rust desktop).** Enable
from `/e2e backup on` or Settings → Devices & keys. Both clients show a random
recovery code once, accept it through hidden input, and can restore a backup made
by either client with the source device offline. The client keeps the derived key
in `secrets.bin` and merges UID-bound channel keys through revision-checked writes.
See ENCRYPTION.md, PROTOCOL.md §6.6 and PLAN.md §15.

**Phase 5.5 desktop peer storage, built.** The Rust session pins `ok.hub_pub`, verifies
signed messages and file offers, and serves catch-up from encrypted local archives
and memory. Desktop can create peer-stored rooms and shows history gaps and unavailable
files. It keeps verified file bytes in a private cache scoped to the hub, account, and
channel UID. Settings → Hubs can reset or replace the signing pin. See README.md
and PLAN.md §15.

**Phase 5.5 DM default, built.** New DMs are `store=peers` when the creating client has the
`peers` cap; `store=hub` opts out. Switching existing hub-stored DMs is not built
(PLAN.md §15).

**Phase 5.6 replies, built for the Go hub, both Go TUIs, and the Rust desktop client.**
`/reply #ID TEXT` in the terminal and **Reply** on desktop send `msg.re` when the hub
advertises `re`. The hub checks retained targets in the same channel. Peer replies sign
the ID (`code/testdata/peers-sig-vectors.json`), archives and `histreq`/`histdata` carry
`re`, held e2e replies keep `re` across key arrival, and clients resolve the first line
from local non-expired text without sending quote text to the hub. Account restore drops
the ID. Android is deferred. See PROTOCOL.md §3, §3c and PLAN.md §15.

## Working rules for this repo

- **Client secrets never go in `config.json`.** Secret `Config` fields are `json:"-"` and
  are saved by `saveSecrets` into `secrets.bin`. A new secret field goes in `secretBlob`
  (`secrets.go`) and `TestConfigJSONHoldsNoSecrets`. Never fall back to writing a secret in
  plain JSON when the OS store fails: the file store with its start-up warning is the
  fallback. Tests run with `BCH_SECRETS=file` (set in `TestMain`) so they never touch the
  real keychain; `extraKeyStores` takes an in-memory store.
- **New passwords go through `passwordProblem`** (`passwords.go`) wherever they are set:
  sign-up, `passwd`, `useradd`, `usermod pass=`, and the setup form.
- **Nothing is sent before the pin check.** A client dials a learned address or a relay
  only with a pinned fingerprint, and the winner is the first completed handshake, not the
  first TCP connect (`transport.go`).
- **The relay secret lives only in its file.** `state.json` holds the path. It is never
  logged or shown. Relayed connections have the address `relay`; any new per-IP limit
  must give that pool its size with `relayShare`.
- **Run CI locally.** `scripts/ci-local.sh` mirrors the workflows (`linux` runs the Go
  tests in Docker with CI's Go version). Check there first and batch pushes.
- **Stay stdlib-only.** Adding a module dependency is a design change; ask first. E2E
  crypto stayed inside this rule: `crypto/ecdh` (X25519, Go 1.20+) and `crypto/aes` +
  `crypto/cipher` (AES-256-GCM) cover it without `golang.org/x/crypto`.
- **Never scatter role checks.** Every privileged path calls `can()`/`canTarget()` from
  `perms.go`. Add a row to `perms_test.go` when adding an action.
- **Identical errors for "no such channel" and "not a member"** (`code:"nochan"`, and HTTP
  404 for files). Tests assert the bytes are equal. Don't add a code path that leaks
  existence — this now also covers `keyshare`/`keyreq`: both silently no-op rather than
  telling a non-member anything.
- **Frames are flat and additive.** New JSON fields are fine; renaming/removing breaks old
  clients. Version `hello`, not individual frames. v1 clients must keep working as guests
  in the default channel while `guest_access` is on.
- **Never hash a password under `h.mu`.** PBKDF2 takes ~0.3 s; `authenticate` and
  `handleCmd` compute hashes before taking the lock.
- **Two TUIs, one client.** The default is the full-screen *app* TUI (`app*.go`): raw
  mode, mouse/touch (SGR mouse reports), bracketed paste, setup flow, palette, Manage,
  themes. The original cooked-mode TUI (`tui.go`) stays as the fallback (`-classic`,
  `BCH_CLASSIC=1`, `"ui":"classic"`, no TTY, or raw mode refused). Both sit behind the
  `ui` interface in `app.go`; client code calls only that interface, never either TUI
  directly, and must work with both. Raw mode is entered only in `rawterm_*.go`
  (termios ioctl on Unix — `TCGETS` on Linux, `TIOCGETA` on the BSDs/macOS — and
  `ENABLE_VIRTUAL_TERMINAL_INPUT` on Windows 10 1809+) and always restored on exit or panic.
- **App screens never invent behaviour.** Manage actions, forms, palette entries and `/`
  suggestions all end in an existing slash command through `handleInput` (the form shows
  it). The only app-local commands are `/manage`, `/theme`, `/mouse`; the classic TUI
  answers those with a pointer to the app. New hub features need a slash command first,
  then optionally a Manage entry in `app_manage.go` and a `catalog.go` line.
- **No idle work in the app TUI.** It redraws only on input, a hub frame, a resize or the
  existing 2 s tick, and writes only rows that changed. No animation timers — the client's
  zero-CPU idle matters more than motion.
- **`clip`, `keyreq`, `keyshare`, `histreq`, `histdata`, `peerjoin`, `filehave`,
  `filepull`, and `filenack` frames are never persisted or replayed.** `clip` goes only
  to the same user's other sessions; `keyshare` goes only to the one (user, device) it
  names; `keyreq` broadcasts to a channel's other current subscribers; `histreq` is
  relayed to one online `peers`-capable member at a time and `histdata` goes only to the
  one requester with an outstanding request; `filehave`/`filenack` update in-memory holder
  and pull state only, and `filepull` goes to one online holder at a time (unsolicited
  and non-member frames are silent no-ops).
- **An opted-in account can store one opaque `keybackup` blob.** It contains encrypted
  channel keys and counts toward quota. `keyshare` still has no persisted or replayed
  form. The recovery code never leaves the client.
- **Peer-stored (`store=peers`) channel message bodies, file names, and file bytes are
  never written to hub disk** — not `messages.jsonl`, `files/`, `state.json`,
  `audit.jsonl`, or any other file. Only `sign.key` (0600), `seq`, `next_msg`, and bounded
  header/deletion metadata (`id`, `seq`, `from`, `ts`, plus `fid`, `size`, `sha256` for
  file offers) live on the hub. `PUT /up` to `store=peers` channels is refused (HTTP 400);
  peer files use `fileoffer` and zero-disk hub-piped `GET /f/<fid>` ↔ `PUT /pf/<tid>`
  streams. The default channel cannot be `store=peers` while `guest_access` is on.
- **`typing` frames are never persisted or replayed**, and are never sent from a timer:
  only key handling sends them, so an idle client sends nothing.
- **DM rank comes first in `rankIn`.** Its two members are `member` (their one extra
  right is rotating the DM's key, `canE2ERotate`); everyone else, server
  owner and admins included, is `rankNone`. Any code that walks `st.Channels` without
  `chanFor`/`rankIn` must skip DMs, and DM audit entries carry no names. Refusals to open
  or redeem a DM are the same bytes as "no such user".
- **E2E identity is per device, not per account.** A private key never needs to leave the
  machine that generated it; a second device for the same person gets its own identity
  and asks for whatever channel keys it needs, the same as any other new device would.
- **`e2e` is create-time-only**, never a `/settings` toggle — there is no way to
  retroactively protect history that already passed through the hub in the clear, so
  pretending to would be dishonest.
- Docs are the deliverable as much as the code. When behaviour changes, update README.md
  and ADMIN-GUIDE.md / PROTOCOL.md / PUBLIC-SERVER.md / CLIPBOARD.md / ENCRYPTION.md as
  relevant, including cross-references and section numbers in the ones that number
  sections (PROTOCOL.md, ADMIN-GUIDE.md) — check for stale `§N` references after
  inserting or removing a section.
- Docs at the repo root are canonical; `code/` carries no copies.
- Build: `cd code && go build -o bch .`. Cross-compile: `./build.sh` → `code/dist/`
  (`OUT=../builds ./build.sh` to refresh a `builds/` directory, if the user wants one
  back — there isn't one right now). Tests: `go test ./...` (a few seconds; the suite
  starts real hubs on loopback ports). Also run `go test -race .` after concurrency
  changes, and cross-compile all six platform/arch pairs after touching anything crypto-
  or syscall-adjacent (`crypto/ecdh` and the Win32 clipboard calls are the two things
  most likely to behave differently across `GOOS`/`GOARCH`).
- Windows quirks met here: the Bash tool truncates very long inline commands and the Edit
  tool can spuriously fail to match content it just read back correctly (workaround: use
  small Python patch scripts with `str.count(old) == 1` assertions instead, written to
  the scratchpad, run, then deleted — this fully replaced heredoc-based `sed`/`python -c`
  approaches after they proved unreliable for large edits); keep `messages.jsonl` file
  handles closed in tests or `t.TempDir` cleanup fails; `go build` can take 1–2 min on
  first compile after big changes; stray `bash.exe.stackdump` files land in `code/` from
  time to time and are not repo content — delete them.

## Quick orientation to the code

| file | what |
|---|---|
| `proto.go` | `Msg` (the single wire type), `Auth`, `ChanInfo`, `Peer`, error codes, version/app names |
| `main.go` | subcommand dispatch, `Config`, shared helpers |
| `store.go` | `State` (users, channels, memberships, bans, invites, files, device keys, settings), atomic save, v1 migration, message log + compaction, audit log |
| `auth.go` | PBKDF2 hashing, session tokens, guest pseudo-ids |
| `perms.go` | rank model + `can()` / `canTarget()` / `canSend()` — **the** permission matrix |
| `limits.go` | token buckets, effective per-user/per-channel limits, auto-mute, `expireMessages` (15 s), hourly `sweep`, `parseExpire` |
| `hub.go` | `runHub` (flags → settings, banner), sessions, `authenticate` (registers a device's E2E pub key on success), `sub`/`msg`/`clip`/`read`/`keyreq`/`keyshare`, fan-out, presence, file ref-counting |
| `cmds.go` | every `cmd` handler + `applySetting`, including `e2erotate`/`e2epeers` |
| `files.go` | HTTP upload/download with membership checks, dedup, quota, `Expect: 100-continue`, the `epoch` query param for e2e uploads |
| `discovery.go` | UDP LAN discovery, local IPs |
| `tls.go` | self-signed cert + fingerprint pinning (for the transport; unrelated to e2e channel crypto) |
| `http_min.go` | minimal HTTP/1.1 parser/writer |
| `secrets.go`, `secrets_darwin.go`, `secrets_windows.go`, `secrets_unix.go` | sealed `secrets.bin`, the `keyStore` backends (keychain, DPAPI, secret-tool, file), legacy migration, `writeFileAtomic`, start-up notes, `bch secrets` |
| `passwords.go`, `common-passwords.txt` | new-password rules and the embedded common-password list; `hashIterOf` for the login-time upgrade |
| `dm.go` | DMs and DM links, hub side (`canDM` and the DM rule in `rankIn` are in `perms.go`) |
| `typing.go` | typing relay (hub), sending and expiry (client), `/typing` |
| `prefs.go` | profile sync, both sides: splitting, limits, device overrides, legacy migration, `bch config` |
| `account.go`, `account_client.go` | `/me`, signed export, delete, `/restore` (hub); `/me` flows and `/admin restore` upload (client) |
| `archive.go`, `archive_client.go` | encrypted record files and index; what is archived, `sub` position and held e2e messages, offline start, `/archive`, `/export`, `/find all` |
| `joinlink.go` | `bch://join` and `bch://dm` links: encode, parse (`r=` needs `fp=`), `applyJoinLink`, `pickAddr` (plaintext links only), the hub's `inviteAddrs` |
| `relay.go` | hub side of the relay: `bch relay init`, relay URL rules, HMAC auth, control socket with keepalive and backoff, streams handed to `handleConn`/`handleHTTP`, the shared `relay` limit pool |
| `portmap*.go` | PCP, NAT-PMP and UPnP-IGD clients, default-gateway lookup, global IPv6 discovery; `portmap_hub.go` is the hub's mapper (renewal, retry, unmap, `portmap` setting). Test hubs have no mapper (`h.pm == nil`), so tests never ask a real router |
| `transport.go` | client paths: candidate order, the 250 ms race won by a pinned TLS handshake (`raceRoutes`), `dial`, learned routes (`ok.addrs`/`ok.relay`; `mergeAddrs` keeps public addresses a restarted hub leaves out), path labels |
| `ws.go` | minimal RFC 6455 client; a `wsConn` is a `net.Conn` carrying binary messages |
| `e2e.go` | the crypto primitives: X25519 device keys, AES-256-GCM seal/open, key wrap/unwrap, fingerprints — stateless, hub- and client-agnostic |
| `e2e_client.go` | client-side orchestration: device key persistence, `chanKey`/`storeChanKey`, `maybeRequestKey`, `onKeyReq`/`onKeyShare`, encrypt-for-send, rotate/reshare, `/e2e` and `/verify` command bodies |
| `peers.go`, `peers_client.go`, `peers_files.go`, `peers_files_client.go` | peer storage (5.5a/5.5b): hub Ed25519 `sign.key`, canonical `msg`/`fileoffer` signing/verification, bounded deletion/expiry metadata, single-peer `histreq`/`histdata` coordinator, and zero-disk hub-piped peer file streaming (`fileoffer`/`filehave`/`filepull`/`filenack`/`PUT /pf/<tid>`); client signing-key pinning, catch-up, gap reporting, inbox discovery, and safe local file serving |
| `client.go` | flags/config, pre-TUI login, connect loop, events, per-channel state (`chanState` carries `e2e`/`epoch`/`pendingEnc` alongside the self-destruct `expire`), `renderMsg` (decrypts when needed, used both live and to flush held-back e2e messages) |
| `client_cmds.go` | slash commands, password prompts, `/admin …`, `/e2e`/`/verify` dispatch, kick/ban wired to `afterModeration` |
| `clipboard.go`, `clipboard_windows.go`, `clipboard_other.go` | clipboard sync loop; native Win32 vs pbpaste/xclip |
| `tui.go`, `term_*.go` | classic cooked-mode TUI with channel bar; size, VT enable, echo toggle |
| `app.go` | the `ui` interface, app state, input reader (Esc timeout, paste), mouse taps/swipes, `runApp` main loop, app-only commands |
| `app_main.go` | frame render + row diff, main screen layout (responsive), `/` suggestions, palette, channel picker, help, key handling |
| `app_manage.go`, `app_setup.go` | Manage sections + forms; first-run setup flow (hub → device → account → look → ready) |
| `input.go`, `editor.go`, `canvas.go`, `theme.go`, `catalog.go` | escape-sequence parser, line editor, cell canvas (widths, wrapping, SGR, 256-colour fallback), themes, command catalog |
| `packs.go`, `packs_store.go`, `packs_client.go` | validate data packs, install and verify pinned copies, register themes and handle shortcuts and presets. Format and commands in [EXTENSIONS.md](EXTENSIONS.md) |
| `ext_store.go`, `ext_host.go`, `ext_process_*.go` | process extension manifests, installation and hash checks, client protocol and capability checks, child lifetime. See [EXTENSIONS.md](EXTENSIONS.md) |
| `rawterm_*.go` | entering/leaving raw mode per platform |
| `*_test.go` | permission matrix, end-to-end hub tests, expiry tests, e2e crypto + full hub-relayed key exchange |

## Ideas the owner has floated but that are not built

(Phase 4, the app TUI, is built: see the "Two TUIs" rule above. It was designed on a
Claude Design canvas first; the website-theme TUI board there is the reference for its
look.) If a new idea comes up mid-session, add it here with enough context to resume
cold, the way this file's Phase 3 entry does.

**Peer storage: a hub that stores nothing** (built in Phase 5.5; kept here for the original
intent).  The owner wants a mode where the hub never keeps user content:
- Files stay on the sender's device and on each receiver's device, and move directly
  between devices or as a stream relayed through the hub that is never written to its
  disk.
- Messages are delivered live and kept only in each device's local archive.

Open questions to settle before building:
- **Scope.** Is it hub-wide, per channel, or both?
- **NAT traversal.** Direct transfers need it, and it has to stay stdlib-only. The
  hub-streamed relay is the fallback.
- **Offline catch-up.** How does an offline device catch up? One option is another member
  replaying from their archive; in an e2e channel that can't be forged, but it needs a
  rule for gaps.
- **Files that change hands.** What happens when the only device holding a file goes
  away?

It depends on a client-side message archive, which does not exist today: clients hold
history in memory only.

**Phase 5 onwards is planned in PLAN.md.** See §15 for what has shipped,
including Go terminal packs in Phase 5.4b, and what still needs verification.
Read it before starting any of it. Decisions the owner made that the plan rests on:
- **Hybrid.** The hub and the TUI stay Go, stdlib only, in `code/`. New graphical clients
  are Rust: `bch-core` plus a Tauri 2 desktop app in `client/`, with crates allowed there
  only and each listed in `client/DEPENDENCIES.md`. The Go TUI is kept at parity, not
  ported.
- **Zero cost.** No signing, notarization or developer accounts. Distribution is a project
  Homebrew tap (casks via GoReleaser `homebrew_casks`, quarantine left for the user to approve)
  and a Scoop bucket. Laptops first; Android optional; iOS out.
- **Connectivity.** LAN, then hub-side port mapping (NAT-PMP/PCP/UPnP) and IPv6, then a
  Cloudflare Worker + Durable Object relay the hub owner deploys to their own free
  account. Pinned TLS runs inside the relay. Tailscale is an extension, not built in
  (`tsnet` rejected).
- **Extensions** in three tiers: data packs, bots over the protocol, and local process
  extensions over stdio JSON with declared capabilities, installed from git at a pinned
  commit. No code ever runs inside the hub process. WASM rejected because the Go TUI
  could not host it.
- **Secrets** move to the OS store (Keychain via `security`, DPAPI via `crypt32.dll`,
  `secret-tool`; `keyring` 3.6.x in Rust). `config.json` is to hold no token or key.
- **No message edits.** DMs, typing indicators and replies (terminal and desktop) are built.
- **PLAN.md §16 answers (2026-12-04):** leaving a hub offers export (enough to restore
  the account later) or permanent delete; DMs reach people who share a channel or who
  connected once through a link sent some other way, never anyone on the hub; one
  Cloudflare account may serve several hubs if each hub's data and secrets are isolated;
  DMs default to peer storage once it exists; the account profile has no size cap.
The Paper file "client app" (Application page) has the desktop screens; the walkthrough
artifact is `Upn6NqRdKJnqcUraJeyK2P`. Open questions are PLAN.md §16.
