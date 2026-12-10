# Roadmap

What is built, what is next, and what has been considered and left out. Nothing here has
a date. Items move up when someone needs them, and an item in **Considered** is not a
promise.

The same list is on the project site. Keep the two in step: the data is the `roadmap`
array at the top of `site/src/pages/index.astro`.

## Shipped

| Area | What |
|---|---|
| Hub | Many channels on one port, accounts and revocable sessions, roles, invites, moderation, per-account limits, audit log, self-destruct channels |
| Bots | Bot accounts and [reference bots](examples/bots/README.md) for echo and reminders |
| Terminal process extensions | [Local programs](EXTENSIONS.md) with declared capabilities, verified files and hub policy |
| Tailscale extension | [Tailnet status and peer routes](examples/extensions/tailscale/README.md) for the Go terminal client |
| Terminal packs | [Data packs](EXTENSIONS.md) for themes, aliases, snippets and device presets, installed locally or pinned to a Git commit |
| Files and clipboard | Drag-a-file transfer with dedup and quotas, opt-in clipboard sync between your terminal and desktop sessions |
| Encryption | End-to-end encrypted channels: per-device X25519 identities, AES-256-GCM, hub-relayed key exchange, `/verify` with a verify screen |
| Public hub | TLS 1.3 with fingerprint pinning for internet-facing hubs |
| Interface | Full-screen terminal app with mouse and touch input, setup flow, Manage screens, themes. Tab completion, per-channel drafts, tappable file lines, find in channel, transfer progress, desktop notifications |
| Accounts on many devices | A channel created or joined on one device appears on your other connected devices without reconnecting |
| Client secrets | The session token, the device's private key and channel keys are sealed in `secrets.bin` under a key in the macOS keychain, Windows DPAPI or the Linux Secret Service. `config.json` holds no secret and is written atomically |
| Passwords | 10+ characters, a 4,000-entry common-password list, per-IP failed-login limit, stored hashes upgraded at sign-in. `/passwd` signs out your other devices |
| Invite links | `bch://join?...` carries the code, the hub's addresses and its fingerprint. `bch join LINK`, or paste it into setup; the client races the addresses. `public_addr` puts a reachable address first |
| Setup prompts | `docs/prompts/`: prompts to paste into an AI assistant for installing on macOS or Windows, running a hub, and joining from a link |
| Direct messages | `/dm NAME` opens a two-person channel, e2e by default, invisible to everyone else including server admins. You can DM people you share a channel with, or someone who redeemed a one-time link |
| Typing indicators | Sent only while typing, never stored. Off per person with `/typing off`, off per hub with `typing=off` |
| Settings that follow you | Theme, notifications, mouse, typing, watch list and archive retention sync between your devices. `bch config export` and `import` move them as files with no secrets |
| Your account, your call | `/me` shows devices, storage and channels. Save a signed account ZIP from `/me export` or desktop Settings → Account. A hub admin can restore it with `/admin restore`. Use `/me delete` in the terminal to delete the account |
| Local archive | Each device keeps an encrypted archive: history after a restart, offline reading, `/find all`, `/export`, retention per channel. A new device gets the newest 400 messages of each channel from the hub |
| Peer storage | `store=peers` per channel or hub-wide: the hub relays messages and files and writes neither to disk. Devices catch up from each other and verify the hub's signature. New DMs use it by default. A file or a missed message is available only while a device that holds it is online. Go terminal and Rust desktop |
| E2E key backup | Optional encrypted backup of channel keys. Restore with a recovery code in either the Go terminal or desktop client. |
| Replies | `/reply #ID TEXT` in either terminal interface or **Reply** on desktop shows the first line of the referenced message, including signed replies in peer-stored channels. |

## Next

| Item | Why it matters |
|---|---|
| Run the secret stores on real machines | The Windows DPAPI and Linux `secret-tool` code cross-compiles and the logic is tested with the file store, but neither has run on its platform yet |
| Check macOS and Linux by hand | The test suite and cross-compilation cover them, but raw mode, focus reports and the `osascript` and `notify-send` notifications have only been run on Windows. The Windows toast was sent without error but has not been seen on screen |

## Planned

Larger pieces of work the owner intends to build. [PLAN.md](PLAN.md) has the design,
the order of work and what "done" means for each. None is started, except that the
release config for the last item is written.

| Item | Why it matters |
|---|---|
| Connect from anywhere | Invite links are built (see Shipped). Next, the hub maps a port on the router itself (UPnP, NAT-PMP, PCP) and uses IPv6 where it can. When neither works, traffic goes through a relay the hub owner deploys to their own free Cloudflare account. TLS with the pinned fingerprint runs inside the relay, so it sees only ciphertext |
| Desktop app | A Rust core library and a Tauri 2 app for macOS and Windows, built from the designs already made. The Go terminal client stays and keeps parity |
| Extensions | Desktop packs and a desktop process extension host |
| Releases through Homebrew and Scoop | Last on purpose: nothing is published until the items above are in. The GoReleaser config and release workflow are written and build locally. Publishing means creating the tap and bucket repositories, tagging a version, and installing from both on clean machines. Until then, build from source |

## Considered

Ideas that came up and were set aside for now. Each would be a real piece of work, and
none is started.

| Idea | Note |
|---|---|
| Android app | Deferred. Tauri 2 can build an APK on a free runner. |
| Image previews in the terminal | Depends on what the terminal supports (Kitty, iTerm2 and Sixel graphics differ) and needs a plain fallback |

## Not planned

| Item | Reason |
|---|---|
| Editing messages | Not a goal: this is not a chat-app clone. `/del` remains the way to take something back |
| An iOS app | Anything beyond 7-day sideloads needs a paid Apple developer account |
| Third-party Go modules | The hub and the terminal client stay standard-library only. Changing that is a design decision, discussed in an issue first. The Rust desktop client in `client/` uses crates, each listed with its reason |
| A browser or cloud client | You host it yourself and run a native client. The desktop app draws its window with the system web view, but it is an installed app talking to your hub, not a website |
| Turning on e2e for an existing channel | History that already passed through the hub in the clear cannot be protected afterwards, so `e2e` is chosen when a channel is created |

## Suggesting something

Open an issue with the problem you are trying to solve, not only the feature. See
[CONTRIBUTING.md](CONTRIBUTING.md) for how changes are made and checked.
