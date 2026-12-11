# backchannel desktop

From this directory, run:

```sh
pnpm install --frozen-lockfile
pnpm check
pnpm tauri dev
```

For a standalone debug binary, run `pnpm tauri build --debug --no-bundle`.
Linux needs the GTK, WebKitGTK, and other development packages listed in the
client CI workflow.

## Release packages

From the repository root on macOS or x64 Windows (Git Bash), run
`bash client/bch-desktop/scripts/package.sh 0.1.0`. Install the Rust and Node
toolchains from the client workflow and use the pnpm version in
`package.json`. On Windows, install the MSVC build tools and WebView2 runtime,
and make Python available as `python`.

The ZIP lands in `client/target/desktop-release/`. On macOS it contains
`backchannel.app` with an ad hoc signature. On Windows it contains the
unsigned portable `bch-desktop.exe`, which uses the installed WebView2 runtime.
The supplied version becomes the Tauri app version.

On macOS, install GoReleaser OSS v2.20.2 and Python 3.11 or later, then run
`goreleaser release --snapshot --clean` from the repository root. The snapshot
builds the host ZIP if it is missing and stages it in `dist/` alongside the
checksums and the desktop cask. It also generates a desktop Scoop manifest
when a matching Windows ZIP is present in `client/target/desktop-release/`.
The tagged CI workflow requires all three native ZIPs before releasing.

Select a hub discovered on your LAN, paste a `bch://join` invite, or enter the hub address. Use
`tls://host:port` for a manual TLS connection. Compare the displayed
fingerprint with the hub operator before trusting it. The address without
`tls://` is for a plain connection and shows no fingerprint. Use an invite
link to create an account during setup.

Press Enter to send a message and Shift+Enter to insert a newline. Use Attach
or drop files on the message list to upload them. Download saves to your
Downloads folder with a unique filename and reveals the saved file.

Files lists attachments from the current session's room history, newest first.
The hub reports the stored size, which includes encryption overhead for
encrypted attachments. Their names and contents are decrypted on your device.

Use Info for room settings, your role and your device fingerprint. Create
rooms with the Rooms **+** button. Set encryption when you create the room.
Use Invite in People or Info to generate and copy a join link when you have
permission. In an encrypted room, Verify shows fingerprints for the peer's
online devices so you can compare them out of band.

The Linux attachment picker uses XDG Desktop Portal.

Use **+** next to Buddies to open a DM by username or to redeem a
`bch://dm` link from the connected hub. The hub encrypts new DMs end to end
by default. **Pop out** opens the conversation in a second window using the
same connection. Closing it leaves the conversation in Buddies.

Settings is available from the sidebar and sign-on. Sign out before renaming
this device. Switch hubs through the existing setup and fingerprint check.
Devices & keys shows the locally held epoch for each encrypted channel.
Rotate creates a new key where the hub permits it. Reshare sends the current
key to devices online in that channel.

Appearance and native notifications are stored on this desktop. Notifications
start off and show the sender only, when no backchannel window is focused.
On hubs that support profile sync, bch-core loads the account profile and
honors its outgoing typing preference. **Settings → Clipboard** has a device-local
sync toggle, Push once, and Pull last received. Sync starts off and works across
desktop and terminal sessions on the same account.

Use **Settings → Account → Export account** to save the hub's signed ZIP to a
new file. It contains your account details, including your password hash, and
the messages and files the hub still holds for you. Keep it private. An admin
can restore it with `/admin restore FILE` in the terminal client.

Use **Settings → Packs** to review, install, update or remove
[data packs](../../EXTENSIONS.md#desktop). Choose a pack theme in
**Appearance**, insert a snippet in the composer, or apply a pack's typing
preset in **Packs**. Bot accounts have a `bot` tag in messages and People.

Use **Settings → Extensions** to review and install
[process extensions](../../EXTENSIONS.md#tier-3-process-extensions) from a
folder or a GitHub commit or tag. Review the command and capabilities before
approving. A process extension runs with your own rights. This is not a
sandbox. Updates with added capabilities need explicit confirmation.

Type a registered slash command in the composer to run it. Extension output
appears as local text in the current channel. Settings shows enabled state,
hub policy refusals, changed files, failures, and process logs.
