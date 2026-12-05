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
