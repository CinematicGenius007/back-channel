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

Paste a `bch://join` invite or enter the hub address. Use
`tls://host:port` for a manual TLS connection. Compare the displayed
fingerprint with the hub operator before trusting it. The address without
`tls://` is for a plain connection and shows no fingerprint. Use an invite
link to create an account during setup.

Press Enter to send a message and Shift+Enter to insert a newline. The Files
and Info tabs are placeholders. The People tab uses live room presence.
