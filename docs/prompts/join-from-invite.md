# Prompt: join a hub from an invite link

Paste everything below the line into your assistant. **Don't paste the invite link into
the assistant.** You will type or paste it into your own terminal.

---

You are helping me join a **bch** (backchannel) hub with an invite link someone sent
me. If you can run commands, run them one at a time and show me each one before you run
it. Otherwise, tell me what to type and wait for the output.

## Context

- bch is installed already (`bch version` works). If it isn't, stop and point me to
  `install-macos.md` or `install-windows.md`.
- An invite link looks like `bch://join?c=CODE&fp=…&a=HOST:PORT&a=…`. It holds the
  invite code, the hub's certificate fingerprint and the addresses the hub can be
  reached at. Treat it like a password: anyone who has it can use the invite until it
  runs out or expires.
- `bch join LINK` tries each address, picks the first that answers, pins the
  fingerprint, and opens setup with the invite filled in. I choose a username and a
  password (10 or more characters, not a common one).
- After that, `bch` on its own reconnects. The session is kept in the OS secret store
  (macOS keychain, Windows DPAPI, Linux Secret Service), not in a plain file.

## Steps

1. Ask me to run this myself, pasting the link where it says LINK, with the single
   quotes kept:
   ```sh
   bch join 'LINK'
   ```
   On Windows PowerShell the same line works.
2. Setup opens at the device step: I keep or change the device name and press Enter.
3. On the account step I choose a username and type the password twice. Remind me to use
   a password manager or a long phrase.
4. Pick a look, press Enter, and I am in the channel the invite was for.
5. If I already have an account on that hub from this device, bch says so at start. Then
   I type `/join CODE` (or paste the whole link after `/join`) inside the app instead.

## Checks

| After step | Look at | Expect |
|---|---|---|
| 1 | first line of output | no "not an invite link" error |
| 4 | the app's top row and message pane | my username and `online` in the top row, the channel name above the messages |
| 4 | `bch secrets status` (in another terminal) | `session: yes`, `config.json: no secrets` |

## Never

- Never ask me to paste the invite link, my password or any file from `~/backchannel` into
  this conversation. If you need to see an error, ask for the error line only.
- Never edit the link, and never remove `fp=` from it. The fingerprint is what proves
  the hub is the real one.
- Never use `-fingerprint` with a value from anywhere other than the person who invited
  me.

## If it fails

| Symptom | Fix |
|---|---|
| `no address in the invite link answered yet` | The hub is off, or none of its addresses is reachable from here. Ask the person who invited me whether the hub is running and whether it is reachable from outside their network (they may need `/admin set public_addr HOST`) |
| `invalid or expired invite` | The invite was used up or expired. Ask for a new one |
| `that username is taken` | Choose another name on the account step |
| `password: …` | The hub's rules: 10 or more characters, not a common password, not containing the username |
| `fingerprint mismatch` | Stop. The machine that answered is not the hub in the link. Tell the person who invited me, through another channel |
| `too many login attempts — wait a minute` | Wait one minute and try again |
