# Prompt: run a bch hub

Paste everything below the line into your assistant.

---

You are helping me run a **bch** (backchannel) hub on this machine, so my other devices
and a few people I invite can connect to it. If you can run commands, run them one at a
time and show me each one before you run it. Otherwise, tell me what to type and wait for
the output.

## Context

- bch is installed already (`bch version` works). If it isn't, stop and point me to
  `install-macos.md` or `install-windows.md`.
- The hub is `bch serve`. It listens on TCP 7777 (chat), TCP 7778 (files) and UDP 7779
  (LAN discovery). Its data lives in `~/backchannel/hub` (Windows:
  `%USERPROFILE%\backchannel\hub`): accounts, channels, message history and files.
- The first start creates an `owner` account and prints its password **once**.
- The machine should stay on while people use the hub.
- People on the same network find the hub by themselves. People elsewhere need an
  address they can reach, which this prompt only covers if I already have one (a public
  IP with a forwarded port, a DNS name, or a VPN address). PUBLIC-SERVER.md in the
  repository covers an internet-facing hub.

## Steps

1. Ask me which OS this is (macOS, Windows or Linux) and whether people outside this
   network will connect. If they will, ask for the address they will use (`HOST` or
   `HOST:PORT`). Don't guess one.
2. Start the hub once in the foreground to create the owner account:
   - Same network only: `bch serve`
   - People elsewhere: `bch serve -public -public-addr HOST` (TLS with a pinned
     certificate, stricter limits, and `HOST` goes first in invite links)
3. Tell me to write down the owner password from the banner line
   `★ owner account created — username: owner password: …`. Don't repeat it back, store
   it or put it anywhere else yourself. Then stop the hub with Ctrl-C.
4. Start it at boot:
   - **macOS:** copy `code/service/com.backchannel.hub.plist` from the repository (or
     write the same file) to `~/Library/LaunchAgents/`, set the program path to the
     output of `command -v bch`, add `-public` and `-public-addr HOST` as extra
     `<string>` entries if step 2 used them, then
     `launchctl load ~/Library/LaunchAgents/com.backchannel.hub.plist`.
   - **Linux:** a systemd unit as in PUBLIC-SERVER.md, running as my user, not root.
   - **Windows:** a scheduled task at logon running `bch serve` (plus the same flags):
     ```powershell
     $a = New-ScheduledTaskAction -Execute (Get-Command bch).Source -Argument 'serve'
     $t = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
     Register-ScheduledTask -TaskName 'backchannel hub' -Action $a -Trigger $t
     ```
5. Allow the ports through the firewall only if I said people elsewhere will connect:
   TCP 7777 and 7778 inbound. Leave UDP 7779 closed to the internet.
6. Connect from this machine: run `bch`, pick the hub in setup, sign in as `owner` with
   the password from step 3, then change it with `/passwd`.
7. To invite someone: inside the app type `/invite` in the channel they should join. The
   reply has a `bch://join?...` link. I send it to them myself through a channel I trust.

## Checks

| After step | Run | Expect |
|---|---|---|
| 4 | macOS `launchctl list \| grep backchannel`, Linux `systemctl status bch`, Windows `Get-ScheduledTask 'backchannel hub'` | loaded / active / Ready |
| 4 | `bch discover` (same network) | the hub's address |
| 6 | the app's top row | `owner@` and the hub address on the left, `online` on the right |
| 7 | `/invite` | a line starting `link:` with `bch://join?c=` |
| 7 | the invite reply | if it ends with "the link holds LAN addresses only", people elsewhere can't use it until `/admin set public_addr HOST` |

## Never

- Never print, log, store or upload the owner password, any other password, an invite
  link, or the hub's `key.pem`. Only I send invite links, and only to the person they
  are for.
- Never run the hub as root or Administrator.
- Never open UDP 7779 to the internet, and never open ports I didn't ask for.
- Never turn off the OS firewall to make a connection work.

## If it fails

| Symptom | Fix |
|---|---|
| `address already in use` | Another hub is running. Find it (`lsof -i :7777`, or `Get-NetTCPConnection -LocalPort 7777` on Windows) or use `-port 9000`, which moves all three ports |
| I lost the owner password | `bch serve -reset-owner` prints a new one. Run it with the hub stopped |
| Other devices on the same Wi-Fi don't see the hub | Guest networks and some office networks block device-to-device traffic. Type the address from the banner instead |
| People elsewhere can't connect | The address in the link must be reachable from outside. Check port forwarding on the router, or use a VPN such as Tailscale and set `public_addr` to the hub's VPN address |
| "fingerprint mismatch" on a client | The hub's certificate changed (new `-dir` or deleted `cert.pem`). If you did that, the client needs `-fingerprint` with the new value. If you didn't, stop: someone may be in the middle |
