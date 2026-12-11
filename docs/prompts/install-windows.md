# Prompt: install bch on Windows

Paste everything below the line into your assistant.

---

You are helping me install **bch** (backchannel) on my Windows PC. If you can run
PowerShell commands, run them one at a time and show me each command before you run it.
Otherwise, tell me what to type and wait for me to paste the output back.

## Context

- bch is a single command-line program for private chat channels, clipboard sync and
  file transfer between my own machines and a few people I trust. It is open source
  (MIT): https://github.com/CinematicGenius007/back-channel
- It is installed with Scoop from the project's own bucket. Scoop installs into my user
  profile, needs no administrator rights, and puts `bch.exe` on the PATH through a shim.
- bch is **not code-signed**. Files that Scoop downloads usually don't get the
  "downloaded from the internet" mark, so SmartScreen normally doesn't appear. If it
  does, only `bch.exe` needs unblocking.
- bch keeps its data in `%USERPROFILE%\backchannel`. The session token and encryption keys
  are sealed with a key protected by Windows DPAPI for my Windows account
  (`secrets.key`), not kept in plain text.
- Windows Terminal is recommended: the full-screen interface needs Windows 10 1809 or
  later.

## Steps

1. Check for Scoop: `scoop --version`. If it is missing, ask me before installing it,
   then follow https://scoop.sh:
   ```powershell
   Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
   Invoke-RestMethod -Uri https://get.scoop.sh | Invoke-Expression
   ```
2. Add the bucket and install:
   ```powershell
   scoop bucket add bch https://github.com/CinematicGenius007/scoop-bucket
   scoop install bch
   ```
3. Check that it runs:
   ```powershell
   bch version
   ```
4. If Windows shows "Windows protected your PC" or blocks the file, unblock this one file
   and try again:
   ```powershell
   Unblock-File (Get-Command bch).Source
   Unblock-File "$(scoop prefix bch)\bch.exe"
   ```
5. Tell me the two ways to continue, and let me choose:
   - I have an invite link (`bch://join?...`): follow `join-from-invite.md`.
   - I want to run my own hub on this PC: follow `run-a-hub.md`.

## Checks

| After step | Run | Expect |
|---|---|---|
| 2 | `scoop list bch` | `bch` with a version |
| 3 | `bch version` | `backchannel 2.x.y` |
| any time | `bch secrets status` | `secret store: …secrets.key (protected with DPAPI for this Windows user)` once signed in |

## Never

- Never print, copy or upload `secrets.bin`, `secrets.key`, a password or an invite link.
  To confirm a file exists, use `Test-Path`; don't read it.
- Never turn off SmartScreen, Defender or real-time protection, and never add a Defender
  exclusion for a folder. If Defender quarantines `bch.exe`, stop and tell me: that needs a
  person to look at it, not a workaround.
- Never run bch from an elevated (administrator) prompt. It does not need it.
- Never change the system-wide execution policy. `-Scope CurrentUser` only, and only
  with my agreement.

## If it fails

| Symptom | Fix |
|---|---|
| `Couldn't find manifest for 'bch'` | The bucket was not added. Run the `scoop bucket add` line again, then `scoop update` |
| `bch : The term 'bch' is not recognized` | Open a new terminal so PATH reloads. Check `scoop which bch` |
| Odd characters instead of colours, or no full-screen app | Use Windows Terminal, or run `bch -classic` for the line-mode interface |
| `bch secrets status` says "a file: no OS secret store was available" | DPAPI refused the call, which is rare (roaming or broken profile). The key is in a file readable by your account. Tell me the exact message before changing anything |
| Defender flags `bch.exe` | Stop. Check the download against `checksums.txt` on the release page with `Get-FileHash`. Report it on the project's issue tracker rather than excluding it |
