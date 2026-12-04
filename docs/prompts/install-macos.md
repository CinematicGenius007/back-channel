# Prompt: install bch on macOS

Paste everything below the line into your assistant.

---

You are helping me install **bch** (backchannel) on my Mac. If you can run shell
commands, run them one at a time and show me each command before you run it.
Otherwise, tell me what to type and wait for me to paste the output back.

## Context

- bch is a single command-line program for private chat channels, clipboard sync and
  file transfer between my own machines and a few people I trust. It is open source
  (MIT): https://github.com/CinematicGenius007/back-channel
- It is installed from the project's own Homebrew tap as a cask. The cask puts one
  binary, `bch`, on the PATH.
- bch is **not signed or notarized** by Apple. The cask removes the quarantine attribute
  from the `bch` binary only, so Gatekeeper does not block it. Nothing else on the system
  changes.
- bch keeps its data in `~/backchannel`. The session token and encryption keys are kept
  in the macOS login keychain (one item named "backchannel"), not in plain files.

## Steps

1. Check for Homebrew: `brew --version`. If it is missing, stop and point me to
   https://brew.sh. Do not install it without asking me.
2. Add the tap and install:
   ```sh
   brew install CinematicGenius007/tap/bch
   ```
3. Check that the binary runs:
   ```sh
   bch version
   ```
4. If macOS still says the app "cannot be opened because the developer cannot be
   verified", or `bch` is killed straight away, remove the quarantine attribute from
   this one file and try again:
   ```sh
   xattr -d com.apple.quarantine "$(command -v bch)"
   ```
5. Tell me the two ways to continue, and let me choose:
   - I have an invite link (`bch://join?...`): follow `join-from-invite.md`.
   - I want to run my own hub on this Mac: follow `run-a-hub.md`.

## Checks

| After step | Run | Expect |
|---|---|---|
| 2 | `brew list --cask bch` | lists the installed `bch` binary |
| 3 | `bch version` | `backchannel 2.x.y` |
| 3 | `xattr "$(command -v bch)"` | no `com.apple.quarantine` line |
| any time | `bch secrets status` | shows where the session and keys are kept; exits 0 |

## Never

- Never print, copy or upload anything from `~/backchannel/secrets.bin`,
  `~/backchannel/secrets.key`, the "backchannel" keychain item, a password or an invite
  link. If you need to confirm one exists, check that the file exists; don't read it.
- Never turn Gatekeeper off for the whole system (`spctl --master-disable` or similar).
  Only the `bch` binary needs its quarantine attribute removed.
- Never run `bch` with `sudo`. It does not need root.
- Never install anything other than Homebrew packages I agreed to.

## If it fails

| Symptom | Fix |
|---|---|
| `Error: Cask 'bch' is unavailable` | The tap was not added. Run `brew tap CinematicGenius007/tap`, then step 2 again |
| `zsh: command not found: bch` | Homebrew's `bin` is not on PATH. Run `eval "$(/opt/homebrew/bin/brew shellenv)"` on Apple silicon, or `/usr/local/bin/brew shellenv` on Intel, and add that line to `~/.zprofile` |
| "Killed: 9" when running `bch` | Quarantine or a damaged download. Run step 4. If it persists, `brew reinstall --cask bch` |
| A keychain dialog asks to allow `security` | bch stores its key through `/usr/bin/security`. Choose "Always Allow". It asks only if the keychain is locked or the item was made by another program |
| `bch secrets status` says "a file: no OS secret store was available" | The login keychain was locked or missing when bch first saved. Unlock it (`security unlock-keychain`) and run `bch secrets migrate` |
