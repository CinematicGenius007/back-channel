# backchannel — Windows Client Setup

One-time setup to connect a Windows PC to a `bch` hub (for example the one running on your Mac).

---

## 1. Install

**With Scoop**, once the first release is published (not yet; see ROADMAP.md). No
administrator rights; updates with `scoop update bch`:
```powershell
scoop bucket add bch https://github.com/CinematicGenius007/scoop-bucket
scoop install bch
bch version
```
Scoop puts `bch.exe` on PATH, so skip §2. No Scoop yet: see https://scoop.sh, or
[docs/prompts/install-windows.md](docs/prompts/install-windows.md) to have an AI assistant
walk you through it.

**By hand:**

1. Create a folder for it:
   ```powershell
   mkdir C:\Tools
   ```
2. Copy the binary in and rename it exactly `bch.exe`:
   ```powershell
   copy C:\Users\you\Downloads\bch-windows-amd64.exe C:\Tools\bch.exe
   ```
3. First run may trigger SmartScreen (unsigned binary) — click **More info → Run anyway**. Only happens once.

## 2. Add to PATH

1. Press **Win**, type `env`, open **"Edit environment variables for your account"**.
2. Select **Path** → **Edit** → **New** → type `C:\Tools` → **OK** on every dialog.
3. **Fully close** all terminal windows (not just the tab) and reopen — PATH is only re-read by a fresh terminal process.
4. Verify:
   ```powershell
   bch -v
   ```
   If you get `'bch' is not recognized`: check `dir C:\Tools` shows `bch.exe`, that `$env:Path -split ';' | Select-String Tools` shows the entry, and restart the terminal app fully.

## 3. Connect (first run)

You need the hub's address and **your account name**. If you don't have an account yet, the
hub owner gives you an invite link or code.

**With an invite link** (`bch://join?...`, creates your account):
```powershell
bch join 'bch://join?c=k7Qz-9mPd2&a=192.168.1.20:7777'
```
Setup opens with the hub and the invite filled in; choose a device name, a username and
a password (10 or more characters).

**With an account:**
```powershell
bch -hub 192.168.1.20 -user ayush -name work
password for ayush@192.168.1.20: ********
```
**With an invite code (creates your account):**
```powershell
bch -hub 192.168.1.20 -invite k7Qz-9mPd2 -user ayush -name work
choose a password (10+ characters): ********
```
**Public hub** (started with `-public`): use the `tls://` address and the fingerprint the operator sent you:
```powershell
bch -hub tls://203.0.113.10:7777 -user ayush -fingerprint DC:CB:53:... -name work
```
**Guest** (only if the hub allows it): `bch -hub 192.168.1.20 -token TOKEN -name work`

`-name` is just a label for this device ("work", "laptop") — it shows up in `/sessions` and in
clipboard-sync notes. The login is saved as a *session* (never the password) in `secrets.bin`,
sealed with a key that Windows DPAPI protects for your Windows account, so
**every run after this, just**:
```powershell
bch
```

## 4. Using it

| Action | How |
|---|---|
| Send text | type it, Enter |
| Send a file | drag the file into the terminal window, Enter — or `/send C:\path\file.png` |
| Switch channel | `/1` `/2` … or `/c design` or `/design` |
| Send clipboard as a message | `/paste` |
| Copy a message to clipboard | `/copy 12` or `/copy` for the latest |
| Sync clipboard with your Mac | `/clip on` (here and on the Mac) — see CLIPBOARD.md |
| Download a large file | `/get 13` (files under 50 MB save automatically in the channel you're viewing) |
| Open this channel's inbox folder | `/open` |
| See who's online / all members | `/who` / `/members` |
| Leave | `/quit` or Ctrl-C |

Files you receive land in `C:\Users\you\backchannel\inbox\<channel>\`.
Drop files into `C:\Users\you\backchannel\outbox\` (even outside the app) to send them to the active
channel, or into `outbox\<channel>\` for a specific one.

## 5. Config file locations

| File | Purpose |
|---|---|
| `%USERPROFILE%\backchannel\config.json` | hub address, account, device name, preferences. No secrets |
| `%USERPROFILE%\backchannel\secrets.bin` | session token and end-to-end keys, sealed (AES-256-GCM) |
| `%USERPROFILE%\backchannel\secrets.key` | the key for `secrets.bin`, protected with DPAPI: only your Windows account on this PC can unprotect it |
| `%USERPROFILE%\backchannel\inbox\<channel>\` | files received |
| `%USERPROFILE%\backchannel\outbox\` | drop files here to auto-send |
| `%USERPROFILE%\backchannel\outbox\sent\` | moved here after upload |

Change the location for any run with `-dir "D:\backchannel"`, or permanently with
`setx BCH_DIR "D:\backchannel"` (open a new terminal after `setx`).

## 6. One-shot commands (no chat window)

```powershell
bch send file.png                 # send a file to your last active channel
bch send -ch ops "deploy is done" # send text to #ops
bch discover                      # list hubs found on this LAN
```

## 7. Auto-start at login (optional)

`service\install-windows-startup.cmd` in the repo creates a Startup shortcut that opens `bch` in
Windows Terminal. Or by hand:
```powershell
schtasks /create /tn "backchannel" /tr "wt.exe bch" /sc onlogon /rl highest
schtasks /delete /tn "backchannel" /f     # remove it later
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `'bch' is not recognized` | PATH not applied — restart terminal fully, recheck §2 |
| Hangs on "connecting…" | Wrong `-hub` IP/port, hub isn't running, or a firewall blocks TCP 7777/7778 |
| "bad username or password" | Case doesn't matter for the name; the password does. An admin can set a new one with `/admin mod NAME pass=TEMPORARY`; for the owner account, `bch serve -reset-owner` on the hub machine |
| "session expired or revoked" | You were logged out from another device or the hub rotated. Run `bch -user NAME` again |
| "session revoked: password changed" | The password was changed with `/passwd` on another device. Sign in with the new one |
| "secrets: could not open …" at start | `secrets.key` no longer unprotects (Windows profile reset, or the folder was copied from another PC). The old file is renamed `secrets.bin.unreadable-…`; sign in again |
| "hub closed the connection before hello" | Hub runs with TLS — use `-hub tls://HOST` |
| "HUB CERTIFICATE CHANGED" | Either the hub was reinstalled (get the new fingerprint, re-run with `-fingerprint`) or someone is intercepting — ask the operator before trusting it |
| Password prompt shows what I type | The terminal isn't a real console (e.g. some IDE terminals). Use Windows Terminal or PowerShell |
| Opens the plain line-mode screen instead of the full-screen one | The console refused virtual-terminal input — Windows older than 10 (1809), or a terminal that isn't a real console. Use Windows Terminal; `bch -classic` keeps the plain screen on purpose |
| Clicking doesn't do anything | Mouse input needs Windows Terminal (or a recent conhost). The keyboard does everything: Ctrl-K for commands, F2 for Manage |
| SmartScreen blocks every launch | Right-click `bch.exe` → Properties → check "Unblock" at the bottom → OK |
