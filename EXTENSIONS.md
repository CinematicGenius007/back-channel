# Extensions

| Tier | What is available |
|---|---|
| 1. Data packs | Themes, snippets and device presets in the terminal and desktop clients. Aliases run in the terminal. Both clients validate and store sound files. |
| 2. Bots | Programs that sign in and speak the hub protocol. See the [reference bots](examples/bots/README.md). |
| 3. Process extensions | Local programs with declared capabilities in the terminal and desktop clients. See [Tier 3 process extensions](#tier-3-process-extensions). |

## Install and use a pack

From a checkout of this repository, try the two example packs.

```sh
bch pack add examples/packs/midnight
bch pack add examples/packs/starter
bch pack list
```

In the full-screen client, choose Midnight in **Manage → Appearance** or run
`/theme midnight device`. Run `/snippet heads-up` or its alias `/heads-up` to
put the snippet in the input. Review or edit it, then press Enter to send it.
Press Esc to discard it. In the classic client the draft appears as a prompt
prefix. You can append text, send with Enter, or type `/cancel` to discard it.

```sh
bch pack add github.com/OWNER/REPO@v1.0.0
bch pack update ID
bch pack remove ID
```

Git installs require system Git and a tag or a full 40-hex commit. Install and
update show the resolved commit and the files they will copy. The prompt defaults
to No. Pass `-y` to skip it. Update fetches the original ref again. A tag may
have moved, and a full commit stays pinned. To replace a local pack, remove it
and add the directory again.

The CLI uses the same data directory as the client. It defaults to
`~/backchannel` and accepts `BCH_DIR` or `-dir DIR`. Open a new client session
after CLI changes. In chat, use `/pack list` or `/pack remove ID`. Use
`/pack apply ID` to explicitly apply a preset to this device. Removing a
preset leaves the settings you applied in place.

### Desktop

Open **Settings → Packs** and choose **Add from folder…**, or enter
`github.com/owner/repo@ref` and choose **Add from git…**. The confirmation
sheet shows the ID, version, kinds, every file to copy, and the resolved
commit for Git sources. **Update…** reviews a fresh copy from the saved ref.
To replace a local pack, remove it and add the folder again. The desktop
uses its own data directory, shown under **Settings → Advanced**, and
reports files that fail verification in **Packs**.

Pack themes appear under **Appearance**. The selected built-in appearance
supplies missing tokens, including system light and dark changes when
**System** is the base. Removing the pack returns to the base appearance.

| Pack token | Desktop CSS variables |
|---|---|
| `bg` | `--surface` |
| `panel` | `--sidebar`, `--people`, `--status`, `--tabs`, `--title`, `--pill` |
| `ink`, `copy` | `--ink`, `--copy` |
| `muted`, `rule` | `--muted` and `--quiet`, `--border` |
| `sig`, `sigText`, `sigInk` | `--blue` and `--pack-button`, `--link`, `--button-ink` |
| `warn`, `danger` | `--own`, `--error` |
| `nicks` | `--nick-0` through `--nick-7`, selected by username for peer labels |

Use **Insert snippet…** in the composer to insert plain text at the cursor.
The first pack by ID wins when snippet names match. Aliases are terminal-only
because the desktop composer has no command line. **Apply preset** sets the
device's outgoing `typing` preference, which takes priority over the account
profile on this desktop. The `mouse` preset applies to the
terminal. Desktop notifications use the native notification path and do not
play pack sounds.

## Pack format

Put `pack.json` at the root of the directory or repository. The example below
installs as `starter`.

```json
{
  "id": "starter",
  "version": "1.0.0",
  "name": "Starter shortcuts",
  "kinds": ["aliases", "snippets"],
  "files": ["aliases.json", "snippets.json"]
}
```

Use `kind` for a single kind, or `kinds` for several. The ID is 1–40 lowercase
ASCII letters, digits or hyphens. The version follows SemVer, including optional
prerelease and build metadata. The display name is at most 80 UTF-8 bytes.
List each payload once in `files`. Use relative paths with forward slashes and
ASCII letters, digits, underscores, hyphens and periods in each component.
Each component must start with a letter, digit, underscore or hyphen and cannot
end in a period. A path must resolve inside the pack directory. Files are
limited to 256 KiB each and 2 MiB total, including the manifest.

| Kind | File | Contents |
|---|---|---|
| `theme` | `theme.json` | Colour tokens `bg`, `panel`, `ink`, `copy`, `muted`, `rule`, `sig`, `sigText`, `sigInk`, `warn` and `danger`, each a `#RRGGBB` string. Optional `nicks` is an array of eight colours in the same format. Missing tokens inherit Site dark. The pack ID is the theme ID. |
| `aliases` | `aliases.json` | Alias name to complete command, for example `{"heads-up":"/snippet heads-up"}`. Invoke it without arguments. |
| `snippets` | `snippets.json` | Name to single-line text, for example `{"heads-up":"I’m stepping away for a few minutes."}`. |
| `preset` | `preset.json` | Device settings `mouse` and `typing`, each `"on"` or `"off"`. Example `{"mouse":"off"}`. |
| `sounds` | `sounds.json` | Sound name to a listed `.wav`, `.ogg` or `.mp3` path. The Go client stores and verifies these files without decoding or playing them. |

Alias, snippet and sound names use the same character and length rules as IDs.
If multiple packs define a shortcut with the same name, the first pack by ID
wins. Channel shortcuts keep priority over pack aliases.

## Lock file and security

The installer copies only `pack.json` and its listed payloads to `packs/ID/`.
Next to that directory, `packs.lock` records each pack's ID, version, source,
Git commit when applicable, and SHA-256 of every copied file. A local source is
recorded as `local`. At startup the client checks the installed files against
the lock and reports and skips any pack that fails verification. The hashes
catch local changes relative to the lock. A Git commit pins what was fetched,
and neither the hash nor the commit establishes who authored the pack.

Packs are data. They can change colours, offer text and shortcuts, and change
mouse or typing preferences when you apply a preset. The client never executes
pack files. Aliases are the sharpest edge because typing a short name can
invoke a longer command. Their targets are limited to `/channels`, `/c`,
`/who`, `/members`, `/find` and `/snippet`. They cannot replace a built-in
or chain to another alias. Snippet text is submitted as a literal message
only after you press Enter or click Send.

## Tier 3 process extensions

A process extension runs beside the client and exchanges JSON lines
with it. The capabilities define a permission boundary in the client protocol.
The extension runs as your account with access to the files and programs you can
use. Install extensions only from people you would run a script from.

### Install and manage

```sh
bch ext add ./example
bch ext add github.com/OWNER/REPO@TAG
bch ext list
bch ext update example
bch ext disable example
bch ext enable example
bch ext remove example
```

Use a local directory, an existing Git tag, or a full 40-hex commit. Installation
shows the ID, version, command for your OS, and requested capabilities. Answer
`y` to install and enable the extension. The client copies the files to
`extensions/ID/` under its config directory. `extensions.lock` records the
source, resolved Git commit when applicable, the SHA-256 of each installed file,
and disabled state. The client checks the installed files before starting or
restarting the program. Git checkout metadata stays out of the installed copy.

Updates reread the original directory or fetch the original Git ref, show added
and removed capabilities, and ask before replacing the copy. A commit ref keeps
resolving to that commit. `-y` skips the prompt for installs and updates with
no new capabilities. An update that adds a capability always needs a `y`.
The previous enabled or disabled state carries over. If Windows holds an
installed executable open, disable the extension or exit the client before
updating it.

Use `/ext list`, `/ext enable ID`, `/ext disable ID`, `/ext remove ID`, or
`/ext log ID` in either terminal interface. The log shows the last 8 KiB of
stderr and host diagnostics for a running or failed extension. The client waits
for the hub's extension policy before starting programs. The hub can block
all extensions or allow specific IDs, and `/ext list` shows when it does.
The client enforces this policy. A modified client can ignore it.
Use the slash commands to change a running client's extension state immediately.
CLI changes are picked up when the client reconnects or restarts.

### Desktop

Open **Settings → Extensions** to add a folder or GitHub commit or tag, review
the command and capabilities, and approve the install. Updates show added and
removed capabilities. Confirm additions explicitly to install an update.
Use the same section to enable, disable or remove an extension and to see why
a process was refused or failed. **Refresh status and logs** reloads the list
and the last 8 KiB of each worker's log.

Type a registered slash command in the composer to run it. Other text uses the
usual send action. The desktop displays `print` output as a local text line in
the selected channel. Command help through `/help COMMAND` is terminal-only.

The desktop stops its extension children on exit. An extension that starts
subprocesses must manage their lifetime. The desktop does not use Windows Job
Objects to terminate grandchildren. On Windows, disable an extension first if
its executable is open and prevents replacement or removal.

### Manifest

Put `extension.json` at the root of the directory.

```json
{
  "id": "example",
  "name": "Example",
  "version": "1.0.0",
  "command": {"default": ["python3", "-u", "example.py"]},
  "capabilities": ["commands", "read:#a"]
}
```

- `id` contains 1–40 lowercase ASCII letters, digits or hyphens. `name` is a
  display name of up to 120 bytes. `version` is SemVer.
- `command` maps `darwin`, `linux`, `windows`, and optionally `default` to argv
  arrays of at most 64 entries. An OS entry takes precedence over `default`.
  The first entry is a bare executable found on PATH, or a slash-separated
  path such as `./run` or `bin/run` inside the installed directory. The client
  passes arguments directly to the program. Absolute paths and parent traversal
  in the executable path are refused.
- `capabilities` lists unique grants from the table. Use lowercase channel names.
- The manifest is at most 64 KiB. The directory may contain up to 2,048 regular
  files totaling at most 64 MiB, with at most 32 MiB per file. Symlinks are refused.

| Capability | What it grants |
|---|---|
| `commands` | Register slash commands such as `/example`. Built-ins, pack aliases and existing extension commands take precedence |
| `read:#a` | Receive text the client renders from channel `#a`, including decrypted text if the channel is encrypted |
| `read:*` | Receive rendered text from ordinary channels. Encrypted channels require an explicit `read:#channel` grant |
| `send:#a` or `send:*` | Send literal text to one channel or any channel available to the client. The client applies its normal encryption, and the hub applies membership and rate limits |
| `files` | List up to 100 file message IDs already visible in the current channel |
| `transport` | Supply extra addresses for a pinned TLS connection attempt |
| `ui:panel` | Reserved. The manifest may declare it and the client grants it without opening a panel |

The host API excludes direct messages. The process starts in its installed
directory with `PATH`, `HOME` and `BCH_EXTENSION_ID` in its environment, plus
`SystemRoot`, `USERPROFILE`, `TEMP`, `TMP` and `PATHEXT` on Windows. History the
hub replays on connect is not delivered; `read:` covers live messages only. After an exit or protocol failure, the client retries
up to three times with backoff. The client stops children when it exits.

### Stdio protocol

Send one UTF-8 JSON object per line on stdout and read one object per line from
stdin. Use stderr for logs. The maximum JSON line is 64 KiB, excluding the
newline. Oversized stdout terminates the process. The host sends `hello` first
with protocol version 1 and the granted capabilities. Requests use a numeric
`id`, which the host echoes with `ok: true` or an `error` and `message`.
The host rate-limits requests to five per second with a burst of ten.

```text
host → {"type":"hello","protocol":1,"id":"example","caps":["commands","read:#a"]}
ext  → {"id":1,"op":"register_command","name":"last-a","help":"Show the last message from #a"}
host → {"id":1,"ok":true}
host → {"type":"msg","channel":"#a","from":"alice","text":"hello","ts":1780000000000}
host → {"type":"command","name":"last-a","args":"","channel":"#a"}
ext  → {"id":2,"op":"print","text":"alice: hello"}
host → {"id":2,"ok":true}
ext  → {"id":3,"op":"send","channel":"#b","text":"hello"}
host → {"id":3,"error":"capability","message":"send capability does not cover this channel"}
```

`print` needs no capability and shows up to 1,024 bytes of plain text in the
current channel. `send` takes `channel` and `text` and acknowledges submission
to the client connection. `files` takes no arguments and returns a `files`
array of message IDs for the current channel. Command names start with a
lowercase letter and use lowercase letters, digits, underscores or hyphens.
Use `/help COMMAND` to see a registered command's help text.
The client can drop message events when an extension falls behind.

For `transport`, the host sends
`{"type":"routes","hub_addrs":["hub.example.com:7777"]}` and waits up to two seconds
for `{"op":"routes","addrs":["host:7777"]}`. Addresses are appended to the
connection race and must pass the same pinned TLS handshake as the other
candidates. Providers become available after an initial connection establishes
the hub policy. A provider that times out is restarted, subject to the same
restart limit.

`hub_addrs` contains up to eight configured and learned hub TCP endpoints, with
the configured endpoint first. The host also sends this field on `command`
events for extensions with `transport`. It contains only host:port addresses.

### Known extensions

This list is for discovery. Listing does not imply endorsement.

- [Tailscale](examples/extensions/tailscale/README.md) matches local tailnet
  peers to hub addresses and adds the `/tailscale` status command.

### Minimal Python extension

Save this as `example.py` beside the manifest above. Type `/last-a` after a
message is shown in `#a`.

```python
import itertools
import json
import sys

ids = itertools.count(1)


def request(op, **fields):
    frame = {"id": next(ids), "op": op, **fields}
    print(json.dumps(frame), flush=True)


hello = json.loads(sys.stdin.readline())
if hello.get("type") != "hello" or hello.get("protocol") != 1:
    sys.exit("expected protocol 1 hello")

request("register_command", name="last-a", help="Show the last message from #a")
last = "No message from #a yet."

for line in sys.stdin:
    frame = json.loads(line)
    if frame.get("type") == "msg":
        text = " ".join(frame["text"].split())
        summary = f'{frame["from"]}: {text}'
        summary = "".join(char for char in summary if char.isprintable())
        last = summary.encode()[:1024].decode(errors="ignore")
    elif frame.get("type") == "command" and frame["name"] == "last-a":
        request("print", text=last)
    elif "error" in frame:
        print(frame["message"], file=sys.stderr)
```
