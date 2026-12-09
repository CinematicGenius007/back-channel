# Extensions

| Tier | What is available |
|---|---|
| 1. Data packs | Themes, aliases, snippets and device presets in the Go terminal client. Packs can carry sound files for future desktop support. |
| 2. Bots | Programs that sign in and speak the hub protocol. See the [reference bots](examples/bots/README.md). |
| 3. Process extensions | Planned for Phase 5.4c. See [PLAN.md §9](PLAN.md#9-extensions). |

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
