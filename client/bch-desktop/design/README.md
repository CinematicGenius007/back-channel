# Desktop design references

The screens were designed in Paper (file "client app", page "Application"). `boards/`
holds a 1x PNG of each board, exported 2026-12-05. `app-main-people.jsx` is the main
window exported as JSX with inline styles; use it for exact sizes, colours and type.
Take values from the JSX, not from the PNGs; the PNGs are for checking the result.

Type is Geist (UI) and Geist Mono (times, fingerprints, metadata), both SIL OFL. Bundle
the font files with the app; never load them from a CDN.

## Screens and what drives them

| Board | Screen | Built in |
|---|---|---|
| `app-main-people.png` | Main window: hub switcher, Jump to, rooms, buddies (DMs), you; room header with e2e badge and epoch; messages with day dividers, file cards, system lines, typing line; composer; right panel tabs People / Files / Info; status bar | 4a (People tab), 4b (Files, Info) |
| `windows-main-people.png` | The same on Windows (native title bar) | 4a |
| `setup-1-find-a-hub.png`, `windows-setup-paste-invite.png` | First run: paste a `bch://join` link or type an address; LAN hubs found by discovery | 4a |
| `setup-2-trust-the-hub.png` | Compare the hub's fingerprint before pinning it | 4a |
| `setup-3-account.png` | Sign in, or sign up with the invite code from the link | 4a |
| `sign-on.png` | Sign in again when the session is gone | 4a |
| `app-main-files.png`, `app-main-info.png` | Right panel Files and Info tabs | 4b |
| `sheet-new-room.png`, `sheet-invite-people.png`, `sheet-verify-device.png` | Sheets: `/create`, `/invite`, `/verify` | 4b |
| `dm-theo-pop-out.png` | A DM in its own window | 4c |
| `settings-*.png` | Settings: general, account, hubs, appearance, notifications, clipboard, devices & keys, advanced | 4c |
| `logo.png` | App icon and wordmark | 4a (icon) |

Not built yet, so leave them out of the UI: the Plugins button and `settings-plugins.png`
(extensions are a later phase), and the composer's bold / italic / code buttons (messages
are plain text).

Every action in these screens maps to a hub frame or command that already exists
(PROTOCOL.md). The desktop app invents no behaviour the hub and the TUI do not have.
