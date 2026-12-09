# Reference bots

Create each account from the Go TUI as a server admin. New accounts join the
default channel. Use `/add NAME` from another channel to add a bot there. Both
examples use plain TCP and ordinary, unencrypted channels. Run them on loopback
or a trusted private network. Set `BCH_SESSION` to use an existing session token
in place of `BCH_USER` and `BCH_PASSWORD`.

**Echo (Go 1.24+).** Create the account with `/useradd echo bot=on` and set
`BCH_PASSWORD` to the generated password. From this directory run
`cd echo && BCH_ADDR=127.0.0.1:7777 BCH_CHANNEL=general BCH_USER=echo go run .`.
Send `!ping` in the channel to get `pong`.

**Reminder (Python 3).** Create the account with `/useradd reminder bot=on` and
set `BCH_PASSWORD` to the generated password. From this directory run
`BCH_ADDR=127.0.0.1:7777 BCH_CHANNEL=general BCH_USER=reminder python3 reminder-bot.py`.
Send `!remind 10m take a break`. Delays accept seconds, minutes, or hours
(`s`, `m`, `h`). Pending reminders are kept in memory and lost when the process exits.

Both examples ignore replayed messages. Bot accounts cannot be admins or owners,
create channels or invites, or open DMs. See the
[protocol](../../PROTOCOL.md#65-bot-accounts).
