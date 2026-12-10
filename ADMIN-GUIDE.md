# backchannel — Admin Guide

How to run a hub for other people: accounts, channels, roles, invites, moderation, limits,
self-destruct channels, end-to-end encryption, the audit log, and the operations you will
actually need. Every command below is typed inside the `bch` TUI unless it starts with
`bch serve`.

---

## 1. The model in two minutes

```
hub ─┬─ users        owner (exactly one) · admins · users · (guests: no account)
     ├─ channels     each with members and per-channel roles: owner › admin › mod › member › readonly
     ├─ invites      codes that let someone in (and optionally create their account)
     ├─ files        stored once by content hash, reference-counted by messages
     ├─ settings     registration mode, guest access, default channel, limits
     └─ audit log    who did what, append-only
```

- **A channel is invisible unless you are in it.** There is no channel directory. Asking
  about a channel you're not in gives exactly the same answer as asking about one that
  doesn't exist. Invite codes are the only way in (or a mod adding you by name).
- **Server admins outrank everyone inside every channel.** Channel staff cannot kick,
  ban or mute them. Only the server owner can act on a server admin. Direct messages are
  the exception: admins and the owner cannot see them at all (§4.2).
- **The server owner cannot be banned, demoted or locked out** except by itself.
  `bch serve -reset-owner` prints a new owner password if it is lost.
- **Limits are per account**, not per IP, so an office behind one NAT doesn't share a
  bucket and an attacker with many IPs doesn't get many buckets.

## 2. First start

```sh
bch serve                    # LAN / Tailscale
bch serve -public            # internet-facing: TLS + pinning + stricter limits (PUBLIC-SERVER.md)
```
The first start creates the `owner` account and prints its password **once**, plus the
default channel `#general`. Log in from a client with `bch -hub HOST -user owner`, then:

```
/passwd                       change the owner password
/admin set                    look at the server settings
/create ops the on-call room  make a channel (you are its owner)
/invite                       get a code for #ops
```

If a `dropchan` v1 directory is found (`history.jsonl` + `token`), the first start imports
the history into `#general` and turns **guest access on** with the old token so v1 clients
keep working. Turn it off once everyone has an account: `/admin set guest_access off`.

## 3. Roles and what they may do

Server roles: **owner** (one) › **admin** › **user** › **guest** (no account; default channel only).
Channel roles: **owner** › **admin** › **mod** › **member** › **readonly**.

`✓` allowed · `–` denied · `own` only on own content · `≤` only on lower-ranked people

| Action | server owner | server admin | ch owner | ch admin | ch mod | member | readonly |
|---|---|---|---|---|---|---|---|
| read channel (if member) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| send message / file | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | – |
| delete message | ✓ | ✓ | ✓ | ✓ | ✓ | own | – |
| set topic, create invite, add by name | ✓ | ✓ | ✓ | ✓ | ✓ | – | – |
| kick / ban / mute | ✓ | ✓ | ✓ | ≤ | ≤ | – | – |
| revoke others' invites, change roles | ✓ | ✓ | ✓ | ≤ | – | – | – |
| channel settings (expire, read-only, max file, rate) | ✓ | ✓ | ✓ | ✓ | – | – | – |
| rotate an e2e channel's key | ✓ | ✓ | ✓ | ✓ | ✓ | – | – |
| purge, switch storage mode (`store`), delete channel, transfer ownership | ✓ | ✓ | ✓ | – | – | – | – |
| create channel | ✓ | ✓ | any user if `allow_user_channels` is on | | | | |
| create user, reset password, ban user hub-wide, read audit, stats, prune | ✓ | ≤ | – | – | – | – | – |
| set extension policy | ✓ | ✓ | – | – | – | – | – |
| promote to server admin, change other server settings | ✓ | – | – | – | – | – | – |

`≤` means: your rank in that channel must be strictly higher than the target's, and nobody
below server owner can act on a server admin. This is what prevents mod-vs-mod wars. It is
implemented in exactly one place (`perms.go`) and tested cell by cell.

None of this applies inside a direct message: there, both people are plain members and
nobody else has any rank (§4.2).

## 4. Channels

```
/create NAME [topic words…] [readonly=on] [expire=10m] [e2e=on] [store=peers]
/channels                   list yours (server admins see all)
/topic New topic            mod+
/members                    who is in here, roles, who's online, who's muted
/who                        just who's online
/leave                      (owners must /transfer first)
/transfer NAME              hand ownership over; you become admin
/delete NAME                type the channel's own name to confirm — removes messages and files
```
The **default channel** is where guests and admin-created users land. Change it with
`/admin set default_channel NAME`. It cannot be deleted.

**Read-only (announcements) channel:** `/settings readonly=on` — only mods and above may
post; everyone else reads.

### 4.1 Channel settings

```
/settings                              show
/settings expire=2h                    self-destruct (see §7)
/settings readonly=on|off
/settings store=hub|peers [purge=on]   peer storage (owner+; see §8a)
/settings max_file_mb=200              override the server default for this channel
/settings msg_rate=1                   messages/second per member here (mods get 3×)
```

### 4.2 Direct messages

```
/dm NAME          open (or create) direct messages with NAME
/dm link          make a one-time link for someone you share no channel with
/dm LINK          redeem a link someone sent you (the code alone works too)
/leave            leave a DM; /dm NAME puts you back, the hub's history intact
```
A DM is a channel with exactly two members, shown as `@NAME` in the client and stored as
`@alice+bob`. It is end-to-end encrypted unless created with `/dm NAME e2e=off`.

**Storage.** A new DM is peer-stored (§8a): the hub relays it and keeps no message or file.
`/dm NAME store=hub` makes a hub-stored one, unless the hub-wide policy is `peers`. A
client older than peer storage creates hub-stored DMs. The choice is made at creation; the
channel setting commands don't work in a DM. For a peer-stored DM:
- Someone who was offline gets the missed messages only while a device that has them is
  online. Until then their client reports a gap.
- Files stay on the sender's and receiver's devices, so a fetch needs one of them online.
  One-shot `bch send` can't send a file to it.
- An older client sees live messages only.
- Messages are not on the hub, so `/me export` does not contain them.

DMs created before this default stay on the hub. There is no command to move one.

**Who can reach whom.** You can open a DM with someone you share a channel with (a DM
doesn't count), or with someone who redeemed your DM link or whose link you redeemed. A
link works once and expires after 24 hours. There is no setting that opens DMs to
everyone on the hub. Asking for anyone else, or using a bad, used or expired link, gives
the same `no such user` reply as a name that doesn't exist, so DMs can't be used to list
accounts. Guests can't use DMs.

**Admins cannot see DMs.** The server owner and admins get `no such channel` for a DM,
the same as for one that doesn't exist. They can't join, read, list, moderate or delete
one, or download a file that was only posted in one. `/admin stats` shows how many DMs
exist; the audit log records `dm created` with no names (§11).

**No moderation.** Both people are plain members. Nobody can kick, ban, mute, change a
topic or setting, invite, purge or delete a DM. Hub-wide tools still
apply to the account: `/admin ban NAME` stops that person everywhere, DMs included, and
automatic flood muting works in DMs as in channels. If someone in a DM is a problem, the
other person leaves it.

**Either person can rotate the key** with `/e2e rotate`, and nobody else can, server owner
and admins included. If a device that had the key is lost, `/logout all` keeps it off the
hub and `/e2e rotate` stops its key from opening anything sent afterwards. `/e2e reshare`
from a device that holds the current key hands it to the other side again. If no device of
either person has it, the old messages can't be read; `/e2e rotate` starts a new key. The
audit log records a rotation in a DM without names (§11).

DMs don't count towards `max_channels`, and can't be the `default_channel`.

## 5. Getting people in

Three **registration modes** (`/admin set registration MODE`):

| mode | who can create accounts | typical use |
|---|---|---|
| `invite` (default) | anyone with an invite code that allows sign-up | a group that grows by word of mouth |
| `admin` | only server admins (`/admin useradd`) | tight control; invites then only work for existing accounts |
| `open` | anyone who knows the address (`bch -hub H -user NAME` + `register`) | not recommended |

### 5.1 Invite codes (mod+ in the channel)

```
/invite                       1 use, 3 days, role member, allows sign-up (in invite mode)
/invite 5 24 mod              5 uses, 24 hours, joiners become mods
/invite inf 0 member signup=off    unlimited uses, never expires, existing accounts only
/invites                      list open codes for this channel
/revoke CODE                  mods: own codes; admins: any
```
The reply includes an invite link, `bch://join?c=CODE&fp=FINGERPRINT&a=HOST:PORT&a=…`,
with `&r=wss://…` added while the hub uses a relay.
Send the person the link. It carries the code, the hub's addresses and, on a TLS hub, the
certificate fingerprint. A new person runs `bch join '<link>'` (or pastes it into setup)
and picks a username and password. Someone who already has an account types `/join
<link>` or `/join CODE` inside the app. The older form still works:
`bch -hub HOST -invite CODE -user THEIRNAME`.

The link lists up to eight addresses: `public_addr` first if you set it (§12, or
`-public-addr`), then, on a TLS hub, the address the router mapped (`portmap`, §12), the
hub's LAN addresses, and up to two of its global IPv6 addresses. The client tries every address, starting one every 250 ms, and uses the first
that completes a TLS handshake with the fingerprint in the link (on a plain-TCP hub, the
first that connects). For people outside your network, set `public_addr`, let the hub map
its ports (PUBLIC-SERVER.md §9) or run a relay (PUBLIC-SERVER.md §8): the reply to
`/invite` reminds you while the link holds LAN addresses only. Treat a link like a password until it
is used up or expires. A code grants a role no higher
than one below yours. Invite creation is rate-limited (`invite_rate`, 10/hour/user) so a
compromised mod account can't spray codes.

Sign-ups through an invite join **only** that channel — not `#general`. Add them to other
rooms with `/add NAME` (mod+) from inside those rooms.

### 5.2 Admin-created accounts

```
/admin useradd NAME              generates a temporary password and shows it once
/admin useradd NAME PASSWORD     or choose one
```
The new user lands in the default channel. Tell them to `/passwd` on first login.

### 5.3 Password rules

Every new password, whether set at sign-up, by `/passwd`, by `/admin useradd` or by `/admin
mod pass=`, must:

- be at least 10 characters long
- not be on the built-in list of the 4,000 most common passwords (from SecLists; the
  check ignores case)
- not contain the username, if the username is 3 or more characters
- not be one character repeated

Passwords set before these rules existed keep working. When someone signs in with a
password hashed with fewer PBKDF2 iterations than the hub uses now, the hub rehashes it at
the current count.

### 5.4 Guests (legacy shared token)

`/admin set guest_access on` (a token is generated; `/admin set legacy_token new` rotates
it). Guests connect with `-token X`, live in the default channel only, can't run commands,
and are rate-limited like everyone else. Useful for v1 clients during migration and for
throwaway devices. Off is the right default for a real community.

### 5.5 Bots

Run `/useradd reminder bot=on` as a server admin. Give the program the generated
password or a session token, and add the account to any channels it needs.
`/admin mod NAME bot=on|off` changes the flag on an existing account. Both Go
TUIs show `[bot]` beside bot names in member lists and delivered messages.

Bots can be channel members or moderators. They cannot be admins or owners,
create channels or invites, sign up other accounts, or open DMs. Use a bot to
add server-side features. The hub has no plugin interface, so the program runs
as a separate process and connects with the normal protocol. See the
[reference bots](examples/bots/README.md).

## 6. Moderation

```
/kick NAME [reason]                   out of this channel; can come back with a new invite
/ban NAME [days] [reason]             out and cannot redeem invites or be /add-ed; 0 days = permanent
/unban NAME  ·  /bans
/mute NAME [minutes] [reason]         still reads, can't post (default 10 min)
/unmute NAME
/role NAME readonly|member|mod|admin  (admin+; only roles below your own)
/del #ID                              delete one message (mods: anyone's)
/purge NAME | last N | before #ID     bulk delete (channel owner+)
```
Hub-wide (server admin+):
```
/admin ban NAME [days] [reason]       account can't log in anywhere; sessions are cut immediately
/admin unban NAME
/admin mod NAME status=disabled       softer than a ban (no reason shown)
/admin mod NAME pass=NEWPASSWORD      reset a password; logs them out everywhere
/admin mod NAME quota_mb=1000 msg_rate=2 upload_rate=5
/admin mod NAME role=admin|user       server owner only; role=owner transfers ownership of the hub
/admin users                          every account, storage used, last seen, online
```

Deletions are **tombstones**: the message body is gone from disk and memory, but clients
that were offline still learn the id was deleted when they replay. Deleting the last
message that references a file deletes the file from the hub's disk and refunds the
uploader's quota.

**Automatic muting:** a member who hits the message rate limit more than `auto_mute_hits`
(20) times in five minutes is muted for `auto_mute_min` (10) minutes in that channel, with
an audit entry. Automation stops floods; humans decide bans.

## 7. Self-destruct channels

```
/create burn a room that forgets expire=1h
/settings expire=10m           on an existing channel (channel admin+)
/settings expire=off
```
Values: `10m`, `2h`, `7d`, `1w`, `off` (minimum 1 minute). What happens:

- Every 15 seconds the hub removes messages older than the expiry from the channel,
  drops their files (deleted from the hub's disk once nothing references them), and sends
  every subscribed client the list of ids that vanished. Screens update immediately.
- Clients also expire locally by timestamp, so a device that is offline still drops the
  messages on time and never shows expired history after reconnecting (the hub filters
  the replay too).
- Files the client **auto-downloaded** from a self-destruct channel are removed from
  `inbox/<channel>/` when their message expires. Files people moved elsewhere, or text
  they copied, are of course beyond reach.
- The status bar shows `🔥 10m` while in such a channel; `/channels` marks them.
- Changing the expiry to a shorter value applies immediately. Setting `expire` on a
  channel with old history removes that history on the next sweep — it says so in the
  reply. `retention_days=N` is accepted as an alias for `expire=Nd`.

Self-destruct channels are not written to any device's archive, so a client that was
disconnected or restarted does not show the messages sent meanwhile (README.md, "What
comes back from the hub").

What it is not: end-to-end encryption or a guarantee against screenshots. It is
housekeeping that doesn't depend on anyone remembering to do it.

## 8. End-to-end encrypted channels

```
/create incident-room e2e=on          only settable at creation
/e2e status                            am I unlocked here? what epoch?
/e2e rotate                            mod+ (either person in a DM): new key, shared with everyone online now
/e2e reshare                           re-send the current key without a new epoch
/verify NAME                           compare a member's device fingerprint out of band
```
The hub stores and forwards ciphertext for encrypted messages, file contents, and
file names. Each device has its own
key pair; a joining device asks for the channel's key automatically and receives it from
whichever other device is online and already holds it. If nobody who holds it is online
yet, the channel just stays locked for that device until someone is — nothing is lost or
insecurely cached in the meantime.

Kicking or banning someone from an e2e channel automatically triggers a key rotation from
whichever device performed it, if that device holds the key; otherwise `bch` tells you that
a channel mod or admin should run `/e2e rotate`. Rotating needs channel mod or higher, so a
mod's kick or ban rotates too, and a mod can also run `/e2e rotate` by hand. Rotation is
forward-only: it stops a former
member from reading anything new, but cannot retroactively protect what they already saw.

This is real protection against the hub operator, and against anyone who gets into the
hub's disk or database — but it is not magic. Who is in the channel, when, and roughly
how much they sent is still visible to the hub. Full design, the exact cryptography, and
an honest list of what it doesn't cover: **ENCRYPTION.md**.

Accounts can opt in to encrypted key backup with `/e2e backup on` in either Go TUI.
The hub stores up to 256 KiB of encoded ciphertext per account in `state.json`, counts
it toward the account's storage quota, and rate-limits requests. Preserve the hub's
`sign.key` when moving its data directory. Recovery is bound to that signing identity
and the original account.

## 8a. Peer-stored channels

```
/create notes store=peers                 messages stay on member devices, not hub disk
/create vault e2e=on store=peers          combine both: no hub disk copy and hub cannot read in transit
/settings store=peers                     switch an existing channel going forward (owner+)
/settings store=peers purge=on            also remove the hub's older stored copy (explicit, never automatic)
/settings store=hub                       switch back to hub storage going forward (owner+)
/admin set store peers                    hub-wide policy: new channels must use store=peers (server owner)
```

You can also set the hub-wide policy at start-up with `bch serve -store peers`.

In a `store=peers` channel, the hub relays messages and `fileoffer` announcements live and
signs each header with its Ed25519 key (`hub/sign.key`, mode `0600`), but **never writes
message bodies, file names, or file bytes to disk** — not to `messages.jsonl`, `files/`,
`state.json`, `audit.jsonl`, or any other file. Only the per-channel `seq` counter and
bounded header/deletion metadata (`id`, `seq`, `from`, `ts`, plus `fid`, `size`, `sha256`
for file offers, for `/del`, `/purge`, `expire`, and stream verification) are kept in
`state.json`. Returning devices catch up from whichever other member device is online
(`histreq`/`histdata`), verifying the hub's signature on every entry before displaying or
archiving it.

**Peer-stored files.** `PUT /up` to a `store=peers` channel is refused (HTTP 400); sending
a file posts a signed `fileoffer` while the file stays on the sender's device. When a
member fetches `GET /f/<fid>`, the hub asks one online holder at a time to stream it over
`PUT /pf/<tid>` and pipes it straight to the receiver in 32 KiB chunks without writing to
disk or buffering the whole file in memory, verifying size and SHA-256 on the way through.
Holder sets live in hub memory only. After a good download, the receiver announces that it
holds the file and can serve other members. When no holder is online, members get HTTP 503
(`no online device holds this file`); non-members still get the same `404 no such file` as
for an unknown id. `/del`, `/purge`, and `expire` remove file offers and stop serving them.
`max_file_mb` caps offer size, `upload_rate` limits offers and peer downloads, and
`max_uploads` caps concurrent peer streams per user (64 globally); `quota_mb` applies only
to hub-stored bytes, since peer files use zero hub disk.

**Default channel and guests.** The default channel cannot be `store=peers` while
`guest_access` is on, and `guest_access` cannot be turned on while the default channel is
`store=peers`. This keeps v1 guests working without losing replay.

**What the admin gives up:**
- No server-side message history in `messages.jsonl` or files in `files/` (and no hub-side
  search or `/me export` message/file history for those channels).
- Message and file availability depend on members' devices: history survives only while at
  least one member's device keeps a copy (in its local archive, or in memory if archiving
  is off), and a file can be downloaded only while at least one device holding it is
  online. When no online device holds a message range, returning clients see a gap notice
  (`N messages are not on any online device`) and retry when another device joins; when no
  online device holds a file, `/get` reports `no online device holds this file`.

**What the hub still sees:**
- All metadata: memberships, who is online, who sent when, sequence counts, deletions,
  file sizes/hashes/holders, `histreq`/`histdata` traffic, and peer file stream timing.
- **Message and file content in transit** unless the channel is also `e2e=on`.

**Peer storage is not encryption.** `store=peers` keeps message bodies and files off the
hub's disk; it does not stop the hub process (or an operator watching memory/traffic) from
reading messages or file streams as they pass through. Use `/create NAME e2e=on
store=peers` when you want both.

**Hub signing key.** Clients pin the hub's Ed25519 public key (`ok.hub_pub`) per hub (over
the pinned TLS connection, or trust-on-first-use on plain TCP) and refuse to connect if it
changes. Back up `hub/sign.key` with `cert.pem`/`key.pem`; if it is lost and regenerated,
each client must explicitly reset its pin with `bch -hub-key reset` (or `bch -hub-key
<new-base64-key>`).

## 9. Limits — what stops what

Three levels, most specific non-zero value wins: **server default → channel override →
user override**. Server defaults via `/admin set KEY VALUE`; channel via `/settings`;
user via `/admin mod NAME KEY=VALUE`.

| key | default | protects against |
|---|---|---|
| `msg_rate` / `msg_burst` | 5/s, burst 20 (mods 3×) | scroll flooding; repeated hits → auto-mute |
| `max_msg_kb` | 64 | giant pastes; also caps clipboard sync |
| profile upload ceiling | 16 MB in 4096 parts (fixed) | filling the hub's memory with a synced profile; the stored profile also counts toward `quota_mb`, and each save takes a `msg_rate` token |
| `upload_rate` | 30/min per user | "send 1000 files" scripts; also caps peer `fileoffer`s and peer file downloads |
| `max_file_mb` | 2048 | one upload or peer file offer filling disk or tying up a stream |
| `quota_mb` | 5120 per user (0 = unlimited) | one person filling the disk over time; charged once per unique hub-stored file, refunded on delete (peer-stored files use no hub disk and are not charged) |
| `max_uploads` | 2 concurrent per user | holding many upload or peer-file stream slots open (peer streams are also capped at 64 hub-wide) |
| upload speed floor | 256 KB/s (fixed) | slowloris uploads |
| dedup | always | the same file 1000 times = one copy, then `upload_rate` |
| `invite_rate` | 10/hour per user | invite spraying |
| `login_rate` | 5 failed/min per username (relayed attempts are counted apart: another 5), 20 failed/min per IP address | guessing one account's password from many IPs; one IP trying a few passwords against many names |
| `conn_rate` | 20/min per IP | connection storms, brute force |
| relay pool (fixed multiples) | all relayed connections together: 4× `conn_rate`, 2× each per-IP login limit, 64 open at once | abuse through a relay, where the hub sees no client IP (PUBLIC-SERVER.md §8) |
| `sessions_max` / `conns_per_user` | 10 saved / 5 simultaneous | runaway devices |
| `max_users` / `max_channels` | 500 / 200 | hard ceilings |
| `auto_mute_hits` / `auto_mute_min` | 20 hits in 5 min → 10 min | floods without a human awake |

Refusals go back to the sender with a clear reason (`rate limited`, `413 quota exceeded`,
`429 too many uploads`) and are never forwarded. Uploads are refused **before** the bytes
are sent (HTTP `Expect: 100-continue`), so a rejected 2 GB upload costs nothing.

`-public` sets `msg_rate 3` and `upload_rate 12` on a hub's first start. Flags given to
`bch serve` (`-msg-rate`, `-max-file`, `-quota`, …) override and persist the setting.

## 10. Sessions and devices

Clients store a session token, not the password. Each user can see and cut their own:
```
/sessions                     list devices (created, last seen, IP)
/sessions revoke ID           log out one device
/logout                       this device
/logout all                   every device
/passwd                       change password; signs out your other devices
/passwd keep                  change password; keep the other devices signed in
```
`/passwd` ends every other session of the account, because the usual reason to change a
password is that someone else may know it. The other devices see `session revoked:
password changed` and ask for the new password. The audit log records it as `passwd`.

Admins: `/admin mod NAME pass=NEW` resets a password and revokes all their sessions;
`/admin ban` cuts live connections immediately.

### 10.1 Account export, delete and restore

Anyone with an account can see and take their data:
```
/me                           account, server role, devices, storage, channels, and how this device connects
/me export                    download a zip of your account
/me delete                    delete your account from this hub
```
`/me export` saves to `~/backchannel/exports/<hub>-<user>-<yyyymmdd>.zip`. In the
desktop app, use **Settings → Account → Export account** and choose a new file. Both
clients save the hub's original signed ZIP, ready for `/admin restore`. The hub builds
the ZIP, then hands the client a token that downloads it once, by that account only,
within 10 minutes. The ZIP holds:
- `account.json`: name, password hash, server role, creation date, quota and rate
  settings, profile, channel memberships with roles, DMs and DM link contacts.
- `messages.jsonl`: the person's own messages and file posts that the hub still keeps
  (the last `-history` per channel), with their original times.
- `files/` and `files.json`: every file they uploaded or posted.
- `signature`: the hub's HMAC over all of the above, so a later restore can tell whether
  the file was changed. The key is `export_key` in `state.json`.

Messages from channels the person has since left are included.

Both clients check the download length and every ZIP entry before saving and preserve
existing files. Desktop caps the download at four times the hub's file size limit
advertised at sign-in, matching the size rule for restore.

It never holds a session, invite code, DM link or device key. The password hash is in it,
so treat the file like a password. On Unix, the clients create the file with owner-only
permissions.

**E2E.** Messages from encrypted channels and DMs are exported as the ciphertext the hub
stores. When enabled, the account's key backup appears in `account.json` as ciphertext
with its format and binding metadata. Reading encrypted content from the zip requires
the corresponding channel keys. An administrator restoring an account creates a new
account ID, so the old key backup stays in the export and is not installed.

`/me delete` asks the person to type their account name, then offers an export first
(`Y` by default). If that export fails, the account is not deleted. Deleting:
- signs out every device of the account;
- removes its sessions, device keys, encrypted key backup, invites, DM links, DMs and memberships;
- removes every message they sent, in every channel, and the files nobody else posted.

Each channel they owned goes to the highest-ranked remaining member; on a tie, the member
who joined first. A channel with no one else in it is deleted; the default channel is
kept. The last server owner cannot delete their account. Make someone else owner first
with `/admin mod NAME role=owner`. Once deleted, the name can be used again.

**Restore** (server admins): `/admin restore FILE`, or Manage → Server → Restore an
account. It uploads an export and recreates the account.

A person holds their own export and can edit it. The hub therefore trusts only a zip it
signed itself and that has not changed. Anything else (edited, unsigned, or from another
hub, including one rebuilt without its old `state.json`) is reported as **NOT VERIFIED**
and restores as a plain `user` with `member` roles only, no quota or rate settings, no
DMs or DM link contacts, and messages dated at the time of the restore.

A verified zip is a record of the day it was made: it brings back the memberships and
roles of that day, even ones removed since. For a verified zip:
- The account keeps the same name and password. The name must be free.
- Channels are rejoined only if they still exist.
- Messages come back with their original times; files come back through the normal dedup
  and quota checks.
- Restore never grants more than the admin doing it holds:
  - A channel role at or above the admin's own rank in that channel becomes `member`.
  - `owner` becomes `member` when the channel already has an owner.
  - Only the server owner can restore a server `admin`; anyone else comes back as `user`.
- The reply lists what came back and what was skipped. Sessions and device keys do not
  come back: the person signs in again on each device.
- Restored messages have new ids, so devices receive them with their next subscribe, the
  newest 400 per channel. That includes a newly signed-in device of the restored account.
- The zip may be up to 4 × `max_file_mb`.

## 11. Audit log and stats

```
/admin audit [N] [user=NAME] [ch=NAME]     last N entries (default 30)
/admin stats                                accounts, channels, connections, storage, unreferenced files, sign-up, relay and port mapping state (limits: /admin set)
/admin status                               the same
/admin prune                                delete files no message references any more
```
Recorded: create/delete channel, topic, invite/revoke, join/signup/add, kick/ban/unban,
mute/unmute/automute, role changes, transfers, del (others' messages), purge, settings,
useradd/userban/usermod, server settings, prune, failed logins. Members cannot read it.
Anything that happens in a DM is recorded as actor `system` with the detail `dm created`
or `in a dm`, and no user or channel name.
On disk: `hub/audit.jsonl`, one JSON object per line, never rewritten.

## 12. Server settings reference (`/admin set`)

The hub owner can change all settings. Server admins can set `ext_policy`.

| key | values | meaning |
|---|---|---|
| `registration` | `invite` / `admin` / `open` | who can create accounts (§5) |
| `allow_user_channels` | on/off | may ordinary users `/create`? |
| `default_channel` | channel name | where guests and admin-created users land (cannot be `store=peers` while `guest_access` is on) |
| `guest_access` | on/off | accept `-token` / v1 clients (cannot be turned on while `default_channel` is `store=peers`) |
| `legacy_token` | text or `new` | the guest token |
| `store` | `hub` / `peers` | default `hub` (either allowed); `peers` makes `store=peers` the only choice for new channels and blocks switching channels to `hub` (§8a). Same as `bch serve -store` |
| `max_users`, `max_channels` | numbers | ceilings |
| `ext_policy` | `any` (default), `none`, or comma-separated IDs | local process extensions allowed to run in the Go clients |
| `public_addr` | `HOST` or `HOST:PORT`, `-` to clear | the address people outside your network use; goes first in invite links. Same as `bch serve -public-addr` |
| `portmap` | on/off (default: on with `serve -public`, else off) | ask the router to forward the chat and file ports (PUBLIC-SERVER.md §9). Needs TLS. Takes effect at once; `off` removes the mappings. Same as `bch serve -portmap` |
| `typing` | on/off (default on) | relay typing indicators. `off` drops every `typing` frame at the hub. Each person can also turn them off for their own device with `/typing off`. The hub sees who is typing where, in e2e channels and DMs too, though never what. Clients are told when it is off, and `/typing` says so |
| all limit keys from §9 | | server defaults |

`/admin set` with no arguments prints everything.

The relay is not set here. It is a start-up choice on the hub machine, `bch serve -relay`
and `-relay-secret-file`, after `bch relay init` (PUBLIC-SERVER.md §8). A device that
connects through it shows `relay` in place of an IP address in `/sessions` and the audit
log.

Set `/admin set ext_policy none` to stop all process extensions in connected Go
clients, or use a list such as `/admin set ext_policy addr-provider,toolbox`.
Clients receive the policy when they sign in and when it changes. Enforcement is
local to the client. A modified client can ignore it. See
[EXTENSIONS.md](EXTENSIONS.md) for capability and installation details.

## 13. Common situations

**Someone leaves the group.** `/admin ban NAME` (hub-wide) or `/kick NAME` from specific
channels. Nothing else needs to change — no shared secret to rotate. If they had the
guest token, `/admin set legacy_token new`.

**I forgot the owner password.** On the hub machine: stop the hub, `bch serve -reset-owner`,
start it again. (It rewrites `state.json`, so the hub must not be running.)

**A user forgot theirs.** `/admin mod NAME pass=TEMPORARY` and tell them to `/passwd`.

**Lock the hub down.** `/admin set registration admin`, `/admin set guest_access off`,
`/admin set allow_user_channels off`. Existing invite codes with sign-up stop creating
accounts immediately.

**A channel got too chatty.** `/settings msg_rate=1` there, or `/settings expire=1d` so
it cleans itself.

**Disk is filling up.** `/admin stats` shows totals and unreferenced files; `/admin prune`
removes the latter; `/admin users` shows who holds what; lower `quota_mb` or set
`expire` on the noisy channels.

**Move the hub to another machine.** Copy the whole `hub/` directory (`state.json`,
`messages.jsonl`, `audit.jsonl`, `sign.key`, `files/`, and `cert.pem`/`key.pem` if TLS). Clients
reconnect to the new address; sessions and signing-key pins stay valid because they live in `state.json` and `sign.key`.

## 14. Data layout and backups

```
~/backchannel/hub/
  state.json        export signing key, users (hashed passwords), channels and DMs, memberships, bans, invites, DM links (hashed), sessions (hashed), settings, peer-channel seq/deletion metadata
  messages.jsonl    messages and file announcements for hub-stored channels; compacted automatically (never holds store=peers message bodies)
  audit.jsonl       append-only audit trail
  sign.key          Ed25519 hub signing key (0600) for peer-stored message headers — losing it breaks every client's pinned signing key
  files/            <id>_<name> + <id>.sha256 sidecars (hub-stored channels only; never holds store=peers files)
  exports/          account exports waiting for download (10 minutes at most); emptied at start
  cert.pem key.pem  TLS identity (-tls/-public) — losing these changes the fingerprint every client pinned
  relay.id relay.secret  written by `bch relay init`; the secret authenticates this hub to its relay
```
Back up the directory as a whole. `state.json` is rewritten atomically (temp file +
rename), so a copy is always a consistent snapshot. The hub also saves on Ctrl-C.

## 15. Honest limits

- The hub operator can read everything in an ordinary channel. Use `e2e=on` (§8) for a
  channel that shouldn't be readable by the hub — and read ENCRYPTION.md for what even
  that does and doesn't cover.
- Server admins count as a member of every channel, e2e ones included — they can `/join`
  freely, appear in `/e2e status`'s peer list, and can send a `keyreq` that a peer
  answers the same as anyone else's. e2e channels are not carved out from server-admin
  oversight; choosing who gets that role is what actually limits this, which is also why
  only the owner can appoint one.
- Mods can probe whether a username exists via `/add NAME`. Members cannot.
- Admins can't see DMs through `bch`, but whoever runs the hub can read the files on its
  disk. A DM made with `e2e=off` is stored in plain text in `messages.jsonl` like any
  ordinary channel, and the member list in `state.json` says who talks to whom in every
  DM, encrypted or not.
- Self-destruct is housekeeping, not a security boundary (§7).
- Peer storage (`store=peers`, §8a) keeps messages and files off hub disk, not unreadable
  in transit; combine with `e2e=on` when the hub itself should not see plaintext.
