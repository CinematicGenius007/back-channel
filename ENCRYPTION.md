# backchannel — End-to-End Encrypted Channels

What `e2e=on` actually buys you, how it works, and what it does not protect against.
Read this before you rely on it for anything sensitive.

---

## 1. The property

In an ordinary channel, the hub sees everything: message text, file contents, file
names. Transport is encrypted (`-tls`), but the hub operator — or anyone who compromises
the hub — can read it all.

In an end-to-end (e2e) channel, the hub sees only ciphertext. Messages, file contents,
and file names are sealed on the sending device and opened only on receiving devices
that hold the channel's key. The hub relays wrapped keys between devices and can store
an optional encrypted account backup. Neither path gives the hub the plaintext key.

What the hub still learns, because a relay with server-side history inherently learns
it: who is in the channel, who is online, roughly how large each message or file is
(ciphertext is the plaintext size plus 28 bytes), and when everything happened. If that
metadata matters to you, it is not hidden by this feature — see §7.

For a reply, the hub also sees the `re` field, a plaintext message ID that links the
reply to another message in the same channel. Clients take the quoted line from locally
decrypted text. They send the ID and the encrypted reply body, and never send the
quoted text.

## 2. Using it

```
/create incident-room topic here e2e=on
```
`e2e` can only be set at creation. There is no `/settings e2e=on` for an existing
channel, because the hub has no key to retroactively protect history that already
passed through it in the clear — starting fresh is the only honest option.

Bring people in the normal way:
```
/invite
/add NAME
```
A newly joined device does not have the key yet. It asks for it automatically; any
other device that already holds it and is online answers automatically. You'll see:
```
— 🔒 waiting for the channel key — /e2e status
— 🔓 channel key received for #incident-room
```
usually within a second, since the request-and-answer happens over the same connection
you're already on. If nobody who holds the key is online, nothing bad happens — the
channel just stays locked for you until someone is.

```
/e2e status      what epoch, do I have the key, my device's fingerprint
/e2e rotate      generate a new key and hand it to everyone online now (channel mod+; either person in a DM)
/e2e reshare     re-send the *current* key to everyone online (no new epoch)
/verify NAME     show a member's device fingerprint(s), for comparing out of band
/verify NAME FP  mark that fingerprint as checked (on this device only)
/unverify NAME FP  remove the mark
```
In the app TUI, `/verify` with no name (or Manage → Security → Verify devices) opens a
screen listing this device's fingerprint and every other device online in the channel,
each marked *verified* or *not verified*; Enter or a tap toggles the mark by running the
commands above. A mark is stored in this device's `config.json` as user + fingerprint, so
it follows the key, not the device name: if a colleague's laptop generates a new identity,
its new fingerprint shows as not verified until you compare it again. Marking checks with
the hub that one of that person's online devices really has the fingerprint you typed, so
a typo can't mark a key nobody holds. Marks are never sent to the hub or to other devices.
`/e2e rotate` runs automatically after `/kick` or `/ban` in an e2e channel, from
whichever device performed it — see §5.

**Direct messages** are end-to-end encrypted by default; `/dm NAME e2e=off`, given when
the DM is first created, makes a plain one. The device that creates the DM generates the
key, and the other person's device asks for it as above, so both have to be online at the
same time once for live exchange. Either person can rotate the key (§5). If every copy
of the old key is lost, `/e2e rotate` starts a new key for future messages. The hub knows
who has a DM with whom.

One-shot `bch send` works too, but only from a device that has already opened the
channel at least once in the interactive app (so it has a saved key). Otherwise it
refuses outright rather than silently sending plaintext:
```
error: #incident-room is end-to-end encrypted and this device has no saved key for it —
open it once in the bch TUI so it can receive the key, then try again
```

## 3. Trust model: device identities, not accounts

Every **device**, not every account, has its own long-term key pair (X25519), generated
the first time `bch` runs and kept with the device's session token and channel keys in
`secrets.bin`. That file is sealed with AES-256-GCM under a key held by the OS: the
login keychain on macOS, DPAPI for the Windows user, the Secret Service on Linux. Where
none is available, the key sits in `secrets.key` (mode 0600) next to it, and `bch secrets
status` says so. There is no passphrase: anything running as you on that machine can ask
the OS store for the key, the same as it could read the files. Logging in as the same person on a second computer does not carry the
private key over; that computer generates its own identity and asks for the channel
keys it needs, the same way any new member's device would.

A saved channel key belongs to one channel, not to its name. The device files it under the
name plus the channel's `uid` from the hub, so a channel deleted and created again under
the same name (or a DM with someone who deleted their account and signed up again) starts
with no key and asks for one. Keys saved by name only, by a version before this, are bound
to the first channel of that name the device sees, once. If the name was already reused
before that first sight, and the device has no local archive recording the old channel,
the old key is bound to the new one: `/e2e rotate` from a device holding the right key
replaces it.

This means:
- **Losing a device** means whatever channel keys were on it are gone with it, along
  with everything else on that machine (session token, clipboard state). Rotate the
  e2e channels it had access to (§5) if that matters.
- **A copied data folder** (a backup, a synced `~/backchannel`) doesn't carry working
  keys to another machine: the key that opens `secrets.bin` stays in the first machine's
  OS store. The copy logs in again and asks for channel keys like a new device.
- **A stolen laptop** that was logged in can still read the channels it had keys for,
  same as it could read your other sessions — the account being remote-logged-out
  (`/logout all`, or an admin ban) stops it from talking to the hub again, but does not
  reach into local storage. Rotate affected channels.
- **`/verify NAME`** exists for the same reason SSH and this project's own TLS pinning
  show a fingerprint: a public key is safe to publish, but *which* public key actually
  belongs to your colleague's laptop is a question only you and them can answer, over a
  channel you already trust (in person, a call, a Signal message). The hub could in
  principle hand a requester a forged directory entry: nothing here defends against that
  by itself, only mutual verification does.

## 4. How the key gets from one device to another

```
 device B (needs the key)                hub                    device A (has the key)
 ─────────────────────────                ───                     ──────────────────────
 {"t":"keyreq","ch":…,"epoch":1} ───► relay to every other device ───► {"t":"keyreq", from_user, from_dev, from_pub}
                                       currently subscribed to #ch
                                                                        wrap key to from_pub (ECDH + AES-256-GCM)
 {"t":"keyshare", to_user, to_dev, ◄─── relay only to that ◄────── {"t":"keyshare", ch, epoch, from_pub, wrapped}
  from_pub, wrapped}                    (user, device)
 unwrap with own priv key + from_pub
```
- **ECDH** (Elliptic-Curve Diffie-Hellman over Curve25519, `crypto/ecdh` in the Go
  standard library) lets device A and device B derive the same shared secret from A's
  private key + B's public key, or B's private key + A's public key — without either
  ever transmitting a private key. That shared secret, hashed together with the channel
  name, becomes a one-time wrapping key.
- The 32-byte channel key is sealed under that wrapping key with **AES-256-GCM**
  (authenticated encryption: tampering is detected, not silently accepted).
- The hub's part is exactly two `if` statements: relay a `keyreq` to other subscribers
  of that channel, relay a `keyshare` to the one specific (user, device) it names. It
  never touches the plaintext key, the wrapped bytes, or the shared secret. It does
  enforce that both the requester and the person answering are *currently members* of
  the channel — someone kicked or never invited gets nothing, even if they still know
  the channel's name.
- Live key delivery requires two **currently connected** devices. The hub never stores
  or replays `keyreq` or `keyshare`. A new device can wait for a peer or use an account
  backup if it was enabled.

### Optional account key backup

Backup is off by default. On desktop, open Settings → Devices & keys → Encrypted key
backup to check its status, turn it on, restore keys, or turn it off. Both Go TUIs
support these commands from any channel.

```
/e2e backup on       create a backup and show the recovery code once
/e2e backup restore  enter the recovery code at a hidden prompt on the new device
/e2e backup status   check the hub's backup and whether this device can sync
/e2e backup off      delete the hub's backup and turn off sync
```

Save the recovery code when it appears. Desktop has a Copy code button. On a new
device, sign in to the same account and hub, then restore. Both clients can restore a
backup made by either client with all other devices offline. Restoring requires the
recovery code.

The client generates 256 random bits plus a 24-bit checksum and displays them as 14
groups of four Crockford base32 characters. It derives a 32-byte key with
PBKDF2-HMAC-SHA256 and 600,000 iterations, then stores that derived key in the device's
sealed `secrets.bin`. Enter the code only at the hidden prompt. The client never saves
the code or sends it to the hub.

The hub stores a versioned AES-256-GCM ciphertext blob. Its authentication binds it to
the hub's pinned signing key, account ID and name, and backup revision. Each entry
identifies a channel by name, UID and key epoch. Restoring fills missing entries and
preserves existing local keys. Devices with a newer verified revision reject older
revisions. A fresh device has no prior revision to compare, so a hub with an older
valid copy can withhold newer keys. The hub still supplies the channel directory.

An enabled device syncs when it learns a key or reconnects. It adds keys it holds for
its current encrypted channels and carries forward the keys in the backup. If a sync
fails, the next key change, reconnect, or status check retries it. Turning backup off
keeps local channel keys. Other devices stop syncing when they discover the deletion.
Backup covers channel keys. Message and file availability still depends on hub history,
local archives, or online peers.

## 5. Rotation

A channel key never expires on its own. A channel mod or higher can force a new one, and
in a DM either of the two people can:
```
/e2e rotate
```
This bumps the channel's epoch (a plain integer the hub does track — it's not secret,
just a counter) and the rotating device generates a fresh 32-byte key and shares it with
everyone currently online, the same way as a normal keyshare. Devices that are offline
pick it up automatically via `keyreq` the next time they open the channel.

Old messages stay under the old key — rotation is forward-only. That is inherent to any
system without re-encrypting history (which would mean trusting the new epoch with
plaintext of everything that came before, defeating the point): if someone had a key,
they can still read what they could already read. What rotation buys you is that they
stop being able to read *anything new*.

**Kick or ban in an e2e channel rotates automatically**, from whichever device performed
the action, if that device holds the current key. This includes a mod's kick or ban.
```
— 🔒 #incident-room rotated to epoch 4 — sharing the new key with everyone online
```
If the device that kicked someone didn't hold the key itself (e.g. a server admin
moderating a channel they don't normally read), you'll see a nudge instead:
```
— ⚠ #incident-room is end-to-end encrypted — its key should be rotated: a channel mod or
  admin runs /e2e rotate
```

**A device that was offline** during a rotation keeps its old keys, so what it could read
stays readable. When it reconnects it asks for the current key and gets it once a device
holding that key is online. It asks only for the current epoch: if the key was rotated two
or more times while it was away, messages sent under the epochs in between stay locked on
that device.

**Two rotations at once** each get their own epoch from the hub, in the order the requests
arrive. Each rotating device makes and shares the key for its own epoch, online devices end
up holding both, and everyone sends under the later one. A device that was offline gets only
the later key, as above.

## 6. Messages and files, precisely

- **Text**: `AES-256-GCM(key, nonce, plaintext)`, nonce random per message, associated
  data = channel name + epoch (so ciphertext from one channel or epoch cannot be
  replayed into another and still verify). Stored on the wire as base64; the ~33%
  base64 overhead plus the 28-byte nonce+tag counts against the hub's per-message size
  limit, so very long messages in an e2e channel hit that ceiling slightly sooner than
  in a plain one.
- **Files**: the same AES-256-GCM construction over the whole file in one seal, plus the
  file name sealed the same way as a short text message, with each `/` of the base64
  replaced by `_` (the hub keeps only what follows the last `/` of an upload name;
  standard base64 never contains `_`, so the receiver swaps it back). **The whole file is held in
  memory on both ends** while this happens — simpler and still fully correct (AES-GCM's
  safe limit for one seal is far beyond anything this tool's `max_file_mb` allows), at
  the cost of not streaming a huge encrypted upload byte-by-byte the way a plain-channel
  upload does. If multi-gigabyte files in encrypted channels become common, a chunked
  streaming cipher is the natural next step; it wasn't worth the extra complexity for a
  first version.
- **Deduplication does not cross plaintexts** in an e2e channel: two different uploads
  of the same file get different random nonces and therefore different ciphertext, so
  the hub's content-hash dedup (which hashes whatever bytes it receives, same as
  always) does not recognize them as the same file. Each copy uses its own disk space
  and quota. This is the accepted trade-off from the original design notes
  (`PHASE2-DESIGN.md` §11) for not adopting convergent encryption, which would let the
  hub confirm two files are identical — a small information leak in exchange for dedup
  that this version does not take.

- **The local archive.** Each device archives what it shows (README.md, "Archive and
  offline mode"). For an e2e channel it stores the decrypted text and file name, with the
  epoch dropped from messages, re-encrypted with AES-256-GCM under the device's archive
  key: 32 random bytes kept in `secrets.bin`, whose wrap key is in the OS secret store.
  The associated data is the channel name and the record's offset in its file, so records
  can't be moved between files or reordered unnoticed. A key rotation therefore never
  makes archived messages unreadable, and the channel key is not needed to read the
  archive. File records keep their epoch, because `/get` still downloads the hub's
  ciphertext and has to know which key opens it.
- **Messages waiting for a key** are not archived. The device records the oldest one
  (`pending_enc` in `config.json`, a message id, not a secret) and asks the hub for
  messages from there after a restart. The hub replays at most 400, so a held message
  further back than that is not recovered. Each archive is bound to the channel's `uid`,
  like the saved keys (§3).
- **Combining with peer storage (`e2e=on store=peers`).** Peer storage keeps message
  bodies and files off the hub's disk, but does not encrypt them in transit; `e2e=on`
  does. When both are enabled, the hub signs the canonical header over
  `SHA-256(ciphertext)`, `epoch` and any nonzero `re` for `msg`, and over `fid`, encrypted `name`,
  ciphertext `size`, ciphertext `sha256`, and `epoch` for `fileoffer` (PROTOCOL.md §3c).
  A returning device verifies the hub's signature before the channel key arrives, holds
  the verified frames in memory, decrypts and displays them once `keyshare` arrives, and
  keeps both decrypted plaintext (for local search and `/export`) and the signed wire
  ciphertext (`wire_text` / `wire_name`) in its encrypted local archive so it can replay
  them to other members later. For peer files in an e2e channel, what streams through the
  hub's file port is always AES-256-GCM ciphertext (never plaintext): the holder keeps the
  offer's 12-byte GCM nonce (in memory and, when archiving is on, in the channel's archive
  `index.json`), re-seals the local copy with that nonce and channel key, verifies that
  the ciphertext matches the signed `size` and `sha256` before sending a byte, and declines
  with `filenack` if the key is absent or the local file changed.

## 7. What this does not protect against

- **Metadata.** Who is in the channel, who is online, message/file sizes and timing are
  all visible to the hub regardless. If the existence of the conversation matters more
  than its contents, e2e does not hide that. A hub that uses a relay (PUBLIC-SERVER.md
  §8) adds a second observer of timing and sizes. The relay sees only the transport's
  TLS, so it learns nothing about channels or content, e2e or not.
- **A compromised device.** If a device is compromised while it holds the key —
  malware, physical access, a person you gave access who turns out not to deserve it —
  everything sent while they had it is exposed to them, going forward until you rotate,
  and everything from before whenever they choose to look. This is the same limitation
  every end-to-end system has; there is no cryptography that protects data from a device
  that is allowed to decrypt it. The local archive widens this in time: a device keeps
  the plaintext of every e2e message it has shown, under its archive key, for as long as
  the channel's retention allows (forever by default). Anyone who can unlock that
  device's secret store (its logged-in user, or malware running as them) can read that
  history without any channel key, including messages from before a rotation that
  removed them. Copying the archive files alone is not enough: they open only with the
  archive key. Set `/archive keep=30d` or `keep=off` on a channel where that matters.
- **Server admins.** They outrank every channel's own membership by design (ADMIN-GUIDE.md
  §3) — that applies to e2e channels too. An admin can join, appear as a valid peer, and
  send a `keyreq` that another member's device answers exactly as it would for anyone
  else's. There is no carve-out that keeps an e2e channel private from the hub's own
  admins; who you make an admin is the actual control here.
- **A forged directory entry.** Nothing stops a compromised hub from handing a joining
  device a public key it controls instead of the real member's, unless someone actually
  runs `/verify` and compares fingerprints out of band. The feature makes this attack
  detectable; it does not make it impossible without that step, exactly like TLS
  certificate pinning in `PUBLIC-SERVER.md`.
- **Stolen backup and recovery code.** Together they reveal every channel key in that
  backup. Anyone with those keys and the corresponding ciphertext can decrypt messages
  and files from those epochs, even after the backup is deleted.
- **Deniability and forward secrecy of device key wrapping.** The live exchange uses
  long-term device keys. A stolen device key can open saved wraps addressed to that
  device.

## 8. Reference: frames and fields

See `PROTOCOL.md` §3a for the wire-level detail. In short: `hello` carries a device's
public key (`pub`); a channel's `e2e` and `epoch` fields ride along on every `ChanInfo`;
`keyreq`/`keyshare` are the two new frame types, both un-persisted and relayed live only;
`msg`/`file` frames in an e2e channel carry an `epoch` alongside their (now opaque)
`text`/`name`, so a recipient knows which of its saved keys to try.
Account key backup uses `cmd keybackup` (PROTOCOL.md §6.6).
