# backchannel — Running a Public Hub

How to put a hub on the internet so people outside your LAN can join, and what protects it
once it's there. Day-to-day administration (roles, invites, moderation, limits) is in
ADMIN-GUIDE.md; this document is about the machine and the network.

---

## 0. Which option?

| You want | Use |
|---|---|
| Only *your own* devices, anywhere in the world | **Tailscale** (or any WireGuard/ZeroTier overlay). Install on each device, use the hub's `100.x.y.z` IP. Zero exposure to the internet, encrypted, no port forwarding. `-tls` not needed. |
| A group of people, permanent | **VPS + `bch serve -public`** — this document. |
| A hub at home behind a router that supports port mapping | `bch serve -public`: the hub asks the router for the two ports (§9). |
| A hub at home or work behind a router you can't open | **Your own relay** on Cloudflare's free plan (§8). |
| One-off session with someone | `cloudflared`/`ngrok` TCP tunnels. Fiddly (two ports, hostnames change each run). |

## 1. Security model — read this first

A public hub has four layers. Each stops a different attack.

**1. TLS with fingerprint pinning (`-tls` / `-public`).** The hub generates a self-signed
certificate on first start and prints its SHA-256 fingerprint. Clients pin that fingerprint —
either you give it to them (`-fingerprint`), or they accept it on first connect and it's
saved (trust-on-first-use, the SSH model). If anyone later sits between a client and the
hub with a different certificate, the client **refuses to connect** and shows both
fingerprints. No domain name or certificate authority is required; a bare IP is fine.
Everything — passwords at login, messages, files, clipboard — is encrypted in transit (TLS 1.3 only).

**2. Accounts.** Every person has their own username and password (PBKDF2-SHA256, 600k
rounds). New passwords must be 10+ characters and not on a 4,000-entry common-password
list (ADMIN-GUIDE.md §5.3). Clients keep a revocable session token, never the password,
sealed with a key in the OS secret store. Failed logins are rate-limited **per username**
(5/min) and **per source IP** (20/min), and new connections are rate-limited per source IP,
so an attacker can neither walk through one account's passwords nor try a few common
passwords against every name from one address. Removing a person is `/admin ban NAME` — nothing else changes.

**3. Unlisted channels.** You cannot see, join, or confirm the existence of a channel you
were not invited to. Invite codes have ~60 bits of entropy, limited uses and an expiry.

**4. Rate limits and quotas, per account.** What a member (or a stolen session) can do to
the server. See §4.

What this does **not** do: end-to-end encryption. The hub sees plaintext. If the hub
machine is compromised, so is everything on it.

## 2. Deploy on a VPS (Ubuntu/Debian, ~10 minutes)

Any $4–6/month VM works (Hetzner, DigitalOcean, Vultr, Linode, Oracle free tier).

```sh
# on the VPS
sudo mkdir -p /var/lib/backchannel
# upload dist/bch-linux-amd64 (scp), then:
sudo mv bch-linux-amd64 /usr/local/bin/bch && sudo chmod +x /usr/local/bin/bch
sudo useradd -r -m -d /var/lib/backchannel -s /usr/sbin/nologin bch

# first run, interactively, to see the owner password + fingerprint
sudo -u bch BCH_DIR=/var/lib/backchannel bch serve -public -public-addr hub.example.com
```
`-public-addr` is the address people will use: a DNS name or the VPS's public IP, with
`:PORT` if it isn't 7777. It is saved, so later starts don't need it. It goes first in
every invite link (ADMIN-GUIDE.md §5.1). Change it later with `/admin set public_addr`.
You'll see:
```
  tls: true
  fingerprint: DC:CB:53:A5:…:98:57
  public address (first in invite links): hub.example.com
  ★ owner account created —  username: owner   password: k3J9mQvT2xPb7n
  guest access: off (accounts only)
  (public) bch -hub tls://<YOUR-PUBLIC-IP>:7777 -user NAME -fingerprint DC:CB:…
  firewall: allow TCP 7777 and 7778 inbound
```
Write the password down, Ctrl-C, then install it as a service:

```sh
sudo tee /etc/systemd/system/backchannel.service >/dev/null <<'EOF'
[Unit]
Description=backchannel hub
After=network-online.target
Wants=network-online.target

[Service]
User=bch
Environment=BCH_DIR=/var/lib/backchannel
ExecStart=/usr/local/bin/bch serve -public
Restart=always
RestartSec=2
KillSignal=SIGINT
# hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/backchannel
PrivateTmp=yes
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now backchannel
sudo systemctl status backchannel        # running?
sudo journalctl -u backchannel -f        # live log
```
The hub saves its state and removes any router mappings (§9) on SIGINT and on SIGTERM, so
`KillSignal=SIGINT` is not required. A VPS with a public address has no router to ask:
add `-portmap off` to `ExecStart` once, or the hub keeps retrying and `/admin status`
shows the failure.

**Firewall** — open only the two TCP ports (discovery UDP 7779 is LAN-only and should stay closed):
```sh
sudo ufw allow 7777/tcp
sudo ufw allow 7778/tcp
sudo ufw enable
```
Also open them in the cloud provider's own firewall/security group if it has one.

**Connect from anywhere:**
```sh
bch -hub tls://203.0.113.10:7777 -user owner -fingerprint DC:CB:…
```
Change the owner password immediately (`/passwd`). After the first run, `bch` alone reconnects.

### Managing the service
```sh
sudo systemctl restart backchannel
sudo systemctl stop backchannel
sudo journalctl -u backchannel --since today
sudo -u bch BCH_DIR=/var/lib/backchannel bch serve -reset-owner    # while stopped: new owner password
```

### Where things live on the server
```
/var/lib/backchannel/hub/
  state.json        accounts (hashed passwords), channels, bans, invites, sessions (hashed), settings
  messages.jsonl    messages and file announcements
  audit.jsonl       who did what
  files/            uploads (+ .sha256 sidecars used for dedup)
  cert.pem key.pem  the TLS identity — back these up; losing them changes the fingerprint
  relay.id relay.secret  with a relay (§8): this hub's id and secret
```

## 3. Distributing access

Each person needs three things: **address, fingerprint, and either an invite code or an
account**. An invite link carries all three. `/invite` inside a channel prints one
(ADMIN-GUIDE.md §5.1):

```
bch://join?c=k7Qz-9mPd2&fp=DC:CB:53:…&a=hub.example.com:7777
```
Send it through something already secure (Signal, in person, a password-manager share).
They run `bch join '<link>'`, or paste it into setup, and choose their own username and
password. Because the fingerprint is in the link, their first connection is already
pinned; nothing is trusted on first use.

The same thing by hand, without a link:
```sh
bch -hub tls://hub.example.com:7777 -invite k7Qz-9mPd2 -user THEIRNAME -fingerprint DC:CB:53:…
```
Without `-fingerprint` they can still connect and will pin whatever they see first: fine if
nobody is attacking at that moment, but the fingerprint removes the guess. Windows users:
same command, `bch.exe` on PATH (WINDOWS-SETUP.md).

## 4. Limits — what `-public` sets and how to tune

Limits are keyed by **account** (guests by nick, connections by IP) and enforced by the
hub. `-public` on a hub's first start sets `msg_rate 3` and `upload_rate 12`; everything
else keeps the defaults. Change any of them live with `/admin set KEY VALUE` (owner) or
at startup with the matching flag.

| setting | default (`-public`) | stops |
|---|---|---|
| `max_msg_kb` | 64 | giant pastes filling everyone's scrollback |
| `max_file_mb` | 2048 | disk exhaustion by one upload |
| `quota_mb` | 5120 per user | disk exhaustion by one person over time |
| `msg_rate` (burst 20) | 3/s | message spam / scroll flooding; repeat offenders auto-muted |
| `upload_rate` | 12/min | "send 1000 files" scripts |
| `max_uploads` | 2 concurrent | holding slots open |
| `conn_rate` | 20/min per IP | brute force, reconnect storms |
| `login_rate` | 5 failed/min per username (counted apart for the relay, §8) | password guessing across IPs |
| `invite_rate` | 10/hour per user | invite spraying |
| dedup | always | "the same file 1000 times" — stored once, then rate-limited |

Refused actions return a clear error to the sender and are never forwarded. Uploads are
refused **before** the bytes are sent (`Expect: 100-continue`), so a rejected 2 GB upload
costs nothing. Uploads slower than ~256 KB/s are dropped so a client can't hold a slot open forever.

Example for a chattier group with small files:
```
ExecStart=/usr/local/bin/bch serve -public -msg-rate 10 -max-file 200 -upload-rate 30
```

## 5. Operations

**Someone left / misbehaves:** `/admin ban NAME [days] [reason]`. Their connections drop
immediately and logins are refused. No secrets to rotate.

**A device was stolen:** the user runs `/sessions` and `/sessions revoke ID` from another
device, or `/logout all`; an admin can `/admin mod NAME pass=NEW` (revokes all their sessions).

**Prune old files:** `/admin prune` removes files no message references any more. Set
`/settings expire=30d` on busy channels so they clean themselves.

**Back up:** the whole `/var/lib/backchannel/hub` directory. `state.json` is rewritten
atomically, so that individual file is never left truncated; take a filesystem snapshot or
stop the hub if you need a point-in-time-consistent backup of the whole directory.
`cert.pem`/`key.pem` matter most — restoring without them means every client sees a
fingerprint change and must re-pin.

**Reinstall / new certificate:** tell users the new fingerprint; they reconnect with
`-fingerprint NEW` (the error they see tells them this). Changing an existing pin drops the
saved sign-in, so they log in again: a session is never sent to a certificate other than
the one it was issued under.

**Upgrade:** replace the binary, `systemctl restart backchannel`. Clients reconnect within
seconds and replay anything they missed. Sessions survive restarts.

**Monitor:** `curl -sk https://IP:7778/` (no auth) prints connection, channel and message
counts; `/admin stats` inside the app has the rest.

## 6. Home hosting instead of a VPS

Possible: `bch serve -public` on the Mac. It asks the router to forward TCP 7777–7778
itself (§9); if the router refuses, forward them by hand, and use a dynamic-DNS name. Same security properties. The trade-offs: your home IP takes inbound
traffic from whoever has the address, your upload bandwidth becomes the hub's download
bandwidth for everyone, and it's down when the Mac sleeps. Fine for a few trusted people;
a VPS is better for anything larger.

### Hosting over Tailscale

On the hub machine, connect Tailscale and run `tailscale ip -4`. Start the hub
with that IP as the advertised address, for example:

```sh
bch serve -public -portmap off -public-addr 100.64.0.2:7777
```

For an existing TLS hub, use `/admin set public_addr 100.64.0.2:7777` to
advertise the address in new invites. `/invite` puts it first in the link's
`a=` list and includes the hub certificate fingerprint. Allow the intended
tailnet clients to reach TCP 7777 for chat and 7778 for files, using the
corresponding ports if you changed the defaults. The hub listens on all
interfaces, so use the host firewall to restrict access if you want
tailnet-only connections.

Clients can join from the invite directly. The optional
[Tailscale extension](examples/extensions/tailscale/README.md) adds status
and peer-derived routes in the Go terminal client after its first connection.

## 7. Threat checklist

| Threat | Covered by |
|---|---|
| Eavesdropping on the internet | TLS 1.3 |
| Certificate swap / MITM | fingerprint pin — client refuses |
| Password guessing | 10+ characters, common-password list, per-username and per-IP failed-login limits, per-IP connection limit, 600k-round PBKDF2 |
| Stolen laptop | session tokens are revocable and sealed with a key in the OS secret store; passwords are never stored client-side |
| Password known to someone else | `/passwd` signs out every other session of the account |
| Message flood | `msg_rate`, `max_msg_kb`, auto-mute |
| File flood / disk fill | `upload_rate`, `max_file_mb`, `quota_mb`, dedup, upload speed floor |
| Slowloris / half-open connections | 10 s hello deadline, 15 s header deadline, keepalive, per-user connection cap |
| Malicious file names (`../../etc/passwd`) | names sanitized to a basename; files stored under a random id |
| Enumerating channels or users | identical errors for "doesn't exist" and "not yours"; no directory; unguessable invite codes |
| One member misbehaving | kick / ban / mute per channel; hub-wide ban; audit log |
| Hostile or compromised relay (§8) | it carries TLS it cannot read; a client checks the pinned certificate before sending anything. It can still delay or drop traffic, and sees timing, sizes and addresses |
| Abuse through the relay | one shared limit pool for relayed connections, separate from every direct address; a cap on open streams (§8). **Not covered:** someone who knows the hub id can keep all 64 streams busy (§8) |
| A hub opened to the internet by mistake | port mapping (§9) is off without `-public` unless the owner turns it on, and refused without TLS |
| A hostile machine on the hub's LAN posing as the router | mapping replies are accepted only from the default gateway's address; a router that lies about its outside address only puts a dead entry in invite links, which the fingerprint check rejects |
| Hub operator reading messages | **not covered** — inherent to a relay with server-side history |

## 8. The relay: a hub behind a router you cannot open

The hub keeps one outbound connection to a small Cloudflare Worker that you deploy to
your own account (the code and deployment steps are in `relay/`). A client that cannot
reach the hub's addresses connects to the Worker, and the Worker pipes its bytes to the
hub. Nobody opens a port. The relay is not a VPN and not a second server: accounts,
history and files stay on the hub.

**Set up.** On the hub machine:

```sh
bch relay init                 # add -dir D if the hub uses one
```
It creates a hub id and a random secret in `<hub dir>/relay.secret` (mode 0600), and
prints the two steps with your values filled in:

```sh
wrangler secret put RELAY_SECRET_<hub id> < /path/to/relay.secret     # in relay/
bch serve -public -relay wss://YOUR-WORKER.workers.dev
```

| flag | |
|---|---|
| `-relay URL` | the Worker's address, `wss://HOST` with no path. Saved. `-relay off` stops using it. `ws://` is accepted for the same machine only (testing) |
| `-relay-secret-file PATH` | the secret file, when it is not `<hub dir>/relay.secret`. The path is saved; the secret is never copied into `state.json` or printed |

The relay needs TLS on the hub (`-tls` or `-public`). Without it the hub starts, does not
connect to the relay, and says why. The banner and `/admin status` show the state: `connected`,
`down: <reason>`, or `NOT RUNNING — <reason>`. A 401 means the Worker has a different
secret for this hub id, or the hub's clock is wrong.

One Worker can serve several hubs. Run `bch relay init` once for each and set one
`RELAY_SECRET_<hub id>` per hub. `bch relay init -force` makes a new id and secret; old
invite links then point at the old id, and devices learn the new one the next time they
connect directly.

**What people do.** Nothing. Invite links made while the relay runs include it. Devices
that were already set up learn it from the hub the next time they connect (PROTOCOL.md
§1.1), so connect each one once by a direct path before relying on the relay, or send it
a new link. The status bar and `/me` show the path in use: `lan`, `direct`, `relay` or
`tailscale` (an address in Tailscale's ranges).

Just after a restart, a hub using port mapping does not know its public address until
the router answers, and cannot list it. Devices therefore keep a public address they
learned before when the hub's list leaves it out (at most four, for 7 days each). It is
only ever used with the pinned fingerprint. A device that has not learned a *new* public
address gets it at its next connection after the mapping succeeds.

A client tries direct addresses first and the relay alongside them, and keeps whichever
completes the pinned TLS handshake first. It does not probe in the background: a device
that connected through the relay stays on it until it reconnects. While you are on
another network, a LAN address in your saved list may belong to someone else's machine;
it receives a TLS handshake and nothing else. Its certificate is not reported as a
changed hub certificate: only the configured hub address and the relay can raise that
warning.

**What the relay sees.** TLS records: when, how much, and the IP addresses of the hub and
of clients. It also learns the hub id. It does not see passwords, tokens, messages, file
names or file contents, and it cannot impersonate the hub, because clients pin the hub's
certificate.

**Limits.** The hub cannot see a relayed client's IP address, so all relayed connections
share one pool, recorded as `relay` in the audit log and `/sessions`:

| | direct, per IP | relayed, all together |
|---|---|---|
| new connections (`conn_rate`) | 20/min, burst 10 | 80/min, burst 40 |
| failed logins (`login_rate` × 4) | 20/min | 40/min |
| sign-up attempts (`login_rate`) | 5/min | 10/min |
| failed logins to one username (`login_rate`) | 5/min, all direct addresses together | 5/min, counted separately |
| open at once | — | 64 connections |

A username has two failed-login counters, one for direct connections and one for the
relay, so someone who only has the hub id cannot lock a user out of logging in directly.
The price is that one password can be guessed at 2 × `login_rate` a minute in total
instead of `login_rate` (each counter also allows that many at once after a quiet spell).
An attempt is counted before its password is checked and the count is given back on
success, so guesses sent at the same time get no more. The same holds for the per-IP
counters. Per-account limits apply as usual. The pool
means abuse through the relay cannot use up anything a direct or LAN client needs, and
cannot get more than a few addresses' worth of attempts. The cost: while someone floods
your relay, other people's new relayed connections and password logins can be refused.
Sessions already connected stay connected. If that happens, `/admin status` shows how
many announcements were refused; `bch serve -relay off` closes the door.

**Slow receivers: a risk not yet verified.** The Worker does not slow a sender down to
the receiver's pace. A large transfer to a device on a slow link may queue in the
Worker's memory and, if large enough, get it restarted, which drops every relayed
connection to your hub. This has not been measured. If relayed connections drop during
big file transfers, this is a likely cause (`relay/README.md`).

**The client end is open.** Opening a stream needs no authentication: the Worker cannot
check a `bch` password, and the hub only sees the stream after it exists. Anyone who knows
the hub id, which is in every invite link, can open streams and keep all 64 occupied, so
that nobody else can connect through the relay while they keep at it. They learn nothing
and cannot log in without an account: a stream that does not finish the TLS handshake and
send its login within 10 s (a file request within 15 s) is closed. They can also use up your Cloudflare account's daily
quota. Direct connections are not affected. To get rid of them, `bch relay init -force`,
set the new secret, delete the old one (`wrangler secret delete`), and send new links.

**Cost.** The Worker runs on your Cloudflare account; `relay/README.md` has the free
plan's limits and an estimate of daily use. Files travel in messages of about 60 KiB. A
device that cannot reach the hub by any path tries the relay at most twice a minute.

**A device that disappears.** If a relayed device loses its network without closing the
connection, the relay may not notice for a long time. Until the hub or the relay drops
it, it shows as online and counts toward `conns_per_user` and the 64 open connections.
The hub ends a relayed connection that has sent nothing for 12 hours. An idle `bch`
sends a ping every 2 minutes (below), so it stays; one that has only received for 12
hours without sending anything is dropped and reconnects at once, and others in its
channels see it leave and join. Direct connections have no such limit (TCP keepalive
finds a dead one).

**A hub that disappears.** A client's connection to the relay stays up when the hub's
machine sleeps or loses its network. So a relayed `bch` that has heard nothing for 2
minutes pings the hub through the relay, and if nothing arrives within 30 s it drops the
connection and tries all its paths again. Worst case it shows "connected" for about two
and a half minutes after the hub has gone, and a message typed in that time is lost.
Each ping and its answer are two messages on your Worker (`relay/README.md`).

## 9. Port mapping and IPv6

**Port mapping** asks the router to forward the hub's chat and file ports (TCP 7777 and
7778, or `-port` and the one above) to this machine. The hub tries PCP, then NAT-PMP, then
UPnP-IGD. LAN discovery (UDP 7779) is never mapped.

| | |
|---|---|
| default | on with `-public`, off otherwise |
| set | `bch serve -portmap on\|off`, or `/admin set portmap on\|off` (owner). Either is saved and from then on wins over the `-public` default |
| needs | TLS on the hub. A plaintext hub is never mapped |
| result | printed after the banner when the router answers, and in `/admin status`: outside address, ports, protocol and expiry, or why it failed |

> A hub you already run with `-public` at home now asks its router to open both ports at
> start. Start it with `-portmap off` if you do not want that.

The hub does not wait for the router before accepting connections. It asks for a one-hour
mapping and renews it at half the lifetime the router granted, at most once a minute. A
failed request is retried after 1 minute, doubling to 1 hour. On `portmap off`, Ctrl-C or
SIGTERM it asks the router to remove both mappings and waits a few seconds at most.

- **Same ports or nothing.** Clients take the file port to be the chat port plus one, so
  the hub asks for its own port numbers outside and removes a mapping the router placed on
  other ones.
- **Double NAT and carrier-grade NAT.** If the router's outside address is itself private
  or in 100.64.0.0/10, the status says so and the address is not put in invite links.
- **Permanent leases.** Some UPnP routers only make mappings that never expire. The hub
  accepts one and does not renew it. It is removed on a clean stop. If the hub is killed
  or loses power the mapping stays on the router; if the router restarts, the mapping is
  gone until the hub restarts or you set `portmap` off and on.
- **After a crash**, a PCP router can refuse a new mapping of the same port until the old
  one expires. The hub then tries the other two protocols.

**IPv6.** A TLS hub that listens on IPv6 puts up to two of the machine's global IPv6
addresses in invite links and tells connected clients about them. This needs no setting.
The hub does not open IPv6 firewall holes in the router: many routers block inbound IPv6
until you allow it. Where the system rotates temporary addresses, a listed one can stop
working; clients pick up the current list the next time they connect.

**What is not verified.** Port mapping has been tested against stand-in gateways on
loopback only, never against a real router. The default-gateway lookup on Linux and
Windows is tested against sample output, not run on those systems. No IPv6 address from a
link has been connected to from outside the hub's network.

