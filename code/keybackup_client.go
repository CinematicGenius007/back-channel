package main

import (
	"fmt"
	"maps"
	"strconv"
	"strings"
	"time"
)

const keyBackupMaxRetries = 5

func clearKeyBackupConfig(cf *Config) {
	cf.KeyBackupKey = ""
	cf.KeyBackupHub = ""
	cf.KeyBackupAcct = ""
	cf.KeyBackupRev = 0
}

type backupBinding struct {
	hub, account, user string
}

type backupReply struct {
	backupBinding
	exists  bool
	version int
	rev     int64
	blob    string
}

func (c *client) backupHub() string {
	if pub := c.getHubSignPub(); len(pub) > 0 {
		return encodeEdPub(pub)
	}
	return ""
}

func (c *client) keyBackupReq(args map[string]string, blob string, cb func(Msg)) {
	c.rid++
	rid := fmt.Sprintf("kb%d", c.rid)
	c.waiting[rid] = cb
	if err := c.write(Msg{T: "cmd", RID: rid, Name: "keybackup", Args: args, Text: blob}); err != nil {
		delete(c.waiting, rid)
		cb(Msg{Code: codeBusy, Text: "key backup request could not be sent"})
	}
}

func (c *client) readKeyBackup(cb func(backupReply, Msg)) {
	c.keyBackupReq(map[string]string{"op": "get"}, "", func(res Msg) {
		if !res.OK {
			cb(backupReply{}, res)
			return
		}
		rev, revErr := strconv.ParseInt(res.Args["rev"], 10, 64)
		account := res.Args["account_id"]
		id, idErr := strconv.ParseInt(account, 10, 64)
		v, _ := strconv.Atoi(res.Args["v"])
		exists := res.Args["exists"]
		if revErr != nil || rev < 0 || idErr != nil || id < 1 ||
			(exists != "true" && exists != "false") ||
			(exists == "true" && (v != keyBackupVersion || rev == 0 || len(res.Text) > maxKeyBackupBytes)) {
			cb(backupReply{}, Msg{Text: "invalid key backup reply"})
			return
		}
		cb(backupReply{backupBinding{c.backupHub(), account, c.me}, exists == "true", v, rev, res.Text}, res)
	})
}

func (c *client) uploadKeyBackup(remote backupReply, key []byte, keys map[string]map[string]string, cb func(Msg)) {
	const version = keyBackupVersion
	blob, err := sealKeyBackup(key, version, remote.hub, remote.account, remote.user, remote.rev+1, keys)
	if err != nil {
		cb(Msg{Text: err.Error()})
		return
	}
	c.keyBackupReq(map[string]string{"op": "set", "v": strconv.Itoa(version),
		"expected_rev": strconv.FormatInt(remote.rev, 10)}, blob, func(res Msg) {
		if res.OK && res.Args["rev"] != strconv.FormatInt(remote.rev+1, 10) {
			res = Msg{Text: "invalid key backup revision in reply"}
		}
		cb(res)
	})
}

func (c *client) keyBackupReady(report bool) bool {
	msg := ""
	switch {
	case !c.online.Load():
		msg = "offline — connect to the hub first"
	case c.role == "guest":
		msg = "guests can't use e2e key backup — ask for an account"
	case c.legacy || !c.hubHas(capKeyBackup) || c.backupHub() == "":
		msg = "this hub doesn't support e2e key backup"
	}
	if report && msg != "" {
		c.sys(msg)
	}
	return msg == ""
}

func (c *client) keyBackupCmd(f []string) {
	sub := "status"
	if len(f) > 0 {
		sub = strings.ToLower(f[0])
	}
	if len(f) > 1 {
		c.sys("usage: /e2e backup status | on | restore | off")
		return
	}
	if !c.keyBackupReady(true) {
		return
	}
	if c.keyBackupBusy {
		c.sys("a key backup operation is already running")
		return
	}
	switch sub {
	case "status":
		c.keyBackupStatus()
	case "on", "restore":
		c.keyBackupBusy = true
		c.readKeyBackup(func(remote backupReply, res Msg) {
			switch {
			case !res.OK:
				c.finishBackup(res.Text)
			case sub == "on" && remote.exists:
				c.finishBackup("backup is already on — use /e2e backup restore")
			case sub == "on":
				c.enableKeyBackup(remote)
			case !remote.exists:
				c.finishBackup("no e2e key backup is stored for this account")
			case c.pending != nil:
				c.finishBackup("finish the current prompt before restoring a backup")
			default:
				link := c.keyBackupLink
				c.ask([]string{"recovery code:"}, func(a []string) {
					if link != c.keyBackupLink {
						c.sys("key backup restore cancelled after disconnect")
						return
					}
					c.restoreKeyBackup(remote, a[0])
				})
				c.pending.recovery = true
			}
		})
	case "off":
		c.keyBackupBusy = true
		c.keyBackupReq(map[string]string{"op": "delete"}, "", func(res Msg) {
			if res.OK {
				c.update(clearKeyBackupConfig)
				c.keyBackupDirty = false
			}
			c.finishBackup(res.Text)
		})
	default:
		c.sys("usage: /e2e backup status | on | restore | off")
	}
}

func (c *client) finishBackup(message string) {
	c.keyBackupBusy = false
	if message != "" {
		c.sys(message)
	}
}

func (c *client) keyBackupStatus() {
	c.keyBackupBusy = true
	c.readKeyBackup(func(remote backupReply, res Msg) {
		if !res.OK {
			c.finishBackup(res.Text)
			return
		}
		if !remote.exists {
			c.finishBackup("e2e key backup is off")
			return
		}
		cfg := c.snapshot()
		sync := "use /e2e backup restore to enable sync on this device"
		if cfg.KeyBackupKey != "" && cfg.KeyBackupHub == remote.hub && cfg.KeyBackupAcct == remote.account {
			sync = "sync enabled on this device"
		}
		updated, _ := strconv.ParseInt(res.Args["updated"], 10, 64)
		c.finishBackup(fmt.Sprintf("e2e key backup is on · revision %d · %s · updated %s · %s",
			remote.rev, humanSize(int64(len(remote.blob))), time.UnixMilli(updated).UTC().Format("2006-01-02 15:04 UTC"), sync))
		if c.keyBackupDirty {
			c.maybeSyncKeyBackup()
		}
	})
}

// backupLocalKeys limits new uploads to keys for the current account's visible
// channels. A data directory can contain keys left by another account or hub.
func (c *client) backupLocalKeys() map[string]map[string]string {
	keys := c.snapshot().E2EKeys
	out := map[string]map[string]string{}
	for _, ch := range c.chans {
		if ch.e2e && ch.uid != "" {
			slot := keySlot(ch.name, ch.uid)
			if eps := keys[slot]; len(eps) != 0 {
				out[slot] = eps
			}
		}
	}
	return out
}

func (c *client) deriveBackupAsync(remote backupReply, canonical string, cb func([]byte)) {
	link := c.keyBackupLink
	c.sys("deriving the key backup encryption key…")
	go func() {
		key, err := deriveKeyBackupKey(canonical, remote.hub, remote.account, remote.user)
		c.events <- Msg{T: "_ui", extAction: func() {
			if link != c.keyBackupLink {
				return
			}
			if !c.online.Load() {
				c.finishBackup("key backup cancelled after disconnect")
				return
			}
			if err != nil {
				c.finishBackup("could not derive the key backup encryption key")
				return
			}
			cb(key)
		}}
	}()
}

func (c *client) enableKeyBackup(remote backupReply) {
	display, canonical, err := genRecoveryPhrase()
	if err != nil {
		c.finishBackup("could not generate a recovery code")
		return
	}
	// Show it before the write. A disconnect can lose the reply to a successful write.
	c.ui.showRecoveryCode(display)
	c.deriveBackupAsync(remote, canonical, func(key []byte) {
		keys := c.backupLocalKeys()
		c.keyBackupDirty = false
		c.uploadKeyBackup(remote, key, keys, func(res Msg) {
			if !res.OK {
				c.finishBackup("key backup could not be enabled: " + res.Text)
				return
			}
			c.update(func(cf *Config) {
				storeBackupBinding(cf, remote.backupBinding, key, remote.rev+1)
			})
			c.finishBackup("e2e key backup enabled")
			if c.keyBackupDirty {
				c.maybeSyncKeyBackup()
			}
		})
	})
}

func storeBackupBinding(cf *Config, binding backupBinding, key []byte, rev int64) {
	cf.KeyBackupKey = encodeKey(key)
	cf.KeyBackupHub = binding.hub
	cf.KeyBackupAcct = binding.account
	cf.KeyBackupRev = rev
}

func (c *client) restoreKeyBackup(remote backupReply, code string) {
	if strings.TrimSpace(code) == "" {
		c.finishBackup("key backup restore cancelled")
		return
	}
	canonical, err := parseRecoveryPhrase(code)
	if err != nil {
		c.finishBackup(err.Error())
		return
	}
	c.deriveBackupAsync(remote, canonical, func(key []byte) {
		payload, err := openKeyBackup(key, remote.version, remote.hub, remote.account, remote.user, remote.rev, remote.blob)
		if err != nil {
			c.finishBackup("key backup restore failed — wrong recovery code or invalid backup")
			return
		}
		cfg := c.snapshot()
		if cfg.KeyBackupHub == remote.hub && cfg.KeyBackupAcct == remote.account && remote.rev < cfg.KeyBackupRev {
			c.finishBackup("key backup restore refused — the hub sent an older revision")
			return
		}
		n := c.importKeyBackup(remote, key, payload.Keys)
		c.finishBackup(fmt.Sprintf("restored %d channel key(s) · backup sync enabled on this device", n))
		c.maybeSyncKeyBackup()
	})
}

// importKeyBackup adds keys by channel UID and epoch, preserving every local entry.
func (c *client) importKeyBackup(remote backupReply, key []byte, incoming map[string]map[string]string) int {
	added := 0
	c.update(func(cf *Config) {
		keys := maps.Clone(cf.E2EKeys)
		if keys == nil {
			keys = map[string]map[string]string{}
		}
		for slot, eps := range incoming {
			local := maps.Clone(keys[slot])
			if local == nil {
				local = map[string]string{}
			}
			for epoch, kb := range eps {
				if _, exists := local[epoch]; !exists {
					local[epoch] = kb
					added++
				}
			}
			keys[slot] = local
		}
		cf.E2EKeys = keys
		storeBackupBinding(cf, remote.backupBinding, key, remote.rev)
	})
	if added != 0 {
		c.flushUnlockedPending()
	}
	return added
}

func (c *client) maybeSyncKeyBackup() {
	if !c.keyBackupReady(false) {
		return
	}
	if c.keyBackupBusy {
		c.keyBackupDirty = true
		return
	}
	cfg := c.snapshot()
	key, err := decodeKey(cfg.KeyBackupKey)
	if err != nil || cfg.KeyBackupHub != c.backupHub() {
		return
	}
	c.syncKeyBackup(key, cfg.KeyBackupAcct, 0)
}

func (c *client) syncKeyBackup(key []byte, account string, attempt int) {
	c.keyBackupBusy = true
	c.keyBackupDirty = false
	fail := func(message string) {
		c.keyBackupDirty = true
		c.finishBackup("key backup sync: " + message)
	}
	c.readKeyBackup(func(remote backupReply, res Msg) {
		cfg := c.snapshot()
		switch {
		case !res.OK:
			fail(res.Text)
			return
		case remote.account != account:
			c.finishBackup("")
			return
		case remote.rev < cfg.KeyBackupRev:
			fail("the hub sent an older revision")
			return
		case !remote.exists:
			c.update(clearKeyBackupConfig)
			c.finishBackup("e2e key backup was turned off on the hub")
			return
		}
		payload, err := openKeyBackup(key, remote.version, remote.hub, remote.account, remote.user, remote.rev, remote.blob)
		if err != nil {
			fail("could not open the backup — use /e2e backup restore if it was replaced")
			return
		}
		// Preserve the remote value in the outgoing blob if two devices disagree
		// about an existing epoch. Import independently preserves the local value.
		local := filterUIDBoundKeys(c.backupLocalKeys())
		merged, added := mergeKeyMaps(payload.Keys, local)
		c.importKeyBackup(remote, key, payload.Keys)
		if added == 0 {
			c.finishBackup("")
			return
		}
		c.uploadKeyBackup(remote, key, merged, func(res Msg) {
			switch {
			case res.OK:
				c.update(func(cf *Config) { cf.KeyBackupRev = remote.rev + 1 })
				c.finishBackup("")
				if c.keyBackupDirty {
					c.maybeSyncKeyBackup()
				}
			case res.Code == codeConflict && attempt < keyBackupMaxRetries:
				c.syncKeyBackup(key, account, attempt+1)
			default:
				fail(res.Text)
			}
		})
	})
}

// flushUnlockedPending decrypts any held-back e2e messages whose channel key is now
// available locally (e.g. after /e2e backup restore or a merge sync).
func (c *client) flushUnlockedPending() {
	for _, ch := range c.chans {
		if !ch.e2e {
			continue
		}
		if _, have := c.chanKey(ch.name, ch.epoch); have {
			ch.keyReqSent = false
		}
		if len(ch.pendingEnc) == 0 {
			continue
		}
		pending := ch.pendingEnc
		ch.pendingEnc = nil
		peersSortPending(ch, pending)
		var still []Msg
		decrypted := 0
		for _, pm := range pending {
			if _, have := c.chanKey(ch.name, pm.Epoch); !have {
				still = append(still, pm)
				continue
			}
			c.renderMsg(ch, pm)
			decrypted++
		}
		if len(still) > 0 {
			ch.pendingEnc = append(still, ch.pendingEnc...)
		}
		c.saveHeld(ch)
		if decrypted > 0 {
			c.sysIn(ch, fmt.Sprintf("🔓 unlocked %d held-back message(s) from key backup", decrypted))
		}
	}
	if c.active != nil {
		c.drawStatus()
	}
}
