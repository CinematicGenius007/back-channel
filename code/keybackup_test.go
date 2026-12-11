package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func backupTestReady(t *testing.T, l *liveApp, name string) {
	t.Helper()
	pump(t, "encrypted channel subscription", func() bool {
		ch := l.c.chanByName(name)
		return ch != nil && ch.synced
	}, l)
}

func backupTestRestore(t *testing.T, l *liveApp, code string) {
	t.Helper()
	l.a.submit("/e2e backup restore")
	pump(t, "hidden recovery prompt", func() bool {
		return l.c.pending != nil && l.c.pending.recovery && l.a.hidden
	}, l)
	l.a.handle(event{kind: evPaste, text: code})
	l.a.flush()
	if strings.Contains(strings.Join(l.a.prev, "\n"), code) {
		t.Fatal("recovery input was echoed")
	}
	l.a.handle(event{kind: evKey, key: keyEnter})
	pump(t, "restore finishes", func() bool { return !l.c.keyBackupBusy }, l)
	if strings.Contains(strings.Join(l.a.hist, "\n"), code) || !l.a.recoveryInput.empty() || l.a.hidden {
		t.Fatal("recovery input leaked into history or survived the prompt")
	}
}

func backupTestReply(t *testing.T, l *liveApp) Msg {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case m := <-l.c.events:
			if m.T == "res" && strings.HasPrefix(m.RID, "kb") {
				return m
			}
			l.c.handleEvent(m)
		case <-timeout:
			t.Fatal("no backup reply")
		}
	}
}

func TestKeyBackupRoundTrip(t *testing.T) {
	th := startHub(t)
	owner := th.dial(t)
	if owner.login("owner", th.pass).T != "ok" {
		t.Fatal("owner login failed")
	}
	ann, annOK := dmUser(t, th, owner, "ann")
	mustOK(t, owner.cmd("create", "", map[string]string{"name": "vault", "e2e": "on"}))
	mustOK(t, owner.cmd("add", "vault", map[string]string{"user": "ann"}))
	const pass = "granite-willow-6"
	first := startLiveUser(t, th, "ann", pass, "original")
	backupTestReady(t, first, "vault")
	initial := mustOK(t, ann.cmd("keybackup", "", map[string]string{"op": "get"}))
	if initial.Args["exists"] != "false" {
		t.Fatal("backup is enabled by default")
	}
	key, err := newChannelKey()
	if err != nil {
		t.Fatal(err)
	}
	first.c.storeChanKey("vault", 1, key)
	first.a.submit("/e2e backup on")
	pump(t, "generate recovery code and enable backup", func() bool {
		return first.c.snapshot().KeyBackupRev == 1 && first.a.recoveryCode != ""
	}, first)
	code := first.a.recoveryCode
	first.a.handle(event{kind: evKey, key: keyEnter})
	if first.a.recoveryCode != "" {
		t.Fatal("recovery code did not dismiss")
	}
	ct, err := encryptText(key, "vault", 1, "recover this message")
	if err != nil {
		t.Fatal(err)
	}
	ann.sub("vault")
	ann.send(Msg{T: "msg", Ch: "vault", Epoch: 1, Text: ct})
	if m := ann.recvT("msg", "err"); m.T != "msg" || m.Text != ct {
		t.Fatal("hub did not accept the encrypted message")
	}
	first.c.authWait.Store(true)
	first.c.mu.Lock()
	first.c.conn.Close()
	first.c.mu.Unlock()
	pump(t, "original goes offline", func() bool { return !first.c.online.Load() }, first)

	second := startLiveUser(t, th, "ann", pass, "replacement")
	backupTestReady(t, second, "vault")
	if _, have := second.c.chanKey("vault", 1); have {
		t.Fatal("replacement received a key before backup restore")
	}
	_, wrong, err := genRecoveryPhrase()
	if err != nil {
		t.Fatal(err)
	}
	backupTestRestore(t, second, wrong)
	if second.c.snapshot().KeyBackupKey != "" {
		t.Fatal("wrong recovery code was accepted")
	}
	th.h.mu.Lock()
	u := th.h.userByName("ann")
	saved := u.KeyBackup
	tampered := *saved
	raw, _ := base64.StdEncoding.DecodeString(tampered.Blob)
	raw[len(raw)-1] ^= 1
	tampered.Blob = base64.StdEncoding.EncodeToString(raw)
	u.KeyBackup = &tampered
	th.h.mu.Unlock()
	backupTestRestore(t, second, code)
	if second.c.snapshot().KeyBackupKey != "" {
		t.Fatal("tampered ciphertext was accepted")
	}
	th.h.mu.Lock()
	u.KeyBackup = saved
	th.h.mu.Unlock()
	second.a.submit("/e2e backup restore " + code)
	if strings.Contains(strings.Join(second.a.hist, "\n"), code) {
		t.Fatal("rejected recovery code argument was saved to history")
	}
	backupTestRestore(t, second, code)
	got, have := second.c.chanKey("vault", 1)
	if !have || !bytes.Equal(got, key) {
		t.Fatal("replacement did not restore the original key")
	}
	shownOnce(t, second.c.chanByName("vault"), "recover this message")

	third := startLiveUser(t, th, "ann", pass, "third")
	backupTestReady(t, third, "vault")
	localConflict, _ := newChannelKey()
	third.c.storeChanKey("vault", 1, localConflict)
	backupTestRestore(t, third, code)
	if got, _ := third.c.chanKey("vault", 1); !bytes.Equal(got, localConflict) {
		t.Fatal("restore overwrote a local epoch key")
	}
	key2, _ := newChannelKey()
	key3, _ := newChannelKey()
	second.c.storeChanKey("vault", 2, key2)
	third.c.storeChanKey("vault", 3, key3)
	// Both GETs must read the same revision before either UI processes its reply.
	a, b := backupTestReply(t, second), backupTestReply(t, third)
	if a.Args["rev"] != "1" || b.Args["rev"] != "1" {
		t.Fatal("updates did not start at the same revision")
	}
	second.c.handleEvent(a)
	third.c.handleEvent(b)
	pump(t, "concurrent writes and revision retry", func() bool {
		th.h.mu.Lock()
		defer th.h.mu.Unlock()
		return u.KeyBackupRev == 3 && !second.c.keyBackupBusy && !third.c.keyBackupBusy
	}, second, third)
	merged := mustOK(t, ann.cmd("keybackup", "", map[string]string{"op": "get"}))
	cfg := second.c.snapshot()
	derived, _ := decodeKey(cfg.KeyBackupKey)
	payload, err := openKeyBackup(derived, 1, cfg.KeyBackupHub, cfg.KeyBackupAcct, "ann", 3, merged.Text)
	if err != nil || countKeyMap(payload.Keys) != 3 {
		t.Fatalf("concurrent updates did not retain all three keys: %v", err)
	}
	if payload.Keys[second.c.slotFor("vault")]["1"] != encodeKey(key) {
		t.Fatal("sync overwrote a backed-up epoch key")
	}
	for _, binding := range []backupBinding{{"other hub", cfg.KeyBackupAcct, "ann"}, {cfg.KeyBackupHub, "999", "ann"}} {
		if _, err := openKeyBackup(derived, 1, binding.hub, binding.account, binding.user, 3, merged.Text); err == nil {
			t.Fatal("ciphertext accepted with a different binding")
		}
	}
	// The hub can replay an older authentic blob, but an existing device can
	// recognize that it has seen a newer revision.
	th.h.mu.Lock()
	latest := u.KeyBackup
	u.KeyBackup = saved
	th.h.mu.Unlock()
	backupTestRestore(t, second, code)
	if second.c.snapshot().KeyBackupRev != cfg.KeyBackupRev {
		t.Fatal("restore accepted an older authenticated revision")
	}
	th.h.mu.Lock()
	u.KeyBackup = latest
	th.h.mu.Unlock()

	export := mustOK(t, ann.cmd("export", "", nil))
	status, archive := httpFor(t, th)(annOK.Session, "GET", "/export/"+export.Args["token"], nil)
	if status != 200 {
		t.Fatalf("export HTTP %d", status)
	}
	entries := readZip(t, archive)
	var account exportAccount
	if err := json.Unmarshal(entries["account.json"], &account); err != nil ||
		account.KeyBackup == nil || account.KeyBackup.Blob != merged.Text {
		t.Fatal("account export is missing opaque backup")
	}
	forbidden := [][]byte{[]byte(code), []byte(strings.ReplaceAll(code, "-", "")), key, key2, key3, localConflict, derived}
	assertClean := func(b []byte) {
		t.Helper()
		for _, secret := range forbidden {
			if bytes.Contains(b, secret) || bytes.Contains(b, []byte(encodeKey(secret))) {
				t.Fatal("plaintext key or recovery code found in persisted data")
			}
		}
	}
	for _, b := range entries {
		assertClean(b)
	}
	if err := filepath.WalkDir(th.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err == nil {
			assertClean(b)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, l := range []*liveApp{first, second, third} {
		b, err := os.ReadFile(filepath.Join(l.c.dir, "config.json"))
		if err != nil {
			t.Fatal(err)
		}
		assertClean(b)
	}

	second.a.submit("/e2e backup off")
	pump(t, "backup off", func() bool { return !second.c.keyBackupBusy }, second)
	if mustOK(t, ann.cmd("keybackup", "", map[string]string{"op": "get"})).Args["exists"] != "false" ||
		second.c.snapshot().KeyBackupKey != "" {
		t.Fatal("off did not delete the backup")
	}
	third.c.storeChanKey("vault", 4, key3)
	pump(t, "other device sees backup off", func() bool { return third.c.snapshot().KeyBackupKey == "" }, third)
	second.a.submit("/e2e backup on")
	pump(t, "backup re-enabled", func() bool { return second.c.snapshot().KeyBackupKey != "" }, second)
	mustOK(t, ann.cmd("deleteaccount", "", map[string]string{"confirm": "ann"}))
	disk, err := os.ReadFile(statePath(th.dir))
	if err != nil || bytes.Contains(disk, []byte("key_backup")) {
		t.Fatalf("account deletion left a backup on disk: %v", err)
	}
}

func TestKeyBackupGuestAndRateLimit(t *testing.T) {
	th := startHub(t)
	owner := th.dial(t)
	if owner.login("owner", th.pass).T != "ok" {
		t.Fatal("owner login failed")
	}
	mustOK(t, owner.cmd("set", "", map[string]string{"guest_access": "on", "legacy_token": "testtoken"}))
	guest := th.dial(t)
	guest.send(Msg{T: "hello", V: protoVersion, Name: "guestbox", Token: "testtoken", Caps: clientCaps})
	if got := guest.recvT("ok", "err"); got.T != "ok" {
		t.Fatal("guest could not connect")
	}
	for _, op := range []string{"get", "set", "delete"} {
		if res := guest.cmd("keybackup", "", map[string]string{"op": op}); res.Code != codeGuest {
			t.Fatalf("guest %s: got %q", op, res.Code)
		}
	}
	for range keyBackupBurst {
		mustOK(t, owner.cmd("keybackup", "", map[string]string{"op": "get"}))
	}
	l := startLiveApp(t, th, "limited")
	pump(t, "key backup capability", func() bool { return l.c.hubHas(capKeyBackup) }, l)
	l.a.submit("/e2e backup on")
	limited := backupTestReply(t, l)
	if limited.Code != codeRateLimit {
		t.Fatalf("expected rate limit, got %q", limited.Code)
	}
	l.c.handleEvent(limited)
	if l.c.keyBackupBusy || len(l.c.waiting) != 0 {
		t.Fatal("rate-limited backup left an operation waiting")
	}
}
