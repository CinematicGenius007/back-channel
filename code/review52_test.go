package main

// Regression tests for the Phase 5.2 integration review.

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// rezip rewrites an export, passing each entry through edit; nil drops the entry.
func rezip(t *testing.T, b []byte, edit func(name string, body []byte) []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for name, body := range readZip(t, b) {
		if body = edit(name, body); body == nil {
			continue
		}
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(body)
	}
	zw.Close()
	return out.Bytes()
}

// A user can edit their own export: only an unaltered zip signed by this hub restores
// roles, DMs, limits and timestamps.
func TestRestoreTrustsOnlySignedExports(t *testing.T) {
	th := startHub(t)
	do := httpFor(t, th)
	owner := th.dial(t)
	ownerOK := owner.login("owner", th.pass)
	mustOK(t, owner.cmd("create", "", map[string]string{"name": "private"}))
	ann, annOK := dmUser(t, th, owner, "ann")
	dmUser(t, th, owner, "ben")
	ann.sub("general")
	ann.send(Msg{T: "msg", Ch: "general", Text: "mine"})
	ann.recvT("msg")
	tok := mustOK(t, ann.cmd("export", "", nil)).Args["token"]
	st, good := do(annOK.Session, "GET", "/export/"+tok, nil)
	if st != 200 {
		t.Fatalf("export: %d", st)
	}
	mustOK(t, ann.cmd("deleteaccount", "", map[string]string{"confirm": "ann"}))

	forge := func(name string, body []byte) []byte {
		switch name {
		case "account.json":
			var a exportAccount
			json.Unmarshal(body, &a)
			a.Role, a.QuotaMB, a.MsgRate, a.CreatedAt = "admin", 1<<30, 1000, 1
			a.Memberships = []exportMembership{
				{Channel: "general", Role: "admin", Joined: 1},
				{Channel: "private", Role: "owner", Joined: 1},
				{Channel: "@ann+ben", Kind: kindDM, Peer: "ben", Joined: 1},
			}
			a.DMPeers = []string{"ben"}
			body, _ = json.Marshal(a)
		case "messages.jsonl":
			body = []byte(`{"t":"msg","ch":"general","from":"ann","text":"forged","ts":1000}` + "\n")
		}
		return body
	}
	unsigned := func(name string, body []byte) []byte {
		if name == exportSigEntry {
			return nil
		}
		return forge(name, body)
	}
	for label, z := range map[string][]byte{"altered": rezip(t, good, forge), "unsigned": rezip(t, good, unsigned)} {
		st, b := do(ownerOK.Session, "POST", "/restore", z)
		if st != 200 || !strings.Contains(string(b), "NOT VERIFIED") || !strings.Contains(string(b), "skipped: DM with ben") {
			t.Fatalf("%s: %d %s", label, st, b)
		}
		h := th.h
		h.mu.Lock()
		u := h.userByName("ann")
		if u.Role != "user" || u.QuotaMB != 0 || u.MsgRate != 0 || u.CreatedAt == 1 {
			t.Errorf("%s: account %+v", label, u)
		}
		for _, n := range []string{"general", "private"} {
			if m := h.chanByName(n).Members[u.ID]; m == nil || m.Role != "member" || m.JoinedAt == 1 {
				t.Errorf("%s: #%s membership %+v", label, n, m)
			}
		}
		if h.dmBetween(u.ID, h.userByName("ben").ID) != nil || len(h.st.DMPairs) != 0 {
			t.Errorf("%s: DM or DM pair restored", label)
		}
		ms := h.msgs[h.chanByName("general").ID]
		if last := ms[len(ms)-1]; last.Text != "forged" || last.TS == 1000 {
			t.Errorf("%s: backdated message %+v", label, last)
		}
		delete(h.st.Users, u.ID)
		delete(h.byName, "ann")
		for _, ch := range h.st.Channels {
			delete(ch.Members, u.ID)
		}
		h.mu.Unlock()
	}

	// the untouched zip verifies here, and not on another hub
	if st, b := do(ownerOK.Session, "POST", "/restore", good); st != 200 || strings.Contains(string(b), "NOT VERIFIED") {
		t.Fatalf("signed zip: %d %s", st, b)
	}
	th2 := startHub(t)
	o2 := th2.dial(t)
	o2ok := o2.login("owner", th2.pass)
	if st, b := httpFor(t, th2)(o2ok.Session, "POST", "/restore", good); st != 200 || !strings.Contains(string(b), "NOT VERIFIED") {
		t.Fatalf("other hub: %d %s", st, b)
	}
}

func TestSubscribeReportsEarlierDeletions(t *testing.T) {
	th := startHub(t)
	owner := th.dial(t)
	owner.login("owner", th.pass)
	owner.sub("general")
	post := func(text string) int64 {
		owner.send(Msg{T: "msg", Ch: "general", Text: text})
		return owner.recvT("msg").ID
	}
	a, b := post("a"), post("b")
	mustOK(t, owner.cmd("del", "general", map[string]string{"id": strconv.FormatInt(a, 10)}))

	v3 := th.dial(t)
	v3.loginCaps("owner", th.pass, "v3", clientCaps)
	v3.send(Msg{T: "sub", Ch: "general", Since: b})
	if m := v3.recvT("purged", "synced"); m.T != "purged" || !m.Hist || len(m.IDs) != 1 || m.IDs[0] != a {
		t.Fatalf("want purged [%d], got %+v", a, m)
	}
	old := th.dial(t)
	old.login("owner", th.pass) // v2
	old.send(Msg{T: "sub", Ch: "general", Since: b})
	if m := old.recvT("purged", "synced"); m.T != "synced" {
		t.Fatalf("v2 client got %+v", m)
	}

	// the client drops it from its archive, quietly, and records it once
	c, _ := offlineClient(t, t.TempDir())
	ops := c.ensureChan("ops")
	c.handleEvent(Msg{T: "msg", Ch: "ops", ID: 1, TS: nowMs(), From: "ben", Text: "gone"})
	purge := Msg{T: "purged", Ch: "ops", IDs: []int64{1}, Hist: true}
	c.handleEvent(purge)
	p := filepath.Join(c.archive().root, "ops", "deleted.bcha")
	first, _ := os.Stat(p)
	c.handleEvent(purge)
	second, _ := os.Stat(p)
	if msgs, _, _ := c.archive().recent("ops", 10, 0, 0); len(msgs) != 0 || first.Size() != second.Size() {
		t.Fatalf("archive: %d messages, tombstones %d -> %d", len(msgs), first.Size(), second.Size())
	}
	for _, l := range ops.lines {
		if strings.Contains(l.text, "purged by") {
			t.Fatalf("notice for a historic purge: %q", l.text)
		}
	}
}

// A name deleted and used again never shows the old channel's archive.
func TestArchiveBoundToChannelIdentity(t *testing.T) {
	th := startHub(t)
	owner := th.dial(t)
	owner.login("owner", th.pass)
	one := mustOK(t, owner.cmd("create", "", map[string]string{"name": "x"})).Channels[0]
	mustOK(t, owner.cmd("delete", "x", map[string]string{"confirm": "x"}))
	two := mustOK(t, owner.cmd("create", "", map[string]string{"name": "x"})).Channels[0]
	if one.UID == "" || one.UID == two.UID {
		t.Fatalf("uids %q %q", one.UID, two.UID)
	}

	dir := t.TempDir()
	c, _ := offlineClient(t, dir)
	ci := ChanInfo{Name: "@ann+bob", Kind: kindDM, UID: "5.100:1:2"}
	c.applyInfo(ci)
	c.handleEvent(Msg{T: "msg", Ch: ci.Name, ID: 1, TS: nowMs(), From: "bob", Text: "old bob"})

	// deleted and re-created while this device was offline
	c2, _ := offlineClient(t, dir)
	c2.startFromArchive()
	if ch := c2.chanByName(ci.Name); ch == nil || len(ch.texts) != 1 {
		t.Fatal("not loaded offline")
	}
	ci.UID = "9.200:1:3"
	ch := c2.applyInfo(ci)
	c2.loadArchived(ch)
	if len(ch.texts) != 0 || len(ch.lines) != 0 || ch.archLast != 0 || c2.archive().lastID(ci.Name) != 0 {
		t.Fatalf("old history shown for the new channel: %d texts, %d lines", len(ch.texts), len(ch.lines))
	}

	// deleted while connected
	c2.handleEvent(Msg{T: "msg", Ch: ci.Name, ID: 2, TS: nowMs(), From: "bob", Text: "new bob"})
	c2.handleEvent(Msg{T: "removed", Ch: ci.Name, Text: textChanDeleted})
	if c2.archive().lastID(ci.Name) != 0 {
		t.Fatal("archive kept after channel deletion")
	}
}

func TestPrefsLimits(t *testing.T) {
	th := startHub(t)
	owner := th.dial(t)
	owner.login("owner", th.pass)
	c, _ := dmUser(t, th, owner, "ann")
	set := map[string]string{"op": "set"}
	th.h.mu.Lock()
	ann := th.h.userByName("ann")
	ann.QuotaMB = 1
	th.h.mu.Unlock()

	big := `{"a":"` + strings.Repeat("x", 2<<20) + `"}`
	if m := c.cmdText("prefs", big, set); m.Code != codeLimit {
		t.Fatalf("over quota: %+v", m)
	}
	mustOK(t, c.cmdText("prefs", `{"a":"b"}`, set))
	th.h.mu.Lock()
	used := th.h.used[ann.ID]
	th.h.mu.Unlock()
	if used != 9 {
		t.Fatalf("profile not counted toward quota: %d", used)
	}

	if m := c.cmdText("prefs", "{", map[string]string{"op": "set", "part": "1", "parts": "100000"}); m.Code != codeTooLong {
		t.Fatalf("part count: %+v", m)
	}
	half := strings.Repeat("x", 9<<20)
	mustOK(t, c.cmdText("prefs", half, map[string]string{"op": "set", "part": "1", "parts": "3"}))
	if m := c.cmdText("prefs", half, map[string]string{"op": "set", "part": "2", "parts": "3"}); m.Code != codeTooLong {
		t.Fatalf("assembled size: %+v", m)
	}
	if m := c.cmdText("prefs", "}", map[string]string{"op": "set", "part": "3", "parts": "3"}); m.Code != codeBadArg {
		t.Fatalf("buffer kept after a violation: %+v", m)
	}

	th.h.mu.Lock()
	th.h.st.Settings.Limits.MsgRate, th.h.st.Settings.Limits.MsgBurst = 0.001, 1
	th.h.mu.Unlock()
	limited := false
	for i := 0; i < 8 && !limited; i++ {
		limited = c.cmdText("prefs", `{}`, set).Code == codeRateLimit
	}
	if !limited {
		t.Fatal("prefs set is not rate limited")
	}
}

// A message still waiting for its key is asked for again, even after a restart and
// even when newer messages were archived.
func TestSubSinceWaitsForUnreadMessages(t *testing.T) {
	dir := t.TempDir()
	c, _ := offlineClient(t, dir)
	sec := c.ensureChan("vault")
	sec.e2e, sec.epoch = true, 2
	key := make([]byte, 32)
	c.storeChanKey("vault", 1, key)
	seal := func(id int64, epoch int) Msg {
		ct, err := encryptText(key, "vault", epoch, "hi")
		if err != nil {
			t.Fatal(err)
		}
		return Msg{T: "msg", Ch: "vault", ID: id, TS: nowMs(), From: "ben", Text: ct, Epoch: epoch, Hist: true}
	}
	c.handleEvent(seal(10, 2)) // no key for epoch 2 yet
	c.handleEvent(seal(11, 1))
	c.handleEvent(Msg{T: "synced", Ch: "vault", Last: 11})
	if got := c.subSince(sec); sec.archLast != 11 || got != 9 {
		t.Fatalf("archLast %d, since %d", sec.archLast, got)
	}

	c2, _ := offlineClient(t, dir)
	sec2 := c2.ensureChan("vault")
	sec2.e2e, sec2.epoch = true, 2
	c2.loadArchived(sec2)
	if got := c2.subSince(sec2); got != 9 {
		t.Fatalf("after restart: since %d", got)
	}
	c2.storeChanKey("vault", 2, key)
	c2.handleEvent(seal(10, 2))
	c2.handleEvent(seal(11, 1))
	c2.handleEvent(Msg{T: "synced", Ch: "vault", Last: 11})
	if got := c2.subSince(sec2); got != 11 {
		t.Fatalf("once read: since %d", got)
	}
}

func TestExportHasLeftChannels(t *testing.T) {
	th := startHub(t)
	do := httpFor(t, th)
	owner := th.dial(t)
	owner.login("owner", th.pass)
	mustOK(t, owner.cmd("create", "", map[string]string{"name": "design"}))
	ann, annOK := dmUser(t, th, owner, "ann")
	dmUser(t, th, owner, "ben")
	mustOK(t, owner.cmd("add", "design", map[string]string{"user": "ann"}))
	ann.sub("design")
	ann.send(Msg{T: "msg", Ch: "design", Text: "before leaving"})
	ann.recvT("msg")
	mustOK(t, ann.cmd("dm", "", map[string]string{"name": "ben", "e2e": "off"}))
	ann.sub("@ann+ben")
	ann.send(Msg{T: "msg", Ch: "@ann+ben", Text: "dm before leaving"})
	ann.recvT("msg")
	mustOK(t, ann.cmd("leave", "design", nil))
	mustOK(t, ann.cmd("leave", "@ann+ben", nil))
	tok := mustOK(t, ann.cmd("export", "", nil)).Args["token"]
	_, z := do(annOK.Session, "GET", "/export/"+tok, nil)
	msgs := string(readZip(t, z)["messages.jsonl"])
	if !strings.Contains(msgs, `"before leaving"`) || !strings.Contains(msgs, "dm before leaving") {
		t.Fatalf("messages from left channels missing: %s", msgs)
	}
}

func TestDeleteAccountRemovesExports(t *testing.T) {
	th := startHub(t)
	owner := th.dial(t)
	owner.login("owner", th.pass)
	left := func() (int, int) {
		th.h.mu.Lock()
		defer th.h.mu.Unlock()
		ents, _ := os.ReadDir(th.h.exportDir())
		return len(th.h.exports), len(ents)
	}
	ann, _ := dmUser(t, th, owner, "ann")
	dmUser(t, th, owner, "ben")
	mustOK(t, ann.cmd("dm", "", map[string]string{"name": "ben"}))
	mustOK(t, ann.cmd("export", "", nil))
	mustOK(t, ann.cmd("deleteaccount", "", map[string]string{"confirm": "ann"}))
	if n, f := left(); n != 0 || f != 0 {
		t.Fatalf("after delete: %d tickets, %d files", n, f)
	}
	// the one audit line says nothing about DMs
	th.h.mu.Lock()
	for _, r := range th.h.auditLog {
		if r.Action == "delete" && r.Detail == "in a dm" {
			t.Errorf("per-DM audit line: %s", r)
		}
	}
	th.h.mu.Unlock()

	// deleted while the zip was being built
	cat, _ := dmUser(t, th, owner, "cat")
	th.h.mu.Lock()
	u := th.h.userByName("cat")
	th.h.exportBuilt = func() {
		th.h.mu.Lock()
		delete(th.h.st.Users, u.ID)
		th.h.mu.Unlock()
	}
	th.h.mu.Unlock()
	if m := cat.cmd("export", "", nil); m.OK {
		t.Fatalf("export registered for a deleted account: %+v", m)
	}
	if n, f := left(); n != 0 || f != 0 {
		t.Fatalf("after the race: %d tickets, %d files", n, f)
	}
}

func TestLoginRacingAccountChange(t *testing.T) {
	for _, stage := range []string{"password changed", "name re-created", "deleted before join"} {
		th := startHub(t)
		owner := th.dial(t)
		owner.login("owner", th.pass)
		mustOK(t, owner.cmd("useradd", "", map[string]string{"name": "ann", "pass": "granite-willow-6"}))
		h := th.h
		change := func() {
			h.mu.Lock()
			defer h.mu.Unlock()
			u := h.userByName("ann")
			if stage == "password changed" {
				u.Pass = hashPassword("another-password-9")
				return
			}
			delete(h.st.Users, u.ID)
			delete(h.byName, "ann")
			if stage == "name re-created" {
				h.newUserHashed("ann", u.Pass, "user", 0)
			}
		}
		h.mu.Lock()
		if stage == "deleted before join" {
			h.beforeJoin = change
		} else {
			h.afterHash = change
		}
		h.mu.Unlock()
		if m := th.dial(t).login("ann", "granite-willow-6"); m.T != "err" || m.Code != codeAuth {
			t.Errorf("%s: logged in: %+v", stage, m)
		}
	}
}
