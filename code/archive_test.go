package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testArchStore(t *testing.T) (*archStore, []byte) {
	t.Helper()
	key := make([]byte, 32)
	rand.Read(key)
	s, err := openArchStore(filepath.Join(t.TempDir(), "archive", "0123456789abcdef"), key)
	if err != nil {
		t.Fatal(err)
	}
	return s, key
}

func texts(msgs []Msg) []string {
	var out []string
	for _, m := range msgs {
		out = append(out, m.Text)
	}
	return out
}

// Records open only with the archive key, in their own file, at their own offset.
func TestArchiveRecordsAreSealedAndBound(t *testing.T) {
	s, key := testArchStore(t)
	ts := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC).UnixMilli()
	for i := 1; i <= 3; i++ {
		if ok, err := s.add("design", "", false, Msg{T: "msg", ID: int64(i), TS: ts + int64(i), From: "ann", Text: fmt.Sprintf("secret plan %d", i)}); !ok || err != nil {
			t.Fatalf("add %d: %v %v", i, ok, err)
		}
	}
	path := filepath.Join(s.root, "design", "2026-11.bcha")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("secret plan")) {
		t.Fatal("plaintext on disk")
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 && os.PathSeparator == '/' {
		t.Fatalf("mode %v", info.Mode().Perm())
	}
	if info, _ := os.Stat(filepath.Dir(path)); info.Mode().Perm() != 0o700 && os.PathSeparator == '/' {
		t.Fatalf("dir mode %v", info.Mode().Perm())
	}
	msgs, _, err := s.recent("design", 10, 0, 0)
	if err != nil || strings.Join(texts(msgs), "|") != "secret plan 1|secret plan 2|secret plan 3" {
		t.Fatalf("read back %v %v", texts(msgs), err)
	}

	// Another key opens nothing.
	other := append([]byte(nil), key...)
	other[0] ^= 1
	s2, _ := openArchStore(s.root, other)
	if _, _, err := s2.readRecords("design", path); err != errArchTampered {
		t.Fatalf("wrong key: %v", err)
	}

	// One flipped bit fails.
	bad := append([]byte(nil), raw...)
	bad[len(bad)-1] ^= 1
	os.WriteFile(path, bad, 0o600)
	if got, _, err := s.readRecords("design", path); err != errArchTampered || len(got) != 2 {
		t.Fatalf("tampered: %d records, %v", len(got), err)
	}

	// Swapping two records fails (the offset is in the associated data).
	n1 := 4 + int(binary.BigEndian.Uint32(raw))
	n2 := 4 + int(binary.BigEndian.Uint32(raw[n1:]))
	swapped := append(append(append([]byte(nil), raw[n1:n1+n2]...), raw[:n1]...), raw[n1+n2:]...)
	os.WriteFile(path, swapped, 0o600)
	if _, _, err := s.readRecords("design", path); err != errArchTampered {
		t.Fatalf("reordered: %v", err)
	}

	// The same file under another channel's name fails (the channel is in it too).
	os.WriteFile(path, raw, 0o600)
	if _, _, err := s.readRecords("ops", path); err != errArchTampered {
		t.Fatalf("moved: %v", err)
	}
}

// An id is archived once; an older id that is not there yet is still added.
func TestArchiveDedup(t *testing.T) {
	s, key := testArchStore(t)
	ts := nowMs()
	add := func(id int64) bool {
		ok, err := s.add("ops", "", false, Msg{T: "msg", ID: id, TS: ts, From: "ann", Text: fmt.Sprint(id)})
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !add(10) || !add(12) || add(12) || add(10) {
		t.Fatal("same id archived twice")
	}
	if !add(11) { // e.g. an e2e message that decrypted late
		t.Fatal("older, missing id refused")
	}
	// A new store (next run) rebuilds the same answer from disk, without index.json.
	os.Remove(filepath.Join(s.root, "ops", "index.json"))
	s2, _ := openArchStore(s.root, key)
	if ok, _ := s2.add("ops", "", false, Msg{T: "msg", ID: 11, TS: ts, Text: "again"}); ok {
		t.Fatal("dedup lost after index rebuild")
	}
	if got := s2.lastID("ops"); got != 12 {
		t.Fatalf("lastID %d", got)
	}
	msgs, _, _ := s2.recent("ops", 10, 0, 0)
	if strings.Join(texts(msgs), ",") != "10,11,12" {
		t.Fatalf("order %v", texts(msgs))
	}
}

// A torn record at the end (a crash mid-write) is cut off and appending carries on.
func TestArchiveTornTail(t *testing.T) {
	s, key := testArchStore(t)
	ts := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	s.add("ops", "", false, Msg{T: "msg", ID: 1, TS: ts, Text: "one"})
	path := filepath.Join(s.root, "ops", "2026-12.bcha")
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	f.Write([]byte{0, 0, 0, 90, 1, 2, 3})
	f.Close()
	s2, _ := openArchStore(s.root, key)
	if ok, err := s2.add("ops", "", false, Msg{T: "msg", ID: 2, TS: ts, Text: "two"}); !ok || err != nil {
		t.Fatal(ok, err)
	}
	msgs, _, err := s2.recent("ops", 10, 0, 0)
	if err != nil || strings.Join(texts(msgs), ",") != "one,two" {
		t.Fatalf("%v %v", texts(msgs), err)
	}
}

// Tombstoned ids disappear from reads at once and from the files at the next sweep.
func TestArchiveTombstone(t *testing.T) {
	s, _ := testArchStore(t)
	ts := nowMs()
	for i := int64(1); i <= 4; i++ {
		s.add("design", "", false, Msg{T: "msg", ID: i, TS: ts, Text: fmt.Sprint("m", i)})
	}
	if err := s.tombstone("design", []int64{2, 3}); err != nil {
		t.Fatal(err)
	}
	if msgs, _, _ := s.recent("design", 10, 0, 0); strings.Join(texts(msgs), ",") != "m1,m4" {
		t.Fatalf("after tombstone %v", texts(msgs))
	}
	if ok, _ := s.add("design", "", false, Msg{T: "msg", ID: 3, TS: ts, Text: "m3"}); ok {
		t.Fatal("a deleted id came back")
	}
	if err := s.sweep("design", "forever", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.root, "design", "deleted.bcha")); !os.IsNotExist(err) {
		t.Fatal("deleted.bcha not removed by the sweep")
	}
	ac, _ := s.channel("design", false)
	all, _, err := s.readRecords("design", filepath.Join(ac.dir, monthOf(ts)+".bcha"))
	if err != nil || strings.Join(texts(all), ",") != "m1,m4" {
		t.Fatalf("rewritten month %v %v", texts(all), err)
	}
}

// 30d drops whole months that ended before the cutoff and filters the rest on read;
// off deletes the channel's archive.
func TestArchiveRetention(t *testing.T) {
	s, _ := testArchStore(t)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	old := now.AddDate(0, -3, 0).UnixMilli()   // September: a whole month past 30 days
	edge := now.AddDate(0, 0, -40).UnixMilli() // October 25: October ended on Nov 1, before the cutoff
	recent := now.AddDate(0, 0, -2).UnixMilli()
	s.add("ops", "", false, Msg{T: "msg", ID: 1, TS: old, Text: "old"})
	s.add("ops", "", false, Msg{T: "msg", ID: 2, TS: edge, Text: "edge"})
	s.add("ops", "", false, Msg{T: "msg", ID: 3, TS: recent, Text: "new"})
	if err := s.sweep("ops", "30d", now); err != nil {
		t.Fatal(err)
	}
	ac, _ := s.channel("ops", false)
	if _, ok := ac.Months["2026-09"]; ok {
		t.Fatal("September survived 30d")
	}
	if _, ok := ac.Months["2026-10"]; ok {
		t.Fatal("October (ended Nov 1, before Nov 4) survived 30d")
	}
	cut, _ := keepCutoff("30d", now)
	if msgs, _, _ := s.recent("ops", 10, 0, cut); strings.Join(texts(msgs), ",") != "new" {
		t.Fatalf("read with cutoff %v", texts(msgs))
	}
	if err := s.sweep("ops", "off", now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.root, "ops")); !os.IsNotExist(err) {
		t.Fatal("off kept the archive")
	}
}

func TestArchDirName(t *testing.T) {
	for in, want := range map[string]string{
		"design": "design", "con": "con%", "NUL": "nul%", "com1": "com1%", "lpt9": "lpt9%", "comx": "comx",
		"console": "console", "@ann+ben": "@ann+ben", "@ann+ben.": "@ann+ben.%", "@a.b+c": "@a.b+c",
	} {
		if got := archDirName(in); got != want {
			t.Errorf("archDirName(%q) = %q, want %q", in, got, want)
		}
	}
	if id := archiveHubID("AB:CD:EF:01:23:45:67:89:AA:BB", "x:1"); id != "abcdef0123456789" {
		t.Fatalf("hub id from fingerprint: %q", id)
	}
	if id := archiveHubID("", "127.0.0.1:7777"); !strings.HasPrefix(id, "addr-") || len(id) != 17 {
		t.Fatalf("hub id from address: %q", id)
	}
}

// offlineClient is a client for an address where nothing listens, with an app TUI.
func offlineClient(t *testing.T, dir string) (*client, *app) {
	t.Helper()
	cfg := loadConfig(dir)
	if cfg.Hub == "" {
		cfg = Config{Hub: "127.0.0.1:1", Name: "laptop", User: "ann", Session: "s", AutoMB: 50}
	}
	c := newClient(cfg, dir)
	a := newApp()
	a.out = &bytes.Buffer{}
	a.w, a.h = 100, 30
	a.c, c.ui, a.mode = c, a, scrMain
	c.active = c.ensureChan("…")
	c.sys("startup note")
	return c, a
}

// The Done-when test: a device restarted with its hub unreachable shows the last month
// of history, in both TUIs, including a DM and an e2e channel (stored decrypted).
func TestArchiveOfflineStartShowsLastMonth(t *testing.T) {
	dir := t.TempDir()
	c, _ := offlineClient(t, dir)
	c.me = "ann"
	now := time.Now()
	ops := c.ensureChan("ops")
	dm := c.ensureChan("@ann+ben")
	dm.kind, dm.peer = kindDM, "ben"
	sec := c.ensureChan("vault")
	sec.e2e, sec.epoch = true, 1
	key := make([]byte, 32)
	rand.Read(key)
	c.storeChanKey("vault", 1, key)

	// A month of messages, one every 6 hours.
	id := int64(0)
	for ts := now.AddDate(0, 0, -30); ts.Before(now); ts = ts.Add(6 * time.Hour) {
		id++
		c.handleEvent(Msg{T: "msg", Ch: "ops", ID: id, TS: ts.UnixMilli(), From: "ben", Text: fmt.Sprintf("ops %d", id), Hist: true})
	}
	nOps := len(ops.texts)
	id++
	c.handleEvent(Msg{T: "msg", Ch: "@ann+ben", ID: id, TS: now.UnixMilli(), From: "ben", Text: "just us", Hist: true})
	// e2e: the first frame arrives before the key is usable, so it waits and is not archived.
	ct, _ := encryptText(key, "vault", 2, "the vault code is 4711")
	id++
	pending := Msg{T: "msg", Ch: "vault", ID: id, TS: now.UnixMilli(), From: "ben", Text: ct, Epoch: 2, Hist: true}
	c.handleEvent(pending)
	if len(sec.pendingEnc) != 1 {
		t.Fatal("e2e message without a key should wait")
	}
	s := c.archive()
	if s.lastID("vault") != 0 {
		t.Fatal("a message waiting for its key was archived")
	}
	c.storeChanKey("vault", 2, key) // the key arrives (as onKeyShare does)
	for _, pm := range sec.pendingEnc {
		c.renderMsg(sec, pm)
	}
	sec.pendingEnc = nil
	if s.lastID("vault") != id {
		t.Fatal("the decrypted message was not archived")
	}
	// On disk: no plaintext, no hub ciphertext; opened with the key it is plaintext, epoch 0.
	vdir := filepath.Join(s.root, "vault")
	ents, _ := os.ReadDir(vdir)
	for _, e := range ents {
		b, _ := os.ReadFile(filepath.Join(vdir, e.Name()))
		if bytes.Contains(b, []byte("4711")) || bytes.Contains(b, []byte(ct[:16])) {
			t.Fatalf("%s holds the message in a readable form", e.Name())
		}
	}
	got, _, _ := s.recent("vault", 5, 0, 0)
	if len(got) != 1 || got[0].Text != "the vault code is 4711" || got[0].Epoch != 0 {
		t.Fatalf("archived e2e message: %+v", got)
	}
	c.update(func(cf *Config) { cf.Active = "ops" })

	for _, ui := range []string{"app", "classic"} {
		t.Run(ui, func(t *testing.T) {
			c2, _ := offlineClient(t, dir)
			if ui == "classic" {
				f, err := os.Create(filepath.Join(t.TempDir(), "screen"))
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				tu := newTUI()
				tu.out = f
				c2.ui = tu
			}
			c2.startFromArchive()
			ops2 := c2.chanByName("ops")
			if ops2 == nil || len(ops2.texts) != nOps || c2.active != ops2 {
				t.Fatalf("ops after offline start: %v", ops2)
			}
			last := ops2.lines[len(ops2.lines)-1].text
			if !strings.Contains(last, "startup note") {
				t.Fatalf("start-up notes should follow the history, last line %q", last)
			}
			if c2.chanByName("…") != nil {
				t.Fatal("placeholder channel left behind")
			}
			d := c2.chanByName("@ben")
			if d == nil || d.kind != kindDM || d.label() != "@ben" {
				t.Fatalf("dm: %+v", d)
			}
			v := c2.chanByName("vault")
			if v == nil || !v.e2e || !strings.Contains(v.texts[id], "4711") {
				t.Fatalf("vault: %+v", v)
			}
			if !c2.archShown.Load() {
				t.Fatal("status should say it is showing the archive")
			}
			// Sending is refused, clearly, while offline.
			c2.handleInput("hello?")
			if l := ops2.lines[len(ops2.lines)-1].text; !strings.Contains(l, "offline — not sent") {
				t.Fatalf("offline send: %q", l)
			}
		})
	}

	// /find all and /export read the same archive.
	c3, _ := offlineClient(t, dir)
	c3.startFromArchive()
	c3.findAll("VAULT CODE")
	if l := c3.active.lines[len(c3.active.lines)-1].text; !strings.Contains(l, "4711") || !strings.Contains(l, "#vault") {
		t.Fatalf("/find all: %q", l)
	}
	c3.exportCmd("ops format=jsonl")
	exp, _ := filepath.Glob(filepath.Join(dir, "exports", "ops-*.jsonl"))
	if len(exp) != 1 {
		t.Fatalf("export files %v", exp)
	}
	b, _ := os.ReadFile(exp[0])
	if n := bytes.Count(b, []byte("\n")); n != nOps {
		t.Fatalf("export has %d lines, want %d", n, nOps)
	}
	c3.exportCmd("@ben")
	if exp, _ := filepath.Glob(filepath.Join(dir, "exports", "@ann+ben-*.md")); len(exp) != 1 {
		t.Fatalf("dm export %v", exp)
	}
}

// Going live after an offline start: the hub replays only what is newer than the
// archive, and a replay of messages already shown adds nothing.
func TestArchiveGoesLiveWithoutDuplicates(t *testing.T) {
	th := startHub(t)
	owner := th.dial(t)
	owner.login("owner", th.pass)
	mustOK(t, owner.cmd("create", "", map[string]string{"name": "design"}))
	owner.sub("design")
	post := func(text string) Msg {
		owner.send(Msg{T: "msg", Ch: "design", Text: text})
		for {
			if m := owner.recv(); m.T == "msg" && m.Text == text {
				return m
			}
		}
	}

	dir := t.TempDir()
	c := newClient(Config{Hub: fmt.Sprintf("127.0.0.1:%d", th.port), Name: "laptop", AutoMB: 50}, dir)
	ok, err := c.loginOnce(Auth{User: "owner", Pass: th.pass})
	if err != nil {
		t.Fatal(err)
	}
	c.update(func(cf *Config) { cf.User, cf.Session, cf.Active = ok.User, ok.Session, "design" })
	a := newApp()
	a.out = &bytes.Buffer{}
	a.c, c.ui, a.mode = c, a, scrMain
	c.me = "owner"
	c.ensureChan("design")
	for _, txt := range []string{"one", "two", "three"} { // seen on this device earlier
		c.handleEvent(post(txt))
	}
	post("four") // sent while the device was off
	post("five")

	c2, a2 := offlineClient(t, dir)
	c2.startFromArchive()
	des := c2.chanByName("design")
	if des == nil || len(des.texts) != 3 {
		t.Fatalf("archive at start: %+v", des)
	}
	go c2.connectLoop()
	t.Cleanup(func() {
		c2.mu.Lock()
		if c2.conn != nil {
			c2.conn.Close()
		}
		c2.mu.Unlock()
	})
	l := &liveApp{a: a2, c: c2}
	pump(t, "replay of four and five", func() bool { return len(des.texts) == 5 }, l)
	// Ask for everything again: nothing is shown twice, nothing archived twice.
	c2.write(Msg{T: "sub", Ch: "design", Since: 0})
	pump(t, "second replay", func() bool {
		for _, ln := range des.lines {
			if strings.Contains(ln.text, "five") {
				return true
			}
		}
		return false
	}, l)
	time.Sleep(100 * time.Millisecond)
	pump(t, "drain", func() bool { return true }, l)
	seen := map[int64]int{}
	for _, ln := range des.lines {
		if ln.id != 0 {
			seen[ln.id]++
		}
	}
	if len(seen) != 5 {
		t.Fatalf("ids shown: %v", seen)
	}
	for id, n := range seen {
		if n != 1 {
			t.Fatalf("#%d shown %d times", id, n)
		}
	}
	msgs, _, _ := c2.archive().recent("design", 10, 0, 0)
	if strings.Join(texts(msgs), ",") != "one,two,three,four,five" {
		t.Fatalf("archive after going live: %v", texts(msgs))
	}
}

// /archive keep=off deletes the channel's archive and stops archiving it; a
// self-destruct channel is never archived.
func TestArchiveKeepOffAndExpire(t *testing.T) {
	dir := t.TempDir()
	c, _ := offlineClient(t, dir)
	ops := c.ensureChan("ops")
	c.handleEvent(Msg{T: "msg", Ch: "ops", ID: 1, TS: nowMs(), From: "ben", Text: "hi"})
	if c.archive().lastID("ops") != 1 {
		t.Fatal("not archived")
	}
	c.active = ops
	c.archiveCmd("keep=off")
	if _, err := os.Stat(filepath.Join(c.archive().root, "ops")); !os.IsNotExist(err) {
		t.Fatal("keep=off left the archive")
	}
	c.handleEvent(Msg{T: "msg", Ch: "ops", ID: 2, TS: nowMs(), From: "ben", Text: "again"})
	if c.archive().lastID("ops") != 0 {
		t.Fatal("archived with keep=off")
	}
	c.archiveCmd("keep=30d ops")
	if got := c.archKeep("ops"); got != "30d" {
		t.Fatalf("keep %q", got)
	}
	burn := c.ensureChan("burn")
	burn.expire = 3600
	c.handleEvent(Msg{T: "msg", Ch: "burn", ID: 3, TS: nowMs(), From: "ben", Text: "gone soon"})
	if c.archive().lastID("burn") != 0 {
		t.Fatal("self-destruct channel archived")
	}
}

// The app TUI loads older archived messages when scrolling back past the loaded window;
// the classic TUI keeps the last archLoad.
func TestArchiveScrollBackLoadsOlder(t *testing.T) {
	dir := t.TempDir()
	c, _ := offlineClient(t, dir)
	c.ensureChan("ops")
	base := nowMs() - 1000*1000
	for i := int64(1); i <= archLoad+120; i++ {
		c.handleEvent(Msg{T: "msg", Ch: "ops", ID: i, TS: base + i*1000, From: "ben", Text: fmt.Sprint("m", i), Hist: true})
	}
	c2, a2 := offlineClient(t, dir)
	c2.startFromArchive()
	ops := c2.chanByName("ops")
	if len(ops.texts) != archLoad || !ops.archMore {
		t.Fatalf("loaded %d, more %v", len(ops.texts), ops.archMore)
	}
	a2.render()
	a2.scroll = a2.maxScroll() + 5
	a2.clampScroll()
	if len(ops.texts) != archLoad+120 || ops.archMore {
		t.Fatalf("after scrolling back: %d, more %v", len(ops.texts), ops.archMore)
	}
	if ops.lines[0].id != 1 {
		t.Fatalf("oldest line is #%d", ops.lines[0].id)
	}
	c2.addLine(ops, "new line") // a new line keeps what was scrolled back to
	if len(ops.lines) < archLoad+120 {
		t.Fatalf("lines trimmed to %d", len(ops.lines))
	}
}

// Archived history loaded after the channel is already on screen (onOK draws it,
// then subscribes) is drawn at once, not only after the next key or frame.
func TestArchiveLoadRedrawsActiveChannel(t *testing.T) {
	dir := t.TempDir()
	c, _ := offlineClient(t, dir)
	ci := ChanInfo{Name: "design", UID: "5.100:1:2"}
	c.applyInfo(ci)
	c.handleEvent(Msg{T: "msg", Ch: ci.Name, ID: 1, TS: nowMs(), From: "bob", Text: "kept on this device"})

	c2, a2 := offlineClient(t, dir)
	ch := c2.applyInfo(ci)
	c2.active = ch
	a2.render()
	a2.dirty, a2.scroll = false, 2
	c2.loadArchived(ch)
	if !a2.dirty || a2.scroll != 0 {
		t.Fatalf("no redraw after loading the archive: dirty %v, scroll %d", a2.dirty, a2.scroll)
	}
	a2.prev = nil
	a2.render()
	for _, row := range a2.prev {
		if strings.Contains(escRE.ReplaceAllString(row, ""), "kept on this device") {
			return
		}
	}
	t.Fatal("archived message not on screen")
}
