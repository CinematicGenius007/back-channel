package main

// Your data against a real hub: /me, export (token rules, zip contents), restore into a
// fresh hub, and account delete.

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// httpFor returns a helper that sends one HTTP request to th's file port.
func httpFor(t *testing.T, th *testHub) func(sess, method, target string, body []byte) (int, []byte) {
	addr := fmt.Sprintf("127.0.0.1:%d", th.port+1)
	dial := func(a string) (net.Conn, error) { return net.DialTimeout("tcp", a, 2*time.Second) }
	return func(sess, method, target string, body []byte) (int, []byte) {
		t.Helper()
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		st, _, resp, conn, err := httpDo(dial, addr, method, target, map[string]string{"Authorization": "Bearer " + sess}, rd, int64(len(body)))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		b, _ := io.ReadAll(resp)
		return st, b
	}
}

func readZip(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatalf("export is not a zip: %v", err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		out[f.Name], _ = io.ReadAll(rc)
		rc.Close()
	}
	return out
}

func TestMeExportRestore(t *testing.T) {
	th := startHub(t)
	do := httpFor(t, th)
	owner := th.dial(t)
	owner.login("owner", th.pass)
	mustOK(t, owner.cmd("create", "", map[string]string{"name": "design"}))
	ann, annOK := dmUser(t, th, owner, "ann")
	ben, benOK := dmUser(t, th, owner, "ben")
	mustOK(t, owner.cmd("add", "design", map[string]string{"user": "ann"}))
	mustOK(t, owner.cmd("role", "design", map[string]string{"user": "ann", "role": "mod"}))
	th.h.mu.Lock()
	th.h.userByName("ann").Prefs = `{"theme":"dusk"}`
	th.h.mu.Unlock()

	ann.sub("general")
	ann.send(Msg{T: "msg", Ch: "general", Text: "hello general"})
	ann.recvT("msg")
	owner.sub("design")
	owner.send(Msg{T: "msg", Ch: "design", Text: "design target"})
	target := owner.recvT("msg").ID
	ann.sub("design")
	ann.send(Msg{T: "msg", Ch: "design", Text: "hello design", Re: target})
	ann.recvT("msg")
	if st, b := do(annOK.Session, "PUT", "/up?ch=design&name=spec.txt", []byte("spec bytes")); st != 200 {
		t.Fatalf("upload: %d %s", st, b)
	}
	ann.recvT("file")
	mustOK(t, ann.cmd("dm", "", map[string]string{"name": "ben", "e2e": "off"}))
	ben.recvT("invited")
	ann.sub("@ann+ben")
	ann.send(Msg{T: "msg", Ch: "@ann+ben", Text: "hello ben"})
	ann.recvT("msg")
	ben.sub("general")
	ben.send(Msg{T: "msg", Ch: "general", Text: "ben's own"})
	ben.recvT("msg")

	// /me
	me := mustOK(t, ann.cmd("me", "", nil))
	all := strings.Join(me.Lines, "\n")
	for _, want := range []string{"account   ann", "test", "storage", "#design mod", "@ben"} {
		if !strings.Contains(all, want) {
			t.Errorf("/me lacks %q:\n%s", want, all)
		}
	}

	// export: the token is ann's alone, good once
	res := mustOK(t, ann.cmd("export", "", nil))
	tok := res.Args["token"]
	if tok == "" || res.Args["size"] == "" {
		t.Fatalf("export reply: %+v", res)
	}
	stU, bodyU := do(annOK.Session, "GET", "/export/"+strings.Repeat("0", len(tok)), nil)
	stB, bodyB := do(benOK.Session, "GET", "/export/"+tok, nil)
	if stU != 404 || stB != 404 || !bytes.Equal(bodyU, bodyB) {
		t.Fatalf("someone else's token: %d %q vs unknown %d %q", stB, bodyB, stU, bodyU)
	}
	st, zipBytes := do(annOK.Session, "GET", "/export/"+tok, nil)
	if st != 200 {
		t.Fatalf("export download: %d %s", st, zipBytes)
	}
	if st, _ := do(annOK.Session, "GET", "/export/"+tok, nil); st != 404 {
		t.Fatalf("export token reused: %d", st)
	}
	if bytes.Contains(zipBytes, []byte(annOK.Session)) {
		t.Fatal("export holds the session token")
	}
	z := readZip(t, zipBytes)
	var acct exportAccount
	if err := json.Unmarshal(z["account.json"], &acct); err != nil {
		t.Fatal(err)
	}
	th.h.mu.Lock()
	hash := th.h.userByName("ann").Pass
	th.h.mu.Unlock()
	if acct.Name != "ann" || acct.Pass != hash || acct.Prefs != `{"theme":"dusk"}` {
		t.Fatalf("account.json: %+v", acct)
	}
	kinds := map[string]exportMembership{}
	for _, m := range acct.Memberships {
		kinds[m.Channel] = m
	}
	if kinds["design"].Role != "mod" || kinds["@ann+ben"].Kind != kindDM || kinds["@ann+ben"].Peer != "ben" {
		t.Fatalf("memberships: %+v", acct.Memberships)
	}
	msgs := string(z["messages.jsonl"])
	if !strings.Contains(msgs, fmt.Sprintf("\"re\":%d", target)) {
		t.Error("account export lost the reply target")
	}
	for _, want := range []string{"hello general", "hello design", "hello ben", "spec.txt"} {
		if !strings.Contains(msgs, want) {
			t.Errorf("messages.jsonl lacks %q", want)
		}
	}
	if strings.Contains(msgs, "ben's own") {
		t.Error("export holds someone else's message")
	}
	var files []exportFile
	json.Unmarshal(z["files.json"], &files)
	if len(files) != 1 || string(z["files/"+files[0].Sha]) != "spec bytes" {
		t.Fatalf("files: %+v", files)
	}
	th.h.mu.Lock()
	left := len(th.h.exports)
	th.h.mu.Unlock()
	if ents, _ := os.ReadDir(filepath.Join(th.dir, "exports")); left != 0 || len(ents) != 0 {
		t.Fatalf("export file not cleaned up: %d tickets, %d files", left, len(ents))
	}

	// restore on a fresh hub that has #design and ben, but no ann
	th2 := startHub(t)
	do2 := httpFor(t, th2)
	o2 := th2.dial(t)
	o2ok := o2.login("owner", th2.pass)
	mustOK(t, o2.cmd("create", "", map[string]string{"name": "design"}))
	_, ben2OK := dmUser(t, th2, o2, "ben")
	th.h.mu.Lock()
	key := th.h.st.ExportKey
	th.h.mu.Unlock()
	th2.h.mu.Lock()
	th2.h.st.ExportKey = key // the same hub rebuilt: its signature verifies
	th2.h.mu.Unlock()

	if st, b := do2(ben2OK.Session, "POST", "/restore", zipBytes); st != 403 {
		t.Fatalf("non-admin restore: %d %s", st, b)
	}
	st, b := do2(o2ok.Session, "POST", "/restore", zipBytes)
	if st != 200 || !strings.Contains(string(b), "restored ann") {
		t.Fatalf("restore: %d %s", st, b)
	}
	if st, b := do2(o2ok.Session, "POST", "/restore", zipBytes); st != 409 || !strings.Contains(string(b), "exists") {
		t.Fatalf("restore over an existing name: %d %s", st, b)
	}

	a2 := th2.dial(t)
	ok := a2.login("ann", "granite-willow-6") // the same password hash came back
	if ok.T != "ok" {
		t.Fatalf("restored login: %+v", ok)
	}
	roles := map[string]string{}
	for _, ci := range ok.Channels {
		roles[ci.Name] = ci.Role
	}
	if roles["general"] != "member" || roles["design"] != "mod" || roles["@ann+ben"] != "member" {
		t.Fatalf("restored channels: %+v", ok.Channels)
	}
	a2.send(Msg{T: "sub", Ch: "design"})
	var file Msg
	got := map[string]int64{}
	for {
		m := a2.recvT("msg", "file", "synced")
		if m.T == "synced" {
			break
		}
		got[m.Text+m.Name] = m.TS
		if m.Re != 0 {
			t.Fatalf("restore carried an old reply ID into new history: %+v", m)
		}
		if m.T == "file" {
			file = m
		}
	}
	if got["hello design"] == 0 || file.FID == "" {
		t.Fatalf("restored #design history: %+v", got)
	}
	th2.h.mu.Lock()
	var origTS int64
	for _, x := range th.h.msgs[th.h.chanByName("design").ID] {
		if x.Text == "hello design" {
			origTS = x.TS
		}
	}
	prefs := th2.h.userByName("ann").Prefs
	th2.h.mu.Unlock()
	if got["hello design"] != origTS {
		t.Errorf("restored ts %d, original %d", got["hello design"], origTS)
	}
	if prefs != `{"theme":"dusk"}` {
		t.Errorf("restored prefs %q", prefs)
	}
	if st, b := do2(ok.Session, "GET", "/f/"+file.FID, nil); st != 200 || string(b) != "spec bytes" {
		t.Fatalf("restored file: %d %q", st, b)
	}
	a2.send(Msg{T: "sub", Ch: "@ann+ben"})
	if m := a2.recvT("msg", "synced"); m.Text != "hello ben" {
		t.Fatalf("restored DM: %+v", m)
	}

	// a new device of the restored account shows the restored messages
	c := newClient(Config{Hub: fmt.Sprintf("127.0.0.1:%d", th2.port), Name: "new", AutoMB: 0}, t.TempDir())
	in, err := c.loginOnce(Auth{User: "ann", Pass: "granite-willow-6"})
	if err != nil {
		t.Fatal(err)
	}
	c.update(func(cf *Config) { cf.User, cf.Session = in.User, in.Session })
	app := newApp()
	app.out = &bytes.Buffer{}
	app.w, app.h = 110, 32
	app.c, c.ui, app.mode = c, app, scrMain
	c.active = c.ensureChan("…")
	go c.connectLoop()
	t.Cleanup(func() {
		c.mu.Lock()
		if c.conn != nil {
			c.conn.Close()
		}
		c.mu.Unlock()
	})
	pump(t, "restored history on a new device", func() bool {
		des, dm := c.chanByName("design"), c.chanByName("@ann+ben")
		return des != nil && dm != nil && des.synced && dm.synced
	}, &liveApp{a: app, c: c})
	shownOnce(t, c.chanByName("design"), "hello design", "spec.txt")
	shownOnce(t, c.chanByName("@ann+ben"), "hello ben")
}

func TestDeleteAccount(t *testing.T) {
	th := startHub(t)
	do := httpFor(t, th)
	owner := th.dial(t)
	owner.login("owner", th.pass)

	// the last server owner can't leave
	if m := owner.cmd("deleteaccount", "", map[string]string{"confirm": "owner"}); m.Code != codePerm {
		t.Fatalf("last owner deleted: %+v", m)
	}

	mustOK(t, owner.cmd("set", "", map[string]string{"allow_user_channels": "on"}))
	ann, _ := dmUser(t, th, owner, "ann")
	ben, benOK := dmUser(t, th, owner, "ben")
	carl, _ := dmUser(t, th, owner, "carl")
	a2 := th.dial(t) // ann's second device, with a device key
	a2.send(Msg{T: "hello", V: 3, Device: "laptop", Pub: "cHVi", Auth: &Auth{User: "ann", Pass: "granite-willow-6"}})
	a2ok := a2.recvT("ok", "err")
	if a2ok.T != "ok" {
		t.Fatalf("second device: %+v", a2ok)
	}

	mustOK(t, ann.cmd("create", "", map[string]string{"name": "proj"}))
	mustOK(t, ann.cmd("create", "", map[string]string{"name": "solo"}))
	mustOK(t, ann.cmd("add", "proj", map[string]string{"user": "ben"}))
	mustOK(t, ann.cmd("add", "proj", map[string]string{"user": "carl"}))
	mustOK(t, ann.cmd("role", "proj", map[string]string{"user": "carl", "role": "mod"}))
	mustOK(t, ann.cmd("invite", "proj", nil))
	mustOK(t, ann.cmd("dmlink", "", nil))
	mustOK(t, ann.cmd("dm", "", map[string]string{"name": "ben", "e2e": "off"}))

	ann.sub("general")
	ann.send(Msg{T: "msg", Ch: "general", Text: "bye all"})
	ann.recvT("msg")
	st, b := do(a2ok.Session, "PUT", "/up?ch=general&name=mine.txt", []byte("only ann has this"))
	if st != 200 {
		t.Fatalf("upload: %d %s", st, b)
	}
	do(a2ok.Session, "PUT", "/up?ch=general&name=shared.txt", []byte("both have this"))
	do(benOK.Session, "PUT", "/up?ch=general&name=shared.txt", []byte("both have this"))
	th.h.mu.Lock()
	var mineFID, sharedFID string
	for fid, f := range th.h.st.Files {
		if f.Name == "mine.txt" {
			mineFID = fid
		} else {
			sharedFID = fid
		}
	}
	th.h.mu.Unlock()

	ben.sub("general")
	carl.sub("proj")

	if m := ann.cmd("deleteaccount", "", map[string]string{"confirm": "nope"}); m.Code != codeBadArg {
		t.Fatalf("wrong confirmation accepted: %+v", m)
	}
	res := mustOK(t, ann.cmd("deleteaccount", "", map[string]string{"confirm": "ANN"}))
	if !strings.Contains(res.Text, "deleted") {
		t.Fatalf("delete reply: %+v", res)
	}
	if m := a2.recvT("err"); m.Code != codeAuth {
		t.Fatalf("other device not told: %+v", m)
	}
	if m := ben.recvT("purged"); m.Ch != "general" || len(m.IDs) != 3 {
		t.Fatalf("purged event: %+v", m)
	}
	if m := carl.recvT("role"); m.From != "carl" || m.Role != "owner" {
		t.Fatalf("ownership not handed to the mod: %+v", m)
	}

	h := th.h
	h.mu.Lock()
	if h.userByName("ann") != nil {
		t.Error("user still there")
	}
	for _, se := range h.st.Sessions {
		if h.st.Users[se.UserID] == nil {
			t.Error("a session of the deleted account remains")
		}
	}
	for k := range h.st.DeviceKeys {
		if strings.HasSuffix(k, ":laptop") {
			t.Error("device key remains")
		}
	}
	if len(h.st.Invites) != 0 || len(h.st.DMLinks) != 0 || len(h.st.DMPairs) != 0 {
		t.Errorf("invites %d, dm links %d, dm pairs %d remain", len(h.st.Invites), len(h.st.DMLinks), len(h.st.DMPairs))
	}
	if h.chanByName("solo") != nil || h.chanByName("@ann+ben") != nil {
		t.Error("an owned single-member channel or the DM survived")
	}
	if p := h.chanByName("proj"); p == nil || p.Members[h.userByName("carl").ID].Role != "owner" {
		t.Error("#proj not handed to carl")
	}
	for _, x := range h.msgs[h.chanByName("general").ID] {
		if x.From == "ann" && x.T != "deleted" {
			t.Errorf("message left: %+v", x)
		}
	}
	if h.st.Files[mineFID] != nil || h.st.Files[sharedFID] == nil {
		t.Errorf("files: mine kept=%v shared kept=%v", h.st.Files[mineFID] != nil, h.st.Files[sharedFID] != nil)
	}
	h.mu.Unlock()
	if m, _ := filepath.Glob(filepath.Join(th.dir, "files", mineFID+"_*")); len(m) != 0 {
		t.Error("the file only ann referenced is still on disk")
	}
	if log, _ := os.ReadFile(filepath.Join(th.dir, "messages.jsonl")); bytes.Contains(log, []byte("bye all")) {
		t.Error("the deleted text is still in the message log")
	}

	// signed out, and the name is free again
	x := th.dial(t)
	if m := x.login("ann", "granite-willow-6"); m.T != "err" {
		t.Fatalf("deleted account logs in: %+v", m)
	}
	mustOK(t, owner.cmd("useradd", "", map[string]string{"name": "ann", "pass": "granite-willow-6"}))
}
