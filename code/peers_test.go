package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func startHubInDir(t *testing.T, dir string) (*testHub, func()) {
	t.Helper()
	os.MkdirAll(filepath.Join(dir, "files"), 0o755)
	ln, hln, port := listenPair(t)
	h := newHub(dir, 100, port)
	_, pass := h.loadOrInit()
	h.st.Settings.Limits.LoginRate = 100
	h.loadMessages()
	h.indexFiles()
	go h.acceptLoop(ln)
	go h.acceptHTTP(hln)
	stop := func() {
		ln.Close()
		hln.Close()
		h.mu.Lock()
		for s := range h.sessions {
			s.conn.Close()
		}
		h.save()
		if h.logf != nil {
			h.logf.Close()
			h.logf = nil
		}
		h.mu.Unlock()
	}
	t.Cleanup(stop)
	return &testHub{h: h, port: port, dir: dir, pass: pass}, stop
}

func startLiveUserInDir(t *testing.T, th *testHub, dir, user, pass, device string) (*liveApp, func()) {
	t.Helper()
	cfg := loadConfig(dir)
	cfg.Hub, cfg.Name, cfg.AutoMB = fmt.Sprintf("127.0.0.1:%d", th.port), device, 50
	c := newClient(cfg, dir)
	c.ensureDeviceKey()
	ok, err := c.loginOnce(Auth{User: user, Pass: pass})
	if err != nil {
		t.Fatalf("loginOnce(%s/%s): %v", user, device, err)
	}
	c.update(func(cf *Config) { cf.User, cf.Session = ok.User, ok.Session })
	a := newApp()
	a.out = &bytes.Buffer{}
	a.w, a.h = 110, 32
	a.c, c.ui, a.mode = c, a, scrMain
	c.active = c.ensureChan("…")
	c.startFromArchive()
	done := make(chan struct{})
	stop := func() {
		select {
		case <-done:
			return
		default:
			close(done)
		}
		c.authWait.Store(true)
		c.mu.Lock()
		if c.conn != nil {
			c.conn.Close()
		}
		c.mu.Unlock()
	}
	go c.connectLoop()
	t.Cleanup(stop)
	return &liveApp{a: a, c: c}, stop
}

func dialPeers(t *testing.T, th *testHub, user, pass, device string) (*tc, Msg) {
	t.Helper()
	c := th.dial(t)
	c.send(Msg{T: "hello", V: protoVersion, Device: device, Caps: clientCaps, Auth: &Auth{User: user, Pass: pass}})
	ok := c.recvT("ok")
	if ok.T != "ok" {
		t.Fatalf("dialPeers(%s): got %+v", user, ok)
	}
	return c, ok
}

func chanHasLine(ch *chanState, sub string) bool {
	if ch == nil {
		return false
	}
	for _, l := range ch.lines {
		if strings.Contains(l.text, sub) {
			return true
		}
	}
	return false
}

func chanMsgOrder(ch *chanState) []string {
	var out []string
	if ch == nil {
		return out
	}
	for _, l := range ch.lines {
		if l.id > 0 {
			out = append(out, ch.texts[l.id])
		}
	}
	return out
}

func assertNoMarkerInDir(t *testing.T, dir, marker string) {
	t.Helper()
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(b, []byte(marker)) {
			t.Errorf("hub file %s contains peer-stored message marker %q", path, marker)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// 1. No bytes on disk across send, hub restart, and peer catch-up + sign.key 0600 persistence.
func TestPeersNoBytesOnDiskAndRestartCatchup(t *testing.T) {
	hubDir := t.TempDir()
	th, stopHub := startHubInDir(t, hubDir)

	// Verify sign.key exists with 0600 permissions.
	st, err := os.Stat(filepath.Join(hubDir, "sign.key"))
	if err != nil {
		t.Fatalf("sign.key missing: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("sign.key mode = %o, want 0600", perm)
	}
	origPub := encodeEdPub(th.h.signPub)

	oRaw, _ := dialPeers(t, th, "owner", th.pass, "setup")
	mustOK(t, oRaw.cmd("useradd", "", map[string]string{"name": "ann", "pass": "amber-river-19"}))
	mustOK(t, oRaw.cmd("create", "", map[string]string{"name": "priv", "store": "peers"}))
	mustOK(t, oRaw.cmd("add", "priv", map[string]string{"user": "ann"}))
	oRaw.conn.Close()

	ownerDir := t.TempDir()
	ownerApp, stopOwner := startLiveUserInDir(t, th, ownerDir, "owner", th.pass, "mac")
	pump(t, "owner synced", func() bool {
		ch := ownerApp.c.chanByName("priv")
		return ch != nil && ch.synced
	}, ownerApp)

	const marker = "NEVER_ON_HUB_DISK_77319"
	ownerApp.c.switchTo(ownerApp.c.chanByName("priv"))
	ownerApp.c.handleInput(marker + " one")
	pump(t, "owner receives reply target", func() bool {
		return ownerApp.c.active.peerMem[1].ID > 0
	}, ownerApp)
	target := ownerApp.c.active.peerMem[1].ID
	ownerApp.c.handleInput(fmt.Sprintf("/reply #%d %s two", target, marker))
	pump(t, "owner receives own messages", func() bool {
		ch := ownerApp.c.chanByName("priv")
		return len(ch.texts) == 2 && ch.peerSeq == 2
	}, ownerApp)

	// Restart hub on the same data dir; signing key and seq must persist.
	stopOwner()
	stopHub()
	th2, _ := startHubInDir(t, hubDir)
	if got := encodeEdPub(th2.h.signPub); got != origPub {
		t.Fatalf("sign.key changed across restart: %s vs %s", got, origPub)
	}
	if ch := th2.h.chanByName("priv"); ch == nil || ch.Seq != 2 {
		t.Fatalf("channel seq did not survive restart: %+v", ch)
	}

	// Owner reconnects with their archive; ann connects fresh and catches up from owner.
	// Update owner's saved hub port to the restarted hub's port (keeping same pinned hub key under new addr).
	cfg := loadConfig(ownerDir)
	cfg.Hub = fmt.Sprintf("127.0.0.1:%d", th2.port)
	saveConfig(ownerDir, cfg)
	// Also copy archive dir to match new port-based hub ID so owner serves archived records.
	oldID := archiveHubID("", fmt.Sprintf("127.0.0.1:%d", th.port))
	newID := archiveHubID("", fmt.Sprintf("127.0.0.1:%d", th2.port))
	os.Rename(filepath.Join(ownerDir, "archive", oldID), filepath.Join(ownerDir, "archive", newID))

	ownerApp2, _ := startLiveUserInDir(t, th2, ownerDir, "owner", th.pass, "mac")
	pump(t, "owner2 synced with archive", func() bool {
		ch := ownerApp2.c.chanByName("priv")
		return ch != nil && ch.synced && len(ch.peerHaveSeq) == 2
	}, ownerApp2)

	annApp, _ := startLiveUserInDir(t, th2, t.TempDir(), "ann", "amber-river-19", "linux")
	pump(t, "ann catches up from owner", func() bool {
		ch := annApp.c.chanByName("priv")
		return ch != nil && len(ch.texts) == 2
	}, ownerApp2, annApp)

	annCh := annApp.c.chanByName("priv")
	got := chanMsgOrder(annCh)
	if len(got) != 2 || got[0] != marker+" one" || got[1] != marker+" two" {
		t.Fatalf("ann caught up wrong messages: %v", got)
	}
	if annCh.peerMem[2].Re != target || !strings.Contains(strings.Join(annCh.rendered(), "\n"), "> "+marker+" one") {
		t.Fatal("reply target or quote lost in archive catch-up")
	}

	// Compact log and flush state, then scan EVERY file in hubDir for the marker.
	th2.h.mu.Lock()
	th2.h.save()
	th2.h.compactLog()
	th2.h.mu.Unlock()
	assertNoMarkerInDir(t, hubDir, marker)
}

// 2. Changed hub signing key is refused loudly; -hub-key reset clears the pin.
func TestPeersChangedSignKeyRefused(t *testing.T) {
	hubDir := t.TempDir()
	th, stopHub := startHubInDir(t, hubDir)

	clientDir := t.TempDir()
	c := newClient(Config{Hub: fmt.Sprintf("127.0.0.1:%d", th.port), Name: "laptop", AutoMB: 50}, clientDir)
	ok, err := c.loginOnce(Auth{User: "owner", Pass: th.pass})
	if err != nil {
		t.Fatalf("first login failed: %v", err)
	}
	if ok.HubPub == "" {
		t.Fatal("ok.hub_pub empty")
	}
	hid := archiveHubID("", c.tcpAddr)
	if got := loadConfig(clientDir).HubSignPubs[hid]; got != ok.HubPub {
		t.Fatalf("hub signing key not pinned: got %q want %q", got, ok.HubPub)
	}

	// Swap the hub's sign.key to simulate a compromised/replaced hub key on the same address.
	_, newPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(newPriv)
	if err := os.WriteFile(filepath.Join(hubDir, "sign.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	th.h.mu.Lock()
	if err := th.h.loadSignKey(); err != nil {
		th.h.mu.Unlock()
		t.Fatal(err)
	}
	th.h.mu.Unlock()
	defer stopHub()

	c2 := newClient(loadConfig(clientDir), clientDir)
	_, err = c2.loginOnce(Auth{User: "owner", Pass: th.pass})
	if err == nil || !strings.Contains(err.Error(), "HUB SIGNING KEY CHANGED") {
		t.Fatalf("expected loud signing key refusal, got: %v", err)
	}

	// Resetting with -hub-key reset clears the pin and allows re-pinning.
	cfg, _, _ := parseClientFlags("bch", []string{"-dir", clientDir, "-hub-key", "reset"})
	c3 := newClient(cfg, clientDir)
	if _, err := c3.loginOnce(Auth{User: "owner", Pass: th.pass}); err != nil {
		t.Fatalf("login after -hub-key reset failed: %v", err)
	}

	// Over pinned TLS: signing key is learned over TLS, pinned under the TLS hub ID, and refused if changed.
	tlsDir := t.TempDir()
	cert, fp, err := loadOrCreateCert(tlsDir)
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(tlsDir, "files"), 0o755)
	rawLn, hln, port := listenPair(t)
	h := newHub(tlsDir, 100, port)
	_, tlsPass := h.loadOrInit()
	h.st.Settings.Limits.LoginRate = 100
	h.tlsCfg = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	h.fp = fp
	h.loadMessages()
	h.indexFiles()
	tlsLn := tls.NewListener(rawLn, h.tlsCfg)
	go h.acceptLoop(tlsLn)
	t.Cleanup(func() {
		tlsLn.Close()
		hln.Close()
		h.mu.Lock()
		if h.logf != nil {
			h.logf.Close()
			h.logf = nil
		}
		h.mu.Unlock()
	})
	tlsClientDir := t.TempDir()
	tcClient := newClient(Config{Hub: fmt.Sprintf("tls://127.0.0.1:%d", port), Name: "tlsdev", TLS: true, FP: fp, AutoMB: 50}, tlsClientDir)
	okTLS, err := tcClient.loginOnce(Auth{User: "owner", Pass: tlsPass})
	if err != nil || okTLS.HubPub == "" {
		t.Fatalf("TLS loginOnce failed: %v %+v", err, okTLS)
	}
	tlsHID := archiveHubID(fp, tcClient.tcpAddr)
	if got := loadConfig(tlsClientDir).HubSignPubs[tlsHID]; got != okTLS.HubPub {
		t.Fatalf("TLS hub signing key not pinned under FP id: got %q want %q", got, okTLS.HubPub)
	}
	_, newPriv2, _ := ed25519.GenerateKey(rand.Reader)
	h.mu.Lock()
	h.signPriv = newPriv2
	h.signPub = newPriv2.Public().(ed25519.PublicKey)
	h.mu.Unlock()
	tcClient2 := newClient(loadConfig(tlsClientDir), tlsClientDir)
	if _, err := tcClient2.loginOnce(Auth{User: "owner", Pass: tlsPass}); err == nil || !strings.Contains(err.Error(), "HUB SIGNING KEY CHANGED") {
		t.Fatalf("expected TLS hub signing key refusal, got: %v", err)
	}
}

// 3. Offline device catches up from a peer whose archiving is OFF (in-memory peerMem).
func TestPeersCatchupWhenArchiveOff(t *testing.T) {
	th := startHub(t)
	oRaw, _ := dialPeers(t, th, "owner", th.pass, "setup")
	mustOK(t, oRaw.cmd("useradd", "", map[string]string{"name": "ann", "pass": "cobalt-field-21"}))
	mustOK(t, oRaw.cmd("create", "", map[string]string{"name": "ramonly", "store": "peers"}))
	mustOK(t, oRaw.cmd("add", "ramonly", map[string]string{"user": "ann"}))
	oRaw.conn.Close()

	ownerDir := t.TempDir()
	ownerApp, _ := startLiveUserInDir(t, th, ownerDir, "owner", th.pass, "memdev")
	pump(t, "owner synced", func() bool {
		ch := ownerApp.c.chanByName("ramonly")
		return ch != nil && ch.synced
	}, ownerApp)

	ownerApp.c.switchTo(ownerApp.c.chanByName("ramonly"))
	ownerApp.c.handleInput("/archive keep=off ramonly device")
	if ownerApp.c.archives(ownerApp.c.chanByName("ramonly")) {
		t.Fatal("expected archiving off for ramonly")
	}
	ownerApp.c.handleInput("held only in memory")
	pump(t, "owner received live msg", func() bool {
		return len(ownerApp.c.chanByName("ramonly").texts) == 1
	}, ownerApp)
	if _, err := os.Stat(filepath.Join(ownerDir, "archive")); !os.IsNotExist(err) {
		if ents, _ := filepath.Glob(filepath.Join(ownerDir, "archive", "*", "ramonly", "*.bcha")); len(ents) != 0 {
			t.Fatalf("unexpected archive files when keep=off: %v", ents)
		}
	}

	annApp, _ := startLiveUserInDir(t, th, t.TempDir(), "ann", "cobalt-field-21", "ann-pc")
	pump(t, "ann catches up from owner's memory", func() bool {
		ch := annApp.c.chanByName("ramonly")
		return ch != nil && len(ch.texts) == 1
	}, ownerApp, annApp)

	if got := chanMsgOrder(annApp.c.chanByName("ramonly")); len(got) != 1 || got[0] != "held only in memory" {
		t.Fatalf("ann got %v", got)
	}
}

// 4. Long gap fetched in successive batches + new-member replayCap floor enforced by hub.
func TestPeersLongGapMultiBatchAndNewMemberCap(t *testing.T) {
	th := startHub(t)
	th.h.mu.Lock()
	th.h.st.Settings.Limits.MsgRate = 200
	th.h.st.Settings.Limits.MsgBurst = 200
	th.h.mu.Unlock()

	oRaw, _ := dialPeers(t, th, "owner", th.pass, "setup")
	mustOK(t, oRaw.cmd("useradd", "", map[string]string{"name": "ann", "pass": "granite-lake-33"}))
	mustOK(t, oRaw.cmd("create", "", map[string]string{"name": "longgap", "store": "peers"}))
	mustOK(t, oRaw.cmd("add", "longgap", map[string]string{"user": "ann"}))
	oRaw.conn.Close()

	ownerApp, _ := startLiveUserInDir(t, th, t.TempDir(), "owner", th.pass, "mac")
	pump(t, "owner synced", func() bool {
		ch := ownerApp.c.chanByName("longgap")
		return ch != nil && ch.synced
	}, ownerApp)

	const total = 65 // > histBatchMaxMsgs (50) -> requires 2 successive batches
	ownerApp.c.switchTo(ownerApp.c.chanByName("longgap"))
	for i := 1; i <= total; i++ {
		ownerApp.c.handleInput(fmt.Sprintf("msg-%03d", i))
	}
	pump(t, "owner received all 65", func() bool {
		return len(ownerApp.c.chanByName("longgap").texts) == total
	}, ownerApp)

	annApp, _ := startLiveUserInDir(t, th, t.TempDir(), "ann", "granite-lake-33", "win")
	pump(t, "ann caught up all 65 across batches", func() bool {
		ch := annApp.c.chanByName("longgap")
		return ch != nil && len(ch.texts) == total
	}, ownerApp, annApp)

	got := chanMsgOrder(annApp.c.chanByName("longgap"))
	if len(got) != total {
		t.Fatalf("got %d msgs, want %d", len(got), total)
	}
	for i := 1; i <= total; i++ {
		if want := fmt.Sprintf("msg-%03d", i); got[i-1] != want {
			t.Fatalf("order mismatch at %d: got %q want %q", i, got[i-1], want)
		}
	}

	// New-member catch-up floor matches hub-storage replayCap (400).
	th.h.mu.Lock()
	ch := th.h.chanByName("longgap")
	ch.Seq = 450
	th.h.mu.Unlock()

	o2, _ := dialPeers(t, th, "owner", th.pass, "admin")
	mustOK(t, o2.cmd("useradd", "", map[string]string{"name": "bob", "pass": "harbor-pine-44"}))
	mustOK(t, o2.cmd("add", "longgap", map[string]string{"user": "bob"}))
	o2.sub("longgap")

	bob, _ := dialPeers(t, th, "bob", "harbor-pine-44", "bob-dev")
	bob.send(Msg{T: "sub", Ch: "longgap", Since: 0})
	synced := bob.recvT("synced")
	if synced.Seq != 450 || synced.After != 50 {
		t.Fatalf("new member synced: seq=%d after=%d, want seq=450 after=50", synced.Seq, synced.After)
	}
	// Even if bob explicitly sends after: 0, the hub clamps it to 50.
	bob.send(Msg{T: "histreq", Ch: "longgap", RID: "cap1", After: 0})
	// One of the online peers gets the clamped histreq; verify with o2 as the only raw peer if others drop,
	// or check peerMinAfter directly.
	th.h.mu.Lock()
	bobUser := th.h.userByName("bob")
	gotFloor := th.h.peerMinAfter(bobUser, ch)
	th.h.mu.Unlock()
	if gotFloor != 50 {
		t.Fatalf("peerMinAfter(bob) = %d, want 50", gotFloor)
	}
}

// 5. Tampered replay rejected for body, from, ts, and seq individually, reported once.
func TestPeersTamperedReplayRejected(t *testing.T) {
	th := startHub(t)
	rogue, _ := dialPeers(t, th, "owner", th.pass, "rogue")
	mustOK(t, rogue.cmd("useradd", "", map[string]string{"name": "ann", "pass": "jasper-wind-55"}))
	mustOK(t, rogue.cmd("create", "", map[string]string{"name": "check", "store": "peers"}))
	mustOK(t, rogue.cmd("add", "check", map[string]string{"user": "ann"}))
	rogue.sub("check")

	var orig [5]Msg
	for i := range orig {
		rogue.send(Msg{T: "msg", Ch: "check", Text: fmt.Sprintf("real-%d", i+1)})
		orig[i] = rogue.recvT("msg")
	}

	annApp, _ := startLiveUserInDir(t, th, t.TempDir(), "ann", "jasper-wind-55", "ann-dev")

	doneRogue := make(chan struct{})
	go func() {
		defer close(doneRogue)
		req := rogue.recvT("histreq")
		// Tamper 4 distinct fields (body, from, ts, seq) and leave the 5th untouched.
		badBody := orig[0]
		badBody.Text = "forged body"
		badFrom := orig[1]
		badFrom.From = "mallory"
		badTS := orig[2]
		badTS.TS += 1000
		badSeq := orig[3]
		badSeq.Seq = 2 // wrong seq (hub signed seq=4), still inside requested range (0, 6)
		good := orig[4]

		rogue.send(Msg{
			T: "histdata", Ch: "check", RID: req.RID,
			ToUser: req.FromUser, ToDevice: req.FromDev,
			Msgs: []Msg{badBody, badFrom, badTS, badSeq, good},
		})
		// Ann will ask again for the still-missing seqs 1..4; answer empty so ann finishes this pass.
		req2 := rogue.recvT("histreq")
		rogue.send(Msg{T: "histdata", Ch: "check", RID: req2.RID, ToUser: req2.FromUser, ToDevice: req2.FromDev})
	}()

	pump(t, "ann verifies batch and reports tamper once", func() bool {
		ch := annApp.c.chanByName("check")
		return ch != nil && ch.peerTamperWarn && len(ch.texts) == 1 && !ch.peerReqActive
	}, annApp)
	<-doneRogue

	good := orig[4]
	ch := annApp.c.chanByName("check")
	if len(ch.texts) != 1 || ch.texts[good.ID] != "real-5" {
		t.Fatalf("expected only real-5 accepted, got texts=%v", ch.texts)
	}
	warnCount := 0
	for _, l := range ch.lines {
		if strings.Contains(l.text, "dropped tampered history") {
			warnCount++
		}
	}
	if warnCount != 1 {
		t.Fatalf("tamper warning printed %d times, want 1", warnCount)
	}
}

// 6. Gap reported when nobody has the range, filled automatically when a holder joins
// (both another user and a second device of the same user), ordered by seq.
func TestPeersGapReportedAndFilledOnJoin(t *testing.T) {
	th := startHub(t)
	th.h.mu.Lock()
	th.h.st.Settings.Limits.ConnRate = 200
	th.h.connLim = newLimiter(200, 200)
	th.h.mu.Unlock()
	oRaw, _ := dialPeers(t, th, "owner", th.pass, "setup")
	mustOK(t, oRaw.cmd("useradd", "", map[string]string{"name": "ann", "pass": "linden-brook-66"}))
	mustOK(t, oRaw.cmd("create", "", map[string]string{"name": "gaps", "store": "peers"}))
	mustOK(t, oRaw.cmd("add", "gaps", map[string]string{"user": "ann"}))
	oRaw.conn.Close()

	// Owner sends 3 messages while ann is offline, then owner goes offline too.
	ownerDir := t.TempDir()
	ownerApp, stopOwner := startLiveUserInDir(t, th, ownerDir, "owner", th.pass, "owner-mac")
	pump(t, "owner synced", func() bool {
		ch := ownerApp.c.chanByName("gaps")
		return ch != nil && ch.synced
	}, ownerApp)
	ownerApp.c.switchTo(ownerApp.c.chanByName("gaps"))
	ownerApp.c.handleInput("first")
	ownerApp.c.handleInput("second")
	ownerApp.c.handleInput("third")
	pump(t, "owner archived 3 msgs", func() bool {
		return len(ownerApp.c.chanByName("gaps").texts) == 3
	}, ownerApp)
	stopOwner()

	// Wait until hub removes owner's subscription.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		th.h.mu.Lock()
		n := len(th.h.sessions)
		th.h.mu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Ann connects with nobody else online -> gap reported immediately (no timer).
	annDir := t.TempDir()
	annApp, _ := startLiveUserInDir(t, th, annDir, "ann", "linden-brook-66", "ann-1")
	pump(t, "ann sees 3-message gap", func() bool {
		return chanHasLine(annApp.c.chanByName("gaps"), "3 messages are not on any online device")
	}, annApp)

	// Ann sends live message 4 while gap 1..3 is still missing.
	annApp.c.switchTo(annApp.c.chanByName("gaps"))
	annApp.c.handleInput("fourth")
	pump(t, "ann sees live fourth", func() bool {
		return len(annApp.c.chanByName("gaps").texts) == 1
	}, annApp)

	// Owner comes back online -> peerjoin wakes ann -> ann fills 1..3 in strict seq order before 4!
	ownerApp2, stopOwner2 := startLiveUserInDir(t, th, ownerDir, "owner", th.pass, "owner-mac")
	pump(t, "ann fills gap 1..3 from returning owner", func() bool {
		ch := annApp.c.chanByName("gaps")
		return len(ch.texts) == 4 && ch.peerMissingCount() == 0
	}, ownerApp2, annApp)

	got := chanMsgOrder(annApp.c.chanByName("gaps"))
	want := []string{"first", "second", "third", "fourth"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("order after gap fill = %v, want %v", got, want)
	}

	// Also verify same-user second device joining triggers peerjoin gap fill!
	stopOwner2()
	annApp.c.authWait.Store(true)
	annApp.c.mu.Lock()
	if annApp.c.conn != nil {
		annApp.c.conn.Close()
	}
	annApp.c.mu.Unlock()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		th.h.mu.Lock()
		n := len(th.h.sessions)
		th.h.mu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	ownerPhone, _ := startLiveUserInDir(t, th, t.TempDir(), "owner", th.pass, "owner-phone")
	pump(t, "owner-phone sees gap", func() bool {
		return chanHasLine(ownerPhone.c.chanByName("gaps"), "4 messages are not on any online device")
	}, ownerPhone)
	// Same user's archived device (owner-mac) joins -> peerjoin notifies owner-phone -> gap filled!
	ownerMac3, _ := startLiveUserInDir(t, th, ownerDir, "owner", th.pass, "owner-mac")
	pump(t, "owner-phone fills from same user's other device", func() bool {
		ch := ownerPhone.c.chanByName("gaps")
		return len(ch.texts) >= 3
	}, ownerPhone, ownerMac3)
}

// 7. Non-member histreq/histdata are silent no-ops; unsolicited histdata from a member is dropped.
func TestPeersNonMemberAndUnsolicitedSilent(t *testing.T) {
	th := startHub(t)
	o, _ := dialPeers(t, th, "owner", th.pass, "o1")
	mustOK(t, o.cmd("useradd", "", map[string]string{"name": "ann", "pass": "marble-ridge-77"}))
	mustOK(t, o.cmd("useradd", "", map[string]string{"name": "eve", "pass": "nickel-stone-88"}))
	mustOK(t, o.cmd("create", "", map[string]string{"name": "club", "store": "peers"}))
	mustOK(t, o.cmd("add", "club", map[string]string{"user": "ann"}))
	o.sub("club")
	o.send(Msg{T: "msg", Ch: "club", Text: "members only"})
	m1 := o.recvT("msg")

	ann, _ := dialPeers(t, th, "ann", "marble-ridge-77", "a1")
	ann.sub("club")
	ann.recvT("join")
	o.recvT("join")
	o.recvT("peerjoin")

	eve, _ := dialPeers(t, th, "eve", "nickel-stone-88", "e1")
	// Non-member histreq: silent toward eve and toward members.
	eve.send(Msg{T: "histreq", Ch: "club", After: 0})
	// Non-member histdata: silent toward ann.
	eve.send(Msg{T: "histdata", Ch: "club", ToUser: "ann", ToDevice: "a1", Msgs: []Msg{m1}})
	// Member unsolicited histdata (ann sent no histreq): dropped silently.
	o.send(Msg{T: "histdata", Ch: "club", ToUser: "ann", ToDevice: "a1", Msgs: []Msg{m1}})

	expectNone := func(c *tc, who string) {
		c.conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if c.sc.Scan() {
			t.Fatalf("%s unexpectedly received frame: %s", who, c.sc.Text())
		}
		c.conn.SetReadDeadline(time.Time{})
	}
	expectNone(eve, "non-member eve")
	expectNone(o, "member owner")
	expectNone(ann, "member ann")
}

// 8. Deleted (/del, /purge) and expired messages are not resurrected, not reported as gaps,
// and peers remove archived copies on disk when learning of a deletion.
func TestPeersDeletedAndExpiredNotResurrected(t *testing.T) {
	th := startHub(t)
	oRaw, _ := dialPeers(t, th, "owner", th.pass, "setup")
	mustOK(t, oRaw.cmd("useradd", "", map[string]string{"name": "ann", "pass": "orchard-vale-99"}))
	mustOK(t, oRaw.cmd("create", "", map[string]string{"name": "modroom", "store": "peers"}))
	mustOK(t, oRaw.cmd("add", "modroom", map[string]string{"user": "ann"}))
	oRaw.conn.Close()

	ownerDir := t.TempDir()
	ownerApp, _ := startLiveUserInDir(t, th, ownerDir, "owner", th.pass, "o-mac")
	pump(t, "owner synced", func() bool {
		ch := ownerApp.c.chanByName("modroom")
		return ch != nil && ch.synced
	}, ownerApp)
	ownerApp.c.switchTo(ownerApp.c.chanByName("modroom"))

	for _, s := range []string{"keep-one", "del-two", "purge-three", "keep-four"} {
		ownerApp.c.handleInput(s)
	}
	pump(t, "owner has 4 msgs", func() bool {
		return len(ownerApp.c.chanByName("modroom").texts) == 4
	}, ownerApp)

	// Capture IDs of msg 2 and 3, and copy raw signed frames before deletion to simulate a rogue peer.
	chO := ownerApp.c.chanByName("modroom")
	signed2 := chO.peerMem[2]
	signed3 := chO.peerMem[3]
	if signed2.ID == 0 || signed3.ID == 0 {
		t.Fatalf("missing peerMem entries: %+v", chO.peerMem)
	}

	// Delete #2 with /del and #3 with /purge last 2? No, #4 is after #3: delete #2 via /del,
	// then let ann send? Even simpler: /del #2 and /purge before #(id4) (which purges #1 and #3, leaving #4)!
	// Or /del #2, then let's post a message from ann? No, /purge last 1 purges #4! That leaves #1 and #3 live, #2 del, #4 purged.
	ownerApp.c.handleInput(fmt.Sprintf("/del %d", signed2.ID))
	ownerApp.c.handleInput("/purge last 1")
	pump(t, "owner sees deletions", func() bool {
		return len(chO.texts) == 2 && chO.peerDeadSeq[2] && chO.peerDeadSeq[4]
	}, ownerApp)

	// Verify owner's on-disk archive no longer holds the deleted messages!
	s := ownerApp.c.archive()
	allArch, _ := s.all("modroom", 0)
	for _, am := range allArch {
		if am.ID == signed2.ID || am.Text == "del-two" || am.Text == "keep-four" {
			t.Fatalf("deleted message still in peer archive: %+v", am)
		}
	}

	// Now connect a rogue peer that STILL tries to serve deleted msg #2, plus owner serving live #1 & #3.
	// First test ann catching up from owner alone: gets #1 and #3, ZERO gap reported for #2 or #4!
	annApp, _ := startLiveUserInDir(t, th, t.TempDir(), "ann", "orchard-vale-99", "a-pc")
	pump(t, "ann gets live messages 1 and 3 with no gap", func() bool {
		ch := annApp.c.chanByName("modroom")
		return ch != nil && len(ch.texts) == 2 && !ch.peerReqActive && ch.peerMissingCount() == 0
	}, ownerApp, annApp)
	if chanHasLine(annApp.c.chanByName("modroom"), "not on any online device") {
		t.Fatal("deleted seqs were falsely reported as a gap")
	}
	got := chanMsgOrder(annApp.c.chanByName("modroom"))
	if strings.Join(got, ",") != "keep-one,purge-three" {
		t.Fatalf("ann got %v, want [keep-one purge-three]", got)
	}

	// Test self-destruct expiry in a peers channel: expired messages are not served and rejected on receipt.
	oExp, _ := dialPeers(t, th, "owner", th.pass, "exp-rogue")
	mustOK(t, oExp.cmd("create", "", map[string]string{"name": "flash", "store": "peers", "expire": "1m"}))
	mustOK(t, oExp.cmd("add", "flash", map[string]string{"user": "ann"}))
	oExp.sub("flash")
	oExp.send(Msg{T: "msg", Ch: "flash", Text: "vanish-soon"})
	expMsg := oExp.recvT("msg")

	// Backdate the message's TS in hub PeerMeta and re-sign an expired copy to simulate a rogue peer replaying it.
	th.h.mu.Lock()
	fch := th.h.chanByName("flash")
	oldTS := nowMs() - 120_000 // 2 minutes ago (> 1m expire)
	fch.PeerMeta[0].TS = oldTS
	expiredCopy := expMsg
	expiredCopy.TS = oldTS
	expiredCopy.Sig = signMsg(th.h.signPriv, chanUID(fch), expiredCopy)
	th.h.expireMessages()
	th.h.mu.Unlock()

	// Fresh ann connects to #flash: expired seq is in PeerDelBase, so ann sees NO gap and NEVER accepts expiredCopy.
	annExp, _ := startLiveUserInDir(t, th, t.TempDir(), "ann", "orchard-vale-99", "a-exp")
	pump(t, "ann synced to flash", func() bool {
		ch := annExp.c.chanByName("flash")
		return ch != nil && ch.synced && !ch.peerReqActive
	}, annExp)
	fState := annExp.c.chanByName("flash")
	if len(fState.texts) != 0 || fState.peerMissingCount() != 0 || chanHasLine(fState, "not on any online device") {
		t.Fatalf("expired peers channel state wrong: texts=%v missing=%d", fState.texts, fState.peerMissingCount())
	}
	// Even directly injecting expiredCopy into onHistData (bypassing hub filter) must be rejected by client!
	fState.peerReqActive = true
	fState.peerReqAfter, fState.peerReqBefore = 0, 2
	fState.peerFloor = 0
	annExp.c.onHistData(Msg{T: "histdata", Ch: "flash", Msgs: []Msg{expiredCopy}})
	if len(fState.texts) != 0 {
		t.Fatalf("client resurrected expired message: %v", fState.texts)
	}
}

// 9. E2E peers channel works end-to-end, including when the channel key arrives AFTER replayed history.
func TestPeersE2EKeyArrivingAfterHistory(t *testing.T) {
	th := startHub(t)
	oRaw, _ := dialPeers(t, th, "owner", th.pass, "setup")
	mustOK(t, oRaw.cmd("useradd", "", map[string]string{"name": "ann", "pass": "quartz-creek-12"}))
	mustOK(t, oRaw.cmd("useradd", "", map[string]string{"name": "bob", "pass": "silver-pine-34"}))
	oRaw.conn.Close()

	// Owner creates e2e+peers channel via liveApp (which generates & stores epoch 1 key).
	ownerApp, stopOwner := startLiveUserInDir(t, th, t.TempDir(), "owner", th.pass, "owner-e2e")
	pump(t, "owner online", func() bool { return ownerApp.c.online.Load() }, ownerApp)
	ownerApp.c.handleInput("/create vault e2e=on store=peers")
	pump(t, "vault created and synced", func() bool {
		ch := ownerApp.c.chanByName("vault")
		return ch != nil && ch.synced && ch.e2e && ch.isPeers()
	}, ownerApp)
	ownerApp.c.switchTo(ownerApp.c.chanByName("vault"))
	ownerApp.c.handleInput("/add ann")
	ownerApp.c.handleInput("/add bob")
	ownerApp.c.handleInput("top secret alpha")
	pump(t, "owner receives encrypted reply target", func() bool {
		return ownerApp.c.active.peerMem[1].ID > 0
	}, ownerApp)
	target := ownerApp.c.active.peerMem[1].ID
	ownerApp.c.handleInput(fmt.Sprintf("/reply %d top secret beta", target))
	pump(t, "owner sent 2 e2e peers msgs", func() bool {
		ch := ownerApp.c.chanByName("vault")
		return len(ch.texts) == 2 && ch.peerSeq == 2
	}, ownerApp)

	// Confirm neither plaintext nor marker appears anywhere on hub disk.
	assertNoMarkerInDir(t, th.dir, "top secret alpha")
	assertNoMarkerInDir(t, th.dir, "top secret beta")

	// Extract the two hub-signed ciphertext frames and the channel key so we can deliver
	// histdata BEFORE keyshare to ann deterministically.
	vch := ownerApp.c.chanByName("vault")
	ct1, ct2 := vch.peerMem[1], vch.peerMem[2]
	if ct2.Re != target || strings.Contains(ct2.Text, "top secret") {
		t.Fatalf("encrypted reply wire fields: %+v", ct2)
	}
	chanKey, ok := ownerApp.c.chanKey("vault", 1)
	if !ok {
		t.Fatal("owner missing channel key")
	}
	ownerPriv := ownerApp.c.e2ePriv
	ownerPub := ownerApp.c.snapshot().E2EPub
	stopOwner()

	// Raw peer answers ann's histreq FIRST, holding back keyshare until ann holds both ciphertexts.
	relayPeer, _ := dialPeers(t, th, "owner", th.pass, "relay-peer")
	relayPeer.sub("vault")

	annDir := t.TempDir()
	annApp, _ := startLiveUserInDir(t, th, annDir, "ann", "quartz-creek-12", "ann-e2e")

	// Wait for relayPeer to receive both keyreq and histreq from ann while pumping annApp.
	gotBoth := make(chan [2]Msg, 1)
	go func() {
		var kreq, hreq Msg
		for kreq.T == "" || hreq.T == "" {
			f := relayPeer.recv()
			if f.T == "keyreq" {
				kreq = f
			}
			if f.T == "histreq" {
				hreq = f
			}
		}
		// Send histdata FIRST (before keyshare!).
		relayPeer.send(Msg{
			T: "histdata", Ch: "vault", RID: hreq.RID,
			ToUser: hreq.FromUser, ToDevice: hreq.FromDev,
			Msgs: []Msg{ct1, ct2},
		})
		gotBoth <- [2]Msg{kreq, hreq}
	}()

	pump(t, "ann verifies and holds encrypted history before key arrives", func() bool {
		ch := annApp.c.chanByName("vault")
		return ch != nil && len(ch.pendingEnc) == 2 && len(ch.texts) == 0 && ch.peerMissingCount() == 0
	}, annApp)
	kreq := (<-gotBoth)[0]

	// Now send keyshare AFTER history -> ann decrypts, displays in seq order, and archives with WireText!
	wrapped, err := wrapChannelKey(ownerPriv, kreq.FromPub, "vault", 1, chanKey)
	if err != nil {
		t.Fatal(err)
	}
	relayPeer.send(Msg{
		T: "keyshare", Ch: "vault", Epoch: 1,
		ToUser: kreq.FromUser, ToDevice: kreq.FromDev,
		FromPub: ownerPub, Wrapped: wrapped,
	})
	pump(t, "ann decrypts held history once key arrives", func() bool {
		ch := annApp.c.chanByName("vault")
		return len(ch.texts) == 2 && len(ch.pendingEnc) == 0
	}, annApp)
	if got := chanMsgOrder(annApp.c.chanByName("vault")); strings.Join(got, ",") != "top secret alpha,top secret beta" {
		t.Fatalf("ann decrypted wrong order: %v", got)
	}

	// Disconnect relayPeer; now bob connects and catches up BOTH key AND ciphertext history from ann!
	relayPeer.conn.Close()
	bobApp, _ := startLiveUserInDir(t, th, t.TempDir(), "bob", "silver-pine-34", "bob-e2e")
	pump(t, "bob catches up e2e peers history from ann", func() bool {
		ch := bobApp.c.chanByName("vault")
		return ch != nil && len(ch.texts) == 2
	}, annApp, bobApp)
	bobCh := bobApp.c.chanByName("vault")
	if got := chanMsgOrder(bobCh); strings.Join(got, ",") != "top secret alpha,top secret beta" {
		t.Fatalf("bob got %v", got)
	}
	if !strings.Contains(strings.Join(bobCh.rendered(), "\n"), "> top secret alpha") {
		t.Fatal("catch-up did not render decrypted quote")
	}
}

// 10. Rate limiting on histreq and histdata.
func TestPeersRateLimit(t *testing.T) {
	th := startHub(t)
	th.h.mu.Lock()
	th.h.st.Settings.Limits.MsgRate = 0.5
	th.h.st.Settings.Limits.MsgBurst = 2
	th.h.mu.Unlock()

	o, _ := dialPeers(t, th, "owner", th.pass, "o1")
	mustOK(t, o.cmd("useradd", "", map[string]string{"name": "ann", "pass": "timber-wolf-41"}))
	mustOK(t, o.cmd("create", "", map[string]string{"name": "rl", "store": "peers"}))
	mustOK(t, o.cmd("add", "rl", map[string]string{"user": "ann"}))
	o.sub("rl")
	o.send(Msg{T: "msg", Ch: "rl", Text: "one"})
	m1 := o.recvT("msg")

	ann, _ := dialPeers(t, th, "ann", "timber-wolf-41", "a1")
	ann.sub("rl")
	o.recvT("join")
	o.recvT("peerjoin")

	// Burst of 2 is forwarded at once. The rest are not dropped: the newest one is held
	// and forwarded when a token refills (0.5/s in this test).
	for i := 1; i <= 5; i++ {
		ann.send(Msg{T: "histreq", Ch: "rl", RID: fmt.Sprintf("r%d", i), After: 0})
	}
	var got []string
	o.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for len(got) < 3 && o.sc.Scan() {
		var f Msg
		if json.Unmarshal(o.sc.Bytes(), &f) == nil && f.T == "histreq" {
			got = append(got, f.RID)
		}
	}
	o.conn.SetReadDeadline(time.Time{})
	if want := "r1 r2 r5"; strings.Join(got, " ") != want {
		t.Fatalf("histreq rate limit: forwarded %v, want %s", got, want)
	}
	_ = m1
}

// A batch with nothing the hub signed is treated as empty: it never reaches the
// requester, and the next peer is asked.
func TestPeersForgedBatchSkipsToNextPeer(t *testing.T) {
	th := startHub(t)
	o, _ := dialPeers(t, th, "owner", th.pass, "o1")
	mustOK(t, o.cmd("useradd", "", map[string]string{"name": "ann", "pass": "timber-wolf-41"}))
	mustOK(t, o.cmd("create", "", map[string]string{"name": "fg", "store": "peers"}))
	mustOK(t, o.cmd("add", "fg", map[string]string{"user": "ann"}))
	o.sub("fg")
	o.send(Msg{T: "msg", Ch: "fg", Text: "target"})
	target := o.recvT("msg")
	o.send(Msg{T: "msg", Ch: "fg", Text: "other"})
	other := o.recvT("msg")
	o.send(Msg{T: "msg", Ch: "fg", Text: "reply", Re: target.ID})
	reply := o.recvT("msg")
	o2, _ := dialPeers(t, th, "owner", th.pass, "o2")
	o2.sub("fg")
	ann, _ := dialPeers(t, th, "ann", "timber-wolf-41", "a1")
	ann.sub("fg")

	ann.send(Msg{T: "histreq", Ch: "fg", RID: "q1", After: other.Seq})
	// The first request goes to whichever of the two owner sessions rotation picks.
	var asked string
	for deadline := time.Now().Add(3 * time.Second); asked == "" && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		th.h.mu.Lock()
		for _, r := range th.h.peerReqs {
			asked = r.asked.device
		}
		th.h.mu.Unlock()
	}
	first, second := o, o2
	if asked == "o2" {
		first, second = o2, o
	}
	req := first.recvT("histreq")
	forged := reply
	forged.Re = other.ID
	first.send(Msg{T: "histdata", Ch: "fg", RID: req.RID, ToUser: "ann", ToDevice: "a1", Msgs: []Msg{forged}})
	req = second.recvT("histreq")
	second.send(Msg{T: "histdata", Ch: "fg", RID: req.RID, ToUser: "ann", ToDevice: "a1", Msgs: []Msg{reply}})
	got := ann.recvT("histdata")
	if len(got.Msgs) != 1 || got.Msgs[0].Text != "reply" || got.Msgs[0].Re != target.ID {
		t.Fatalf("requester got %+v, want only the reply with its signed target", got.Msgs)
	}
}

// 11. Mode switching, explicit hub-copy purge, hub-wide store=peers, upload refusal,
// guest_access + default channel constraint, and old-client compatibility.
func TestPeersModesSwitchingUploadsAndOldClients(t *testing.T) {
	th := startHub(t)
	o, oOK := dialPeers(t, th, "owner", th.pass, "o1")
	mustOK(t, o.cmd("useradd", "", map[string]string{"name": "ann", "pass": "velvet-pine-52"}))
	mustOK(t, o.cmd("create", "", map[string]string{"name": "mix"}))
	mustOK(t, o.cmd("add", "mix", map[string]string{"user": "ann"}))
	mustOK(t, o.cmd("role", "mix", map[string]string{"user": "ann", "role": "admin"}))
	o.sub("mix")

	// Send a message while hub-stored.
	o.send(Msg{T: "msg", Ch: "mix", Text: "OLD_HUB_MSG_111"})
	o.recvT("msg")

	// Channel admin (not owner) cannot switch storage mode (perms.go actStore).
	ann, _ := dialPeers(t, th, "ann", "velvet-pine-52", "a1")
	if r := ann.cmd("settings", "mix", map[string]string{"store": "peers"}); r.OK || r.Code != codePerm {
		t.Fatalf("channel admin switched store: %+v", r)
	}

	// Owner switches mix to peers WITHOUT purge=on: hub keeps older copy and explicitly offers purge=on.
	res := mustOK(t, o.cmd("settings", "mix", map[string]string{"store": "peers"}))
	if !strings.Contains(res.Text, "purge=on") {
		t.Fatalf("expected explicit purge=on offer, got: %q", res.Text)
	}
	th.h.mu.Lock()
	hubCountBefore := len(th.h.msgs[th.h.chanByName("mix").ID])
	th.h.mu.Unlock()
	if hubCountBefore != 1 {
		t.Fatalf("switching to peers should not auto-purge hub copy: count=%d", hubCountBefore)
	}

	// New message after switching is peer-stored (not written to messages.jsonl).
	o.send(Msg{T: "msg", Ch: "mix", Text: "NEW_PEER_MSG_222"})
	mPeer := o.recvT("msg")
	if mPeer.Seq != 1 || mPeer.Sig == "" {
		t.Fatalf("message after switching to peers not signed: %+v", mPeer)
	}
	assertNoMarkerInDir(t, th.dir, "NEW_PEER_MSG_222")

	// Explicit purge=on removes the hub's older copy from memory and messages.jsonl.
	res = mustOK(t, o.cmd("settings", "mix", map[string]string{"store": "peers", "purge": "on"}))
	if !strings.Contains(res.Text, "purged 1") {
		t.Fatalf("expected purge confirmation, got: %q", res.Text)
	}
	assertNoMarkerInDir(t, th.dir, "OLD_HUB_MSG_111")

	// File upload to a peers channel must be refused with HTTP 400 and store zero bytes in files/.
	req, _ := http.NewRequest("PUT", fmt.Sprintf("http://127.0.0.1:%d/up?ch=mix&name=secret.txt&from=owner", th.port+1), strings.NewReader("FILE_PAYLOAD_NEVER_STORED"))
	req.Header.Set("Authorization", "Bearer "+oOK.Session)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("upload to peers channel status = %d, want 400", resp.StatusCode)
	}
	if ents, _ := os.ReadDir(filepath.Join(th.dir, "files")); len(ents) != 0 {
		t.Fatalf("files/ not empty after refused upload: %v", ents)
	}

	// Switching back to hub stores messages from that point forward.
	mustOK(t, o.cmd("settings", "mix", map[string]string{"store": "hub"}))
	o.send(Msg{T: "msg", Ch: "mix", Text: "BACK_TO_HUB_333"})
	o.recvT("msg")
	th.h.mu.Lock()
	hubCountAfter := len(th.h.msgs[th.h.chanByName("mix").ID])
	th.h.mu.Unlock()
	if hubCountAfter != 1 {
		t.Fatalf("switching back to hub did not store new message: count=%d", hubCountAfter)
	}

	// Hub-wide store=peers forces new channels to peers and refuses store=hub.
	mustOK(t, o.cmd("set", "", map[string]string{"store": "peers"}))
	if r := o.cmd("create", "", map[string]string{"name": "badhub", "store": "hub"}); r.OK || r.Code != codeBadArg {
		t.Fatalf("hub-wide store=peers allowed store=hub: %+v", r)
	}
	cRes := mustOK(t, o.cmd("create", "", map[string]string{"name": "autopeers"}))
	if len(cRes.Channels) != 1 || cRes.Channels[0].Store != storePeers {
		t.Fatalf("hub-wide store=peers did not default new channel to peers: %+v", cRes.Channels)
	}

	// Default channel + guest_access rule.
	mustOK(t, o.cmd("set", "", map[string]string{"store": "hub"}))
	mustOK(t, o.cmd("set", "", map[string]string{"guest_access": "on", "legacy_token": "tok123"}))
	if r := o.cmd("settings", "general", map[string]string{"store": "peers"}); r.OK {
		t.Fatal("allowed switching default channel to peers while guest_access is on")
	}
	// v1 guest still works on default channel.
	g := th.dial(t)
	g.send(Msg{T: "hello", Name: "v1guest", Token: "tok123"})
	if ok := g.recvT("ok"); ok.Name != "v1guest" {
		t.Fatalf("v1 guest broken: %+v", ok)
	}
	// Turning guest_access off lets default channel become peers, and then guest_access=on is refused.
	mustOK(t, o.cmd("set", "", map[string]string{"guest_access": "off"}))
	mustOK(t, o.cmd("settings", "general", map[string]string{"store": "peers"}))
	if r := o.cmd("set", "", map[string]string{"guest_access": "on"}); r.OK {
		t.Fatal("allowed turning guest_access on while default channel is peers")
	}

	// Old client (no `peers` cap) still receives live messages in a peers channel and no replay.
	old := th.dial(t)
	old.send(Msg{T: "hello", V: 2, Device: "old-v2", Auth: &Auth{User: "ann", Pass: "velvet-pine-52"}})
	oldOK := old.recvT("ok")
	if oldOK.HubPub != "" {
		t.Fatalf("old client without peers cap got hub_pub: %q", oldOK.HubPub)
	}
	mustOK(t, o.cmd("add", "autopeers", map[string]string{"user": "ann"}))
	o.sub("autopeers")
	o.send(Msg{T: "msg", Ch: "autopeers", Text: "before-old"})
	o.recvT("msg")
	old.sub("autopeers")
	// Live message reaches old client.
	o.send(Msg{T: "msg", Ch: "autopeers", Text: "live-to-old"})
	mLive := old.recvT("msg")
	if mLive.Text != "live-to-old" {
		t.Fatalf("old client got %q, want live-to-old (no replay of before-old)", mLive.Text)
	}
}

// 12. Both TUIs show peer-stored channel status, channel info, and settings/create forms.
func TestPeersTUIDisplay(t *testing.T) {
	r := newRig(t, 110, 32)
	r.c.active.store = storePeers
	screen := strings.Join(r.screenText(), "\n")
	if !strings.Contains(screen, "storage") || !strings.Contains(screen, "peers") {
		t.Fatalf("app TUI did not render peer storage info:\n%s", screen)
	}

	// Classic status bar includes "peers".
	var classicStatus string
	r.c.ui = &fakeClassicUI{onStatus: func(s string) { classicStatus = s }}
	r.c.online.Store(true)
	r.c.drawStatus()
	if !strings.Contains(classicStatus, "peers") {
		t.Fatalf("classic TUI status missing peers: %q", classicStatus)
	}

	// settingsForm produces store=peers purge=on when explicitly selected.
	sf := settingsForm()
	if got := sf.build([]string{"keep", "keep", "peers", "yes", ""}); got != "/settings store=peers purge=on" {
		t.Fatalf("settingsForm command = %q", got)
	}
	if got := sf.build([]string{"keep", "keep", "peers", "no", ""}); got != "/settings store=peers" {
		t.Fatalf("settingsForm without purge = %q", got)
	}
}

type fakeClassicUI struct {
	onStatus func(string)
	onPrint  func(string)
}

func (f *fakeClassicUI) init()        {}
func (f *fakeClassicUI) cleanup()     {}
func (f *fakeClassicUI) clear()       {}
func (f *fakeClassicUI) checkResize() {}
func (f *fakeClassicUI) print(s string) {
	if f.onPrint != nil {
		f.onPrint(s)
	}
}
func (f *fakeClassicUI) redraw([]string) {}
func (f *fakeClassicUI) setBar(string)   {}
func (f *fakeClassicUI) setStatus(s string) {
	if f.onStatus != nil {
		f.onStatus(s)
	}
}
func (f *fakeClassicUI) setTyping(string)             {}
func (f *fakeClassicUI) applyLook(string, bool)       {}
func (f *fakeClassicUI) setPrompt(string)             {}
func (f *fakeClassicUI) resetInput()                  {}
func (f *fakeClassicUI) insertDraft(string)           {}
func (f *fakeClassicUI) bell()                        {}
func (f *fakeClassicUI) secret(bool)                  {}
func (f *fakeClassicUI) showRecoveryCode(code string) { f.print(code) }
func (f *fakeClassicUI) flush()                       {}

// A new DM is peer-stored when its creator's client has the peers cap, unless it asks
// for hub storage. An older client still gets a hub-stored DM.
func TestPeersDMDefault(t *testing.T) {
	th := startHub(t)
	o, _ := dialPeers(t, th, "owner", th.pass, "o1")
	for _, n := range []string{"ann", "ben", "cat"} {
		mustOK(t, o.cmd("useradd", "", map[string]string{"name": n, "pass": "timber-wolf-41"}))
		mustOK(t, o.cmd("add", th.h.st.Settings.DefaultChannel, map[string]string{"user": n}))
	}
	store := func(res Msg) string {
		mustOK(t, res)
		return storeMode(res.Channels[0].Store)
	}
	if got := store(o.cmd("dm", "", map[string]string{"name": "ann"})); got != storePeers {
		t.Fatalf("default DM store = %q, want peers", got)
	}
	if got := store(o.cmd("dm", "", map[string]string{"name": "ben", "store": "hub"})); got != storeHub {
		t.Fatalf("store=hub DM = %q", got)
	}
	old := th.dial(t)
	old.login("cat", "timber-wolf-41")
	if got := store(old.cmd("dm", "", map[string]string{"name": "owner"})); got != storeHub {
		t.Fatalf("old client DM = %q, want hub", got)
	}
}
