package main

// Tests for the review of Phase 5.1: cut-off bodies, closing stuck relayed sessions,
// certificate errors from learned addresses, the relay's login bucket, dead relayed
// hubs, `bch relay init -dir` and DM links over a relay.

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// cannedHTTP answers every connection with the same bytes and closes it.
func cannedHTTP(t *testing.T, reply string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if _, err := readRequest(bufio.NewReader(c)); err != nil {
					return
				}
				io.WriteString(c, reply)
			}()
		}
	}()
	return ln.Addr().String()
}

func TestCutOffBodyIsNotSuccess(t *testing.T) {
	for name, reply := range map[string]string{
		"cut off":   "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nonly this much",
		"no length": "HTTP/1.1 200 OK\r\n\r\nonly this much",
		"not a zip": "HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nonly this much",
	} {
		t.Run(name, func(t *testing.T) {
			c := newClient(Config{Hub: "127.0.0.1:1", Name: "x"}, t.TempDir())
			c.httpAddr = cannedHTTP(t, reply)
			size := int64(14)
			if name == "cut off" {
				size = 100
			}
			if p, err := c.downloadExport("tok", "ann", size); err == nil {
				t.Errorf("export reported saved to %s", p)
			}
			if left, _ := filepath.Glob(filepath.Join(c.dir, "exports", "*")); len(left) != 0 {
				t.Errorf("export left behind: %v", left)
			}
			if name == "not a zip" {
				return // a file download has no format to check
			}
			if p, err := c.download(Msg{FID: "f", Name: "a.txt", Size: 100}); err == nil {
				t.Errorf("download reported saved to %s", p)
			}
			if left, _ := filepath.Glob(filepath.Join(c.dir, "inbox", "*")); len(left) != 0 {
				t.Errorf("download left behind: %v", left)
			}
		})
	}
}

// The check must accept what a hub really sends.
func TestWholeExportIsAccepted(t *testing.T) {
	th := startHub(t)
	owner := th.dial(t)
	ok := owner.login("owner", th.pass)
	res := mustOK(t, owner.cmd("export", "", nil))
	c := newClient(Config{Hub: th.addr(), Name: "x", Session: ok.Session}, t.TempDir())
	var size int64
	for _, d := range res.Args["size"] {
		size = size*10 + int64(d-'0')
	}
	p, err := c.downloadExport(res.Args["token"], "owner", size)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkExportZip(p); err != nil {
		t.Fatal(err)
	}
}

// A file that shrinks while it is sent must fail at once, not wait for a reply.
func TestShortUploadFails(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if _, err := readRequest(bufio.NewReader(c)); err != nil {
			return
		}
		io.WriteString(c, "HTTP/1.1 100 Continue\r\n\r\n")
		time.Sleep(200 * time.Millisecond)
		io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		time.Sleep(time.Second)
	}()
	dial := func(a string) (net.Conn, error) { return net.Dial("tcp", a) }
	status, _, _, conn, err := httpDo(dial, ln.Addr().String(), "PUT", "/up", nil, strings.NewReader("short"), 100)
	if err == nil {
		conn.Close()
		t.Fatalf("a 5-byte body passed for 100 bytes (status %d)", status)
	}
}

func TestRestoreReportsDamagedFileList(t *testing.T) {
	th := startHub(t)
	do := httpFor(t, th)
	owner := th.dial(t)
	ownerOK := owner.login("owner", th.pass)
	ann, annOK := dmUser(t, th, owner, "ann")
	tok := mustOK(t, ann.cmd("export", "", nil)).Args["token"]
	st, good := do(annOK.Session, "GET", "/export/"+tok, nil)
	if st != 200 {
		t.Fatalf("export: %d", st)
	}
	mustOK(t, ann.cmd("deleteaccount", "", map[string]string{"confirm": "ann"}))
	bad := rezip(t, good, func(name string, body []byte) []byte {
		if name == "files.json" {
			return []byte(`[{"sha":"`)
		}
		return body
	})
	st, report := do(ownerOK.Session, "POST", "/restore", bad)
	if st != 200 || !strings.Contains(string(report), "files.json is missing or damaged") {
		t.Fatalf("restore: %d %q", st, report)
	}
}

// stuckRelayTLS is the hub end of a relayed stream whose peer has stopped reading,
// with a write blocked in the flush that follows TLS.
func stuckRelayTLS(t *testing.T) *relayTLS {
	t.Helper()
	cert, fp, err := loadOrCreateCert(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	hubEnd, peerEnd := net.Pipe()
	t.Cleanup(func() { hubEnd.Close(); peerEnd.Close() })
	under := &corkConn{Conn: hubEnd}
	tc := &relayTLS{under: under, Conn: tls.Server(under, &tls.Config{
		Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true})}
	peer := tls.Client(peerEnd, clientTLSConfig(&fp, nil))
	done := make(chan error, 1)
	go func() { done <- peer.Handshake() }()
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	go tc.Write([]byte("nobody reads this"))
	time.Sleep(100 * time.Millisecond)
	return tc
}

func TestStuckRelaySessionClosesAtOnce(t *testing.T) {
	quick := func(what string, f func()) {
		t.Helper()
		start := time.Now()
		f()
		if d := time.Since(start); d > time.Second {
			t.Errorf("%s took %v", what, d)
		}
	}
	tc := stuckRelayTLS(t)
	quick("Close", func() { tc.Close() })

	h := &hub{}
	s := &session{h: h, conn: stuckRelayTLS(t), out: make(chan []byte)} // a full queue
	quick("push under h.mu", func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		s.push(Msg{T: "pong"})
		s.push(Msg{T: "pong"})
	})
}

func TestLearnedAddressCannotReportCertificate(t *testing.T) {
	th := startTLSHub(t)
	cert, _, err := loadOrCreateCert(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	go func() {
		for {
			c, err := stranger.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(io.Discard, c); c.Close() }()
		}
	}()
	addr := stranger.Addr().String()
	var fe *errFingerprint
	// The stranger sits at a learned address that worked last time, so it is tried
	// first. The configured address and the relay are down.
	c := newClient(Config{Hub: "tls://" + deadAddr, TLS: true, FP: th.h.fp, Name: "x",
		HubAddrs: []string{addr}, LastPath: addr, Relay: "ws://127.0.0.1:1/h/0123456789abcdef"}, t.TempDir())
	_, err = c.loginOnce(Auth{User: "owner", Pass: th.pass})
	if err == nil || errors.As(err, &fe) || strings.Contains(err.Error(), "-fingerprint") || !strings.Contains(err.Error(), "relay: ") {
		t.Fatalf("want the relay's failure, got %v", err)
	}
	// The same certificate at the configured address is still reported.
	c = newClient(Config{Hub: "tls://" + addr, TLS: true, FP: th.h.fp, Name: "x",
		HubAddrs: []string{deadAddr}, LastPath: deadAddr}, t.TempDir())
	if _, err := c.loginOnce(Auth{User: "owner", Pass: th.pass}); !errors.As(err, &fe) {
		t.Fatalf("want a fingerprint error, got %v", err)
	}
}

func TestPinChangeDropsSignIn(t *testing.T) {
	dir := t.TempDir()
	saveConfig(dir, Config{Hub: "tls://192.0.2.1", TLS: true, FP: "AA:BB", Name: "x", Session: "s3ss", Token: "t0k"})
	cfg, _, _ := parseClientFlags("bch", []string{"-dir", dir, "-fingerprint", "aabb"})
	if cfg.Session != "s3ss" || cfg.Token != "t0k" {
		t.Fatalf("the same pin dropped the sign-in: %q %q", cfg.Session, cfg.Token)
	}
	cfg, _, _ = parseClientFlags("bch", []string{"-dir", dir, "-fingerprint", "CC:DD"})
	if cfg.Session != "" || cfg.Token != "" || loadConfig(dir).Session != "" {
		t.Fatalf("sign-in kept for another certificate: %q %q", cfg.Session, cfg.Token)
	}
}

func TestRelayLoginsDoNotLockOutDirect(t *testing.T) {
	th := startTLSHub(t)
	th.h.mu.Lock()
	th.h.st.Settings.Limits.LoginRate = 2
	th.h.mu.Unlock()
	try := func(ip, pass string) string {
		_, _, errm := th.h.authenticate(nil, ip, Msg{T: "hello", V: protoVersion, Auth: &Auth{User: "owner", Pass: pass}})
		if errm == nil {
			return ""
		}
		return errm.Code
	}
	for range 2 {
		try(relayIP, "wrong-password-1")
	}
	if got := try(relayIP, th.pass); got != codeRateLimit {
		t.Fatalf("relay attempts are not limited per name: %q", got)
	}
	if got := try("192.0.2.7", th.pass); got != "" {
		t.Fatalf("direct login locked out by the relay: %q", got)
	}
}

func TestSilentRelayedHubIsDropped(t *testing.T) {
	th := startTLSHub(t)
	fr := startFakeRelay(t)
	relayUp(t, th, fr, fastRelay)
	c := outsideClient(t, th, th.h.relay.url())
	ok, err := c.loginOnce(Auth{User: "owner", Pass: th.pass})
	if err != nil {
		t.Fatal(err)
	}
	c.update(func(cf *Config) { cf.User, cf.Session = ok.User, ok.Session })
	c.peerQuiet, c.peerAnswer = 100*time.Millisecond, time.Second
	waitFor(t, "the login stream to end", func() bool { return sessionsConnected(th) == 0 })
	liveFrom(t, c)
	chats := func() int { _, svcs := fr.carried(); return svcs["chat"] }
	waitFor(t, "online", c.online.Load)
	before := chats()
	// An idle hub answers the ping, so the connection stays.
	for end := time.Now().Add(1500 * time.Millisecond); time.Now().Before(end); {
		select {
		case <-c.events:
		case <-time.After(10 * time.Millisecond):
		}
	}
	if !c.online.Load() || chats() != before {
		t.Fatalf("an idle connection to a live hub was dropped (%d streams, was %d)", chats(), before)
	}
	fr.silenceHub()
	waitFor(t, "a new connection", func() bool {
		for {
			select {
			case <-c.events:
				continue
			default:
			}
			return chats() > before && c.online.Load()
		}
	})
}

func sessionsConnected(th *testHub) int {
	th.h.mu.Lock()
	defer th.h.mu.Unlock()
	return len(th.h.sessions)
}

func TestRelayInitKeepsDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "other hub")
	id, path, err := relayInit(dir, "", false)
	if err != nil {
		t.Fatal(err)
	}
	help := relayInitHelp(id, path, dir)
	if !strings.Contains(help, `-dir "`+dir+`"`) || strings.Contains(help, "-relay-secret-file") {
		t.Fatalf("help: %s", help)
	}
	def := filepath.Join(defaultDir(), "hub")
	if help := relayInitHelp(id, filepath.Join(def, relaySecretName), def); strings.Contains(help, "-dir ") {
		t.Fatalf("help for the default dir: %s", help)
	}
}

func TestDMLinkCarriesRelay(t *testing.T) {
	th := startTLSHub(t)
	owner := th.dialTLS(t)
	owner.login("owner", th.pass)
	dmLink := func() joinLink {
		t.Helper()
		l, err := parseDMLink(mustOK(t, owner.cmd("dmlink", "", nil)).Link)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	if l := dmLink(); l.Relay != "" {
		t.Fatalf("relay %q without a relay", l.Relay)
	}
	relayUp(t, th, startFakeRelay(t), fastRelay)
	if l := dmLink(); l.Relay != th.h.relay.url() || l.FP != th.h.fp {
		t.Fatalf("link %+v, want relay %s", l, th.h.relay.url())
	}
}
