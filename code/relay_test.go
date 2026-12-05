package main

// The relay, tested against a stand-in for the Cloudflare Worker that implements the
// same contract (relay.go) on loopback and records everything it carries.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- the fake relay ------------------------------------------------------------

type fakePeer struct {
	c  net.Conn
	br *bufio.Reader
	mu sync.Mutex
}

func (p *fakePeer) read() (byte, []byte, error) { return wsReadClient(p.br) }

func (p *fakePeer) write(op byte, data []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	h := []byte{0x80 | op}
	switch n := len(data); {
	case n < 126:
		h = append(h, byte(n))
	case n <= 65535:
		h = append(h, 126, byte(n>>8), byte(n))
	default:
		h = binary.BigEndian.AppendUint64(append(h, 127), uint64(n))
	}
	p.c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := p.c.Write(append(h, data...))
	return err
}

type fakeStream struct {
	hubID, svc    string
	toHub, toUser bytes.Buffer
	hub           chan *fakePeer
	done          chan struct{}
}

type fakeRelay struct {
	url string

	mu       sync.Mutex
	secrets  map[string]string
	controls map[string]*fakePeer
	joined   int // control sockets accepted
	refused  int // hub-side requests refused for a bad signature
	streams  map[string]*fakeStream
	meta     bytes.Buffer // request lines, headers and every text message
	maxMsg   int
	sizes    []int
	hubPaths []string
	muted    map[*bytes.Buffer]bool // directions that now swallow what they are given
}

func startFakeRelay(t *testing.T) *fakeRelay {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fr := &fakeRelay{url: "ws://" + l.Addr().String(), secrets: map[string]string{},
		controls: map[string]*fakePeer{}, streams: map[string]*fakeStream{}}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			go fr.serve(c)
		}
	}()
	t.Cleanup(func() {
		l.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	})
	return fr
}

func (fr *fakeRelay) addSecret(id, secret string) {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	fr.secrets[id] = secret
}

func (fr *fakeRelay) signed(hubID, path string, h map[string]string) bool {
	fr.mu.Lock()
	secret := fr.secrets[hubID]
	fr.mu.Unlock()
	var ts int64
	fmt.Sscanf(h["x-bch-time"], "%d", &ts)
	if secret == "" || ts < time.Now().Unix()-300 || ts > time.Now().Unix()+300 {
		return false
	}
	return relayAuth([]byte(secret), hubID, path, ts)["X-BCH-Auth"] == h["x-bch-auth"]
}

func fakeRefuse(c net.Conn, status int) {
	fmt.Fprintf(c, "HTTP/1.1 %d No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status)
}

func (fr *fakeRelay) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReaderSize(c, maxHTTPLine)
	line, err := readHTTPLine(br, maxHTTPLine)
	if err != nil {
		return
	}
	h, err := readHTTPHeaders(br)
	if err != nil {
		return
	}
	parts := strings.Fields(line)
	if len(parts) < 2 {
		return
	}
	path, q := splitQuery(parts[1])
	fr.mu.Lock()
	fmt.Fprintf(&fr.meta, "%s%v\n", line, h)
	fr.mu.Unlock()
	seg := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(seg) < 3 || seg[0] != "h" {
		fakeRefuse(c, 404)
		return
	}
	id := seg[1]
	upgrade := func() *fakePeer {
		sum := sha1.Sum([]byte(h["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		fmt.Fprintf(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(sum[:]))
		return &fakePeer{c: c, br: br}
	}
	switch {
	case seg[2] == "control" || seg[2] == "s":
		if !fr.signed(id, path, h) {
			fr.mu.Lock()
			fr.refused++
			fr.mu.Unlock()
			fakeRefuse(c, 401)
			return
		}
		if seg[2] == "control" {
			fr.control(id, upgrade())
			return
		}
		fr.mu.Lock()
		fr.hubPaths = append(fr.hubPaths, path)
		var st *fakeStream
		if len(seg) == 4 {
			st = fr.streams[seg[3]]
		}
		fr.mu.Unlock()
		if st == nil || st.hubID != id {
			fakeRefuse(c, 404)
			return
		}
		st.hub <- upgrade()
		<-st.done
	case seg[2] == "c":
		fr.mu.Lock()
		ctl := fr.controls[id]
		sid := randHex(16)
		st := &fakeStream{hubID: id, svc: q["svc"], hub: make(chan *fakePeer, 1), done: make(chan struct{})}
		if ctl != nil {
			fr.streams[sid] = st
		}
		fr.mu.Unlock()
		if ctl == nil {
			fakeRefuse(c, 503)
			return
		}
		defer close(st.done)
		user := upgrade()
		ctl.write(1, []byte(fmt.Sprintf(`{"t":"incoming","id":"%s","svc":"%s"}`, sid, st.svc)))
		select {
		case hub := <-st.hub:
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); fr.pipe(user, hub, &st.toHub) }()
			go func() { defer wg.Done(); fr.pipe(hub, user, &st.toUser) }()
			wg.Wait()
		case <-time.After(3 * time.Second):
		}
	default:
		fakeRefuse(c, 404)
	}
}

func (fr *fakeRelay) control(id string, p *fakePeer) {
	fr.mu.Lock()
	fr.controls[id] = p
	fr.joined++
	fr.mu.Unlock()
	defer func() {
		fr.mu.Lock()
		if fr.controls[id] == p {
			delete(fr.controls, id)
		}
		fr.mu.Unlock()
	}()
	for {
		op, data, err := p.read()
		if err != nil || op == 8 {
			return
		}
		fr.mu.Lock()
		fr.meta.Write(data)
		fr.mu.Unlock()
		if op == 1 && string(data) == "ping" {
			p.write(1, []byte("pong"))
		}
	}
}

// pipe copies binary messages from one side to the other and passes on the close.
func (fr *fakeRelay) pipe(from, to *fakePeer, record *bytes.Buffer) {
	defer func() {
		to.write(8, nil)
		to.c.SetReadDeadline(time.Now().Add(time.Second))
	}()
	for {
		op, data, err := from.read()
		if err != nil || op == 8 {
			return
		}
		if op != 2 {
			continue
		}
		fr.mu.Lock()
		record.Write(data)
		fr.maxMsg = max(fr.maxMsg, len(data))
		fr.sizes = append(fr.sizes, len(data))
		muted := fr.muted[record]
		fr.mu.Unlock()
		if muted {
			continue
		}
		if to.write(2, data) != nil {
			return
		}
	}
}

func (fr *fakeRelay) dropControl(id string) {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	if p := fr.controls[id]; p != nil {
		p.c.Close()
		delete(fr.controls, id)
	}
}

// silenceHub makes the open streams stop delivering what the hub sends, with every
// socket left healthy: what a client sees when the hub vanishes behind a relay.
func (fr *fakeRelay) silenceHub() {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	if fr.muted == nil {
		fr.muted = map[*bytes.Buffer]bool{}
	}
	for _, s := range fr.streams {
		fr.muted[&s.toUser] = true
	}
}

// carried returns everything the relay saw in streams, and the services they asked for.
func (fr *fakeRelay) carried() (all []byte, svcs map[string]int) {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	svcs = map[string]int{}
	for _, s := range fr.streams {
		svcs[s.svc]++
		all = append(append(all, s.toHub.Bytes()...), s.toUser.Bytes()...)
	}
	all = append(all, fr.meta.Bytes()...)
	return all, svcs
}

// onlyTLS checks that each direction of each stream is a sequence of TLS records.
func (fr *fakeRelay) onlyTLS(t *testing.T) {
	t.Helper()
	fr.mu.Lock()
	defer fr.mu.Unlock()
	records := 0
	for id, s := range fr.streams {
		for _, b := range [][]byte{s.toHub.Bytes(), s.toUser.Bytes()} {
			for len(b) > 0 {
				if len(b) < 5 || b[0] < 20 || b[0] > 23 || b[1] != 3 {
					t.Fatalf("stream %s (%s): not a TLS record: %.40x", id, s.svc, b)
				}
				n := 5 + int(binary.BigEndian.Uint16(b[3:5]))
				if n > len(b) { // the connection was cut inside the last record
					break
				}
				b = b[n:]
				records++
			}
		}
	}
	if records == 0 {
		t.Fatal("the relay carried nothing")
	}
}

// ---- helpers -------------------------------------------------------------------

func startTLSHub(t *testing.T) *testHub {
	t.Helper()
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "files"), 0o755)
	cert, fp, err := loadOrCreateCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	ln, hln, port := listenPair(t)
	h := newHub(dir, 100, port)
	_, pass := h.loadOrInit()
	h.st.Settings.Limits.LoginRate = 100
	h.st.Settings.Limits.ConnRate = 6000
	h.tlsCfg = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	h.fp = fp
	h.loadMessages()
	h.indexFiles()
	go h.acceptLoop(tls.NewListener(ln, h.tlsCfg))
	go h.acceptHTTP(tls.NewListener(hln, h.tlsCfg))
	t.Cleanup(func() {
		ln.Close()
		hln.Close()
		h.mu.Lock()
		if h.logf != nil {
			h.logf.Close()
			h.logf = nil
		}
		h.mu.Unlock()
	})
	return &testHub{h: h, port: port, dir: dir, pass: pass}
}

var fastRelay = relayOptions{ping: 100 * time.Millisecond, minBackoff: 20 * time.Millisecond, maxBackoff: 100 * time.Millisecond}

// relayUp gives a hub an id and secret, tells the fake relay, and connects.
func relayUp(t *testing.T, th *testHub, fr *fakeRelay, opt relayOptions) (id, secret string) {
	t.Helper()
	id, path, err := relayInit(th.dir, "", false)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	secret = string(b)
	fr.addSecret(id, secret)
	if err := th.h.startRelay(fr.url, "", opt); err != nil {
		t.Fatal(err)
	}
	r := th.h.relay
	t.Cleanup(r.stop)
	select {
	case <-r.first:
	case <-time.After(5 * time.Second):
		t.Fatal("relay never answered")
	}
	waitFor(t, "relay connected", func() bool { return strings.Contains(r.status(), "· connected") })
	return id, secret
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for " + what)
		}
	}
}

const deadAddr = "127.0.0.1:1"

// outsideClient is a pinned client that cannot reach the hub's own addresses.
func outsideClient(t *testing.T, th *testHub, relayURL string) *client {
	t.Helper()
	return newClient(Config{Hub: "tls://" + deadAddr, TLS: true, FP: th.h.fp, Relay: relayURL, Name: "laptop", AutoMB: 50}, t.TempDir())
}

func (th *testHub) addr() string { return fmt.Sprintf("127.0.0.1:%d", th.port) }

func (th *testHub) dialTLS(t *testing.T) *tc {
	t.Helper()
	pin := th.h.fp
	conn, err := tls.Dial("tcp", th.addr(), clientTLSConfig(&pin, nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	return &tc{t: t, conn: conn, sc: sc}
}

func liveFrom(t *testing.T, c *client) *liveApp {
	t.Helper()
	a := newApp()
	a.out = &bytes.Buffer{}
	a.w, a.h = 110, 32
	a.c, c.ui, a.mode = c, a, scrMain
	c.active = c.ensureChan("…")
	go c.connectLoop()
	t.Cleanup(func() {
		c.mu.Lock()
		if c.conn != nil {
			c.conn.Close()
		}
		c.mu.Unlock()
	})
	return &liveApp{a: a, c: c}
}

func sessionsOf(th *testHub) int {
	th.h.mu.Lock()
	defer th.h.mu.Unlock()
	return len(th.h.st.Sessions)
}

// ---- end to end ----------------------------------------------------------------

func TestRelayEndToEnd(t *testing.T) {
	th := startTLSHub(t)
	fr := startFakeRelay(t)
	_, secret := relayUp(t, th, fr, fastRelay)
	url := th.h.relay.url()

	c := outsideClient(t, th, url)
	ok, err := c.loginOnce(Auth{User: "owner", Pass: th.pass})
	if err != nil {
		t.Fatal(err)
	}
	c.update(func(cf *Config) { cf.User, cf.Session = ok.User, ok.Session })
	l := liveFrom(t, c)
	pump(t, "joined over the relay", func() bool { return c.online.Load() && c.active.name == "general" }, l)

	const phrase = "heliotrope-umbrella-in-the-message"
	c.handleInput(phrase)
	pump(t, "message echoed", func() bool {
		return strings.Contains(strings.Join(c.active.rendered(), "\n"), phrase)
	}, l)

	content := bytes.Repeat([]byte("periwinkle-file-body "), 30000) // ~630 KB: many messages
	src := filepath.Join(t.TempDir(), "periwinkle-name.txt")
	if err := os.WriteFile(src, content, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := c.upload("general", src); err != nil {
		t.Fatal("upload through the relay: ", err)
	}
	var file Msg
	pump(t, "file announced", func() bool {
		for _, m := range c.active.files {
			file = m
		}
		return file.FID != ""
	}, l)
	dest, err := c.download(file)
	if err != nil {
		t.Fatal("download through the relay: ", err)
	}
	if got, _ := os.ReadFile(dest); !bytes.Equal(got, content) {
		t.Fatalf("downloaded %d bytes, want %d", len(got), len(content))
	}

	// what the person sees
	if c.pathName() != pathRelay {
		t.Fatalf("path %q", c.pathName())
	}
	found := false
	for _, s := range l.statuses {
		found = found || strings.Contains(s, "· relay")
	}
	if !found && !strings.Contains(l.a.status, "· relay") {
		t.Fatalf("status line never showed the path: %q %q", l.a.status, l.statuses)
	}
	if me := strings.Join(c.connLines(), "\n"); !strings.Contains(me, "path relay") || !strings.Contains(me, url) {
		t.Fatalf("/me: %s", me)
	}
	saved := loadConfig(c.dir)
	if saved.Relay != url || saved.LastPath != url || len(saved.HubAddrs) == 0 {
		t.Fatalf("saved routes: relay %q last %q addrs %v", saved.Relay, saved.LastPath, saved.HubAddrs)
	}

	// what the relay saw
	seen, svcs := fr.carried()
	if svcs["chat"] < 2 || svcs["file"] < 2 {
		t.Fatalf("streams by service: %v", svcs)
	}
	for what, secretText := range map[string]string{
		"message": phrase, "password": th.pass, "session token": ok.Session, "file body": "periwinkle-file-body",
		"file name": "periwinkle-name", "relay secret": secret, "frame": `"t":"hello"`, "request": "PUT /up", "header": "Bearer",
	} {
		if bytes.Contains(seen, []byte(secretText)) {
			t.Errorf("the relay saw the %s", what)
		}
	}
	fr.onlyTLS(t)
	// files travel in large messages (relays bill by the message), within the limit
	fr.mu.Lock()
	biggest, big := fr.maxMsg, map[bool]int{}
	for _, n := range fr.sizes {
		big[n > 50<<10]++
	}
	fr.mu.Unlock()
	if biggest > 64<<10 {
		t.Fatalf("a relayed message of %d bytes", biggest)
	}
	// ~630 KB up and down is at least ten full messages each way
	if big[true] < 20 {
		t.Fatalf("only %d large messages for %d bytes of file traffic", big[true], 2*len(content))
	}
}

// A person who has only the invite link, from outside: join through the relay.
func TestRelayInviteLink(t *testing.T) {
	th := startTLSHub(t)
	fr := startFakeRelay(t)
	relayUp(t, th, fr, fastRelay)

	owner := th.dialTLS(t)
	owner.login("owner", th.pass)
	res := mustOK(t, owner.cmd("invite", "general", map[string]string{"uses": "1", "hours": "1"}))
	l, err := parseJoinLink(res.Link)
	if err != nil || l.Relay != th.h.relay.url() || l.FP != th.h.fp {
		t.Fatalf("invite link %q: %+v %v", res.Link, l, err)
	}
	if text := strings.Join(res.Lines, "\n"); !strings.Contains(text, "relay") || strings.Contains(text, "LAN addresses only") {
		t.Fatalf("invite reply: %s", text)
	}
	if stats := strings.Join(mustOK(t, owner.cmd("stats", "", nil)).Lines, "\n"); !strings.Contains(stats, statRow("relay", th.h.relay.url()+" · connected")) {
		t.Fatalf("stats: %s", stats)
	}

	l.Addrs = []string{deadAddr} // from outside, the LAN addresses do not answer
	var cfg Config
	cfg.Name = "visitor"
	if !applyJoinLink(&cfg, l) || cfg.LastPath != l.Relay || cfg.Hub != "tls://"+deadAddr {
		t.Fatalf("link not reachable through the relay: %+v", cfg)
	}
	c := newClient(cfg, t.TempDir())
	ok, err := c.loginOnce(Auth{Invite: l.Code, User: "vera", Pass: "quiet-lantern-42"})
	if err != nil || ok.User != "vera" {
		t.Fatal("sign-up through the relay: ", err)
	}
}

// ok lists the other ways to the hub, to clients that asked, and only with TLS.
func TestRelayOKFields(t *testing.T) {
	th := startTLSHub(t)
	hello := func(x *tc, caps []string) Msg {
		x.send(Msg{T: "hello", V: protoVersion, Device: "d", Caps: caps, Auth: &Auth{User: "owner", Pass: th.pass}})
		return x.recv()
	}
	if ok := hello(th.dialTLS(t), clientCaps); len(ok.Addrs) == 0 || ok.Relay != "" || hasCap(ok.Caps, capRelay) {
		t.Fatalf("no relay: %+v", ok)
	}
	fr := startFakeRelay(t)
	relayUp(t, th, fr, fastRelay)
	if ok := hello(th.dialTLS(t), clientCaps); ok.Relay != th.h.relay.url() || !hasCap(ok.Caps, capRelay) {
		t.Fatalf("with relay: %+v", ok)
	}
	if ok := hello(th.dialTLS(t), []string{capDM}); ok.Relay != "" || len(ok.Addrs) != 0 || hasCap(ok.Caps, capRelay) {
		t.Fatalf("client without the cap: %+v", ok)
	}
	if hasCap(hubCaps, capRelay) {
		t.Fatal("the shared cap list was modified")
	}
	plain := startHub(t)
	x := plain.dial(t)
	x.send(Msg{T: "hello", V: protoVersion, Device: "d", Caps: clientCaps, Auth: &Auth{User: "owner", Pass: plain.pass}})
	if ok := x.recv(); ok.T != "ok" || len(ok.Addrs) != 0 || ok.Relay != "" {
		t.Fatalf("plaintext hub: %+v", ok)
	}
}

// ---- refusals and failures -----------------------------------------------------

func TestRelaySecondHubsSecretRefused(t *testing.T) {
	a, b := startTLSHub(t), startTLSHub(t)
	fr := startFakeRelay(t)
	idA, pathA, err := relayInit(a.dir, "", false)
	if err != nil {
		t.Fatal(err)
	}
	idB, secretB := relayUp(t, b, fr, fastRelay)
	secretA, _ := os.ReadFile(pathA)
	fr.addSecret(idA, string(secretA))
	if idA == idB || string(secretA) == secretB {
		t.Fatal("two hubs got the same id or secret")
	}
	// hub A signs with hub B's secret
	if err := os.WriteFile(pathA, []byte(secretB+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.h.startRelay(fr.url, pathA, fastRelay); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.h.relay.stop)
	waitFor(t, "refusal", func() bool { return strings.Contains(a.h.relay.status(), "refused this hub's secret (HTTP 401)") })
	if s := a.h.relay.status(); strings.Contains(s, secretB) {
		t.Fatalf("status shows the secret: %s", s)
	}
	fr.mu.Lock()
	_, joined := fr.controls[idA]
	fr.mu.Unlock()
	if joined {
		t.Fatal("hub A's control socket was accepted")
	}
	_, err = outsideClient(t, a, a.h.relay.url()).loginOnce(Auth{User: "owner", Pass: a.pass})
	if err == nil || !strings.Contains(err.Error(), "not connected to the relay") {
		t.Fatalf("client of a refused hub: %v", err)
	}
}

func TestRelaySecretNotStored(t *testing.T) {
	th := startTLSHub(t)
	fr := startFakeRelay(t)
	_, secret := relayUp(t, th, fr, fastRelay)
	th.h.mu.Lock()
	th.h.st.Settings.RelayURL = fr.url
	th.h.st.Settings.RelaySecretFile = filepath.Join(th.dir, relaySecretName)
	th.h.save()
	th.h.mu.Unlock()
	ents, _ := os.ReadDir(th.dir)
	for _, e := range ents {
		if e.IsDir() || e.Name() == relaySecretName {
			continue
		}
		if b, _ := os.ReadFile(filepath.Join(th.dir, e.Name())); bytes.Contains(b, []byte(secret)) {
			t.Fatalf("%s holds the relay secret", e.Name())
		}
	}
}

func TestRelayDownDirectStillWorks(t *testing.T) {
	th := startTLSHub(t)
	gone := fmt.Sprintf("ws://127.0.0.1:%d/h/0123456789abcdef", freePort(t))
	c := newClient(Config{Hub: "tls://" + th.addr(), TLS: true, FP: th.h.fp, Relay: gone, LastPath: gone, Name: "laptop"}, t.TempDir())
	ok, err := c.loginOnce(Auth{User: "owner", Pass: th.pass})
	if err != nil {
		t.Fatal(err)
	}
	c.update(func(cf *Config) { cf.User, cf.Session = ok.User, ok.Session })
	l := liveFrom(t, c)
	pump(t, "connected directly", func() bool { return c.online.Load() }, l)
	if c.pathName() != pathLAN {
		t.Fatalf("path %q", c.pathName())
	}
}

func TestRelayWrongPin(t *testing.T) {
	th := startTLSHub(t)
	fr := startFakeRelay(t)
	relayUp(t, th, fr, fastRelay)
	_, other, err := loadOrCreateCert(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := newClient(Config{Hub: "tls://" + deadAddr, TLS: true, FP: other, Relay: th.h.relay.url(), Name: "x"}, t.TempDir())
	_, err = c.loginOnce(Auth{User: "owner", Pass: th.pass})
	var fe *errFingerprint
	if !errors.As(err, &fe) {
		t.Fatalf("want a fingerprint refusal, got %v", err)
	}
	if n := sessionsOf(th); n != 0 {
		t.Fatalf("%d sessions after a refused handshake", n)
	}
	if c.snapshot().FP != other {
		t.Fatal("the pin changed")
	}
}

func TestRelayReconnectsAfterControlDrop(t *testing.T) {
	th := startTLSHub(t)
	fr := startFakeRelay(t)
	id, _ := relayUp(t, th, fr, fastRelay)
	time.Sleep(350 * time.Millisecond) // a few keepalives go by
	if seen, _ := fr.carried(); !bytes.Contains(seen, []byte("ping")) {
		t.Fatal("no keepalive")
	}
	fr.dropControl(id)
	waitFor(t, "reconnect", func() bool {
		fr.mu.Lock()
		defer fr.mu.Unlock()
		return fr.joined >= 2 && fr.controls[id] != nil
	})
	waitFor(t, "state", func() bool { return strings.Contains(th.h.relay.status(), "· connected") })
	if _, err := outsideClient(t, th, th.h.relay.url()).loginOnce(Auth{User: "owner", Pass: th.pass}); err != nil {
		t.Fatal(err)
	}
}

func TestRelayBadAnnouncementsIgnored(t *testing.T) {
	th := startTLSHub(t)
	fr := startFakeRelay(t)
	id, _ := relayUp(t, th, fr, fastRelay)
	fr.mu.Lock()
	ctl := fr.controls[id]
	fr.mu.Unlock()
	good := strings.Repeat("ab", 16)
	for _, m := range []string{
		`{"t":"incoming","id":"../../control","svc":"chat"}`,
		`{"t":"incoming","id":"` + strings.ToUpper(good) + `","svc":"chat"}`,
		`{"t":"incoming","id":"` + good[:31] + `","svc":"chat"}`,
		`{"t":"incoming","id":"` + good + `?x","svc":"chat"}`,
		`{"t":"incoming","id":"` + good + `","svc":"shell"}`,
		`{"t":"other","id":"` + good + `","svc":"chat"}`,
		`not json`,
	} {
		ctl.write(1, []byte(m))
	}
	ctl.write(1, []byte(`{"t":"incoming","id":"`+good+`","svc":"file"}`))
	waitFor(t, "the good announcement", func() bool {
		fr.mu.Lock()
		defer fr.mu.Unlock()
		return len(fr.hubPaths) > 0
	})
	time.Sleep(100 * time.Millisecond)
	fr.mu.Lock()
	defer fr.mu.Unlock()
	if len(fr.hubPaths) != 1 || fr.hubPaths[0] != "/h/"+id+"/s/"+good {
		t.Fatalf("hub opened %v", fr.hubPaths)
	}
}

func TestRelayNeedsTLS(t *testing.T) {
	th := startHub(t)
	fr := startFakeRelay(t)
	if _, _, err := relayInit(th.dir, "", false); err != nil {
		t.Fatal(err)
	}
	err := th.h.startRelay(fr.url, "", fastRelay)
	if err == nil || !strings.Contains(err.Error(), "TLS") || th.h.relay != nil {
		t.Fatalf("plaintext hub: %v", err)
	}
}

// After a failed attempt the client leaves the relay out for a while; it costs the
// relay a request each time.
func TestRelayRetryIsSpacedOut(t *testing.T) {
	fr := startFakeRelay(t) // no hub is connected: every client attempt gets 503
	_, fp, err := loadOrCreateCert(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := newClient(Config{Hub: "tls://" + deadAddr, TLS: true, FP: fp, Relay: fr.url + "/h/0123456789abcdef",
		Session: "none", Name: "x"}, t.TempDir())
	c.relayRetry = time.Hour
	go c.connectLoop()
	time.Sleep(1500 * time.Millisecond) // the first attempt, and the retry a second later
	fr.mu.Lock()
	defer fr.mu.Unlock()
	if n := strings.Count(fr.meta.String(), "/c?svc=chat"); n != 1 {
		t.Fatalf("%d relay attempts, want 1", n)
	}
}

// ---- limits ----------------------------------------------------------------------

func TestRelayConnectionPool(t *testing.T) {
	th := startTLSHub(t)
	fr := startFakeRelay(t)
	opt := fastRelay
	opt.maxStreams = 3
	relayUp(t, th, fr, opt)
	r := th.h.relay
	for i := range 3 {
		if !r.admit("chat") {
			t.Fatalf("stream %d refused", i)
		}
	}
	if r.admit("chat") {
		t.Fatal("over the stream cap")
	}
	r.mu.Lock()
	r.open = 0
	r.opt.maxStreams = 1000
	r.mu.Unlock()
	th.h.mu.Lock()
	th.h.st.Settings.Limits.ConnRate = 0.001 // no refill during the test
	th.h.mu.Unlock()
	n := 0
	for ; n < 500 && r.admit("chat"); n++ {
	}
	if n < 30 || n > relayConnShare*10 {
		t.Fatalf("relay pool admitted %d more connections", n)
	}
	// the relay pool being empty costs a direct address nothing
	if !th.h.connAllow("192.0.2.7", 1) {
		t.Fatal("a direct address was refused")
	}
	if !strings.Contains(r.status(), "refused by limits") {
		t.Fatalf("status %s", r.status())
	}
}

func TestRelayLoginPool(t *testing.T) {
	th := startTLSHub(t)
	fr := startFakeRelay(t)
	relayUp(t, th, fr, fastRelay)
	th.h.mu.Lock()
	th.h.st.Settings.Limits.LoginRate = 1 // an address: 4 failures; the relay pool: 8
	th.h.mu.Unlock()
	c := outsideClient(t, th, th.h.relay.url())
	failed := 0
	for ; failed < 20; failed++ {
		_, err := c.loginOnce(Auth{User: fmt.Sprintf("nobody%d", failed), Pass: "wrong-password-1"})
		if err == nil {
			t.Fatal("logged in")
		}
		if strings.Contains(err.Error(), "too many") {
			break
		}
	}
	if want := 4 * relayLoginShare; failed < want || failed > want+1 {
		t.Fatalf("%d failures before the relay pool closed, want %d", failed, want)
	}
	direct := th.dialTLS(t)
	direct.login("owner", th.pass) // an address outside the pool is not affected
	th.h.mu.Lock()
	defer th.h.mu.Unlock()
	fromRelay := false
	for _, a := range th.h.auditLog {
		fromRelay = fromRelay || strings.Contains(fmt.Sprintf("%+v", a), "from "+relayIP)
	}
	if !fromRelay {
		t.Fatal("audit does not say the failures came through the relay")
	}
}

// ---- pieces ----------------------------------------------------------------------

func TestRelayInit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "hub")
	id, path, err := relayInit(dir, "", false)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if !isLowerHex(id, 16) || len(b) < relayMinSecret || strings.TrimSpace(string(b)) != string(b) {
		t.Fatalf("id %q secret of %d bytes", id, len(b))
	}
	if st, _ := os.Stat(path); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("secret mode %v", st.Mode().Perm())
	}
	help := relayInitHelp(id, path, dir)
	if !strings.Contains(help, "wrangler secret put RELAY_SECRET_"+id) || strings.Contains(help, string(b)) {
		t.Fatalf("help: %s", help)
	}
	if _, _, err := relayInit(dir, "", false); err == nil {
		t.Fatal("overwrote an existing secret")
	}
	if id2, _, err := relayInit(dir, "", true); err != nil || id2 == id {
		t.Fatalf("-force: %q %v", id2, err)
	}
}

func TestRelayURLsAndLinks(t *testing.T) {
	for _, good := range []string{"wss://r.example.workers.dev", "wss://r.example.workers.dev/", "ws://127.0.0.1:9", "ws://localhost:9", "ws://[::1]:9"} {
		if _, err := relayBase(good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	for _, bad := range []string{"", "https://r.example", "ws://r.example", "ws://192.168.1.2", "wss://u:p@r.example", "wss://r.example/path", "wss://r.example?x=1", "wss://"} {
		if _, err := relayBase(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	const hubURL = "wss://r.example.workers.dev/h/0123456789abcdef"
	l := joinLink{Code: "K7QM-2XPWD", FP: "AB:CD", Addrs: []string{"192.168.1.20:7777", "[2001:db8::1]:7777"}, Relay: hubURL}
	s := l.String()
	if !strings.HasSuffix(s, "&r="+hubURL) {
		t.Fatalf("link %q", s)
	}
	got, err := parseJoinLink(s + "&x=later-extension")
	if err != nil || got.Relay != hubURL || len(got.Addrs) != 2 || got.FP != "AB:CD" {
		t.Fatalf("%+v %v", got, err)
	}
	old, err := parseJoinLink("bch://join?c=K7QM-2XPWD&fp=AB:CD&a=192.168.1.20:7777")
	if err != nil || old.Relay != "" {
		t.Fatalf("old link: %+v %v", old, err)
	}
	for _, bad := range []string{
		"bch://join?c=x&a=h:1&r=" + hubURL, // no pin
		"bch://join?c=x&fp=AB&a=h:1&r=ws://r.example/h/0123456789abcdef",
		"bch://join?c=x&fp=AB&a=h:1&r=wss://r.example/h/XYZ",
		"bch://join?c=x&fp=AB&a=h:1&r=wss://r.example/h/0123456789abcdef/s/1",
	} {
		if _, err := parseJoinLink(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	// a relay in a config without a pin is never dialled
	for _, r := range routeCandidates(Config{Relay: hubURL}, "h:7777") {
		if r.relay {
			t.Fatal("relay route without a pin")
		}
	}
}

func TestRouteOrderAndLabels(t *testing.T) {
	const hubURL = "wss://r.example/h/0123456789abcdef"
	cfg := Config{FP: "AB", Relay: hubURL, HubAddrs: []string{"203.0.113.9:7777", "192.168.1.20:7777", "hub.example.net", "192.168.1.20:7777"}}
	order := func(cfg Config) (out []string) {
		for _, r := range routeCandidates(cfg, "hub.example.net:7777") {
			out = append(out, r.addr)
		}
		return
	}
	want := "192.168.1.20:7777 hub.example.net:7777 203.0.113.9:7777 " + hubURL
	if got := strings.Join(order(cfg), " "); got != want {
		t.Fatalf("order %s", got)
	}
	cfg.LastPath = hubURL
	if got := order(cfg); got[0] != hubURL || len(got) != 4 {
		t.Fatalf("last path first: %v", got)
	}
	cfg.LastPath = "10.9.9.9:7777" // no longer known
	if got := strings.Join(order(cfg), " "); got != want {
		t.Fatalf("stale last path: %s", got)
	}
	for addr, label := range map[string]string{
		"127.0.0.1:1": pathLAN, "192.168.0.4:7777": pathLAN, "[fe80::1]:7": pathLAN, "mac.local:7777": pathLAN,
		"203.0.113.9:7777": pathDirect, "[2001:db8::1]:7": pathDirect, "hub.example.net:1": pathDirect,
		"100.101.2.3:7777": pathTailscale, "[fd7a:115c:a1e0::5]:7": pathTailscale,
	} {
		if got := pathLabel(route{addr: addr}, nil); got != label {
			t.Errorf("%s: %s, want %s", addr, got, label)
		}
	}
	if pathLabel(route{relay: true, addr: hubURL}, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}) != pathRelay {
		t.Error("relay label")
	}
}

// Routes start 250 ms apart, a failure starts the next at once, and a connection that
// finishes after the winner is closed.
func TestRaceRoutes(t *testing.T) {
	routes := []route{{addr: "slow"}, {addr: "bad"}, {addr: "good"}}
	lateEnd, ourEnd := net.Pipe()
	started := time.Now()
	var badAt, goodAt time.Duration
	conn, won, err := raceRoutes(routes, func(ctx context.Context, r route) (net.Conn, error) {
		switch r.addr {
		case "slow":
			<-ctx.Done() // still working when another wins; then succeeds anyway
			return lateEnd, nil
		case "bad":
			badAt = time.Since(started)
			return nil, errors.New("refused")
		}
		goodAt = time.Since(started)
		c, _ := net.Pipe()
		return c, nil
	})
	if err != nil || won.addr != "good" || conn == nil {
		t.Fatalf("won %q %v", won.addr, err)
	}
	if badAt < 200*time.Millisecond || goodAt-badAt > 150*time.Millisecond {
		t.Fatalf("bad started at %v, good at %v", badAt, goodAt)
	}
	ourEnd.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := ourEnd.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("the late connection was not closed: %v", err)
	}
	if _, _, err := raceRoutes(routes, func(context.Context, route) (net.Conn, error) { return nil, errors.New("no") }); err == nil {
		t.Fatal("all failed")
	}
}

// The winner is the first handshake with the pinned certificate, not the first TCP
// connect: a machine with another certificate at a candidate address gets nothing.
func TestRaceNeedsPinnedHandshake(t *testing.T) {
	th := startTLSHub(t)
	cert, _, err := loadOrCreateCert(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	impostor, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer impostor.Close()
	got := make(chan string, 4)
	go func() {
		for {
			c, err := impostor.Accept()
			if err != nil {
				return
			}
			go func() {
				b, _ := io.ReadAll(c)
				got <- string(b)
			}()
		}
	}()
	c := newClient(Config{Hub: "tls://" + impostor.Addr().String(), TLS: true, FP: th.h.fp, HubAddrs: []string{th.addr()}, Name: "x"}, t.TempDir())
	ok, err := c.loginOnce(Auth{User: "owner", Pass: th.pass})
	if err != nil || ok.Session == "" {
		t.Fatal(err)
	}
	select {
	case data := <-got:
		if data != "" {
			t.Fatalf("the impostor received %q", data)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the impostor was never tried")
	}
	// with only the impostor, the refusal is reported as such
	c2 := newClient(Config{Hub: "tls://" + impostor.Addr().String(), TLS: true, FP: th.h.fp, Name: "x"}, t.TempDir())
	var fe *errFingerprint
	if _, err := c2.loginOnce(Auth{User: "owner", Pass: th.pass}); !errors.As(err, &fe) {
		t.Fatalf("want a fingerprint error, got %v", err)
	}
}
