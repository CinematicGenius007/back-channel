package main

// The relay, hub side. A hub behind a router it cannot open keeps one outbound
// WebSocket to a Cloudflare Worker the owner deployed (relay/). A client that cannot
// reach the hub connects to the Worker; the Worker says "incoming" on the control
// socket; the hub opens a stream socket for it and treats that stream as one more
// accepted connection. TLS runs end to end inside the stream, so the relay carries
// ciphertext and cannot read, alter or impersonate anything.
//
//	GET /h/<hubid>/control          hub auth. Text from the relay:
//	                                {"t":"incoming","id":"<32 hex>","svc":"chat|file"}
//	GET /h/<hubid>/c?svc=chat|file  client, no auth. 503 without a control socket
//	GET /h/<hubid>/s/<id>           hub end of one stream, hub auth. Binary = bytes
//
// Hub auth is X-BCH-Time (unix seconds) and X-BCH-Auth = hex HMAC-SHA256(secret,
// "<hubid>\n<url path>\n<time>"), the secret being the trimmed contents of the secret
// file. The secret is read from that file, never copied into state.json and never logged.
//
// Limits. A relayed connection has no client address, so all of them share one pool,
// "relay", which no direct address can be (it is not an address). Abuse through the
// relay therefore never uses up anything a LAN or direct client needs, and nothing is
// unlimited: the pool is sized as a few addresses (relayConnShare for connections,
// relayLoginShare for failed logins and sign-ups). Per-account and per-username limits
// apply as they do everywhere. The pool is charged when the relay announces a
// connection, before the hub spends anything on it, and relayMaxStreams caps how many
// can be open at once. The cost of the shared pool: while someone floods the relay,
// new relayed connections and password logins can be refused for others too. Sessions
// already open stay open, and direct connections are not affected.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	relayIP         = "relay" // the "address" of every relayed connection, for limits and the audit log
	relayConnShare  = 4       // new connections: the pool is this many addresses
	relayLoginShare = 2       // failed logins and sign-ups: this many addresses
	relayMaxStreams = 64      // relayed connections open at once
	relayIDLen      = 16      // hex characters in a hub id
	relayStreamLen  = 32      // hex characters in a stream id
	relayMinSecret  = 32      // bytes in the secret file
	relayDialWait   = 10 * time.Second
	relayIdleMax    = 12 * time.Hour // see handleConn

	relaySecretName = "relay.secret" // written by `bch relay init`, in the hub's data dir
	relayIDName     = "relay.id"
)

// relayShare is how many addresses' worth of a per-address budget ip gets.
func relayShare(ip string, share float64) float64 {
	if ip == relayIP {
		return share
	}
	return 1
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func isLoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// relayURL checks the scheme and host rules shared by both forms of a relay URL:
// wss anywhere, ws only to this machine (tests and local development).
func relayURL(s string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("relay URL must look like wss://HOST")
	}
	switch u.Scheme {
	case "wss":
	case "ws":
		if !isLoopbackHost(u.Hostname()) {
			return nil, errors.New("relay URL: ws:// is allowed for this machine only; use wss://")
		}
	default:
		return nil, errors.New("relay URL must start with wss://")
	}
	return u, nil
}

// relayBase parses the -relay value: the Worker's own URL, without a path.
func relayBase(s string) (string, error) {
	u, err := relayURL(s)
	if err != nil {
		return "", err
	}
	if u.Path != "" && u.Path != "/" {
		return "", errors.New("relay URL takes no path: give the Worker's address only, wss://HOST (the hub id comes from `bch relay init`)")
	}
	return u.Scheme + "://" + u.Host, nil
}

// relayHubURL parses the address of one hub on a relay, as invite links and `ok` carry
// it: wss://HOST/h/<hubid>.
func relayHubURL(s string) (string, error) {
	u, err := relayURL(s)
	if err != nil {
		return "", err
	}
	id, ok := strings.CutPrefix(u.Path, "/h/")
	if !ok || !isLowerHex(id, relayIDLen) || u.RawPath != "" {
		return "", errors.New("relay address must look like wss://HOST/h/<hub id>")
	}
	return u.Scheme + "://" + u.Host + "/h/" + id, nil
}

func relayAuth(secret []byte, hubID, path string, now int64) map[string]string {
	ts := strconv.FormatInt(now, 10)
	mac := hmac.New(sha256.New, secret)
	io.WriteString(mac, hubID+"\n"+path+"\n"+ts)
	return map[string]string{"X-BCH-Time": ts, "X-BCH-Auth": hex.EncodeToString(mac.Sum(nil))}
}

// ---- `bch relay init` ----------------------------------------------------------

func runRelayCmd(args []string) {
	if len(args) == 0 || args[0] != "init" {
		fmt.Fprintln(os.Stderr, "usage: "+binName+" relay init [-dir D] [-secret-file PATH] [-force]")
		os.Exit(2)
	}
	fl := flag.NewFlagSet("relay init", flag.ExitOnError)
	dir := fl.String("dir", filepath.Join(defaultDir(), "hub"), "the hub's data dir (same as serve -dir)")
	file := fl.String("secret-file", "", "where to write the secret (default: <dir>/"+relaySecretName+")")
	force := fl.Bool("force", false, "replace an existing hub id and secret")
	fl.Parse(args[1:])
	id, path, err := relayInit(*dir, *file, *force)
	if err != nil {
		fmt.Fprintln(os.Stderr, "relay init:", err)
		os.Exit(1)
	}
	fmt.Print(relayInitHelp(id, path, *dir))
}

func relayInitHelp(id, path, dir string) string {
	serve := binName + " serve -public -relay wss://YOUR-WORKER.workers.dev"
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = dir
	}
	if def, err := filepath.Abs(filepath.Join(defaultDir(), "hub")); err != nil || abs != def {
		serve += fmt.Sprintf(" -dir %q", abs)
	}
	if path != filepath.Join(abs, relaySecretName) {
		serve += fmt.Sprintf(" -relay-secret-file %q", path)
	}
	return fmt.Sprintf(`hub id:      %s
secret file: %s   (only you should be able to read it)

1. Give your Worker this hub's secret. In the relay/ directory:
     wrangler secret put RELAY_SECRET_%s < %q
   PowerShell:
     Get-Content %q | wrangler secret put RELAY_SECRET_%s
2. Start the hub:
     %s
`, id, path, id, path, path, id, serve)
}

// relayInit makes a hub id and a secret for one hub. The id goes in <dir>/relay.id; the
// secret goes in its own 0600 file and nowhere else.
func relayInit(dir, secretFile string, force bool) (id, path string, err error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", err
	}
	if secretFile == "" {
		secretFile = filepath.Join(dir, relaySecretName)
	}
	if path, err = filepath.Abs(secretFile); err != nil {
		return "", "", err
	}
	idPath := filepath.Join(dir, relayIDName)
	if !force {
		for _, p := range []string{idPath, path} {
			if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
				return "", "", fmt.Errorf("%s already exists; -force replaces it (the Worker then needs the new secret)", p)
			}
		}
	}
	id = randHex(relayIDLen / 2)
	// 32 random bytes written as 64 hex characters, with no newline: the HMAC key is
	// exactly the text in the file, and `wrangler secret put` reads the same text.
	if err := writeFileAtomic(path, []byte(randHex(32)), 0o600); err != nil {
		return "", "", err
	}
	if err := writeFileAtomic(idPath, []byte(id+"\n"), 0o600); err != nil {
		return "", "", err
	}
	return id, path, nil
}

// ---- running -------------------------------------------------------------------

type relayOptions struct {
	ping       time.Duration // keepalive on the control socket
	minBackoff time.Duration
	maxBackoff time.Duration
	maxStreams int
	idle       time.Duration // a relayed chat session silent this long is ended
	logf       func(string)  // state changes, one line each
}

func (o relayOptions) withDefaults() relayOptions {
	if o.ping == 0 {
		o.ping = 30 * time.Second
	}
	if o.minBackoff == 0 {
		o.minBackoff = time.Second
	}
	if o.maxBackoff == 0 {
		o.maxBackoff = time.Minute
	}
	if o.maxStreams == 0 {
		o.maxStreams = relayMaxStreams
	}
	if o.idle == 0 {
		o.idle = relayIdleMax
	}
	if o.logf == nil {
		o.logf = func(string) {}
	}
	return o
}

// hubRelay is a hub's link to its relay. It never takes h.mu while holding its own
// lock; h.mu may be held while calling url and status.
type hubRelay struct {
	h      *hub
	opt    relayOptions
	base   string // wss://host
	id     string
	secret []byte
	tlsCfg *tls.Config // the hub's certificate, for relayed streams

	ctx    context.Context
	cancel context.CancelFunc
	first  chan struct{} // closed once the first connection attempt has a result
	once   sync.Once

	mu      sync.Mutex
	state   string
	streams map[*relayConn]struct{}
	open    int // streams being dialled or served
	refused int // announced connections dropped by a limit
}

// startRelay connects the hub to its relay. A hub without TLS is refused: the relay
// would otherwise see everything. secretFile "" means <dir>/relay.secret.
func (h *hub) startRelay(base, secretFile string, opt relayOptions) error {
	if h.tlsCfg == nil {
		return errors.New("a relay needs TLS on the hub: add -tls or -public")
	}
	base, err := relayBase(base)
	if err != nil {
		return err
	}
	idb, err := os.ReadFile(filepath.Join(h.dir, relayIDName))
	id := strings.TrimSpace(string(idb))
	if err != nil || !isLowerHex(id, relayIDLen) {
		return fmt.Errorf("no hub id in %s: run `%s relay init -dir %q` first", filepath.Join(h.dir, relayIDName), binName, h.dir)
	}
	if secretFile == "" {
		secretFile = filepath.Join(h.dir, relaySecretName)
	}
	b, err := os.ReadFile(secretFile)
	if err != nil {
		return fmt.Errorf("relay secret file: %w", err)
	}
	secret := []byte(strings.TrimSpace(string(b)))
	if len(secret) < relayMinSecret {
		return fmt.Errorf("relay secret in %s is shorter than %d bytes", secretFile, relayMinSecret)
	}
	opt = opt.withDefaults()
	// Dynamic record sizing starts each connection with records of about 1 KB, and each
	// record is one relayed message. Use full records from the start.
	tcfg := h.tlsCfg.Clone()
	tcfg.DynamicRecordSizingDisabled = true
	r := &hubRelay{h: h, opt: opt, base: base, id: id, secret: secret, tlsCfg: tcfg,
		first: make(chan struct{}), streams: map[*relayConn]struct{}{}, state: "connecting"}
	if st, err := os.Stat(secretFile); err == nil && runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		opt.logf(fmt.Sprintf("warning: %s is readable by other users of this machine (chmod 600)", secretFile))
	}
	r.ctx, r.cancel = context.WithCancel(context.Background())
	h.mu.Lock()
	h.relay, h.relayOff = r, ""
	h.mu.Unlock()
	go r.run()
	return nil
}

// stop closes the control socket and every relayed connection.
func (r *hubRelay) stop() {
	r.cancel()
	r.mu.Lock()
	conns := make([]*relayConn, 0, len(r.streams))
	for c := range r.streams {
		conns = append(conns, c)
	}
	r.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

// url is what invite links and `ok` carry.
func (r *hubRelay) url() string { return r.base + "/h/" + r.id }

func (r *hubRelay) status() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.url() + " · " + r.state
	if r.open > 0 {
		s += fmt.Sprintf(" · %d open", r.open)
	}
	if r.refused > 0 {
		s += fmt.Sprintf(" · %d refused by limits", r.refused)
	}
	return s
}

func (r *hubRelay) setState(s string) {
	r.mu.Lock()
	changed := r.state != s
	r.state = s
	r.mu.Unlock()
	if changed {
		r.opt.logf(s)
	}
}

// run keeps the control socket up: connect, serve, and after a failure wait a doubling,
// jittered, capped delay. The delay starts over only after a connection that lasted, so
// a relay that accepts and drops at once is not hammered.
func (r *hubRelay) run() {
	delay := r.opt.minBackoff
	for r.ctx.Err() == nil {
		started := time.Now()
		err := r.control()
		if r.ctx.Err() != nil {
			break
		}
		if time.Since(started) > r.opt.maxBackoff {
			delay = r.opt.minBackoff
		}
		r.setState("down: " + relayReason(err) + " (retrying)")
		r.once.Do(func() { close(r.first) })
		wait := delay/2 + randDuration(delay/2)
		select {
		case <-r.ctx.Done():
		case <-time.After(wait):
		}
		delay = min(delay*2, r.opt.maxBackoff)
	}
}

func randDuration(n time.Duration) time.Duration {
	if n <= 0 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return n
	}
	return time.Duration(v.Int64())
}

// relayReason turns a control-socket error into something an owner can act on.
func relayReason(err error) string {
	var ref *wsRefused
	if errors.As(err, &ref) {
		switch ref.status {
		case 401, 403:
			return fmt.Sprintf("the relay refused this hub's secret (HTTP %d): check RELAY_SECRET_<hub id> and this machine's clock", ref.status)
		case 404:
			return "the relay does not know this path (HTTP 404): check the -relay URL"
		}
	}
	if err == nil || errors.Is(err, io.EOF) {
		return "the relay closed the connection"
	}
	return err.Error()
}

func (r *hubRelay) dial(path string) (*wsConn, error) {
	ctx, cancel := context.WithTimeout(r.ctx, relayDialWait)
	defer cancel()
	return wsDial(ctx, r.base+path, relayAuth(r.secret, r.id, path, time.Now().Unix()), nil)
}

// control serves one control connection until it fails.
func (r *hubRelay) control() error {
	ws, err := r.dial("/h/" + r.id + "/control")
	if err != nil {
		return err
	}
	defer ws.Close()
	stop := context.AfterFunc(r.ctx, func() { ws.Close() })
	defer stop()
	r.setState("connected")
	r.once.Do(func() { close(r.first) })

	done := make(chan struct{})
	defer close(done)
	go func() {
		t := time.NewTicker(r.opt.ping)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				ws.SetWriteDeadline(time.Now().Add(r.opt.ping))
				if ws.WriteMessage(1, []byte("ping")) != nil {
					ws.Close()
					return
				}
			}
		}
	}()
	for {
		// Every ping is answered, so silence for two intervals means a dead link.
		ws.SetReadDeadline(time.Now().Add(2*r.opt.ping + 5*time.Second))
		op, data, err := ws.ReadMessage()
		if err != nil {
			return err
		}
		if op != 1 || string(data) == "pong" {
			continue
		}
		var m struct{ T, ID, Svc string }
		if json.Unmarshal(data, &m) != nil || m.T != "incoming" {
			continue
		}
		// The id goes into a URL path: accept exactly the documented shape.
		if !isLowerHex(m.ID, relayStreamLen) || (m.Svc != "chat" && m.Svc != "file") {
			continue
		}
		if r.admit(m.Svc) {
			go r.stream(m.ID, m.Svc)
		}
	}
}

// admit reserves a stream slot and charges the relay pool, as an accepted TCP
// connection is charged to its address (a file connection counts half).
func (r *hubRelay) admit(svc string) bool {
	r.mu.Lock()
	if r.open >= r.opt.maxStreams {
		r.refused++
		r.mu.Unlock()
		return false
	}
	r.open++
	r.mu.Unlock()
	cost := 1.0
	if svc == "file" {
		cost = 0.5
	}
	h := r.h
	h.mu.Lock()
	rate := h.lim().ConnRate
	h.mu.Unlock()
	if !h.connLim.allowRate(relayIP, relayConnShare*rate/60, relayConnShare*10, cost) {
		r.mu.Lock()
		r.open--
		r.refused++
		r.mu.Unlock()
		return false
	}
	return true
}

// stream opens the hub end of one relayed connection and serves it exactly as an
// accepted TCP connection: TLS with the hub's certificate, then the chat or file service.
func (r *hubRelay) stream(id, svc string) {
	defer func() {
		r.mu.Lock()
		r.open--
		r.mu.Unlock()
	}()
	ws, err := r.dial("/h/" + r.id + "/s/" + id)
	if err != nil {
		return
	}
	c := &relayConn{wsConn: ws}
	r.mu.Lock()
	if r.ctx.Err() != nil {
		r.mu.Unlock()
		c.Close()
		return
	}
	r.streams[c] = struct{}{}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.streams, c)
		r.mu.Unlock()
		c.Close()
	}()
	under := &corkConn{Conn: c}
	tc := &relayTLS{Conn: tls.Server(under, r.tlsCfg), under: under, idle: r.opt.idle}
	if svc == "file" {
		r.h.handleHTTP(tc)
	} else {
		r.h.handleConn(tc)
	}
}

// ---- message sizes -------------------------------------------------------------
//
// A relay bills by the message. TLS writes each record (16 KiB of data at most) on its
// own, which would make one message of each, so on a relayed stream the records of one
// Write are held back and sent together. Files are copied in relayChunk pieces, which
// with TLS overhead still fits one 64 KiB message.

const relayChunk = 60 << 10

// corkConn is the stream underneath TLS: it can hold writes and send them as one.
type corkConn struct {
	net.Conn
	mu   sync.Mutex
	held int
	buf  []byte
}

func (c *corkConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.held > 0 && len(c.buf)+len(p) <= 64<<10 {
		c.buf = append(c.buf, p...)
		return len(p), nil
	}
	if err := c.flush(); err != nil {
		return 0, err
	}
	return c.Conn.Write(p)
}

// flush sends what is held. Caller holds c.mu.
func (c *corkConn) flush() error {
	if len(c.buf) == 0 {
		return nil
	}
	_, err := c.Conn.Write(c.buf)
	c.buf = c.buf[:0]
	return err
}

func (c *corkConn) hold(d int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.held += d; c.held == 0 {
		return c.flush()
	}
	return nil
}

// relayTLS is TLS over a relayed stream with those two rules applied.
type relayTLS struct {
	*tls.Conn
	under *corkConn
	idle  time.Duration // hub side: how long a session may send nothing
	once  sync.Once
}

// Close returns at once. tls.Conn.Close first sends close_notify, which waits behind a
// flush stuck on a dead peer until the 5 s deadline TLS sets for it. The hub closes slow
// sessions while holding h.mu, and the client closes while holding c.mu.
func (t *relayTLS) Close() error {
	t.once.Do(func() { go t.Conn.Close() })
	return nil
}

func (t *relayTLS) Write(p []byte) (int, error) {
	if !t.Conn.ConnectionState().HandshakeComplete { // a handshake must not be held back
		return t.Conn.Write(p)
	}
	t.under.hold(1)
	n, err := t.Conn.Write(p)
	if ferr := t.under.hold(-1); err == nil {
		err = ferr
	}
	return n, err
}

// ReadFrom makes io.Copy send a file in relayChunk pieces.
func (t *relayTLS) ReadFrom(r io.Reader) (total int64, err error) {
	buf := make([]byte, relayChunk)
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			w, werr := t.Write(buf[:n])
			total += int64(w)
			if werr != nil {
				return total, werr
			}
		}
		if rerr == io.EOF {
			return total, nil
		}
		if rerr != nil {
			return total, rerr
		}
	}
}

// relayConn is a relayed stream as the hub's services see it.
type relayConn struct {
	*wsConn
	once sync.Once
}

type relayAddr struct{}

func (relayAddr) Network() string { return relayIP }
func (relayAddr) String() string  { return relayIP }

func (c *relayConn) RemoteAddr() net.Addr { return relayAddr{} }

// Close returns at once. The hub closes slow sessions while holding h.mu, and closing a
// WebSocket can wait a moment for a stuck write.
func (c *relayConn) Close() error {
	c.once.Do(func() { go c.wsConn.Close() })
	return nil
}
