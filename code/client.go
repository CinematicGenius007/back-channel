package main

// The client: one persistent connection, many channels, a cooked-mode TUI. All channel
// state is touched only by the main loop goroutine (events + input); network goroutines
// talk to it through the `events` channel. Config is guarded by cfgMu because the
// connect loop reads it while the main loop may be updating a login.

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const maxLines = 500 // scrollback kept per channel

// line is one rendered scrollback entry. id/ts let self-destruct channels remove it later;
// seq orders replayed messages in peer-stored channels.
type line struct {
	id, seq, ts int64
	re          int64
	text        string
}

type chanState struct {
	botUsers          []string
	name, topic, role string
	kind              string // "" = channel, "dm" = direct messages (ChanInfo.kind)
	store             string // "hub" or "peers" (ChanInfo.store)
	peer              string // dm: the other person's username
	lastID, lastRead  int64  // newest id the hub says the channel has; our read marker
	got               int64  // newest id this client has received from the hub this run
	resume            int64  // `since` of the last sub; 0 = this device had nothing yet
	belled            bool   // a replayed mention has already rung since that sub
	unread            int
	readonly          bool
	expire            int64 // seconds; >0 = self-destruct channel
	e2e               bool  // end-to-end encrypted: this client must hold the key to read it
	epoch             int   // e2e: current key epoch for this channel
	keyReqSent        bool  // avoid spamming keyreq while we wait for a reply
	pendingEnc        []Msg // ciphertext frames received before we had the key to open them
	texts             map[int64]string
	textTimes         map[int64]int64  // text timestamps survive scrollback eviction for local expiry
	archivedQuotes    map[int64]string // first lines of quoted messages outside loaded history
	files             map[int64]Msg
	saved             map[int64]string // message id → path we downloaded to (for cleanup on expiry)
	lines             []line
	online            []string // who is here now (from who/join/part); nil until known
	members           int
	authors           map[string]bool // everyone seen posting here (for @name completion)

	// local archive (archive_client.go)
	archLoaded bool  // archived history has been put in front of lines this run
	archLast   int64 // newest id in this device's archive; the hub replays after it
	archOldest int64 // oldest archived id shown; scrolling back loads before it
	archMore   bool  // the archive may hold messages older than archOldest
	keep       int   // lines to keep when more than maxLines were loaded from the archive

	uid    string         // ChanInfo.uid: which channel of this name this is
	held   map[int64]bool // e2e: ids received but not readable yet (see hold)
	synced bool           // the hub's replay for the last sub has finished

	// peer storage (peers_client.go); touched only from the UI goroutine
	peerSeq        int64          // highest seq known to exist in this channel
	peerFloor      int64          // lowest seq floor (seq > peerFloor); from synced.after
	peerContig     int64          // highest seq such that (peerFloor, peerContig] is all held or dead
	peerArchLoaded bool           // peerHaveSeq populated from local archive
	peerHaveSeq    map[int64]bool // seqs held locally (archived, in memory, or pending e2e key)
	peerDeadSeq    map[int64]bool // seqs deleted or expired (never gaps, never accepted)
	peerDeadID     map[int64]bool // ids deleted or expired (never accepted)
	peerMem        map[int64]Msg  // wire-signed msgs kept in memory for serving histreq
	peerUnavail    map[int64]bool // seqs no online peer had on the last pass
	peerReqActive  bool           // one histreq is in flight
	peerReqRID     string         // rid of the in-flight histreq
	peerReqAfter   int64          // in-flight histreq.after
	peerReqBefore  int64          // in-flight histreq.before
	peerGapShown   string         // last gap line printed, to avoid duplicates
	peerTamperWarn bool           // tampered history warning already printed once
}

// label is how a channel is shown: "#name", or "@peer" for a DM.
func (ch *chanState) label() string {
	if ch.kind == kindDM && ch.peer != "" {
		return "@" + ch.peer
	}
	return "#" + ch.name
}

// dmPeer is the other person in a DM named "@a+b", from me's point of view.
func dmPeer(name, me string) string {
	a, b, ok := strings.Cut(strings.TrimPrefix(name, "@"), "+")
	if !ok {
		return strings.TrimPrefix(name, "@")
	}
	if strings.EqualFold(a, me) {
		return b
	}
	return a
}

func (ch *chanState) rendered() []string {
	out := make([]string, len(ch.lines))
	for i, l := range ch.lines {
		out[i] = ch.renderLine(l)
	}
	return out
}

const unavailableQuote = "reply to a message you don't have"

func (ch *chanState) renderLine(l line) string {
	if l.re == 0 {
		return l.text
	}
	quote, ok := ch.texts[l.re]
	if !ok && ch.expire == 0 {
		quote, ok = ch.archivedQuotes[l.re]
	}
	if !ok {
		quote = unavailableQuote
	}
	return dim("  > "+firstQuoteLine(quote)) + "\n" + l.text
}

func firstQuoteLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

// forget drops messages by id from the channel's maps and scrollback; returns how many
// entries changed (so the caller can redraw). In self-destruct channels it also removes
// files this client downloaded automatically for those messages.
func (ch *chanState) forget(ids []int64) int {
	gone := map[int64]bool{}
	for _, id := range ids {
		gone[id] = true
		delete(ch.held, id)
		delete(ch.texts, id)
		delete(ch.textTimes, id)
		delete(ch.archivedQuotes, id)
		delete(ch.files, id)
		if p, ok := ch.saved[id]; ok {
			if ch.expire > 0 {
				os.Remove(p)
			}
			delete(ch.saved, id)
		}
	}
	pending := ch.pendingEnc[:0]
	for _, m := range ch.pendingEnc {
		if !gone[m.ID] {
			pending = append(pending, m)
		}
	}
	ch.pendingEnc = pending
	n := 0
	kept := ch.lines[:0]
	for _, l := range ch.lines {
		if l.id != 0 && gone[l.id] {
			n++
			continue
		}
		if l.re != 0 && gone[l.re] {
			n++
		}
		kept = append(kept, l)
	}
	ch.lines = kept
	return n
}

// expireLocal removes lines older than the channel's expiry (runs on the 2 s tick, so
// messages vanish on time even when the hub is unreachable).
func (ch *chanState) expireLocal() int {
	if ch.expire <= 0 {
		return 0
	}
	cut := nowMs() - ch.expire*1000
	var oldTexts []int64
	for id, ts := range ch.textTimes {
		if ts > 0 && ts < cut {
			oldTexts = append(oldTexts, id)
		}
	}
	n := 0
	if len(oldTexts) > 0 {
		n = ch.forget(oldTexts)
	}
	kept := ch.lines[:0]
	for _, l := range ch.lines {
		if l.ts > 0 && l.ts < cut {
			n++
			if l.id != 0 {
				delete(ch.texts, l.id)
				delete(ch.files, l.id)
				if p, ok := ch.saved[l.id]; ok {
					os.Remove(p)
					delete(ch.saved, l.id)
				}
			}
			continue
		}
		kept = append(kept, l)
	}
	ch.lines = kept
	if len(ch.peerMem) > 0 {
		var deadIDs, deadSeqs []int64
		for seq, pm := range ch.peerMem {
			if pm.TS > 0 && pm.TS < cut {
				deadIDs = append(deadIDs, pm.ID)
				deadSeqs = append(deadSeqs, seq)
			}
		}
		if len(deadSeqs) > 0 {
			ch.peerMarkDead(deadIDs, deadSeqs)
		}
	}
	return n
}

func (ch *chanState) rememberText(id, ts int64, text string) {
	ch.texts[id] = text
	if ch.textTimes == nil {
		ch.textTimes = map[int64]int64{}
	}
	ch.textTimes[id] = ts
	delete(ch.archivedQuotes, id)
}

type client struct {
	extensions *extHost
	cfgMu      sync.Mutex
	cfg        Config
	dir        string
	tcpAddr    string
	httpAddr   string
	tlsCfg     *tls.Config
	e2ePriv    *ecdh.PrivateKey
	hubSignPub ed25519.PublicKey // pinned hub Ed25519 signing key; guarded by cfgMu

	// the way to the hub in use (transport.go)
	route      atomic.Pointer[route]
	path       atomic.Pointer[string] // its label: lan, direct, relay, tailscale
	relayRetry time.Duration          // after a failed attempt, leave the relay out this long
	peerQuiet  time.Duration          // relayed connections: silence before a ping (watchPeer)
	peerAnswer time.Duration          // and how long the hub has to answer it

	mu          sync.Mutex // guards conn
	conn        net.Conn
	online      atomic.Bool
	legacy      bool // talking to a v1 hub: one channel, frames carry no `ch`
	legacySince atomic.Int64
	events      chan Msg
	ui          ui
	packs       []*pack
	quietWho    map[string]bool // channels whose next who reply only updates presence (app TUI)

	chans     []*chanState
	active    *chanState
	me, role  string
	hubCaps   []string // capabilities the hub announced in ok (v3); nil for older hubs
	hubNoType bool     // the hub's typing setting is off (ok.typing_off, `policy` frames)
	maxMsg    atomic.Int64
	quotaLeft int64

	wake      chan struct{}
	authWait  atomic.Bool
	pending   *prompt
	readDirty map[string]int64
	rid       int
	waiting   map[string]func(Msg)

	afterExport func() // /me delete: what to do once the export is saved (account_client.go)

	clipMu           sync.Mutex
	clipLast, clipIn string
	clipOn           atomic.Bool

	unfocused atomic.Bool // the terminal window is in the background (app TUI focus reports)

	// typing indicators (typing.go); touched only from the UI goroutine
	typingSent map[string]time.Time            // channel → when we last sent a typing frame for it
	typingSeen map[string]map[string]time.Time // channel → user → when their indicator expires
	now        func() time.Time                // clock; nil = time.Now (tests inject one)
	lastNotify time.Time                       // desktop notification rate limit (event goroutine only)

	// profile sync (prefs.go); touched only from the UI goroutine
	prefsReady bool                // the hub's copy of the profile arrived on this connection
	prefsEdits []prefEdit          // account changes made before it arrived
	resParts   map[string]*partBuf // replies arriving in parts, by request id
	pushIn     partBuf             // a prefs push arriving in parts

	keyBackupBusy  bool
	keyBackupDirty bool
	keyBackupLink  uint64 // changes on disconnect, invalidating background work

	// local archive (archive_client.go); touched only from the UI goroutine except archShown
	archs      map[string]*archStore // by hub id
	archWarned bool
	archShown  atomic.Bool // started from the archive: the offline status says so

	// peer-stored files (peers_files_client.go)
	peerFileMu       sync.Mutex
	peerLocal        map[string]*peerLocalFile // fid → local file this user sent or downloaded
	peerOfferWait    map[string]chan Msg       // rid → waiting offerPeerFile goroutine
	peerOfferPending map[string]*peerLocalFile // rid → local file awaiting hub-assigned fid
	peerChans        map[string]peerChanMeta   // lower(name) → thread-safe channel metadata
	peerServeSem     chan struct{}             // bounds concurrent servePeerFile goroutines
}

type clientFlags struct {
	user, invite, ch string
	classic, setup   bool
}

// parseClientFlags fills cfg from saved config, then flags, then defaults.
func parseClientFlags(name string, args []string) (Config, string, clientFlags) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	dir := fs.String("dir", defaultDir(), "data dir (config, inbox, outbox)")
	hub := fs.String("hub", "", "hub host[:port] or tls://host[:port]  (default: saved config, else LAN discovery)")
	device := fs.String("name", "", "label for this device, e.g. mac, win-work (default: saved, else hostname)")
	user := fs.String("user", "", "account name — asks for the password once and saves a session")
	invite := fs.String("invite", "", "invite code or bch://join link — creates a new account (with -user NAME)")
	token := fs.String("token", envOr("BCH_TOKEN", ""), "legacy shared token: join as a guest")
	auto := fs.Int("auto", 0, "auto-download files up to N MB (default 50)")
	fp := fs.String("fingerprint", "", "pin the hub's certificate fingerprint (printed by `serve -tls`)")
	hubKey := fs.String("hub-key", "", "pin or reset the hub's Ed25519 signing key (base64 key, or 'reset')")
	useTLS := fs.Bool("tls", false, "connect with TLS (same as a tls:// hub address)")
	ch := fs.String("ch", "", "channel to send to (send only; default: last active channel)")
	classic := fs.Bool("classic", false, "use the classic line-mode interface instead of the full-screen one")
	setup := fs.Bool("setup", false, "go through setup again (hub, device, account, look)")
	fs.Parse(args)

	cfg := loadConfig(*dir)
	if *hub != "" && *hub != cfg.Hub {
		cfg.Hub = *hub
		cfg.clearRoutes()
	}
	if isJoinLink(*invite) {
		l, err := parseJoinLink(*invite)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		hadSession := cfg.Session != ""
		if !applyJoinLink(&cfg, l) {
			fmt.Fprintf(os.Stderr, "no address in the invite link answered yet; trying %s\n", cfg.Hub)
		}
		*invite = l.Code
		if hadSession && cfg.Session != "" {
			// Already signed in to this hub: the code is for /join, not for a new account.
			*invite = ""
			secretsMu.Lock()
			addStartupNote("you already have an account on this hub; type  /join " + l.Code + "  to use the invite")
			secretsMu.Unlock()
		}
	}
	if *device != "" {
		cfg.Name = *device
	}
	if *token != "" {
		cfg.Token = *token
	}
	if *auto != 0 {
		cfg.AutoMB = *auto
	}
	if *fp != "" && normFP(*fp) != normFP(cfg.FP) {
		// Another certificate is, as far as this device can tell, another server: the
		// saved session and guest token were not issued by it and are not sent to it.
		if cfg.FP != "" && (cfg.Session != "" || (cfg.Token != "" && *token == "")) {
			cfg.Session = ""
			if *token == "" {
				cfg.Token = ""
			}
			secretsMu.Lock()
			addStartupNote("the pinned certificate changed, so the saved sign-in was dropped: log in again")
			secretsMu.Unlock()
		}
		cfg.FP = *fp
		cfg.clearRoutes()
	}
	if *useTLS || strings.HasPrefix(cfg.Hub, "tls://") {
		cfg.TLS = true
	}
	if *hubKey != "" {
		tcpAddr, _, _ := splitHub(cfg.Hub, 7777)
		hid := archiveHubID(cfg.FP, tcpAddr)
		if strings.EqualFold(strings.TrimSpace(*hubKey), "reset") {
			delete(cfg.HubSignPubs, hid)
		} else {
			if _, err := parseEdPub(strings.TrimSpace(*hubKey)); err != nil {
				fmt.Fprintf(os.Stderr, "-hub-key: %v\n", err)
				os.Exit(2)
			}
			if cfg.HubSignPubs == nil {
				cfg.HubSignPubs = map[string]string{}
			}
			cfg.HubSignPubs[hid] = strings.TrimSpace(*hubKey)
		}
	}
	if cfg.AutoMB == 0 {
		cfg.AutoMB = 50
	}
	if cfg.Name == "" {
		hn, _ := os.Hostname()
		cfg.Name = strings.ToLower(strings.Split(hn, ".")[0])
		if cfg.Name == "" {
			cfg.Name = envOr("USER", envOr("USERNAME", "me"))
		}
	}
	saveConfig(*dir, cfg)
	return cfg, *dir, clientFlags{user: *user, invite: *invite, ch: *ch, classic: *classic, setup: *setup}
}

// ensureHub fills in a hub from LAN discovery for the classic TUI and `bch send`,
// which have no setup screen; it exits with a hint when none is found.
func ensureHub(cfg *Config, dir string) {
	if cfg.Hub != "" {
		return
	}
	fmt.Fprint(os.Stderr, "no hub configured, looking on the LAN... ")
	found := discover(1500)
	if len(found) == 0 {
		fmt.Fprintf(os.Stderr, "none found.\nStart one with `%s serve` or pass -hub HOST[:PORT].\n", binName)
		os.Exit(1)
	}
	cfg.Hub = found[0]
	fmt.Fprintln(os.Stderr, "found", cfg.Hub)
	saveConfig(dir, *cfg)
}

func newClient(cfg Config, dir string) *client {
	c := &client{cfg: cfg, dir: dir, events: make(chan Msg, 512), wake: make(chan struct{}, 1),
		readDirty: map[string]int64{}, waiting: map[string]func(Msg){}, quietWho: map[string]bool{}, relayRetry: relayRetryWait,
		peerQuiet: peerQuiet, peerAnswer: peerAnswer,
		peerServeSem: make(chan struct{}, maxClientPeerServes)}
	c.maxMsg.Store(64 << 10)
	var useTLS bool
	c.tcpAddr, c.httpAddr, useTLS = splitHub(cfg.Hub, 7777)
	if useTLS || cfg.TLS {
		c.cfg.TLS = true
		c.tlsCfg = clientTLSConfig(&c.cfg.FP, func(fp string) {
			c.cfgMu.Lock()
			saveConfig(dir, c.cfg)
			c.cfgMu.Unlock()
			if c.ui == nil {
				fmt.Fprintln(os.Stderr, "pinned hub fingerprint", fp, "(trust on first use)")
			} else {
				c.status("pinned hub fingerprint " + fp + " (trust on first use)")
			}
		})
	}
	os.MkdirAll(filepath.Join(dir, "inbox"), 0o755)
	os.MkdirAll(filepath.Join(dir, "outbox", "sent"), 0o755)
	c.ensureDeviceKey()
	return c
}

func (c *client) snapshot() Config {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	return c.cfg
}

func (c *client) update(f func(*Config)) {
	c.cfgMu.Lock()
	f(&c.cfg)
	saveConfig(c.dir, c.cfg)
	c.cfgMu.Unlock()
}

// ---- credentials ------------------------------------------------------------

// bootstrapAuth runs before the TUI: it makes sure we have a session (asking for a
// password on the plain terminal) or a guest token, and exits with a clear message otherwise.
func (c *client) bootstrapAuth(f clientFlags) {
	cfg := c.snapshot()
	login := func(a Auth) {
		ok, err := c.loginOnce(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, "login failed:", err)
			os.Exit(1)
		}
		c.update(func(cf *Config) { cf.User, cf.Session, cf.Token = ok.User, ok.Session, "" })
		fmt.Fprintf(os.Stderr, "logged in as %s (session saved, sealed in %s)\n", ok.User, secretsPath(c.dir))
	}
	switch {
	case f.invite != "":
		user := f.user
		if user == "" {
			user = promptLine("choose a username: ")
		}
		pw := promptSecret("choose a password (10+ characters): ")
		if pw != promptSecret("repeat it: ") {
			fmt.Fprintln(os.Stderr, "passwords don't match")
			os.Exit(1)
		}
		login(Auth{Invite: f.invite, User: user, Pass: pw})
	case f.user != "" && (cfg.Session == "" || !strings.EqualFold(cfg.User, f.user)):
		login(Auth{User: f.user, Pass: promptSecret(fmt.Sprintf("password for %s@%s: ", f.user, cfg.Hub))})
	case cfg.Session == "" && cfg.Token == "" && cfg.User != "":
		login(Auth{User: cfg.User, Pass: promptSecret(fmt.Sprintf("password for %s@%s: ", cfg.User, cfg.Hub))})
	case cfg.Session == "" && cfg.Token == "":
		fmt.Fprintf(os.Stderr, "no credentials. Use  -user NAME  (account)  or  -token X  (guest, if the hub allows it).\n")
		os.Exit(1)
	}
}

// loginOnce opens a throwaway connection, authenticates, and returns the `ok` frame
// (which carries the new session token). Used before the TUI and by /login.
func (c *client) loginOnce(a Auth) (Msg, error) {
	conn, err := c.dial(c.tcpAddr)
	if err != nil {
		return Msg{}, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	writeJSON(conn, Msg{T: "hello", V: protoVersion, Device: c.snapshot().Name, Auth: &a, Pub: c.snapshot().E2EPub, Caps: clientCaps})
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for sc.Scan() {
		var m Msg
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		switch m.T {
		case "ok":
			if _, err := c.checkHubSignPub(m.HubPub); err != nil {
				return Msg{}, err
			}
			return m, nil
		case "err":
			return m, errors.New(m.Text)
		}
	}
	return Msg{}, fmt.Errorf("no reply from hub — wrong port, or the hub uses TLS (try -hub tls://HOST)")
}

func promptLine(label string) string {
	fmt.Fprint(os.Stderr, label)
	sc := bufio.NewScanner(os.Stdin)
	sc.Scan()
	return strings.TrimSpace(sc.Text())
}

func promptSecret(label string) string {
	fmt.Fprint(os.Stderr, label)
	echoOff()
	sc := bufio.NewScanner(os.Stdin)
	sc.Scan()
	echoOn()
	fmt.Fprintln(os.Stderr)
	return strings.TrimRight(sc.Text(), "\r\n")
}

// ---- connection -------------------------------------------------------------

func (c *client) connectLoop() {
	backoff := time.Second
	// A relay attempt costs the relay a request, so after a failed one the relay sits
	// out for a while; direct addresses are still retried at the usual pace.
	var relayFailed time.Time
	for {
		if c.authWait.Load() {
			select {
			case <-c.wake:
			case <-time.After(60 * time.Second):
			}
			c.authWait.Store(false)
		}
		cfg := c.snapshot()
		var hello Msg
		switch {
		case cfg.Session != "":
			hello = Msg{T: "hello", V: protoVersion, Device: cfg.Name, Auth: &Auth{Session: cfg.Session}, Pub: cfg.E2EPub, Caps: clientCaps}
		case cfg.Token != "":
			hello = Msg{T: "hello", V: protoVersion, Name: cfg.Name, Device: cfg.Name, Token: cfg.Token, Since: c.legacySince.Load(), Pub: cfg.E2EPub, Caps: clientCaps}
		default:
			c.status("no credentials — /login NAME")
			c.authWait.Store(true)
			continue
		}
		withRelay := time.Since(relayFailed) >= c.relayRetry
		conn, via, err := c.connect(false, withRelay)
		if err != nil {
			if withRelay && cfg.Relay != "" {
				relayFailed = time.Now()
			}
			var fe *errFingerprint
			if errors.As(err, &fe) {
				c.events <- Msg{T: "_sys", Text: fe.Error()}
				c.events <- Msg{T: "_status", Text: "REFUSING TO CONNECT: hub certificate changed"}
				time.Sleep(30 * time.Second)
				continue
			}
			what := "offline —"
			if c.archShown.Load() {
				what = "offline — showing archive ·"
			}
			c.events <- Msg{T: "_status", Text: fmt.Sprintf("%s retrying %s (%v)", what, c.tcpAddr, shortErr(err))}
			time.Sleep(backoff)
			if backoff < 10*time.Second {
				backoff *= 2
			}
			continue
		}
		relayFailed = time.Time{}
		c.usingRoute(via, conn)
		c.mu.Lock()
		c.conn = conn
		c.mu.Unlock()
		c.write(hello)
		var heard, ended chan struct{}
		if via.relay {
			heard, ended = make(chan struct{}, 1), make(chan struct{})
			go c.watchPeer(conn, heard, ended)
		}

		sc := bufio.NewScanner(conn)
		sc.Buffer(make([]byte, 64<<10), 16<<20)
		for sc.Scan() {
			select {
			case heard <- struct{}{}: // nil, so never ready, on a direct connection
			default:
			}
			var m Msg
			if json.Unmarshal(sc.Bytes(), &m) != nil || m.T == "pong" {
				continue
			}
			if m.T == "ok" {
				if tofu, err := c.checkHubSignPub(m.HubPub); err != nil {
					c.events <- Msg{T: "_sys", Text: err.Error()}
					c.events <- Msg{T: "_status", Text: "REFUSING TO CONNECT: hub signing key changed"}
					c.authWait.Store(true)
					conn.Close()
					break
				} else if tofu {
					c.events <- Msg{T: "_sys", Text: "pinned hub signing key (TOFU, plaintext): " + keyFingerprint(m.HubPub)}
				}
				backoff = time.Second
				c.learnRoutes(m, via)
				c.online.Store(true)
			}
			if m.T == "err" && !c.online.Load() { // refused at hello
				hint := ""
				switch m.Code {
				case codeAuth, codeBanned, codeLimit:
					if m.Code == codeAuth && cfg.Session != "" {
						c.update(func(cf *Config) { cf.Session = "" })
					}
					if m.Code == codeAuth {
						hint = " — /login NAME to sign in"
					}
					c.authWait.Store(true)
				}
				c.events <- Msg{T: "_status", Text: "hub refused: " + m.Text}
				c.events <- Msg{T: "_sys", Text: "hub refused: " + m.Text + hint}
				conn.Close()
				break
			}
			c.events <- m
		}
		if ended != nil {
			close(ended)
		}
		wasOnline := c.online.Load()
		c.online.Store(false)
		conn.Close()
		c.mu.Lock()
		c.conn = nil
		c.mu.Unlock()
		c.cancelPeerOfferWaits()
		if wasOnline {
			c.events <- Msg{T: "_backup_disconnect"}
			c.events <- Msg{T: "_status", Text: "disconnected — reconnecting"}
		} else if !c.authWait.Load() && c.tlsCfg == nil {
			c.events <- Msg{T: "_status", Text: "hub closed the connection before hello — if it runs with -tls/-public, use -hub tls://HOST"}
		}
		if !c.authWait.Load() {
			time.Sleep(backoff)
		}
	}
}

// A relayed hub that disappears (asleep, network gone) closes nothing the client can
// see: the socket to the relay stays healthy, and so would a WebSocket ping, which the
// relay answers itself. So when a relayed connection has been silent for peerQuiet, send
// {"t":"ping"}, which every hub answers through the relay, and drop the connection if
// nothing at all arrives within peerAnswer. Direct connections have TCP keepalive and
// run none of this. The cost when idle is one wake-up and two small relay messages per
// peerQuiet.
const (
	peerQuiet  = 2 * time.Minute
	peerAnswer = 30 * time.Second
)

// watchPeer runs for one relayed connection until ended is closed.
func (c *client) watchPeer(conn net.Conn, heard, ended <-chan struct{}) {
	quiet, answer := c.peerQuiet, c.peerAnswer
	t := time.NewTimer(quiet)
	defer t.Stop()
	asked := false
	for {
		select {
		case <-ended:
			return
		case <-heard:
			asked = false
			t.Reset(quiet)
		case <-t.C:
			if asked {
				conn.Close() // connectLoop sees the read fail and races the routes again
				return
			}
			asked = true
			t.Reset(answer)
			go c.write(Msg{T: "ping"}) // may block on a dead link; the timer must not
		}
	}
}

func (c *client) write(m Msg) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return fmt.Errorf("not connected")
	}
	b, _ := json.Marshal(m)
	_, err := c.conn.Write(append(b, '\n'))
	return err
}

// reconnect drops the current connection; connectLoop dials again with the current config.
func (c *client) reconnect() {
	c.mu.Lock()
	if c.conn != nil {
		c.conn.Close()
	}
	c.mu.Unlock()
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func shortErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 {
		s = s[i+2:]
	}
	return s
}

// cmd sends a command frame; cb (optional) receives the `res`.
func (c *client) cmd(name string, args map[string]string, cb func(Msg)) {
	c.rid++
	rid := fmt.Sprintf("c%d", c.rid)
	ch := ""
	if c.active != nil && !c.legacy {
		ch = c.active.name
	}
	if cb != nil {
		c.waiting[rid] = cb
	}
	if err := c.write(Msg{T: "cmd", RID: rid, Name: name, Ch: ch, Args: args}); err != nil {
		delete(c.waiting, rid)
		c.sys("offline — command not sent")
	}
}

// cmdOn is cmd but targets an explicit channel rather than the currently active one —
// needed when a background flow (e.g. reshareToOnlinePeers) must not be derailed by the
// user switching channels while it runs.
func (c *client) cmdOn(chName, name string, args map[string]string, cb func(Msg)) {
	c.rid++
	rid := fmt.Sprintf("c%d", c.rid)
	ch := chName
	if c.legacy {
		ch = ""
	}
	if cb != nil {
		c.waiting[rid] = cb
	}
	if err := c.write(Msg{T: "cmd", RID: rid, Name: name, Ch: ch, Args: args}); err != nil {
		delete(c.waiting, rid)
	}
}

// ---- files ------------------------------------------------------------------

func (c *client) authHeaders() map[string]string {
	cfg := c.snapshot()
	if cfg.Session != "" {
		return map[string]string{"Authorization": "Bearer " + cfg.Session}
	}
	return map[string]string{"X-Token": cfg.Token}
}

func (c *client) upload(chName, path string) error {
	if meta, ok := c.peerChanInfo(chName); ok && meta.store == storePeers {
		return c.offerPeerFile(meta, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.IsDir() {
		return fmt.Errorf("%s is a directory (zip it first)", filepath.Base(path))
	}
	cfg := c.snapshot()
	name := filepath.Base(path)
	var reqBody io.Reader = f
	size := st.Size()
	epoch := 0
	var isE2E bool
	var chEpoch int
	if meta, ok := c.peerChanInfo(chName); ok {
		isE2E, chEpoch = meta.e2e, meta.epoch
	} else if ch := c.chanByName(chName); ch != nil {
		if ch.isPeers() {
			return c.offerPeerFile(peerChanMeta{name: ch.name, store: ch.store, e2e: ch.e2e, epoch: ch.epoch, uid: ch.uid, expire: ch.expire}, path)
		}
		isE2E, chEpoch = ch.e2e, ch.epoch
	}
	if isE2E {
		key, ok := c.chanKey(chName, chEpoch)
		if !ok {
			return fmt.Errorf("no channel key for #%s yet — /e2e status", chName)
		}
		plain, err := io.ReadAll(f)
		if err != nil {
			return err
		}
		ct, err := encryptFile(key, chName, chEpoch, plain)
		if err != nil {
			return err
		}
		encName, err := encryptName(key, chName, chEpoch, name)
		if err != nil {
			return err
		}
		reqBody, size, name, epoch = bytes.NewReader(ct), int64(len(ct)), encName, chEpoch
	}
	target := "/up?name=" + escape(name) + "&from=" + escape(cfg.Name) + "&device=" + escape(cfg.Name)
	if chName != "" && !c.legacy {
		target += "&ch=" + escape(chName)
	}
	if epoch > 0 {
		target += "&epoch=" + strconv.Itoa(epoch)
	}
	label := "uploading " + filepath.Base(path) + " to #" + chName
	c.status(progressText(label, 0, size))
	status, _, respBody, conn, err := httpDo(c.dial, c.httpAddr, "PUT", target, c.authHeaders(), c.progress(reqBody, size, label), size)
	if err != nil {
		return err
	}
	defer conn.Close()
	if status != 200 {
		b, _ := io.ReadAll(respBody)
		return fmt.Errorf("hub: %d %s", status, strings.TrimSpace(string(b)))
	}
	c.status("")
	return nil
}

func (c *client) download(m Msg) (string, error) {
	p, _, err := c.downloadFile(m)
	return p, err
}

func (c *client) downloadFile(m Msg) (string, []byte, error) {
	target := "/f/" + m.FID
	if m.T == "fileoffer" {
		if dev := c.snapshot().Name; dev != "" {
			target += "?device=" + escape(dev)
		}
	}
	status, hdr, body, conn, err := httpDo(c.dial, c.httpAddr, "GET", target, c.authHeaders(), nil, 0)
	if err != nil {
		return "", nil, err
	}
	defer conn.Close()
	if status != 200 {
		b, _ := io.ReadAll(io.LimitReader(body, 256))
		msg := strings.TrimSpace(string(b))
		if status == 503 && msg != "" {
			return "", nil, errors.New(msg)
		}
		if msg != "" {
			return "", nil, fmt.Errorf("hub: %d %s", status, msg)
		}
		return "", nil, fmt.Errorf("hub: status %d", status)
	}
	checkSize := m.T == "fileoffer" || m.Size > 0
	if checkSize {
		if cl, err := strconv.ParseInt(hdr["content-length"], 10, 64); err != nil || cl != m.Size {
			return "", nil, fmt.Errorf("file size mismatch (got %s, want %d)", hdr["content-length"], m.Size)
		}
	}
	isE2E := false
	chName := m.Ch
	if meta, ok := c.peerChanInfo(m.Ch); ok {
		isE2E, chName = meta.e2e, meta.name
	} else if ch := c.chanByName(m.Ch); ch != nil {
		isE2E, chName = ch.e2e, ch.name
	}
	label := "downloading " + m.Name
	if isE2E {
		label = fmt.Sprintf("downloading file #%d", m.ID) // m.Name is ciphertext here
	}
	body = c.progress(body, m.Size, label)
	dir := filepath.Join(c.dir, "inbox")
	if m.Ch != "" && !c.legacy {
		dir = filepath.Join(dir, sanitizeName(m.Ch))
	}
	os.MkdirAll(dir, 0o755)
	if isE2E {
		key, ok := c.chanKey(chName, m.Epoch)
		if !ok {
			return "", nil, fmt.Errorf("no channel key for epoch %d yet — /e2e status", m.Epoch)
		}
		ct, err := io.ReadAll(body)
		if err != nil {
			return "", nil, err
		}
		if checkSize && int64(len(ct)) != m.Size {
			return "", nil, fmt.Errorf("file size mismatch (got %d, want %d)", len(ct), m.Size)
		}
		if m.Sha != "" && sha256BytesHex(ct) != m.Sha {
			return "", nil, fmt.Errorf("file integrity check failed (sha256 mismatch)")
		}
		plain, err := decryptFile(key, chName, m.Epoch, ct)
		if err != nil {
			return "", nil, fmt.Errorf("decryption failed (wrong key, or the file was tampered with): %w", err)
		}
		var nonce []byte
		if len(ct) >= 12 {
			nonce = append([]byte(nil), ct[:12]...)
		}
		name := m.Name
		if dn, err := decryptName(key, chName, m.Epoch, m.Name); err == nil {
			name = dn
		}
		dest, err := saveDownload(filepath.Join(dir, sanitizeName(name)), bytes.NewReader(plain))
		return dest, nonce, err
	}
	dest, err := saveDownloadVerified(filepath.Join(dir, sanitizeName(m.Name)), body, checkSize, m.Size, m.Sha)
	return dest, nil, err
}

// saveDownload writes r to a temporary file beside want, then names it want, or
// "name (1).ext" and so on if that is taken, and returns the name used. The file
// appears only if all of r was read and written. Downloads running at once, even of
// the same name, share no file and replace none.
func saveDownload(want string, r io.Reader) (string, error) {
	return saveDownloadVerified(want, r, false, 0, "")
}

func saveDownloadVerified(want string, r io.Reader, checkSize bool, wantSize int64, wantSha string) (string, error) {
	f, err := createPart(filepath.Dir(want), 0o666)
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, hasher), r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && checkSize && n != wantSize {
		err = fmt.Errorf("file size mismatch (got %d, want %d)", n, wantSize)
	}
	if err == nil && wantSha != "" && hex.EncodeToString(hasher.Sum(nil)) != wantSha {
		err = fmt.Errorf("file integrity check failed (sha256 mismatch)")
	}
	dest := ""
	if err == nil {
		dest, err = claimName(tmp, want)
	}
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	return dest, nil
}

// createPart makes a new, uniquely named *.part file in dir. The outbox watcher skips
// such names.
func createPart(dir string, perm os.FileMode) (f *os.File, err error) {
	for range 10 {
		f, err = os.OpenFile(filepath.Join(dir, ".bch-"+randAlnum(12)+".part"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
		if !errors.Is(err, fs.ErrExist) {
			break
		}
	}
	return f, err
}

var hardLink = os.Link // tests replace it to stand for a file system without hard links

// claimName gives tmp the name want, or the first free "name (N).ext", without ever
// replacing a file. A hard link does that in one step. Where there are none (FAT, some
// network shares), the name is first reserved with an exclusive create and tmp renamed
// over that empty file.
func claimName(tmp, want string) (string, error) {
	ext := filepath.Ext(want)
	base := strings.TrimSuffix(want, ext)
	dest := want
	for i := 1; i <= 10000; i++ {
		if hardLink(tmp, dest) == nil {
			os.Remove(tmp)
			return dest, nil
		}
		if _, err := os.Lstat(dest); err != nil { // not taken: no hard links here
			f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err == nil {
				f.Close()
				if err := os.Rename(tmp, dest); err != nil {
					os.Remove(dest)
					return "", err
				}
				return dest, nil
			}
			if !errors.Is(err, fs.ErrExist) {
				return "", err
			}
		}
		dest = fmt.Sprintf("%s (%d)%s", base, i, ext)
	}
	return "", fmt.Errorf("too many files named like %s", filepath.Base(want))
}

func uniquePath(p string) string {
	if _, err := os.Stat(p); err != nil {
		return p
	}
	ext := filepath.Ext(p)
	base := strings.TrimSuffix(p, ext)
	for i := 1; ; i++ {
		q := fmt.Sprintf("%s (%d)%s", base, i, ext)
		if _, err := os.Stat(q); err != nil {
			return q
		}
	}
}

// watchOutbox uploads files dropped into <dir>/outbox (→ active channel) or
// <dir>/outbox/<channel>/ (→ that channel) once their size is stable across two polls.
func (c *client) watchOutbox() {
	outbox := filepath.Join(c.dir, "outbox")
	prev := map[string]int64{}
	for {
		time.Sleep(time.Second)
		if !c.online.Load() {
			continue
		}
		cur := map[string]int64{}
		scan := func(dir, ch string) {
			ents, err := os.ReadDir(dir)
			if err != nil {
				return
			}
			for _, e := range ents {
				if e.IsDir() || strings.HasPrefix(e.Name(), ".") || strings.HasSuffix(e.Name(), ".part") {
					continue
				}
				info, err := e.Info()
				if err != nil {
					continue
				}
				p := filepath.Join(dir, e.Name())
				cur[p] = info.Size()
				if sz, ok := prev[p]; ok && sz == info.Size() {
					target := ch
					if target == "" {
						target = c.activeName()
					}
					if err := c.upload(target, p); err != nil {
						c.status("outbox: " + err.Error())
						continue
					}
					sentPath := uniquePath(filepath.Join(outbox, "sent", e.Name()))
					if os.Rename(p, sentPath) == nil {
						c.updatePeerLocalPath(p, sentPath)
					}
					delete(cur, p)
				}
			}
		}
		scan(outbox, "")
		if ents, err := os.ReadDir(outbox); err == nil {
			for _, e := range ents {
				if e.IsDir() && e.Name() != "sent" && !strings.HasPrefix(e.Name(), ".") {
					scan(filepath.Join(outbox, e.Name()), e.Name())
				}
			}
		}
		prev = cur
	}
}

// activeName is safe to call from other goroutines (it only reads the saved config).
func (c *client) activeName() string { return c.snapshot().Active }

// ---- main loop --------------------------------------------------------------

func (c *client) status(s string) {
	select {
	case c.events <- Msg{T: "_status", Text: s}:
	default:
	}
}

// sys prints a dim system line into the active channel.
func (c *client) sys(s string) { c.addLine(c.active, dim("— "+s)) }

// sysIn prints a dim system line into a specific channel.
func (c *client) sysIn(ch *chanState, s string) { c.addLine(ch, dim("— "+s)) }

func runClient(args []string) {
	debug.SetGCPercent(50) // this process idles 99% of the time; trade CPU for heap
	cfg, dir, f := parseClientFlags(binName, args)
	packs := clientPacks(dir, func(s string) { fmt.Fprintln(os.Stderr, s) })
	setPackThemes(packs)
	if !f.classic && cfg.UI != "classic" && os.Getenv("BCH_CLASSIC") == "" && runApp(cfg, dir, f, packs...) {
		return
	}
	ensureHub(&cfg, dir)
	c := newClient(cfg, dir)
	c.packs = packs
	c.extensions = newExtHost(c)
	defer c.extensions.close()
	c.bootstrapAuth(f)
	c.clipOn.Store(c.snapshot().ClipSync)

	t := newTUI()
	c.ui = t
	t.init()
	defer t.cleanup()
	defer echoOn()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	winch := make(chan os.Signal, 1)
	notifyResize(winch)
	input := make(chan string)
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 64<<10), 8<<20)
		for sc.Scan() {
			input <- sc.Text()
		}
		close(input)
	}()
	go c.connectLoop()
	go c.watchOutbox()
	go c.watchClipboard()

	cfg = c.snapshot()
	who := cfg.User
	if who == "" {
		who = cfg.Name + " (guest)"
	}
	c.active = c.ensureChan("…")
	c.sys(fmt.Sprintf("%s %s · hub %s · you are %s · inbox %s", appName, version, cfg.Hub, bold(who), filepath.Join(c.dir, "inbox")))
	for _, n := range takeStartupNotes() {
		c.sys(n)
	}
	c.sys("type to chat · drag a file here + Enter to send · /1 /2 … or /c NAME to switch channels · /help for everything")
	c.ui.setStatus(fmt.Sprintf("connecting to %s…", c.tcpAddr))
	c.startFromArchive()

	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	var draftChannel *chanState
	for {
		select {
		case <-sig:
			return
		case <-winch:
			c.ui.checkResize()
		case m := <-c.events:
			c.handleEvent(m)
		case <-tick.C:
			c.flushReads()
			c.showTyping() // expire indicators; draws only if the text changed
		case line, ok := <-input:
			if !ok {
				return
			}
			c.ui.resetInput()
			if c.pending != nil {
				c.feedPrompt(line)
				continue
			}
			if t.draft != "" {
				draft := t.draft
				t.draft = ""
				t.setPrompt("> ")
				if c.active != draftChannel {
					c.sys("snippet discarded because the active channel changed")
				} else if line != "/cancel" {
					c.sendTypedText(strings.TrimSpace(draft+line), 0)
				}
				continue
			}
			if !c.handleInput(line) {
				return
			}
			if t.draft != "" {
				draftChannel = c.active
			}
		}
	}
}

// ---- channel state ----------------------------------------------------------

// chanByName finds a channel by its name, or a DM by "@peer" as well as its pair name.
func (c *client) chanByName(name string) *chanState {
	for _, ch := range c.chans {
		if strings.EqualFold(ch.name, name) {
			return ch
		}
	}
	if strings.HasPrefix(name, "@") {
		for _, ch := range c.chans {
			if ch.kind == kindDM && strings.EqualFold(ch.label(), name) {
				return ch
			}
		}
	}
	return nil
}

// hubHas reports whether the connected hub announced capability cap.
func (c *client) hubHas(cap string) bool { return hasCap(c.hubCaps, cap) }

func (c *client) ensureChan(name string) *chanState {
	if ch := c.chanByName(name); ch != nil {
		return ch
	}
	ch := &chanState{name: name, texts: map[int64]string{}, files: map[int64]Msg{}, saved: map[int64]string{}}
	c.chans = append(c.chans, ch)
	return ch
}

// chanFor maps an incoming frame to a channel; frames without `ch` belong to the active
// channel (v1 hubs) or the default.
func (c *client) chanFor(name string) *chanState {
	if name == "" {
		if c.active != nil {
			return c.active
		}
		return c.ensureChan("main")
	}
	return c.ensureChan(name)
}

func (c *client) addLine(ch *chanState, text string) { c.addLineID(ch, 0, nowMs(), text) }

func (c *client) addLineID(ch *chanState, id, ts int64, text string) {
	c.addLineMsg(ch, line{id: id, ts: ts, text: text})
}

func (c *client) addLineMsg(ch *chanState, entry line) {
	if ch == nil {
		ch = c.active
	}
	if ch == nil {
		return
	}
	inserted := false
	if ch.isPeers() && entry.seq > 0 {
		for i, l := range ch.lines {
			if l.seq > entry.seq {
				ch.lines = append(ch.lines, line{})
				copy(ch.lines[i+1:], ch.lines[i:])
				ch.lines[i] = entry
				inserted = true
				break
			}
		}
	}
	if !inserted {
		ch.lines = append(ch.lines, entry)
	}
	if limit := max(maxLines, ch.keep); len(ch.lines) > limit {
		ch.lines = ch.lines[len(ch.lines)-limit:]
	}
	if ch == c.active && c.ui != nil {
		if inserted || (entry.id > 0 && slices.ContainsFunc(ch.lines, func(l line) bool { return l.re == entry.id })) {
			c.ui.redraw(ch.rendered())
		} else {
			c.ui.print(ch.renderLine(entry))
		}
	}
}

func (c *client) switchTo(ch *chanState) {
	if ch == nil {
		return
	}
	c.active = ch
	c.markRead(ch)
	c.ui.redraw(ch.rendered())
	c.drawBar()
	c.drawStatus()
	c.showTyping()
	if !c.legacy {
		c.update(func(cf *Config) { cf.Active = ch.name })
	}
}

func (c *client) markRead(ch *chanState) {
	ch.unread = 0
	if ch.lastID > ch.lastRead {
		ch.lastRead = ch.lastID
		c.readDirty[ch.name] = ch.lastID
	}
}

func (c *client) flushReads() {
	for _, ch := range c.chans {
		if ch.expireLocal() > 0 {
			c.dropPeerLocalExpired(ch)
			if ch == c.active {
				c.ui.redraw(ch.rendered())
			}
		}
	}
	if c.legacy || !c.online.Load() {
		return
	}
	for name, id := range c.readDirty {
		c.write(Msg{T: "read", Ch: name, ID: id})
		delete(c.readDirty, name)
	}
}

func (c *client) drawBar() {
	if c.legacy && len(c.chans) <= 1 {
		c.ui.setBar("")
		return
	}
	var b strings.Builder
	for i, ch := range c.chans {
		label := " " + ch.label()
		if i < 9 {
			label = fmt.Sprintf(" %d:%s", i+1, ch.label())
		}
		if ch.unread > 0 {
			label += fmt.Sprintf("(%d)", ch.unread)
		}
		label += " "
		switch {
		case ch == c.active:
			b.WriteString("\x1b[7m\x1b[1m" + label + "\x1b[0m")
		case ch.unread > 0:
			b.WriteString("\x1b[1m" + label + "\x1b[0m")
		default:
			b.WriteString(dim(label))
		}
	}
	c.ui.setBar(b.String())
}

func (c *client) drawStatus() {
	cfg := c.snapshot()
	if !c.online.Load() {
		return
	}
	who := c.me
	if who == "" {
		who = cfg.Name
	}
	s := fmt.Sprintf("connected · %s@%s", who, cfg.Hub)
	if p := c.pathName(); p != "" {
		s += " · " + p
	}
	if c.active != nil && !c.legacy {
		s += " · " + c.active.label()
		if c.active.role != "" && c.active.kind != kindDM {
			s += " (" + c.active.role + ")"
		}
		if c.active.isPeers() {
			s += " · peers"
		}
		if c.active.expire > 0 {
			s += " · 🔥 " + fmtExpire(c.active.expire)
		}
		if c.active.topic != "" {
			s += " — " + c.active.topic
		}
	}
	if c.clipOn.Load() {
		s += " · 📋 sync"
	}
	c.ui.setStatus(s)
}

func (c *client) isMe(from string) bool {
	if c.me != "" {
		return strings.EqualFold(from, c.me)
	}
	return strings.EqualFold(from, c.snapshot().Name)
}

func (c *client) watched(name string) bool {
	for _, w := range c.snapshot().Watch {
		if strings.EqualFold(w, name) {
			return true
		}
	}
	return false
}

// ---- events -----------------------------------------------------------------

func (c *client) handleEvent(m Msg) {
	switch m.T {
	case "_extension", "_ui":
		if m.extAction != nil {
			m.extAction()
		}
	case "_backup_disconnect":
		c.keyBackupLink++
		c.keyBackupBusy = false
		for rid := range c.waiting {
			if strings.HasPrefix(rid, "kb") {
				delete(c.waiting, rid)
			}
		}
	case "_status":
		if m.Text == "" {
			c.drawStatus()
		} else {
			c.ui.setStatus(m.Text)
		}
	case "_sys":
		if m.Ch != "" {
			c.sysIn(c.chanFor(m.Ch), m.Text)
		} else {
			c.sys(m.Text)
		}
	case "_exported": // /me export finished downloading
		c.onExported(m)
	case "_saved": // a download finished
		ch := c.chanFor(m.Ch)
		ch.saved[m.ID] = m.Text
		if ch.isPeers() && m.FID != "" {
			c.onPeerFileSaved(ch, m)
		}
		note := "saved " + m.Text
		if ch.expire > 0 {
			note += "  (self-destruct channel: removed again when the message expires)"
		}
		c.sysIn(ch, note)
	case "ok":
		c.onOK(m)
	case "msg", "file", "fileoffer":
		c.onMsg(m)
	case "filepull":
		c.onFilePull(m)
	case "synced":
		ch := c.chanFor(m.Ch)
		if m.Last > ch.lastID {
			ch.lastID = m.Last
		}
		if ch == c.active {
			c.markRead(ch)
			c.flushReads()
		}
		ch.synced = true
		c.saveHeld(ch)
		c.onPeerSynced(ch, m)
		c.drawBar()
	case "deleted":
		ch := c.chanFor(m.Ch)
		var delSeqs []int64
		if m.Seq > 0 {
			delSeqs = []int64{m.Seq}
		}
		ch.peerMarkDead([]int64{m.ID}, delSeqs)
		if dropped := c.dropPeerLocalByIDs(ch.name, []int64{m.ID}, delSeqs); len(dropped) > 0 {
			if s := c.archive(); s != nil {
				s.dropFileNonces(ch.name, dropped)
			}
		}
		c.archTomb(ch, []int64{m.ID})
		if ch.forget([]int64{m.ID}) > 0 && ch == c.active {
			c.ui.redraw(ch.rendered())
		}
		c.saveHeld(ch)
		if !m.Hist {
			c.sysIn(ch, fmt.Sprintf("#%d deleted by %s", m.ID, m.By))
		}
	case "purged":
		ch := c.chanFor(m.Ch)
		ch.peerMarkDead(m.IDs, m.Seqs)
		if dropped := c.dropPeerLocalByIDs(ch.name, m.IDs, m.Seqs); len(dropped) > 0 {
			if s := c.archive(); s != nil {
				s.dropFileNonces(ch.name, dropped)
			}
		}
		c.archTomb(ch, m.IDs)
		if ch.forget(m.IDs) > 0 && ch == c.active {
			c.ui.redraw(ch.rendered())
		}
		c.saveHeld(ch)
		if !m.Hist { // hist: catching up on deletions made while we were away
			c.sysIn(ch, fmt.Sprintf("%d messages purged by %s", len(m.IDs), m.By))
		}
	case "expired": // self-destruct: vanish silently
		ch := c.chanFor(m.Ch)
		ch.peerMarkDead(m.IDs, m.Seqs)
		c.dropPeerLocalByIDs(ch.name, m.IDs, m.Seqs)
		if ch.forget(m.IDs) > 0 && ch == c.active {
			c.ui.redraw(ch.rendered())
		}
	case "settings":
		for _, ci := range m.Channels {
			ch := c.chanFor(ci.Name)
			ch.topic, ch.readonly, ch.expire = ci.Topic, ci.Readonly, ci.Expire
			if ci.Store != "" {
				ch.store = storeMode(ci.Store)
			}
			c.syncPeerChanMeta(ch)
			c.archDropIfExpiring(ch) // self-destruct channels are never archived
			what := "expire=" + fmtExpire(ci.Expire)
			if ci.Store != "" {
				what += " store=" + storeMode(ci.Store)
			}
			if ci.Readonly {
				what += " read-only"
			}
			c.sysIn(ch, fmt.Sprintf("%s changed channel settings: %s", m.By, what))
			if ch.expireLocal() > 0 {
				c.dropPeerLocalExpired(ch)
				if ch == c.active {
					c.ui.redraw(ch.rendered())
				}
			}
		}
		c.drawStatus()
	case "join":
		ch := c.chanFor(m.Ch)
		ch.botUsers = slices.DeleteFunc(ch.botUsers, func(name string) bool {
			return strings.EqualFold(name, m.From)
		})
		if m.Bot {
			ch.botUsers = append(ch.botUsers, m.From)
		}
		if ch.online != nil && !containsFold(ch.online, m.From) {
			ch.online = append(ch.online, m.From)
		}
		if !c.isMe(m.From) {
			c.sysIn(ch, botName(m.From, m.Bot)+" joined")
			if ch.e2e { // a peer who might hold the key just came online — ask again
				ch.keyReqSent = false
				c.maybeRequestKey(ch)
			}
			c.onPeerJoin(ch)
		}
	case "peerjoin":
		c.onPeerJoin(c.chanFor(m.Ch))
	case "histreq":
		c.onHistReq(m)
	case "histdata":
		c.onHistData(m)
	case "part":
		ch := c.chanFor(m.Ch)
		if ch.online != nil {
			kept := ch.online[:0]
			for _, u := range ch.online {
				if !strings.EqualFold(u, m.From) {
					kept = append(kept, u)
				}
			}
			ch.online = kept
		}
		if !c.isMe(m.From) {
			c.sysIn(ch, m.From+" left")
		}
	case "kicked", "banned":
		ch := c.chanFor(m.Ch)
		what := m.T
		if m.Text != "" {
			what += " (" + m.Text + ")"
		}
		if c.isMe(m.From) {
			c.dropChan(ch, fmt.Sprintf("you were %s from #%s by %s", what, ch.name, m.By))
		} else {
			c.sysIn(ch, fmt.Sprintf("%s was %s by %s", m.From, what, m.By))
		}
	case "removed":
		ch := c.chanFor(m.Ch)
		if m.Text == textChanDeleted { // the name can be used again: keep nothing under it
			c.archDrop(ch)
		}
		c.dropChan(ch, fmt.Sprintf("#%s: %s", m.Ch, m.Text))
	case "invited":
		for _, ci := range m.Channels {
			ch := c.applyInfo(ci)
			c.subscribe(ch)
			if ch.kind == kindDM {
				c.sys(fmt.Sprintf("direct messages with %s — /c %s to open them", ch.peer, ch.label()))
				continue
			}
			if m.By != "" {
				c.sysIn(ch, "you were added to #"+ch.name+" by "+m.By)
			}
			c.sys(fmt.Sprintf("joined #%s — /c %s to open it", ch.name, ch.name))
		}
		c.drawBar()
	case "muted":
		ch := c.chanFor(m.Ch)
		if m.Until == 0 {
			c.sysIn(ch, m.From+" unmuted by "+m.By)
		} else {
			d := humanDur(time.Until(time.UnixMilli(m.Until)))
			if c.isMe(m.From) {
				c.sysIn(ch, fmt.Sprintf("you are muted here for %s by %s %s", d, m.By, m.Text))
			} else {
				c.sysIn(ch, fmt.Sprintf("%s muted for %s by %s %s", m.From, d, m.By, m.Text))
			}
		}
	case "role":
		ch := c.chanFor(m.Ch)
		if c.isMe(m.From) {
			ch.role = m.Role
			c.drawStatus()
		}
		c.sysIn(ch, fmt.Sprintf("%s is now %s (by %s)", m.From, m.Role, m.By))
	case "topic":
		ch := c.chanFor(m.Ch)
		ch.topic = m.Text
		c.sysIn(ch, fmt.Sprintf("%s set the topic: %s", m.From, m.Text))
		c.drawStatus()
	case "read": // my other device read up to here
		ch := c.chanFor(m.Ch)
		if m.ID > ch.lastRead {
			ch.lastRead = m.ID
			if ch.lastRead >= ch.lastID {
				ch.unread = 0
			}
			c.drawBar()
		}
	case "quota":
		c.sys("⚠ " + m.Text)
	case "clip":
		c.onClip(m)
	case "keyreq":
		c.onKeyReq(m)
	case "keyshare":
		c.onKeyShare(m)
	case "typing":
		c.onTyping(m)
	case "policy": // a hub setting that overrides this person's own changed
		if c.extensions != nil && m.ExtPolicy != "" {
			c.extensions.configure(m.ExtPolicy)
		}
		c.hubNoType = m.TypingOff
		if c.hubNoType {
			c.typingSeen = nil
			c.showTyping()
		}
	case "prefs":
		c.onPrefsPush(m)
	case "who":
		ch := c.chanFor(m.Ch)
		ch.online = append([]string{}, m.Users...)
		ch.botUsers = m.BotUsers
		if m.Args["refresh"] == "on" {
			return
		}
		if c.quietWho[ch.name] {
			delete(c.quietWho, ch.name)
			c.ui.setBar("")
			return
		}
		names := make([]string, 0, len(m.Users))
		for _, name := range m.Users {
			names = append(names, botName(name, containsFold(ch.botUsers, name)))
		}
		c.sysIn(ch, "online: "+strings.Join(names, ", "))
	case "res", "err":
		if strings.HasPrefix(m.RID, "kb") {
			if cb := c.waiting[m.RID]; cb != nil {
				delete(c.waiting, m.RID)
				cb(m)
			}
			return
		}
		if m.T == "res" && m.Args["parts"] != "" { // a long reply in parts: deliver it whole
			if c.resParts == nil {
				c.resParts = map[string]*partBuf{}
			}
			p := c.resParts[m.RID]
			if p == nil {
				p = &partBuf{}
				c.resParts[m.RID] = p
			}
			text, done, bad := p.add(m.Text, m.Args)
			if !done && !bad {
				return
			}
			delete(c.resParts, m.RID)
			m.Text, m.Args = text, nil
			if bad {
				m.OK, m.Code, m.Text = false, codeBadArg, "reply arrived out of order"
			}
		}
		if c.deliverPeerOfferReply(m) {
			return
		}
		if cb := c.waiting[m.RID]; cb != nil {
			delete(c.waiting, m.RID)
			cb(m)
			return
		}
		if m.T == "err" {
			c.sys("hub: " + m.Text)
			return
		}
		c.printRes(m)
	}
}

func (c *client) printRes(m Msg) {
	if !m.OK {
		c.sys("✗ " + m.Text)
		return
	}
	if m.Text != "" {
		c.sys(m.Text)
	}
	for _, l := range m.Lines {
		c.addLine(c.active, "  "+l)
	}
}

func (c *client) applyInfo(ci ChanInfo) *chanState {
	ch := c.ensureChan(ci.Name)
	c.checkIdentity(ch, ci.UID)
	ch.topic, ch.role, ch.readonly, ch.expire = ci.Topic, ci.Role, ci.Readonly, ci.Expire
	ch.kind = ci.Kind
	if ch.kind == kindDM {
		ch.peer = dmPeer(ci.Name, c.me)
	}
	ch.e2e = ci.E2E
	if ci.Store != "" {
		ch.store = storeMode(ci.Store)
	}
	if ci.Seq > ch.peerSeq {
		ch.peerSeq = ci.Seq
	}
	if ci.Members > 0 {
		ch.members = ci.Members
	}
	if ci.Epoch > ch.epoch {
		ch.epoch, ch.keyReqSent = ci.Epoch, false // a new epoch needs its own request
	}
	if ci.Last > ch.lastID {
		ch.lastID = ci.Last
	}
	if ch != c.active {
		ch.unread = ci.Unread
	}
	c.syncPeerChanMeta(ch)
	c.maybeRequestKey(ch)
	return ch
}

func (c *client) onOK(m Msg) {
	if m.HubPub != "" {
		if _, err := c.checkHubSignPub(m.HubPub); err != nil {
			c.sys(err.Error())
			return
		}
	}
	c.legacy = m.V == 0
	c.me, c.role = m.User, m.Role
	c.hubCaps = m.Caps
	if c.extensions != nil {
		c.extensions.configure(extensionPolicy(m.ExtPolicy))
	}
	c.hubNoType = m.TypingOff
	if m.Limits != nil {
		c.maxMsg.Store(int64(m.Limits.MaxMsg))
		c.quotaLeft = m.Limits.QuotaLeft
	}
	c.fetchPrefs()
	placeholder := c.chanByName("…")
	if c.legacy {
		main := c.ensureChan("main")
		if placeholder != nil && placeholder != main {
			main.lines = append(placeholder.lines, main.lines...)
			c.removeChan(placeholder)
		}
		c.active = main
		c.ui.redraw(main.rendered())
		c.drawBar()
		c.drawStatus()
		c.sys("online: " + strings.Join(m.Users, ", ") + "  (v1 hub: single channel)")
		return
	}
	seen := map[string]bool{}
	for _, ci := range m.Channels {
		if ch := c.chanByName(ci.Name); ch != nil {
			ch.keyReqSent = false // an unanswered request from the last connection is gone
		}
		c.applyInfo(ci)
		seen[ci.Name] = true
	}
	var keep []*chanState
	var startup []line
	for _, ch := range c.chans {
		if ch.name == "…" {
			startup = ch.lines
		}
	}
	for _, ci := range m.Channels { // hub order, also for channels first opened from the archive
		if ch := c.chanByName(ci.Name); ch != nil {
			keep = append(keep, ch)
		}
	}
	c.chans = keep
	defer c.maybeSyncKeyBackup()
	if len(c.chans) == 0 {
		c.active = c.ensureChan("…")
		c.sys("you're not in any channel yet — /join CODE with an invite, or ask an admin to /add you")
		c.drawStatus()
		return
	}
	// order: hub order (creation), which is what m.Channels gives us
	if c.active == nil || !seen[c.active.name] {
		want := c.snapshot().Active
		c.active = c.chanByName(want)
		if c.active == nil {
			c.active = c.chans[0]
		}
		if len(startup) > 0 {
			c.active.lines = append(startup, c.active.lines...)
		}
	}
	if c.snapshot().Active != c.active.name {
		name := c.active.name
		c.update(func(cf *Config) { cf.Active = name })
	}
	for _, ch := range c.chans {
		c.subscribe(ch)
	}
	c.ui.redraw(c.active.rendered())
	c.drawBar()
	c.drawStatus()
}

func (c *client) removeChan(ch *chanState) {
	c.dropPeerChanMeta(ch.name)
	c.dropPeerLocalForChan(ch.name)
	for i, x := range c.chans {
		if x == ch {
			c.chans = append(c.chans[:i], c.chans[i+1:]...)
			break
		}
	}
}

func (c *client) dropChan(ch *chanState, why string) {
	c.removeChan(ch)
	if c.active == ch {
		if len(c.chans) > 0 {
			c.active = c.chans[0]
			c.ui.redraw(c.active.rendered())
		} else {
			c.active = c.ensureChan("…")
			c.ui.redraw(nil)
		}
	}
	c.sys(why)
	c.drawBar()
	c.drawStatus()
}

func (c *client) onMsg(m Msg) {
	ch := c.chanFor(m.Ch)
	if ch.isPeers() && (m.T == "msg" || m.T == "fileoffer") {
		if !c.verifyLivePeerMsg(ch, m) {
			return
		}
		if m.Seq > 0 {
			ch.peerRecord(m)
		}
	}
	if !m.Hist {
		c.typingDone(ch, m.From)
	}
	if m.ID > ch.lastID {
		ch.lastID = m.ID
	}
	ch.got = max(ch.got, m.ID)
	if c.legacy && m.ID > c.legacySince.Load() {
		c.legacySince.Store(m.ID)
	}
	if ch.e2e && !c.shown(ch, m.ID) {
		if _, ok := c.chanKey(ch.name, m.Epoch); !ok {
			c.holdPending(ch, m)
			if len(ch.pendingEnc) == 1 {
				c.sysIn(ch, "🔒 waiting for the channel key — /e2e status")
			}
			if ch.isPeers() && ch.synced {
				c.pumpPeerHist(ch)
			}
			return
		}
	}
	c.renderMsg(ch, m)
	if ch.isPeers() && ch.synced {
		c.pumpPeerHist(ch)
	}
}

// renderMsg decrypts (for e2e channels), displays, updates unread/bell state, and
// triggers auto-download for one message or file frame. Called directly for anything
// we can already read, and again from onKeyShare for whatever an e2e channel had to
// hold back in ch.pendingEnc until its key arrived.
func (c *client) renderMsg(ch *chanState, m Msg) {
	if c.shown(ch, m.ID) || (ch.expire > 0 && m.TS > 0 && m.TS < c.clock().UnixMilli()-ch.expire*1000) {
		// A held message can expire while waiting for its channel key.
		c.release(ch, m.ID)
		return
	}
	text, displayName := m.Text, m.Name
	if ch.e2e {
		key, ok := c.chanKey(ch.name, m.Epoch)
		if !ok {
			c.holdPending(ch, m) // e.g. a rotation moved on before this arrived
			return
		}
		if m.T == "msg" {
			pt, err := decryptText(key, ch.name, m.Epoch, m.Text)
			if err != nil {
				c.hold(ch, m.ID)
				c.sysIn(ch, fmt.Sprintf("🔒 #%d could not be decrypted (wrong key?)", m.ID))
				return
			}
			text = pt
		} else if dn, err := decryptName(key, ch.name, m.Epoch, m.Name); err == nil {
			displayName = dn
		}
	}
	c.archiveMsg(ch, m, text, displayName)
	c.release(ch, m.ID)
	mine := c.isMe(m.From)
	mention := !mine && c.me != "" && strings.Contains(strings.ToLower(text), "@"+strings.ToLower(c.me))
	if m.From != "" {
		if ch.authors == nil {
			ch.authors = map[string]bool{}
		}
		ch.authors[m.From] = true
	}
	c.maybeNotify(ch, m, text, mention, mine)
	entry := line{id: m.ID, seq: m.Seq, ts: m.TS}
	if m.T == "msg" {
		if c.extensions != nil && ch.kind != kindDM && !m.Hist {
			c.extensions.message("#"+ch.name, m.From, text, m.TS, ch.e2e)
		}
		ch.rememberText(m.ID, m.TS, text)
		entry.re = m.Re
		c.loadArchivedQuote(ch, m.Re)
		entry.text = fmtMsg(Msg{ID: m.ID, TS: m.TS, From: m.From, Text: text, Bot: m.Bot}, mention)
	} else {
		ch.files[m.ID] = m // keep the frame as the hub sent it (maybe a ciphertext name) for /get
		entry.text = fmtFile(Msg{ID: m.ID, TS: m.TS, From: m.From, Name: displayName, Size: m.Size, Bot: m.Bot})
	}
	c.addLineMsg(ch, entry)
	if ch == c.active {
		if !m.Hist {
			c.markRead(ch)
		}
	} else if !m.Hist {
		ch.unread++
		c.drawBar()
		if c.snapshot().Notify != "off" && (mention || !mine) {
			c.ui.bell()
		}
	} else if mention && ch.resume > 0 && !ch.belled && c.snapshot().Notify != "off" {
		// missed while away: ring once per replay. A device with nothing yet is loading
		// history, not catching up, and stays quiet.
		ch.belled = true
		c.ui.bell()
	}
	if !isFileMsg(m.T) || m.Hist {
		return
	}
	fromThisDevice := mine && (m.Device == "" || strings.EqualFold(m.Device, c.snapshot().Name))
	if fromThisDevice {
		return
	}
	if m.Size <= int64(c.snapshot().AutoMB)<<20 && (ch == c.active || c.watched(ch.name)) {
		go func() {
			p, nonce, err := c.downloadFile(m)
			c.status("")
			if err != nil {
				c.events <- Msg{T: "_sys", Ch: m.Ch, Text: "download failed: " + err.Error()}
				return
			}
			c.events <- Msg{T: "_saved", Ch: m.Ch, ID: m.ID, Seq: m.Seq, TS: m.TS, FID: m.FID, Size: m.Size, Sha: m.Sha, Epoch: m.Epoch, Text: p, localNonce: nonce}
		}()
	} else {
		c.sysIn(ch, fmt.Sprintf("file not auto-downloaded — /get %d (or /watch %s)", m.ID, ch.name))
	}
}

// shown reports whether message id is already in the channel's scrollback state.
func (c *client) shown(ch *chanState, id int64) bool {
	if id <= 0 {
		return false
	}
	if _, ok := ch.texts[id]; ok {
		return true
	}
	_, ok := ch.files[id]
	return ok
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// ---- formatting -------------------------------------------------------------

func fmtMsg(m Msg, mention bool) string {
	t := time.UnixMilli(m.TS).Format("15:04")
	body := m.Text
	if strings.Contains(body, "\n") { // multi-line paste: indent continuation lines
		body = strings.ReplaceAll(body, "\n", "\n"+strings.Repeat(" ", 8))
	}
	if mention {
		body = "\x1b[33m" + body + "\x1b[0m"
	}
	return fmt.Sprintf("%s %s %s %s", dim(t), botName(colorNick(m.From), m.Bot), dim(fmt.Sprintf("#%d", m.ID)), body)
}

func fmtFile(m Msg) string {
	t := time.UnixMilli(m.TS).Format("15:04")
	return fmt.Sprintf("%s %s %s %s %s %s", dim(t), botName(colorNick(m.From), m.Bot), dim(fmt.Sprintf("#%d", m.ID)),
		"\x1b[33m📎", bold(m.Name), dim("("+humanSize(m.Size)+")")+"\x1b[0m")
}

// ---- OS glue ----------------------------------------------------------------

// openFolder is a variable so tests can see what would have been opened.
var openFolder = func(p string) {
	os.MkdirAll(p, 0o755)
	switch runtime.GOOS {
	case "darwin":
		exec.Command("open", p).Start()
	case "windows":
		exec.Command("explorer", p).Start()
	default:
		exec.Command("xdg-open", p).Start()
	}
}

// asFilePath cleans a dragged/pasted path and returns it if it's a regular file.
func asFilePath(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, `"'`)
	if runtime.GOOS != "windows" {
		s = strings.ReplaceAll(s, `\ `, " ") // macOS Terminal escapes spaces on drop
	}
	if strings.HasPrefix(s, "file://") {
		s = unescape(strings.TrimPrefix(s, "file://"))
	}
	if strings.HasPrefix(s, "~") {
		home, _ := os.UserHomeDir()
		s = home + s[1:]
	}
	st, err := os.Stat(s)
	if err != nil || !st.Mode().IsRegular() {
		return ""
	}
	return s
}

// ---- one-shot: bch send [-ch NAME] <file|text> -------------------------------

func runSend(args []string) {
	// flags may precede the payload: bch send -ch design file.png
	var flags, rest []string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-tls":
			flags = append(flags, args[i])
		case strings.HasPrefix(args[i], "-") && i+1 < len(args) && len(rest) == 0:
			flags = append(flags, args[i], args[i+1])
			i++
		default:
			rest = append(rest, args[i])
		}
	}
	cfg, dir, f := parseClientFlags("send", flags)
	ensureHub(&cfg, dir)
	c := newClient(cfg, dir)
	c.bootstrapAuth(f)
	chName := f.ch
	if chName == "" {
		chName = c.snapshot().Active
	}
	payload := strings.Join(rest, " ")
	if payload == "" || payload == "-" { // stdin
		b, _ := io.ReadAll(os.Stdin)
		payload = strings.TrimRight(string(b), "\r\n")
	}

	// Connect and log in before deciding file vs. text: either path needs to know
	// whether the target channel is end-to-end encrypted, which only the hub's
	// channel list (in the `ok` frame) can tell us.
	conn, via, err := c.connect(false, true)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	defer conn.Close()
	c.usingRoute(via, conn) // a file goes the same way
	c.conn = conn
	cfg = c.snapshot()
	if cfg.Session != "" {
		c.write(Msg{T: "hello", V: protoVersion, Device: cfg.Name, Auth: &Auth{Session: cfg.Session}, Pub: cfg.E2EPub, Caps: clientCaps})
	} else {
		c.write(Msg{T: "hello", V: protoVersion, Name: cfg.Name, Device: cfg.Name, Token: cfg.Token, Since: 1 << 62, Pub: cfg.E2EPub, Caps: clientCaps})
	}
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	gotOK := false
	for sc.Scan() {
		var m Msg
		json.Unmarshal(sc.Bytes(), &m)
		if m.T == "ok" {
			for _, ci := range m.Channels {
				c.applyInfo(ci) // so chanByName(chName) below knows whether it's e2e
			}
			gotOK = true
			break
		}
		if m.T == "err" {
			fmt.Fprintln(os.Stderr, "error:", m.Text)
			os.Exit(1)
		}
	}
	if !gotOK {
		fmt.Fprintln(os.Stderr, "error: no reply from hub — wrong port, or the hub uses TLS (try -hub tls://HOST)")
		os.Exit(1)
	}

	if p := asFilePath(payload); p != "" {
		if ch := c.chanByName(chName); ch != nil && ch.isPeers() {
			fmt.Fprintln(os.Stderr, "error: peer-stored channels keep files on your device; send files from a running bch session so it stays online to serve them")
			os.Exit(1)
		}
		if err := c.upload(chName, p); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		fmt.Println("sent", filepath.Base(p))
		return
	}

	text, epoch, ok := c.encryptForSend(c.chanByName(chName), payload)
	if !ok {
		fmt.Fprintf(os.Stderr, "error: #%s is end-to-end encrypted and this device has no saved key for it — open it once in the %s TUI so it can receive the key, then try again\n", chName, binName)
		os.Exit(1)
	}
	c.write(Msg{T: "msg", Ch: chName, Text: text, Epoch: epoch, RID: "send"})
	wait := 700 * time.Millisecond
	if via.relay {
		wait = 2 * time.Second
	}
	conn.SetReadDeadline(time.Now().Add(wait))
	for sc.Scan() { // give the hub a moment to refuse (rate limit, read-only, no such channel)
		var m Msg
		json.Unmarshal(sc.Bytes(), &m)
		if m.T == "err" && m.RID == "send" {
			fmt.Fprintln(os.Stderr, "error:", m.Text)
			os.Exit(1)
		}
		if m.T == "msg" && m.Text == text && !m.Hist {
			break
		}
	}
	fmt.Println("sent")
}

// sortedKeys is a small helper for deterministic output.
func sortedKeys(m map[string]string) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
