package main

// How the client reaches its hub. A pinned (TLS) hub may be reachable several ways:
// the address that worked last time, LAN addresses, public addresses and the hub's
// relay. The client starts them one by one, raceStagger apart (at once when the one
// before has failed), and keeps the first that completes a TLS handshake with the
// pinned fingerprint. The others are closed. Nothing but the handshake is sent until a
// route has won, so a wrong host, a stale address that now belongs to another machine
// or a hostile relay never sees a password or a token.
//
// A plaintext hub, or one not pinned yet (first use), has no such check, so only the
// address in the config is dialled.
//
// There is no probing for a better route: a client on the relay stays there until it has
// to reconnect. Its only timer outside a connection attempt is the check that the hub is
// still there (watchPeer in client.go).

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"
	"time"
)

const (
	raceStagger    = 250 * time.Millisecond
	tcpWait        = 5 * time.Second // TCP connect; the TLS handshake has the same again
	maxHubAddrs    = 16              // candidate addresses kept from a link or from the hub
	maxKeptAddrs   = 4               // public addresses kept after the hub stops listing them
	keptAddrTTL    = 7 * 24 * time.Hour
	relayRetryWait = 30 * time.Second
)

// Path labels, shown in the status bar and /me.
const (
	pathLAN       = "lan"
	pathDirect    = "direct"
	pathRelay     = "relay"
	pathTailscale = "tailscale"
)

// route is one way to the hub.
type route struct {
	relay      bool
	configured bool   // the hub address in the config, as opposed to one learned later
	addr       string // the chat address HOST:PORT, or the relay URL wss://HOST/h/<id>
}

// privateHost reports whether addr is a literal address that only works nearby.
func privateHost(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".local")
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

var tailscaleNets = []*net.IPNet{
	{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)},
	{IP: net.ParseIP("fd7a:115c:a1e0::"), Mask: net.CIDRMask(48, 128)},
}

// pathLabel names the route a connection took. remote is the peer of the socket; it
// means nothing for a relayed connection.
func pathLabel(r route, remote net.Addr) string {
	if r.relay {
		return pathRelay
	}
	addr := r.addr
	if remote != nil {
		addr = remote.String() // what a host name resolved to
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, n := range tailscaleNets {
			if n.Contains(ip) {
				return pathTailscale
			}
		}
	}
	if privateHost(addr) {
		return pathLAN
	}
	return pathDirect
}

// routeCandidates lists the routes to try, in starting order: the last one that worked,
// LAN addresses, other addresses, then the relay. primary is the configured hub address.
// A relay is listed only with a pin, which is what makes it safe to use.
func routeCandidates(cfg Config, primary string) []route {
	var lan, direct []route
	seen := map[string]bool{}
	add := func(a string, configured bool) {
		if a = strings.TrimSpace(a); a == "" {
			return
		}
		tcp, _, _ := splitHub(a, 7777)
		if seen[tcp] {
			return
		}
		seen[tcp] = true
		r := route{addr: tcp, configured: configured}
		if privateHost(tcp) {
			lan = append(lan, r)
		} else {
			direct = append(direct, r)
		}
	}
	add(primary, true)
	for i, a := range cfg.HubAddrs {
		if i < maxHubAddrs {
			add(a, false)
		}
	}
	out := append(lan, direct...)
	if u, err := relayHubURL(cfg.Relay); err == nil && cfg.FP != "" {
		out = append(out, route{relay: true, addr: u})
	}
	// The last route that worked goes first, if it is still one of the known ones.
	if i := slices.IndexFunc(out, func(r route) bool { return r.addr == cfg.LastPath }); i > 0 {
		last := out[i]
		out = slices.Insert(slices.Delete(out, i, i+1), 0, last)
	}
	return out
}

// dialRoute opens one route to the chat or file service and completes the TLS
// handshake, checking the pin.
func dialRoute(ctx context.Context, r route, file bool, pin string) (net.Conn, error) {
	if pin == "" {
		return nil, errors.New("no pinned fingerprint")
	}
	tcfg := clientTLSConfig(&pin, nil)
	wait := 2 * tcpWait
	if r.relay {
		wait = relayDialWait
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	var conn net.Conn
	var under *corkConn // set on a relayed stream (relay.go: message sizes)
	var err error
	if r.relay {
		svc := "chat"
		if file {
			svc = "file"
		}
		tcfg.DynamicRecordSizingDisabled = true // one TLS record is one relayed message
		conn, err = wsDial(ctx, r.addr+"/c?svc="+svc, nil, nil)
		var ref *wsRefused
		switch {
		case errors.As(err, &ref) && ref.status == 503:
			err = errors.New("the hub is not connected to the relay")
		case errors.As(err, &ref) && ref.status == 429:
			err = errors.New("the relay has too many connections open for this hub")
		case err == nil:
			under = &corkConn{Conn: conn}
			conn = under
		}
	} else {
		tcpAddr, httpAddr, _ := splitHub(r.addr, 7777)
		if file {
			tcpAddr = httpAddr
		}
		conn, err = (&net.Dialer{Timeout: tcpWait}).DialContext(ctx, "tcp", tcpAddr)
		if err == nil {
			tuneTCP(conn)
		}
	}
	if err != nil {
		return nil, err
	}
	tc := tls.Client(conn, tcfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	if under != nil {
		return &relayTLS{Conn: tc, under: under}, nil
	}
	return tc, nil
}

// raceRoutes returns the first route whose dial succeeds, starting them in order,
// raceStagger apart. Connections that finish later are closed.
func raceRoutes(routes []route, dial func(context.Context, route) (net.Conn, error)) (net.Conn, route, error) {
	if len(routes) == 0 {
		return nil, route{}, errors.New("no hub address")
	}
	type result struct {
		conn net.Conn
		i    int
		err  error
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	results := make(chan result, len(routes))
	errs := make([]error, len(routes))
	next, pending := 0, 0
	stagger := time.NewTimer(raceStagger)
	defer stagger.Stop()
	start := func() {
		if next == len(routes) {
			return
		}
		i := next
		next++
		pending++
		go func() {
			conn, err := dial(ctx, routes[i])
			results <- result{conn, i, err}
		}()
		stagger.Reset(raceStagger)
	}
	start()
	for pending > 0 {
		select {
		case <-stagger.C:
			start()
		case res := <-results:
			pending--
			if res.err != nil {
				errs[res.i] = res.err
				start() // no reason to wait once one has failed
				continue
			}
			cancel()
			go func(n int) {
				for range n {
					if late := <-results; late.conn != nil {
						late.conn.Close()
					}
				}
			}(pending)
			return res.conn, routes[res.i], nil
		}
	}
	return nil, route{}, raceError(routes, errs)
}

// raceError picks what to report when every route failed. Only the configured address
// and the relay speak for the hub, so only they can report a changed certificate. At a
// learned address (a LAN address saved on another network, say) a wrong certificate is
// some other machine: reporting it as the hub's would hide the real failure and tell the
// user to pin a stranger.
func raceError(routes []route, errs []error) error {
	var fe *errFingerprint
	main, relay := -1, -1
	for i, r := range routes {
		if (r.configured || r.relay) && errors.As(errs[i], &fe) {
			return errs[i]
		}
		switch {
		case r.relay:
			relay = i
		case r.configured || main < 0:
			if main < 0 || !routes[main].configured {
				main = i
			}
		}
	}
	var direct error
	if main >= 0 {
		direct = errs[main]
		if errors.As(direct, &fe) { // not wrapped: this is not the hub's certificate
			direct = fmt.Errorf("%s is some other machine (not the pinned certificate)", routes[main].addr)
		}
	}
	switch {
	case relay < 0:
		return direct
	case direct == nil:
		return fmt.Errorf("relay: %w", errs[relay])
	}
	return fmt.Errorf("%v; relay: %w", direct, errs[relay])
}

// connect opens a connection to the chat service (or the file service) and says which
// route it took. withRelay false leaves the relay out of the race.
func (c *client) connect(file, withRelay bool) (net.Conn, route, error) {
	cfg := c.snapshot()
	if c.tlsCfg == nil || cfg.FP == "" { // plaintext, or first use: the one address, as configured
		addr := c.tcpAddr
		if file {
			addr = c.httpAddr
		}
		conn, err := c.dialPlain(addr)
		return conn, route{addr: c.tcpAddr}, err
	}
	dial := func(ctx context.Context, r route) (net.Conn, error) { return dialRoute(ctx, r, file, cfg.FP) }
	if file { // files go the way the chat connection went
		if r := c.route.Load(); r != nil {
			if conn, err := dial(context.Background(), *r); err == nil {
				return conn, *r, nil
			}
		}
	}
	routes := routeCandidates(cfg, c.tcpAddr)
	if !withRelay && len(routes) > 1 {
		routes = slices.DeleteFunc(routes, func(r route) bool { return r.relay })
	}
	if !file && c.extensions != nil {
		routes = appendExtensionRoutes(routes, c.extensions.routes(), cfg.FP)
	}
	return raceRoutes(routes, dial)
}

// dialPlain dials one TCP address, with TLS when the hub uses it.
func (c *client) dialPlain(addr string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", addr, tcpWait)
	if err != nil {
		return nil, err
	}
	tuneTCP(conn)
	if c.tlsCfg == nil {
		return conn, nil
	}
	tc := tls.Client(conn, c.tlsCfg)
	tc.SetDeadline(time.Now().Add(tcpWait))
	if err := tc.Handshake(); err != nil {
		conn.Close()
		return nil, err
	}
	tc.SetDeadline(time.Time{})
	return tc, nil
}

// dial connects to the service at addr (c.tcpAddr or c.httpAddr) by the best route.
func (c *client) dial(addr string) (net.Conn, error) {
	conn, _, err := c.connect(addr == c.httpAddr, true)
	return conn, err
}

// usingRoute records the route of the live chat connection.
func (c *client) usingRoute(r route, conn net.Conn) {
	c.route.Store(&r)
	label := pathLabel(r, conn.RemoteAddr())
	c.path.Store(&label)
}

// pathName is the label of the route in use ("" before the first connection).
func (c *client) pathName() string {
	if p := c.path.Load(); p != nil {
		return *p
	}
	return ""
}

// learnRoutes saves, after a successful hello, the route that worked and the other
// ways to the hub that `ok` listed. Only for a pinned hub.
func (c *client) learnRoutes(ok Msg, r route) {
	cfg := c.snapshot()
	if c.tlsCfg == nil || cfg.FP == "" {
		return
	}
	addrs, kept, relay := cfg.HubAddrs, cfg.HubKept, cfg.Relay
	if len(ok.Addrs) > 0 { // absent from older hubs: keep what the invite link said
		addrs, kept = mergeAddrs(ok.Addrs, cfg.HubAddrs, cfg.HubKept, time.Now())
		relay, _ = relayHubURL(ok.Relay) // "" when the hub has no relay any more
	}
	if slices.Equal(addrs, cfg.HubAddrs) && maps.Equal(kept, cfg.HubKept) && relay == cfg.Relay && r.addr == cfg.LastPath {
		return
	}
	c.update(func(cf *Config) { cf.HubAddrs, cf.HubKept, cf.Relay, cf.LastPath = addrs, kept, relay, r.addr })
}

// mergeAddrs is the candidate list to save after the hub listed `listed`: that list,
// then public addresses from the saved list `old` that it leaves out. A hub that has
// just restarted does not know its public address until the router answers (or while
// it refuses), so dropping one at once would strand a device that leaves the LAN.
// Private addresses are replaced as listed. A kept address goes after keptAddrTTL
// without being listed, and at most maxKeptAddrs are kept, the longest unlisted going
// first. A stale one costs a failed dial: only the pinned certificate is accepted.
// since is `kept` for the new list.
func mergeAddrs(listed, old []string, since map[string]int64, now time.Time) (addrs []string, kept map[string]int64) {
	addrs = slices.Clone(listed[:min(len(listed), maxHubAddrs)])
	seen := map[string]bool{}
	norm := func(a string) string { tcp, _, _ := splitHub(a, 7777); return tcp }
	for _, a := range addrs {
		seen[norm(a)] = true
	}
	var extra []string
	at := map[string]int64{}
	for _, a := range old {
		if seen[norm(a)] || privateHost(norm(a)) {
			continue
		}
		seen[norm(a)] = true
		t := since[a]
		if t == 0 {
			t = now.UnixMilli()
		}
		if now.Sub(time.UnixMilli(t)) < keptAddrTTL {
			extra, at[a] = append(extra, a), t
		}
	}
	slices.SortStableFunc(extra, func(a, b string) int { return cmp.Compare(at[b], at[a]) })
	for _, a := range extra[:min(len(extra), maxKeptAddrs, maxHubAddrs-len(addrs))] {
		if kept == nil {
			kept = map[string]int64{}
		}
		addrs, kept[a] = append(addrs, a), at[a]
	}
	return addrs, kept
}

// clearRoutes forgets the other ways to a hub; they belong to one hub.
func (c *Config) clearRoutes() { c.HubAddrs, c.HubKept, c.Relay, c.LastPath = nil, nil, "", "" }

// sameHub reports whether hub and fp name the hub cfg already points at. Two pinned
// addresses with one fingerprint are one hub: only it holds that key.
func sameHub(cfg Config, hub, fp string) bool {
	if fp != "" && cfg.FP != "" {
		return normFP(fp) == normFP(cfg.FP)
	}
	return cfg.Hub == hub && cfg.FP == fp
}

// pickRoute finds a way to the hub an invite link names. addr is what to save as the
// hub address, last the route that answered. With a fingerprint, "answers" means the
// handshake with that pin completed; nothing is sent. A plaintext link is only tested
// for a TCP connect.
func pickRoute(l joinLink) (addr, last string, ok bool) {
	if l.FP == "" {
		addr, ok = pickAddr(l.Addrs, 3*time.Second)
		return addr, "", ok
	}
	first, _, _ := splitHub(l.Addrs[0], 7777)
	routes := routeCandidates(Config{FP: l.FP, HubAddrs: l.Addrs, Relay: l.Relay}, first)
	conn, r, err := raceRoutes(routes, func(ctx context.Context, r route) (net.Conn, error) {
		return dialRoute(ctx, r, false, l.FP)
	})
	if err != nil {
		return l.Addrs[0], "", false
	}
	conn.Close()
	if r.relay {
		return l.Addrs[0], r.addr, true
	}
	return r.addr, r.addr, true
}

func appendExtensionRoutes(routes []route, addrs []string, pin string) []route {
	if pin == "" {
		return routes
	}
	for _, addr := range addrs {
		if !slices.ContainsFunc(routes, func(r route) bool { return r.addr == addr }) {
			routes = append(routes, route{addr: addr})
		}
	}
	return routes
}
