package main

// Port mapping as the hub uses it, and the addresses it hands out, against fake
// gateways on loopback. Nothing here sends a packet to a real router.

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeGateway answers PCP only; NAT-PMP and SSDP go unanswered.
type fakeGateway struct {
	opts portmapOpts

	mu      sync.Mutex
	maps    map[int]int // internal port → map and renew requests
	deletes map[int]int // internal port → delete requests
	life    uint32      // seconds granted
	shift   int         // outside port = internal + shift
	result  byte        // PCP result code
	extIP   net.IP
}

func startFakeGateway(t *testing.T) *fakeGateway {
	t.Helper()
	g := &fakeGateway{maps: map[int]int{}, deletes: map[int]int{}, life: 3600, extIP: net.IPv4(203, 0, 113, 10)}
	_, port := startUDPServer(t, func(pc *net.UDPConn, src *net.UDPAddr, pkt []byte) {
		if len(pkt) != pcpMapPacketLen || pkt[0] != pcpVersion {
			return
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		in := int(binary.BigEndian.Uint16(pkt[40:42]))
		if binary.BigEndian.Uint32(pkt[4:8]) == 0 {
			g.deletes[in]++
			pc.WriteToUDP(makePCPMapReply(pkt[24:36], pcpResultSuccess, 0, in, 0, net.IPv4zero), src)
			return
		}
		g.maps[in]++
		pc.WriteToUDP(makePCPMapReply(pkt[24:36], g.result, g.life, in, in+g.shift, g.extIP), src)
	})
	_, ssdp := startUDPServer(t, func(*net.UDPConn, *net.UDPAddr, []byte) {})
	g.opts = portmapOpts{Gateway: net.IPv4(127, 0, 0, 1), GatewayPort: port, LocalIP: net.IPv4(127, 0, 0, 1),
		SSDPAddr: fmt.Sprintf("127.0.0.1:%d", ssdp), Timeout: 90 * time.Millisecond}
	return g
}

// set changes how the gateway answers; its goroutine is already running.
func (g *fakeGateway) set(change func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	change()
}

func (g *fakeGateway) counts(port int) (maps, deletes int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.maps[port], g.deletes[port]
}

// withMapper gives a test hub a mapper pointed at opts, as runHub gives a real one.
func withMapper(t *testing.T, th *testHub, opts portmapOpts) *portMapper {
	t.Helper()
	p := newPortMapper(th.port, opts, nil)
	t.Cleanup(p.stop)
	th.h.mu.Lock()
	th.h.pm = p
	th.h.mu.Unlock()
	return p
}

func startPortmap(th *testHub) {
	th.h.mu.Lock()
	defer th.h.mu.Unlock()
	th.h.applyPortmap()
}

func ownerOf(t *testing.T, th *testHub) *tc {
	t.Helper()
	c := th.dialTLS(t)
	if ok := c.login("owner", th.pass); ok.T != "ok" {
		t.Fatalf("login: %+v", ok)
	}
	return c
}

func inviteLink(t *testing.T, c *tc) joinLink {
	t.Helper()
	l, err := parseJoinLink(mustOK(t, c.cmd("invite", "general", nil)).Link)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestPortmapHubMapsAdvertisesRenewsAndUnmaps(t *testing.T) {
	th := startTLSHub(t)
	g := startFakeGateway(t)
	g.set(func() { g.life = 1 }) // renewal after half a second
	p := withMapper(t, th, g.opts)
	p.minRenew = 20 * time.Millisecond
	th.h.mu.Lock()
	th.h.public = true // as with `serve -public`: on by default
	th.h.mu.Unlock()
	startPortmap(th)

	mapped := fmt.Sprintf("203.0.113.10:%d", th.port)
	waitFor(t, "mapped", func() bool { return p.mapped() == mapped })
	waitFor(t, "both ports renewed", func() bool {
		a, _ := g.counts(th.port)
		b, _ := g.counts(th.port + 1)
		return a >= 2 && b >= 2
	})

	owner := ownerOf(t, th)
	st := strings.Join(mustOK(t, owner.cmd("stats", "", nil)).Lines, "\n")
	for _, want := range []string{statRow("port mapping", "203.0.113.10"), fmt.Sprintf("ports %d and %d via pcp", th.port, th.port+1), "expires "} {
		if !strings.Contains(st, want) {
			t.Fatalf("stats lacks %q:\n%s", want, st)
		}
	}
	if l := inviteLink(t, owner); l.Addrs[0] != mapped {
		t.Fatalf("link addresses %v, want %s first", l.Addrs, mapped)
	}
	mustOK(t, owner.cmd("set", "", map[string]string{"public_addr": "hub.example.com"}))
	if l := inviteLink(t, owner); l.Addrs[0] != fmt.Sprintf("hub.example.com:%d", th.port) || l.Addrs[1] != mapped {
		t.Fatalf("public_addr must stay first: %v", l.Addrs)
	}
	c := th.dialTLS(t)
	c.send(Msg{T: "hello", V: protoVersion, Device: "d2", Caps: clientCaps, Auth: &Auth{User: "owner", Pass: th.pass}})
	if ok := c.recv(); !slices.Contains(ok.Addrs, mapped) {
		t.Fatalf("ok.addrs %v lacks %s", ok.Addrs, mapped)
	}

	// off removes both and stops advertising; on maps again
	mustOK(t, owner.cmd("set", "", map[string]string{"portmap": "off"}))
	if l := inviteLink(t, owner); slices.Contains(l.Addrs, mapped) {
		t.Fatalf("still advertised: %v", l.Addrs)
	}
	waitFor(t, "unmapped", func() bool {
		_, a := g.counts(th.port)
		_, b := g.counts(th.port + 1)
		return a == 1 && b == 1
	})
	mustOK(t, owner.cmd("set", "", map[string]string{"portmap": "on"}))
	waitFor(t, "mapped again", func() bool { return p.mapped() == mapped })

	// shutdown: stop returns only once the router has been asked to remove both
	p.stop()
	_, a := g.counts(th.port)
	_, b := g.counts(th.port + 1)
	if a != 2 || b != 2 {
		t.Fatalf("deletes after stop: %d and %d, want 2 and 2", a, b)
	}
	p.set(true)
	if p.status() != "off" {
		t.Fatalf("mapping restarted after stop: %s", p.status())
	}
}

func TestPortmapSettingDefaultsAndRules(t *testing.T) {
	th := startTLSHub(t)
	h := th.h
	h.mu.Lock()
	if h.portmapWanted() {
		t.Error("a LAN-only hub must default to off")
	}
	h.public = true
	if !h.portmapWanted() {
		t.Error("a -public hub must default to on")
	}
	h.st.Settings.PortMap = "off"
	if h.portmapWanted() {
		t.Error("an explicit off must win over -public")
	}
	h.mu.Unlock()

	// no mapper (as in every other test): the setting is stored, nothing is asked
	owner := ownerOf(t, th)
	mustOK(t, owner.cmd("set", "", map[string]string{"portmap": "on"}))
	mustOK(t, owner.cmd("useradd", "", map[string]string{"name": "ann", "pass": "granite-willow-6", "role": "admin"}))
	admin := th.dialTLS(t)
	admin.login("ann", "granite-willow-6")
	if res := admin.cmd("set", "", map[string]string{"portmap": "off"}); res.OK || res.Code != codePerm {
		t.Fatalf("an admin changed portmap: %+v", res)
	}
	h.mu.Lock()
	if h.st.Settings.PortMap != "on" {
		t.Errorf("stored %q", h.st.Settings.PortMap)
	}
	h.mu.Unlock()
	if res := owner.cmd("set", "", map[string]string{"portmap": "maybe"}); res.OK {
		t.Fatal("accepted a bad value")
	}

	// a plaintext hub is never mapped
	plain := startHub(t)
	g := startFakeGateway(t)
	p := withMapper(t, plain, g.opts)
	x := plain.dial(t)
	x.login("owner", plain.pass)
	if res := x.cmd("set", "", map[string]string{"portmap": "on"}); res.OK || !strings.Contains(res.Text, "TLS") {
		t.Fatalf("plaintext hub: %+v", res)
	}
	plain.h.mu.Lock()
	plain.h.st.Settings.PortMap = "on" // left over from a run with -tls
	plain.h.applyPortmap()
	line := plain.h.portmapLine()
	plain.h.mu.Unlock()
	if p.status() != "off" || !strings.Contains(line, "needs TLS") {
		t.Fatalf("status %q, line %q", p.status(), line)
	}
	if n, _ := g.counts(plain.port); n != 0 {
		t.Fatal("a plaintext hub asked the router")
	}
}

func TestPortmapHubDropsOtherOutsidePort(t *testing.T) {
	g := startFakeGateway(t)
	g.set(func() { g.shift = 1000 })
	p := newPortMapper(40000, g.opts, nil)
	p.minRetry, p.maxRetry = time.Hour, time.Hour
	p.set(true)
	defer p.stop()
	waitFor(t, "refused", func() bool { return strings.Contains(p.status(), "need the same port") })
	if p.mapped() != "" {
		t.Fatalf("advertised %s", p.mapped())
	}
	waitFor(t, "the mapping removed", func() bool { _, d := g.counts(40000); return d == 1 })
}

func TestPortmapHubFailureReasonAndRetry(t *testing.T) {
	g := startFakeGateway(t)
	g.set(func() { g.result = pcpResultNotAuth })
	var mu sync.Mutex
	var logged []string
	p := newPortMapper(40000, g.opts, func(s string) { mu.Lock(); logged = append(logged, s); mu.Unlock() })
	p.minRetry, p.maxRetry = 10*time.Millisecond, 40*time.Millisecond
	p.set(true)
	defer p.stop()
	waitFor(t, "three tries", func() bool { n, _ := g.counts(40000); return n >= 3 })
	st := p.status()
	for _, want := range []string{"failed: ", "NOT_AUTHORIZED", "nat-pmp:", "upnp:", "next try"} {
		if !strings.Contains(st, want) {
			t.Fatalf("status lacks %q: %s", want, st)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(logged) != 1 {
		t.Fatalf("the same failure was logged %d times", len(logged))
	}
}

func TestPortmapHubNeverWaitsForTheRouter(t *testing.T) {
	_, silent := startUDPServer(t, func(*net.UDPConn, *net.UDPAddr, []byte) {})
	p := newPortMapper(40000, portmapOpts{Gateway: net.IPv4(127, 0, 0, 1), GatewayPort: silent,
		LocalIP: net.IPv4(127, 0, 0, 1), SSDPAddr: fmt.Sprintf("127.0.0.1:%d", silent), Timeout: 20 * time.Second}, nil)
	start := time.Now()
	p.set(true)
	if d := time.Since(start); d > time.Second {
		t.Fatalf("set took %v", d)
	}
	if !strings.Contains(p.status(), "asking") {
		t.Fatalf("status %q", p.status())
	}
	p.stop()
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("stop during a request took %v", d)
	}
}

// scripted replaces the router: it counts calls and grants what the test says.
type scripted struct {
	mu                  sync.Mutex
	maps, renews, drops int
	lifetime            time.Duration
	renewErr            error
	ip                  net.IP
}

func (s *scripted) install(p *portMapper) {
	p.mapFn = func(_ context.Context, port int, _ time.Duration, _ portmapOpts) (portMapping, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.maps++
		return portMapping{ExternalIP: s.ip, ExternalPort: port, InternalPort: port, Protocol: "upnp", Lifetime: s.lifetime}, nil
	}
	p.renewFn = func(_ context.Context, m portMapping, _ time.Duration) (portMapping, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.renews++
		return m, s.renewErr
	}
	p.unmapFn = func(context.Context, portMapping) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.drops++
		return nil
	}
}

func (s *scripted) count() (maps, renews, drops int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.maps, s.renews, s.drops
}

func TestPortmapHubPermanentLeaseNotRenewed(t *testing.T) {
	p := newPortMapper(40000, portmapOpts{}, nil)
	p.minRenew = time.Millisecond
	s := &scripted{ip: net.IPv4(203, 0, 113, 10)} // lifetime 0: permanent
	s.install(p)
	p.set(true)
	waitFor(t, "mapped", func() bool { return p.mapped() != "" })
	time.Sleep(100 * time.Millisecond)
	if m, r, _ := s.count(); m != 2 || r != 0 {
		t.Fatalf("maps %d, renewals %d; want 2 and 0", m, r)
	}
	if !strings.Contains(p.status(), "permanent lease") {
		t.Fatalf("status %q", p.status())
	}
	p.stop()
	if _, _, d := s.count(); d != 2 {
		t.Fatalf("removed %d", d)
	}

	for _, c := range []struct {
		lives []time.Duration
		want  time.Duration
	}{
		{[]time.Duration{0, 0}, 0},
		{[]time.Duration{time.Hour, time.Hour}, 30 * time.Minute},
		{[]time.Duration{0, time.Hour}, 30 * time.Minute},
		{[]time.Duration{2 * time.Hour, 10 * time.Second}, time.Minute}, // never more often
	} {
		var maps []portMapping
		for _, l := range c.lives {
			maps = append(maps, portMapping{Lifetime: l})
		}
		if got := renewDelay(maps, time.Minute); got != c.want {
			t.Errorf("renewDelay(%v) = %v, want %v", c.lives, got, c.want)
		}
	}
}

func TestPortmapHubFailedRenewalStartsOver(t *testing.T) {
	p := newPortMapper(40000, portmapOpts{}, nil)
	p.minRenew = 10 * time.Millisecond
	s := &scripted{ip: net.IPv4(203, 0, 113, 10), lifetime: 20 * time.Millisecond, renewErr: errors.New("router restarted")}
	s.install(p)
	p.set(true)
	defer p.stop()
	waitFor(t, "removed and mapped again", func() bool {
		m, r, d := s.count()
		return r >= 1 && d >= 2 && m >= 4
	})
}

func TestPortmapHubPrivateOutsideAddressNotAdvertised(t *testing.T) {
	for _, ip := range []net.IP{net.IPv4(192, 168, 1, 2), net.IPv4(100, 72, 0, 9)} {
		p := newPortMapper(40000, portmapOpts{}, nil)
		(&scripted{ip: ip, lifetime: time.Hour}).install(p)
		p.set(true)
		waitFor(t, "mapped", func() bool { return strings.Contains(p.status(), "private") })
		if p.mapped() != "" {
			t.Errorf("%v advertised", ip)
		}
		p.stop()
	}
}

func TestInviteAddrsIPv6AndCap(t *testing.T) {
	th := startTLSHub(t)
	v6 := []net.IP{net.ParseIP("2a02:100::1"), net.ParseIP("2a02:100::2"), net.ParseIP("2a02:100::3")}
	th.h.mu.Lock()
	th.h.ipv6Addrs = func() []net.IP { return v6 }
	th.h.st.Settings.PublicAddr = "hub.example.com:9000"
	got := th.h.inviteAddrs()
	fp := th.h.fp
	th.h.mu.Unlock()

	a := fmt.Sprintf("[2a02:100::1]:%d", th.port)
	b := fmt.Sprintf("[2a02:100::2]:%d", th.port)
	if got[0] != "hub.example.com:9000" || len(got) > maxInviteAddrs {
		t.Fatalf("addresses %v", got)
	}
	if !slices.Contains(got, a) || !slices.Contains(got, b) || slices.Contains(got, fmt.Sprintf("[2a02:100::3]:%d", th.port)) {
		t.Fatalf("want the first %d IPv6 addresses: %v", maxInviteIPv6, got)
	}
	// they survive a link, become routes labelled direct, and name the right file port
	l, err := parseJoinLink(joinLink{Code: "c", FP: fp, Addrs: got}.String())
	if err != nil || !slices.Equal(l.Addrs, got) {
		t.Fatalf("link round trip: %v %v", l.Addrs, err)
	}
	routes := routeCandidates(Config{FP: fp, HubAddrs: l.Addrs}, l.Addrs[0])
	if !slices.Contains(routes, route{addr: a}) || pathLabel(route{addr: a}, nil) != pathDirect {
		t.Fatalf("routes %v", routes)
	}
	if tcp, file, _ := splitHub(a, 7777); tcp != a || file != fmt.Sprintf("[2a02:100::1]:%d", th.port+1) {
		t.Fatalf("split %s %s", tcp, file)
	}

	// a plaintext hub never lists addresses that reach it from the internet
	plain := startHub(t)
	p := newPortMapper(plain.port, portmapOpts{}, nil)
	(&scripted{ip: net.IPv4(203, 0, 113, 10), lifetime: time.Hour}).install(p)
	p.set(true)
	defer p.stop()
	waitFor(t, "mapped", func() bool { return p.mapped() != "" })
	plain.h.mu.Lock()
	defer plain.h.mu.Unlock()
	plain.h.pm = p
	plain.h.ipv6Addrs = func() []net.IP { return v6 }
	for _, x := range plain.h.inviteAddrs() {
		if strings.Contains(x, "2a02:") || strings.HasPrefix(x, "203.0.113.") {
			t.Fatalf("plaintext hub lists %s", x)
		}
	}
}

// A relayed session that sends nothing is ended; one that does is not, and neither is
// a direct one.
func TestRelayIdleSessionEnded(t *testing.T) {
	th := startTLSHub(t)
	fr := startFakeRelay(t)
	opt := fastRelay
	opt.idle = 400 * time.Millisecond
	relayUp(t, th, fr, opt)

	direct := ownerOf(t, th)
	relayed := func(device string) *tc {
		conn, err := dialRoute(context.Background(), route{relay: true, addr: th.h.relay.url()}, false, th.h.fp)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		sc := bufio.NewScanner(conn)
		sc.Buffer(make([]byte, 64<<10), 8<<20)
		x := &tc{t: t, conn: conn, sc: sc}
		x.send(Msg{T: "hello", V: protoVersion, Device: device, Auth: &Auth{User: "owner", Pass: th.pass}})
		if ok := x.recvT("ok", "err"); ok.T != "ok" {
			t.Fatalf("relayed login: %+v", ok)
		}
		return x
	}
	devices := func() []string {
		th.h.mu.Lock()
		defer th.h.mu.Unlock()
		var out []string
		for s := range th.h.sessions {
			out = append(out, s.device+"@"+s.ip)
		}
		slices.Sort(out)
		return out
	}
	relayed("silent")
	busy := relayed("busy")
	ping, _ := json.Marshal(Msg{T: "ping"})
	for range 12 { // 1.2 s, three idle periods
		if _, err := busy.conn.Write(append(ping, '\n')); err != nil {
			t.Fatal("the busy session was cut: ", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	want := []string{"busy@" + relayIP, "test@127.0.0.1"}
	if got := devices(); !slices.Equal(got, want) {
		t.Fatalf("sessions %v, want %v", got, want)
	}
	waitFor(t, "the quiet one ended too", func() bool { return len(devices()) == 1 })
	direct.send(Msg{T: "ping"})
	direct.recvT("pong")
}
