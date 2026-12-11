package main

// Port mapping in the hub (PLAN.md §3.3): ask the router to forward the chat and file
// ports to this machine, renew before the router forgets, remove on shutdown, and say
// what happened. The protocols are in portmap*.go.
//
// Clients derive the file port from the chat port (port+1), and a link or `ok.addrs`
// entry names the chat port only. So the hub asks for the same outside ports as its own
// and drops a mapping the router moved elsewhere.
//
// One goroutine, started by `portmap=on`, does all of it. It sleeps on one timer: the
// next renewal, or the next try after a failure. It never takes h.mu, so h.mu may be
// held while calling any method here.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	portmapMinRenew  = time.Minute      // never renew more often than this
	portmapMinRetry  = time.Minute      // first try after a failure; doubles
	portmapMaxRetry  = time.Hour        // and stops doubling here
	portmapMapWait   = 30 * time.Second // one attempt at one port, all three protocols
	portmapUnmapWait = 3 * time.Second  // removing every mapping
	portmapStopWait  = 5 * time.Second  // how long shutdown waits for all of it
)

type portMapper struct {
	ports []int // chat, file
	opts  portmapOpts
	logf  func(string)

	minRenew, minRetry, maxRetry time.Duration

	// the three operations; tests replace them to get cases a fake router can't give
	mapFn   func(context.Context, int, time.Duration, portmapOpts) (portMapping, error)
	renewFn func(context.Context, portMapping, time.Duration) (portMapping, error)
	unmapFn func(context.Context, portMapping) error

	mu     sync.Mutex
	cancel context.CancelFunc // nil while off
	done   chan struct{}      // closed when the latest goroutine has removed its mappings
	closed bool               // stop was called: stay off
	state  string             // what status() says while on
	addr   string             // outside chat address to put in links; "" when there is none
	logged string             // last thing logged, so a renewal that changes nothing is quiet
}

func newPortMapper(chatPort int, opts portmapOpts, logf func(string)) *portMapper {
	if logf == nil {
		logf = func(string) {}
	}
	return &portMapper{ports: []int{chatPort, chatPort + 1}, opts: opts, logf: logf,
		minRenew: portmapMinRenew, minRetry: portmapMinRetry, maxRetry: portmapMaxRetry,
		mapFn: mapPort, renewFn: renewPort, unmapFn: unmapPort}
}

// set turns mapping on or off. It returns at once: the router is asked, and mappings are
// removed, on the mapper's own goroutine.
func (p *portMapper) set(on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || on == (p.cancel != nil) {
		return
	}
	if !on {
		p.cancel()
		p.cancel, p.addr, p.logged = nil, "", ""
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	prev, done := p.done, make(chan struct{})
	p.cancel, p.done, p.state = cancel, done, "asking the router…"
	go func() {
		defer close(done)
		if prev != nil {
			<-prev // let an earlier off finish removing before mapping again
		}
		p.run(ctx)
	}()
}

// stop turns mapping off for good and waits, a few seconds at most, for the mappings to
// be removed.
func (p *portMapper) stop() {
	p.set(false)
	p.mu.Lock()
	p.closed = true
	done := p.done
	p.mu.Unlock()
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(portmapStopWait):
	}
}

// status is one line for the banner and `cmd stats`.
func (p *portMapper) status() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cancel == nil {
		return "off"
	}
	return p.state
}

// mapped is the outside chat address for invite links, or "".
func (p *portMapper) mapped() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.addr
}

// update records a result unless the run it came from has been turned off. logKey is
// what has to differ for the line to be logged again.
func (p *portMapper) update(ctx context.Context, state, addr, logKey string) {
	p.mu.Lock()
	if ctx.Err() != nil {
		p.mu.Unlock()
		return
	}
	p.state, p.addr = state, addr
	say := logKey != p.logged
	p.logged = logKey
	p.mu.Unlock()
	if say {
		p.logf(state)
	}
}

func (p *portMapper) run(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	var maps []portMapping
	defer func() { p.release(maps) }()
	retry := p.minRetry
	for {
		var err error
		if len(maps) > 0 {
			if err = p.renew(ctx, maps); err != nil && ctx.Err() == nil {
				// Start over. Removing first matters for PCP, which refuses a second
				// mapping of a port under a new nonce while the old one lives.
				p.release(maps)
				maps, err = p.acquire(ctx)
			}
		} else {
			maps, err = p.acquire(ctx)
		}
		if ctx.Err() != nil {
			return
		}
		var wait time.Duration
		if err != nil {
			p.release(maps)
			maps = nil
			wait, retry = retry, min(retry*2, p.maxRetry)
			reason := "failed: " + err.Error()
			p.update(ctx, reason+" (next try "+portmapClock(wait)+")", "", reason)
		} else {
			retry = p.minRetry
			wait = renewDelay(maps, p.minRenew)
			p.report(ctx, maps)
		}
		var next <-chan time.Time // stays nil for permanent leases: nothing to renew
		if wait > 0 {
			next = time.After(wait)
		}
		select {
		case <-ctx.Done():
			return
		case <-next:
		}
	}
}

// acquire maps every port. On error it returns the mappings it did make, for the caller
// to remove.
func (p *portMapper) acquire(ctx context.Context) ([]portMapping, error) {
	var maps []portMapping
	for _, port := range p.ports {
		c, cancel := context.WithTimeout(ctx, portmapMapWait)
		m, err := p.mapFn(c, port, defaultMappingLifetime, p.opts)
		cancel()
		if err != nil {
			return maps, err
		}
		maps = append(maps, m)
		if err := samePort(m); err != nil {
			return maps, err
		}
	}
	return maps, nil
}

// renew refreshes every mapping that expires, updating maps in place.
func (p *portMapper) renew(ctx context.Context, maps []portMapping) error {
	for i, m := range maps {
		if m.Lifetime == 0 { // permanent UPnP lease
			continue
		}
		c, cancel := context.WithTimeout(ctx, portmapMapWait)
		n, err := p.renewFn(c, m, defaultMappingLifetime)
		cancel()
		if err != nil {
			return err
		}
		maps[i] = n
		if err := samePort(n); err != nil {
			return err
		}
	}
	return nil
}

func samePort(m portMapping) error {
	if m.ExternalPort != m.InternalPort {
		return fmt.Errorf("the router (%s) gave outside port %d for port %d; clients need the same port, so the mapping was dropped",
			m.Protocol, m.ExternalPort, m.InternalPort)
	}
	return nil
}

func (p *portMapper) release(maps []portMapping) {
	if len(maps) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), portmapUnmapWait)
	defer cancel()
	for _, m := range maps {
		if err := p.unmapFn(ctx, m); err != nil && !errors.Is(err, context.Canceled) {
			p.logf(fmt.Sprintf("could not remove the mapping of port %d: %v", m.ExternalPort, err))
		}
	}
}

// renewDelay is half the shortest lifetime, at least floor. Zero means nothing expires.
func renewDelay(maps []portMapping, floor time.Duration) time.Duration {
	var shortest time.Duration
	for _, m := range maps {
		if m.Lifetime > 0 && (shortest == 0 || m.Lifetime < shortest) {
			shortest = m.Lifetime
		}
	}
	if shortest == 0 {
		return 0
	}
	return max(shortest/2, floor)
}

func (p *portMapper) report(ctx context.Context, maps []portMapping) {
	chat := maps[0]
	addr := net.JoinHostPort(chat.ExternalIP.String(), strconv.Itoa(chat.ExternalPort))
	var ports []string
	var expires time.Duration
	for _, m := range maps {
		ports = append(ports, strconv.Itoa(m.ExternalPort))
		if m.Lifetime > 0 && (expires == 0 || m.Lifetime < expires) {
			expires = m.Lifetime
		}
	}
	what := fmt.Sprintf("%s ports %s via %s", chat.ExternalIP, strings.Join(ports, " and "), chat.Protocol)
	note := ""
	if !publicIPv4(chat.ExternalIP) {
		// Double NAT or carrier NAT: the router's own address is not reachable either.
		note = " · the router's outside address is private, so it is not put in invite links"
		addr = ""
	}
	state := what + " · permanent lease, removed when the hub stops"
	if expires > 0 {
		state = what + " · expires " + portmapClock(expires) + ", renewed before then"
	}
	p.update(ctx, state+note, addr, what+note)
}

func portmapClock(in time.Duration) string { return time.Now().Add(in).Format("2006-01-02 15:04") }

var sharedNAT = mustParseCIDR("100.64.0.0/10") // RFC 6598, carrier-grade NAT

func publicIPv4(ip net.IP) bool {
	return validExternalIP(ip) && !ip.IsPrivate() && !sharedNAT.Contains(ip)
}

// ---- the hub's setting ----------------------------------------------------------

// portmapWanted is the portmap setting in force: what was set, else on for -public.
func (h *hub) portmapWanted() bool {
	if v := h.st.Settings.PortMap; v != "" {
		return v == "on"
	}
	return h.public
}

// applyPortmap starts or stops mapping to match the setting. A hub without TLS is never
// mapped: that would put a plaintext hub on the internet. Caller holds h.mu, or is
// still the only goroutine.
func (h *hub) applyPortmap() {
	if h.pm != nil {
		h.pm.set(h.portmapWanted() && h.tlsCfg != nil)
	}
}

// portmapLine describes port mapping for the banner and `cmd stats`; "" when this hub
// has no mapper. Caller holds h.mu, or is still the only goroutine.
func (h *hub) portmapLine() string {
	switch {
	case h.pm == nil:
		return ""
	case h.portmapWanted() && h.tlsCfg == nil:
		return "port mapping: NOT RUNNING — needs TLS on the hub: add -tls or -public"
	}
	return "port mapping: " + h.pm.status()
}
