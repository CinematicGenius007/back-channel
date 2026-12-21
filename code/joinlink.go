package main

// Invite links: one string carrying everything a new device needs to reach a hub and
// trust it, so an invite is no longer "a code, plus an address sent separately, plus a
// fingerprint compared over the phone".
//
//	bch://join?c=K7QM-2XPWD&fp=DC:CB:53:…&a=203.0.113.9:7777&a=192.168.1.20:7777&r=wss://r.example.workers.dev/h/0123456789abcdef
//
//	c   invite code
//	fp  the hub's certificate fingerprint; present only on a TLS hub, and its presence
//	    is what tells the client to use TLS
//	a   candidate addresses, best first (see inviteAddrs). Repeated.
//	r   the hub's address on its relay (relay.go); needs fp, since the pin is what
//	    makes a relay safe to use
//
// Unknown parameters are ignored so later versions (extension transports) can add
// their own. The link is as sensitive as the invite code inside it.
//
// A DM link has the same parameters under another path:
//
//	bch://dm?c=Hq4T-9xKmP&fp=DC:CB:53:…&a=203.0.113.9:7777
//
// It is redeemed by someone who already has an account on that hub (/dm LINK), so the
// join paths (bch join, setup) refuse it and say so.

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

type joinLink struct {
	Kind  string // link path: "" or "join" = invite, "dm" = DM link
	Code  string
	FP    string
	Addrs []string
	Relay string // wss://HOST/h/<hub id>
}

const dmLinkHint = "this is a DM link: open bch, then type /dm LINK"

func (l joinLink) path() string {
	if l.Kind == "" {
		return "join"
	}
	return l.Kind
}

func (l joinLink) String() string {
	// Encode in a fixed order (c, fp, a…, r) so links are stable and readable.
	var b strings.Builder
	b.WriteString("bch://" + l.path() + "?c=" + linkEscape(l.Code))
	if l.FP != "" {
		b.WriteString("&fp=" + linkEscape(l.FP))
	}
	for _, a := range l.Addrs {
		b.WriteString("&a=" + linkEscape(a))
	}
	if l.Relay != "" {
		b.WriteString("&r=" + strings.ReplaceAll(linkEscape(l.Relay), "%2F", "/"))
	}
	return b.String()
}

// linkEscape query-escapes v but leaves ':' alone (RFC 3986 allows it in a query), so a
// fingerprint and HOST:PORT stay readable when someone checks a link by eye.
func linkEscape(v string) string {
	return strings.ReplaceAll(url.QueryEscape(v), "%3A", ":")
}

// isJoinLink reports whether s looks like an invite link rather than a bare code.
func isJoinLink(s string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), "bch://")
}

// parseJoinLink parses an invite link. A DM link is refused with dmLinkHint.
func parseJoinLink(s string) (joinLink, error) {
	l, err := parseLink(s)
	if err == nil && l.Kind == "dm" {
		return joinLink{}, errors.New(dmLinkHint)
	}
	return l, err
}

// parseDMLink parses a DM link. An invite link is refused with a pointer to /join.
func parseDMLink(s string) (joinLink, error) {
	l, err := parseLink(s)
	if err == nil && l.Kind != "dm" {
		return joinLink{}, errors.New("that is an invite link, not a DM link — /join LINK")
	}
	return l, err
}

// isDMLink reports whether s is a bch://dm link (well formed or not).
func isDMLink(s string) bool {
	return strings.HasPrefix(strings.ToLower(strings.Trim(strings.TrimSpace(s), `'"<>`)), "bch://dm")
}

// parseLink parses a bch://join or bch://dm link.
func parseLink(s string) (joinLink, error) {
	// A link has no white space. Both TUIs wrap a long one, so a copy of it can carry
	// line breaks and indentation.
	s = strings.Trim(strings.Join(strings.Fields(s), ""), `'"<>`)
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "bch") {
		return joinLink{}, errors.New("not an invite link (expected bch://join?...)")
	}
	kind := strings.ToLower(u.Host)
	if kind != "join" && kind != "dm" {
		return joinLink{}, errors.New("not an invite link (expected bch://join?...)")
	}
	if kind == "join" {
		kind = ""
	}
	q := u.Query()
	l := joinLink{Kind: kind, Code: strings.TrimSpace(q.Get("c")), FP: strings.TrimSpace(q.Get("fp"))}
	for _, a := range q["a"] {
		if a = strings.TrimSpace(a); a != "" {
			l.Addrs = append(l.Addrs, a)
		}
	}
	what := "invite"
	if kind == "dm" {
		what = "DM"
	}
	if l.Code == "" {
		return joinLink{}, errors.New("the " + what + " link has no code (c=)")
	}
	if len(l.Addrs) == 0 {
		return joinLink{}, errors.New("the " + what + " link has no hub address (a=)")
	}
	if r := strings.TrimSpace(q.Get("r")); r != "" {
		if l.FP == "" {
			return joinLink{}, errors.New("the " + what + " link names a relay but no hub fingerprint (fp=); refusing it")
		}
		if l.Relay, err = relayHubURL(r); err != nil {
			return joinLink{}, errors.New("the " + what + " link has a bad relay address (r=): " + err.Error())
		}
	}
	return l, nil
}

// hubAddr turns a candidate address into a hub string for Config.Hub.
func (l joinLink) hubAddr(addr string) string {
	if l.FP != "" {
		return "tls://" + addr
	}
	return addr
}

// codeFrom accepts either a bare invite code or a link and returns the code.
func codeFrom(s string) string {
	if isJoinLink(s) {
		if l, err := parseJoinLink(s); err == nil {
			return l.Code
		}
	}
	return strings.TrimSpace(s)
}

// pickAddr is for links to a plaintext hub (pickRoute handles pinned ones). It dials every candidate, each starting 250 ms after the one before it, and
// returns the first that accepts a TCP connection. Earlier candidates are preferred
// because they start first. Only reachability is tested here: trust comes from the
// fingerprint check when the client really connects. If none answers within timeout,
// the first candidate is returned so the error the user sees names a real address.
func pickAddr(addrs []string, timeout time.Duration) (string, bool) {
	if len(addrs) == 0 {
		return "", false
	}
	won := make(chan string, len(addrs))
	for i, a := range addrs {
		go func(i int, a string) {
			time.Sleep(time.Duration(i) * 250 * time.Millisecond)
			tcp, _, _ := splitHub(a, 7777)
			c, err := net.DialTimeout("tcp", tcp, timeout)
			if err != nil {
				won <- ""
				return
			}
			c.Close()
			won <- a
		}(i, a)
	}
	deadline := time.After(timeout + time.Duration(len(addrs))*250*time.Millisecond)
	for range addrs {
		select {
		case a := <-won:
			if a != "" {
				return a, true
			}
		case <-deadline:
			return addrs[0], false
		}
	}
	return addrs[0], false
}

// applyJoinLink points cfg at the hub in l. A hub change drops the old session, token
// and pin, the same as choosing another hub in setup.
func applyJoinLink(cfg *Config, l joinLink) (reachable bool) {
	addr, last, ok := pickRoute(l)
	pointAt(cfg, l, addr, last)
	return ok
}

// pointAt fills cfg from a link once a route has been picked.
func pointAt(cfg *Config, l joinLink, addr, last string) {
	hub := l.hubAddr(addr)
	if !sameHub(*cfg, hub, l.FP) {
		cfg.Session, cfg.Token = "", ""
	}
	cfg.Hub, cfg.FP, cfg.TLS = hub, l.FP, l.FP != ""
	cfg.HubAddrs, cfg.HubKept, cfg.Relay, cfg.LastPath = l.Addrs, nil, l.Relay, last
}

const (
	maxInviteAddrs = 8 // addresses in one link or `ok.addrs`
	maxInviteIPv6  = 2 // of which global IPv6
)

// inviteAddrs lists where this hub can be reached, best first: the public_addr setting
// (a DNS name or public IP), the address the router mapped, each LAN address, then
// global IPv6 addresses. The mapped and IPv6 ones reach the hub from the internet, so
// only a TLS hub lists them. LAN addresses give way first when there are too many.
// Caller holds h.mu.
func (h *hub) inviteAddrs() []string {
	var out []string
	add := func(a string) {
		if a != "" && len(out) < maxInviteAddrs && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	port := strconv.Itoa(h.tcpPort)
	if pa := strings.TrimSpace(h.st.Settings.PublicAddr); pa != "" {
		if _, _, err := net.SplitHostPort(pa); err != nil {
			pa = net.JoinHostPort(strings.Trim(pa, "[]"), port)
		}
		add(pa)
	}
	var v6 []string
	if h.tlsCfg != nil {
		if h.pm != nil {
			add(h.pm.mapped())
		}
		if h.ipv6Addrs != nil {
			for _, ip := range h.ipv6Addrs() {
				if len(v6) < maxInviteIPv6 {
					v6 = append(v6, net.JoinHostPort(ip.String(), port))
				}
			}
		}
	}
	for _, ip := range localIPs() {
		if len(out) < maxInviteAddrs-len(v6) {
			add(net.JoinHostPort(ip, port))
		}
	}
	for _, a := range v6 {
		add(a)
	}
	if len(out) == 0 {
		out = append(out, fmt.Sprintf("127.0.0.1:%d", h.tcpPort))
	}
	return out
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
