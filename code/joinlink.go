package main

// Invite links: one string carrying everything a new device needs to reach a hub and
// trust it, so an invite is no longer "a code, plus an address sent separately, plus a
// fingerprint compared over the phone".
//
//	bch://join?c=K7QM-2XPWD&fp=DC:CB:53:…&a=203.0.113.9:7777&a=192.168.1.20:7777
//
//	c   invite code
//	fp  the hub's certificate fingerprint; present only on a TLS hub, and its presence
//	    is what tells the client to use TLS
//	a   candidate addresses, best first (the hub's public_addr setting, then its LAN
//	    addresses). Repeated.
//
// Unknown parameters are ignored so later versions (a relay URL, extension transports)
// can add their own. The link is as sensitive as the invite code inside it.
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
	"strconv"
	"strings"
	"time"
)

type joinLink struct {
	Kind  string // link path: "" or "join" = invite, "dm" = DM link
	Code  string
	FP    string
	Addrs []string
}

const dmLinkHint = "this is a DM link: open bch, then type /dm LINK"

func (l joinLink) path() string {
	if l.Kind == "" {
		return "join"
	}
	return l.Kind
}

func (l joinLink) String() string {
	// Encode in a fixed order (c, fp, a…) so links are stable and readable.
	var b strings.Builder
	b.WriteString("bch://" + l.path() + "?c=" + linkEscape(l.Code))
	if l.FP != "" {
		b.WriteString("&fp=" + linkEscape(l.FP))
	}
	for _, a := range l.Addrs {
		b.WriteString("&a=" + linkEscape(a))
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
	s = strings.Trim(strings.TrimSpace(s), `'"<>`)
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

// pickAddr dials every candidate, each starting 250 ms after the one before it, and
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
	addr, ok := pickAddr(l.Addrs, 3*time.Second)
	hub := l.hubAddr(addr)
	if hub != cfg.Hub || cfg.FP != l.FP {
		cfg.Session, cfg.Token = "", ""
	}
	cfg.Hub, cfg.FP, cfg.TLS = hub, l.FP, l.FP != ""
	return ok
}

// inviteAddrs lists where this hub can be reached, best first: the public_addr setting
// (a DNS name or public IP), then each LAN address. Caller holds h.mu.
func (h *hub) inviteAddrs() []string {
	var out []string
	if pa := strings.TrimSpace(h.st.Settings.PublicAddr); pa != "" {
		if _, _, err := net.SplitHostPort(pa); err != nil {
			pa = net.JoinHostPort(strings.Trim(pa, "[]"), strconv.Itoa(h.tcpPort))
		}
		out = append(out, pa)
	}
	for _, ip := range localIPs() {
		out = append(out, net.JoinHostPort(ip, strconv.Itoa(h.tcpPort)))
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
