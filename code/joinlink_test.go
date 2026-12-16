package main

import (
	"bytes"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestJoinLinkRoundTrip(t *testing.T) {
	l := joinLink{Code: "K7QM-2XPWD", FP: "SHA256:ab:cd", Addrs: []string{"hub.example.net:7777", "[2001:db8::1]:7777", "192.168.1.20:7777"}}
	s := l.String()
	if !strings.HasPrefix(s, "bch://join?c=K7QM-2XPWD&fp=SHA256:ab:cd&a=hub.example.net:7777&a=") {
		t.Fatalf("link %q", s)
	}
	got, err := parseJoinLink("  '" + s + "&x-ext=whatever' ")
	if err != nil {
		t.Fatal(err)
	}
	if got.Code != l.Code || got.FP != l.FP || strings.Join(got.Addrs, ",") != strings.Join(l.Addrs, ",") {
		t.Fatalf("round trip: %+v", got)
	}
	if got.hubAddr(got.Addrs[1]) != "tls://[2001:db8::1]:7777" {
		t.Fatalf("hubAddr %q", got.hubAddr(got.Addrs[1]))
	}
	if codeFrom(s) != "K7QM-2XPWD" || codeFrom(" K7QM-2XPWD ") != "K7QM-2XPWD" {
		t.Fatal("codeFrom")
	}
	for _, bad := range []string{"https://join?c=x&a=h:1", "bch://join?a=h:1", "bch://join?c=x", "bch://other?c=x&a=h:1"} {
		if _, err := parseJoinLink(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestPickAddrPrefersReachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dead := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	live := ln.Addr().String()
	got, ok := pickAddr([]string{dead, live}, time.Second)
	if !ok || got != live {
		t.Fatalf("pickAddr = %q %v", got, ok)
	}
	if got, ok := pickAddr([]string{dead}, 300*time.Millisecond); ok || got != dead {
		t.Fatalf("all dead: %q %v", got, ok)
	}
}

// The hub's /invite reply carries a link with public_addr first; pasting that link into
// setup fills in the hub, switches to "invite" with the code, and sign-up works.
func TestWrappedLink(t *testing.T) {
	l, err := parseJoinLink("'bch://join?c=x&fp=AA:B\n        B&a=127.\r\n      0.0.1:7777'")
	if err != nil || l.FP != "AA:BB" || !slices.Equal(l.Addrs, []string{"127.0.0.1:7777"}) {
		t.Fatalf("wrapped link: %+v, %v", l, err)
	}
}

func TestInviteLinkThroughSetup(t *testing.T) {
	th := startHub(t)
	owner := th.dial(t)
	owner.login("owner", th.pass)
	mustOK(t, owner.cmd("set", "", map[string]string{"public_addr": fmt.Sprintf("127.0.0.1:%d", th.port)}))
	inv := mustOK(t, owner.cmd("invite", "general", map[string]string{"uses": "1", "hours": "1"}))
	l, err := parseJoinLink(inv.Link)
	if err != nil {
		t.Fatalf("invite reply link %q: %v", inv.Link, err)
	}
	if l.Addrs[0] != fmt.Sprintf("127.0.0.1:%d", th.port) || l.FP != "" {
		t.Fatalf("link %+v", l)
	}
	found := false
	for _, line := range inv.Lines {
		found = found || strings.Contains(line, inv.Link)
	}
	if !found {
		t.Fatalf("link not in reply lines: %q", inv.Lines)
	}

	a := newApp()
	a.out = &bytes.Buffer{}
	a.w, a.h = 100, 30
	s := &setupFlow{cfg: Config{Name: "laptop", AutoMB: 50}, dir: t.TempDir(), results: make(chan setupResult, 4), focus: 1}
	s.name.set("laptop")
	a.setup, a.mode = s, scrSetup
	a.render()
	s.hubSel = 0 // "Type an address or paste an invite link…"
	s.addr.set(inv.Link)
	a.setupNext()
	if !s.busy {
		t.Fatalf("link not accepted: %q", s.err)
	}
	select {
	case r := <-s.results:
		a.setupResult(r)
	case <-time.After(5 * time.Second):
		t.Fatal("no link result")
	}
	if s.step != stDevice || s.mode != 1 || s.code.String() != l.Code || s.cfg.Hub != l.Addrs[0] || s.err != "" {
		t.Fatalf("after link: step %d mode %d code %q hub %q err %q", s.step, s.mode, s.code.String(), s.cfg.Hub, s.err)
	}
	a.setupNext() // device
	s.user.set("dana")
	s.pass.set("lilac-compass-63")
	s.pass2.set("lilac-compass-63")
	s.code.set(inv.Link) // the code field also takes the whole link
	a.setupNext()
	select {
	case r := <-s.results:
		a.setupResult(r)
	case <-time.After(5 * time.Second):
		t.Fatal("no login result")
	}
	if s.step != stLook || s.c.snapshot().User != "dana" {
		t.Fatalf("sign-up through link: step %d err %q", s.step, s.err)
	}
}

func TestDMLinks(t *testing.T) {
	l := joinLink{Kind: kindDM, Code: "AB12-CD345", FP: "SHA256:ab:cd", Addrs: []string{"hub.example.net:7777"}}
	s := l.String()
	if s != "bch://dm?c=AB12-CD345&fp=SHA256:ab:cd&a=hub.example.net:7777" {
		t.Fatalf("dm link %q", s)
	}
	got, err := parseDMLink(" <" + s + "> ")
	if err != nil || got.Kind != kindDM || got.Code != l.Code || got.FP != l.FP || len(got.Addrs) != 1 {
		t.Fatalf("dm round trip: %+v %v", got, err)
	}
	if !isDMLink(s) || isDMLink("bch://join?c=x&a=h:1") || isDMLink("AB12-CD345") {
		t.Fatal("isDMLink")
	}
	// each parser refuses the other kind, pointing at the right command
	if _, err := parseJoinLink(s); err == nil || err.Error() != dmLinkHint {
		t.Fatalf("parseJoinLink on a dm link: %v", err)
	}
	inv := joinLink{Code: "K7QM-2XPWD", Addrs: []string{"h:1"}}.String()
	if _, err := parseDMLink(inv); err == nil || !strings.Contains(err.Error(), "/join") {
		t.Fatalf("parseDMLink on an invite link: %v", err)
	}
	if _, err := parseDMLink("bch://dm?a=h:1"); err == nil || !strings.Contains(err.Error(), "DM link") {
		t.Fatalf("dm link without code: %v", err)
	}
}

func TestDMClientHelpers(t *testing.T) {
	for s, want := range map[string]bool{"AB12-CD345": true, "ab12-cd345": true, "AB12CD345": false, "AB12-CD34!": false, "alice": false} {
		if looksLikeCode(s) != want {
			t.Errorf("looksLikeCode(%q) != %v", s, want)
		}
	}
	tlsPinned := Config{TLS: true, FP: "SHA256:AB:CD"}
	cases := []struct {
		fp   string
		cfg  Config
		want bool
	}{
		{"", Config{}, true},                      // plain hub, plain link
		{"SHA256:ab:cd", Config{}, false},         // TLS link, plain hub
		{"", tlsPinned, false},                    // plain link, TLS hub
		{"sha256:abcd", tlsPinned, true},          // case and ':' ignored
		{"SHA256:ff:ff", tlsPinned, false},        // another hub
		{"SHA256:ff:ff", Config{TLS: true}, true}, // nothing pinned to compare with
	}
	for _, c := range cases {
		if got := linkForThisHub(c.fp, c.cfg); got != c.want {
			t.Errorf("linkForThisHub(%q, %+v) = %v", c.fp, c.cfg, got)
		}
	}
	if dmPeer("@ann+ben", "ann") != "ben" || dmPeer("@ann+ben", "BEN") != "ann" {
		t.Error("dmPeer")
	}
}
