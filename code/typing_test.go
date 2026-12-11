package main

// Typing indicators: the client's sender (driven with an injected clock, never sleeps),
// the receiver and its expiry, and the hub's relay rules against a real hub.

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// countConn records every byte the client writes to the hub.
type countConn struct {
	net.Conn
	buf bytes.Buffer
}

func (c *countConn) Write(b []byte) (int, error) { return c.buf.Write(b) }

// frames counts frames of type t written so far.
func (c *countConn) frames(t string) int { return strings.Count(c.buf.String(), `{"t":"`+t+`"`) }

// typingApp is an app TUI on a client that is "connected" to a counting writer, with a
// clock the test moves by hand.
func typingApp(t *testing.T) (*app, *client, *countConn, *time.Time) {
	t.Helper()
	c := newClient(Config{Hub: "127.0.0.1:1", Name: "mac"}, t.TempDir())
	now := time.Unix(1_800_000_000, 0)
	c.now = func() time.Time { return now }
	cc := &countConn{}
	c.conn = cc
	c.online.Store(true)
	c.me, c.hubCaps = "ann", hubCaps
	ch := c.ensureChan("general")
	ch.role = "member"
	c.active = ch
	a := newApp()
	a.out = &bytes.Buffer{}
	a.w, a.h = 100, 30
	a.c, c.ui, a.mode = c, a, scrMain
	return a, c, cc, &now
}

func key(r rune) event { return event{kind: evKey, key: keyRune, r: r} }

// TestTypingIdleClientSendsNothing is the zero-idle-work check: 60 simulated seconds of
// no input, with the 2 s tick running, write no bytes to the hub and draw nothing — even
// with an unsent draft in the input line. Continuous typing for 10 s sends at most 4
// typing frames.
func TestTypingIdleClientSendsNothing(t *testing.T) {
	a, _, cc, now := typingApp(t)

	// idle with an empty input line
	a.flush()
	drawn := a.out.(*bytes.Buffer).Len()
	for i := 0; i < 30; i++ {
		*now = now.Add(2 * time.Second)
		a.tick()
		a.flush()
	}
	if cc.buf.Len() != 0 {
		t.Fatalf("idle client wrote %q", cc.buf.String())
	}
	if n := a.out.(*bytes.Buffer).Len(); n != drawn {
		t.Fatalf("idle client drew %d bytes", n-drawn)
	}

	// continuous typing: one key every 100 ms for 10 s
	for i := 0; i < 100; i++ {
		a.handle(key('a' + rune(i%26)))
		a.flush()
		*now = now.Add(100 * time.Millisecond)
	}
	if n := cc.frames("typing"); n < 1 || n > 4 {
		t.Fatalf("10 s of typing sent %d typing frames, want 1..4", n)
	}
	if !strings.Contains(cc.buf.String(), `{"t":"typing","ch":"general"}`) {
		t.Fatalf("frame shape: %q", cc.buf.String())
	}

	// a draft left in the input line, then 60 s of nothing: still nothing sent
	cc.buf.Reset()
	for i := 0; i < 30; i++ {
		*now = now.Add(2 * time.Second)
		a.tick()
		a.flush()
	}
	if cc.buf.Len() != 0 {
		t.Fatalf("idle client with a draft wrote %q", cc.buf.String())
	}

	// sending the message sends the message and no typing frame
	a.handle(event{kind: evKey, key: keyEnter})
	if cc.frames("typing") != 0 || cc.frames("msg") != 1 {
		t.Fatalf("enter wrote %q", cc.buf.String())
	}
}

// TestTypingSendRules covers every case where a keystroke must not send a typing frame.
func TestTypingSendRules(t *testing.T) {
	cases := []struct {
		name  string
		setup func(c *client)
		keys  string
	}{
		{"slash command", nil, "/who"},
		{"read-only role", func(c *client) { c.active.role = "readonly" }, "hi"},
		{"read-only channel", func(c *client) { c.active.readonly = true }, "hi"},
		{"hub without the cap", func(c *client) { c.hubCaps = []string{capDM} }, "hi"},
		{"offline", func(c *client) { c.online.Store(false) }, "hi"},
		{"typing off", func(c *client) { c.update(func(cf *Config) { cf.Typing = "off" }) }, "hi"},
		{"prompt open", func(c *client) { c.pending = &prompt{labels: []string{"password"}} }, "hi"},
		{"only spaces", nil, "   "},
	}
	for _, tc := range cases {
		a, c, cc, _ := typingApp(t)
		if tc.setup != nil {
			tc.setup(c)
		}
		for _, r := range tc.keys {
			a.handle(key(r))
		}
		if n := cc.frames("typing"); n != 0 {
			t.Errorf("%s: sent %d typing frames", tc.name, n)
		}
	}

	// a moderator may type in a read-only channel
	a, c, cc, _ := typingApp(t)
	c.active.readonly, c.active.role = true, "mod"
	a.handle(key('x'))
	if cc.frames("typing") != 1 {
		t.Fatalf("mod in read-only channel: %q", cc.buf.String())
	}
	// paste counts as typing; a later paste inside the gap does not send again
	a, _, cc, now := typingApp(t)
	a.handle(event{kind: evPaste, text: "pasted"})
	a.handle(event{kind: evPaste, text: " more"})
	*now = now.Add(typingSendGap)
	a.handle(key('!'))
	if n := cc.frames("typing"); n != 2 {
		t.Fatalf("paste: %d typing frames, want 2", n)
	}
	// cursor movement changes nothing and sends nothing
	*now = now.Add(typingSendGap)
	a.handle(event{kind: evKey, key: keyLeft})
	if n := cc.frames("typing"); n != 2 {
		t.Fatalf("cursor key sent a typing frame")
	}
}

// TestTypingIndicatorShownAndExpires checks the receiving side on the app TUI.
func TestTypingIndicatorShownAndExpires(t *testing.T) {
	a, c, _, now := typingApp(t)
	c.ensureChan("ops")

	c.handleEvent(Msg{T: "typing", Ch: "general", From: "sam"})
	if a.typing != "sam is typing…" {
		t.Fatalf("one: %q", a.typing)
	}
	c.handleEvent(Msg{T: "typing", Ch: "general", From: "lee"})
	if a.typing != "lee and sam are typing…" {
		t.Fatalf("two: %q", a.typing)
	}
	c.handleEvent(Msg{T: "typing", Ch: "general", From: "kim"})
	if a.typing != "3 people are typing…" {
		t.Fatalf("three: %q", a.typing)
	}
	// my own frames (another device of mine) and frames for unknown channels are ignored
	c.handleEvent(Msg{T: "typing", Ch: "general", From: "Ann"})
	c.handleEvent(Msg{T: "typing", Ch: "nowhere", From: "sam"})
	if a.typing != "3 people are typing…" || c.chanByName("nowhere") != nil {
		t.Fatalf("ignored frames changed state: %q", a.typing)
	}
	// a message from kim clears kim
	c.handleEvent(Msg{T: "msg", Ch: "general", ID: 1, From: "kim", Text: "done"})
	if a.typing != "lee and sam are typing…" {
		t.Fatalf("after kim's message: %q", a.typing)
	}
	// another channel's indicator is not shown here
	c.handleEvent(Msg{T: "typing", Ch: "ops", From: "zed"})
	if a.typing != "lee and sam are typing…" {
		t.Fatalf("other channel leaked: %q", a.typing)
	}
	// the status line carries it
	a.prev = nil
	a.render()
	if !strings.Contains(escRE.ReplaceAllString(strings.Join(a.prev, "\n"), ""), "lee and sam are typing…") {
		t.Fatal("indicator not on the status line")
	}
	// expiry happens on the existing tick, with no timer of its own
	*now = now.Add(typingShowFor)
	a.dirty = false
	a.tick()
	if a.typing != "" || !a.dirty {
		t.Fatalf("after expiry: %q dirty=%v", a.typing, a.dirty)
	}
	// a tick with nothing to change does not mark the screen dirty
	a.dirty = false
	a.tick()
	if a.dirty {
		t.Fatal("an idle tick marked the screen dirty")
	}
	// switching channels shows that channel's indicator
	c.handleEvent(Msg{T: "typing", Ch: "ops", From: "zed"})
	c.switchTo(c.chanByName("ops"))
	if a.typing != "zed is typing…" {
		t.Fatalf("after switch: %q", a.typing)
	}
	// /typing off hides everything and stops receiving
	c.handleInput("/typing off")
	if a.typing != "" {
		t.Fatalf("typing off still shows %q", a.typing)
	}
	c.handleEvent(Msg{T: "typing", Ch: "ops", From: "zed"})
	if a.typing != "" {
		t.Fatalf("typing off shows a new frame: %q", a.typing)
	}
	if cfg := loadConfig(c.dir); cfg.Typing != "off" {
		t.Fatalf("typing off not saved: %+v", cfg.Typing)
	}
	c.handleInput("/typing on")
	c.handleEvent(Msg{T: "typing", Ch: "ops", From: "zed"})
	if a.typing != "zed is typing…" {
		t.Fatalf("typing on again: %q", a.typing)
	}
}

// v3 logs a test connection in with the client's caps.
func (c *tc) loginCaps(user, pass, device string, caps []string) Msg {
	c.send(Msg{T: "hello", V: protoVersion, Device: device, Caps: caps, Auth: &Auth{User: user, Pass: pass}})
	return c.recvT("ok", "err")
}

// untilMsg reads frames until the message with this text, failing on any typing frame.
func (c *tc) untilMsg(label, text string) {
	c.t.Helper()
	for i := 0; i < 200; i++ {
		m := c.recv()
		if m.T == "typing" {
			c.t.Fatalf("%s: unexpected typing frame %+v", label, m)
		}
		if m.T == "msg" && m.Text == text {
			return
		}
	}
	c.t.Fatalf("%s: never got %q", label, text)
}

// typingThen reads frames until the message with this text and returns the typing
// frames seen before it.
func (c *tc) typingThen(text string) []Msg {
	c.t.Helper()
	var out []Msg
	for i := 0; i < 200; i++ {
		m := c.recv()
		if m.T == "typing" {
			out = append(out, m)
		}
		if m.T == "msg" && m.Text == text {
			return out
		}
	}
	c.t.Fatalf("never got %q", text)
	return nil
}

func TestTypingRelay(t *testing.T) {
	th := startHub(t)
	owner := th.dial(t) // a v2 client: no caps
	owner.login("owner", th.pass)
	pass := "granite-willow-6"
	for _, u := range []string{"ann", "ben", "cy"} {
		mustOK(t, owner.cmd("useradd", "", map[string]string{"name": u, "pass": pass}))
	}
	login := func(u, dev string) *tc {
		c := th.dial(t)
		if ok := c.loginCaps(u, pass, dev, clientCaps); ok.T != "ok" || !hasCap(ok.Caps, capTyping) {
			t.Fatalf("login %s: %+v", u, ok)
		}
		return c
	}
	ann, ann2, ben, cy := login("ann", "mac"), login("ann", "win"), login("ben", "mac"), login("cy", "mac")
	for _, c := range []*tc{owner, ann, ann2, ben, cy} {
		c.sub("general")
	}

	// reaches other members with the cap; not ann's other device, not the v2 owner
	ann.send(Msg{T: "typing", Ch: "general"})
	ann.send(Msg{T: "msg", Ch: "general", Text: "one"})
	for _, c := range []*tc{ben, cy} {
		got := c.typingThen("one")
		if len(got) != 1 || got[0].From != "ann" || got[0].Ch != "general" {
			t.Fatalf("relay: %+v", got)
		}
	}
	ann2.untilMsg("sender's other device", "one")
	owner.untilMsg("v2 session", "one")

	// a second frame within 2 s is dropped
	ben.send(Msg{T: "typing", Ch: "general"})
	ben.send(Msg{T: "typing", Ch: "general"})
	ben.send(Msg{T: "msg", Ch: "general", Text: "two"})
	if got := ann.typingThen("two"); len(got) != 1 {
		t.Fatalf("throttle: %d typing frames", len(got))
	}
	cy.typingThen("two")
	ann2.typingThen("two")
	owner.untilMsg("v2 session", "two")

	// DMs: reaches the peer; a non-member sending to the DM gets silence and reaches no one
	mustOK(t, ann.cmd("dm", "", map[string]string{"name": "ben", "e2e": "off"}))
	ben.recvT("invited")
	ann2.recvT("invited")
	ann.sub("@ann+ben")
	ben.sub("@ann+ben")
	cy.send(Msg{T: "typing", Ch: "@ann+ben"})
	cy.send(Msg{T: "typing", Ch: "nosuch"})
	cy.send(Msg{T: "msg", Ch: "general", Text: "three"})
	cy.untilMsg("non-member", "three")
	ann.untilMsg("non-member typing in dm", "three")
	ben.untilMsg("non-member typing in dm", "three")
	ann.send(Msg{T: "typing", Ch: "@ann+ben"})
	ann.send(Msg{T: "msg", Ch: "@ann+ben", Text: "four"})
	if got := ben.typingThen("four"); len(got) != 1 || got[0].Ch != "@ann+ben" || got[0].From != "ann" {
		t.Fatalf("dm relay: %+v", got)
	}

	// never replayed, never logged
	late := login("ben", "late")
	late.send(Msg{T: "sub", Ch: "general"})
	for {
		m := late.recv()
		if m.T == "typing" {
			t.Fatalf("typing replayed: %+v", m)
		}
		if m.T == "synced" {
			break
		}
	}
	log, _ := os.ReadFile(filepath.Join(th.dir, "messages.jsonl"))
	if strings.Contains(string(log), "typing") {
		t.Fatal("typing frame written to the message log")
	}

	// typing=off drops everything, and v3 sessions are told
	mustOK(t, owner.cmd("set", "", map[string]string{"typing": "off"}))
	if m := cy.recvT("policy"); !m.TypingOff {
		t.Fatalf("policy: %+v", m)
	}
	if ok := th.dial(t).loginCaps("cy", pass, "off", clientCaps); !ok.TypingOff || !hasCap(ok.Caps, capTyping) {
		t.Fatalf("ok did not say typing is off: %+v", ok)
	}
	th.h.mu.Lock()
	stored := th.h.st.Settings.NoTyping
	th.h.mu.Unlock()
	if !stored {
		t.Fatal("typing=off not stored")
	}
	if lines := strings.Join(mustOK(t, owner.cmd("set", "", nil)).Lines, "\n"); !strings.Contains(lines, "typing=off") {
		t.Fatalf("settings listing: %s", lines)
	}
	time.Sleep(typingHubGap) // let ann's throttle window pass so only the setting can drop it
	ann.send(Msg{T: "typing", Ch: "general"})
	ann.send(Msg{T: "msg", Ch: "general", Text: "five"})
	ben.untilMsg("typing=off", "five")
	if m := owner.cmd("set", "", map[string]string{"typing": "maybe"}); m.OK {
		t.Fatal("typing=maybe accepted")
	}
	// only the server owner may change it
	if m := ann.cmd("set", "", map[string]string{"typing": "on"}); m.OK || m.Code != codePerm {
		t.Fatalf("non-owner set typing: %+v", m)
	}
}

// The hub's typing=off shows in /typing and stops this client sending.
func TestTypingHubPolicyShown(t *testing.T) {
	a, c, conn, _ := typingApp(t)
	c.handleEvent(Msg{T: "policy", TypingOff: true})
	if note := c.typingHubNote(); !strings.Contains(note, "turned off") {
		t.Fatalf("note %q", note)
	}
	a.handle(key('h'))
	if n := conn.frames("typing"); n != 0 {
		t.Fatalf("sent %d typing frames", n)
	}
	c.handleEvent(Msg{T: "policy"})
	if note := c.typingHubNote(); note != "" {
		t.Fatalf("note after on %q", note)
	}
}
