package main

// Direct messages against a real hub: opening, reopening, links, the "no such user"
// oracle rule, and invisibility of a DM to everyone but its two members.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// dmUser creates an account (a member of #general) and logs it in.
func dmUser(t *testing.T, th *testHub, owner *tc, name string) (*tc, Msg) {
	t.Helper()
	pass := "granite-willow-6"
	mustOK(t, owner.cmd("useradd", "", map[string]string{"name": name, "pass": pass}))
	c := th.dial(t)
	ok := c.login(name, pass)
	if ok.T != "ok" {
		t.Fatalf("login %s: %+v", name, ok)
	}
	return c, ok
}

// sameBytes fails unless two replies marshal to the same bytes once the request id and
// the echoed channel name are cleared.
func sameBytes(t *testing.T, label string, a, b Msg) {
	t.Helper()
	a.RID, b.RID, a.Ch, b.Ch = "", "", "", ""
	ba, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	if !bytes.Equal(ba, bb) {
		t.Errorf("%s: %s vs %s", label, ba, bb)
	}
}

func dmCode(t *testing.T, res Msg) string {
	t.Helper()
	l, err := parseDMLink(res.Link)
	if err != nil || l.Code == "" {
		t.Fatalf("dmlink reply %+v: %v", res, err)
	}
	return l.Code
}

func TestDMOpenReopenAndLeave(t *testing.T) {
	th := startHub(t)
	owner := th.dial(t)
	owner.login("owner", th.pass)
	ann, _ := dmUser(t, th, owner, "ann")
	ben, _ := dmUser(t, th, owner, "ben")
	ann2 := th.dial(t) // ann's second device
	ann2.login("ann", "granite-willow-6")

	res := mustOK(t, ann.cmd("dm", "", map[string]string{"name": "@Ben"}))
	if len(res.Channels) != 1 || res.Args["created"] != "on" {
		t.Fatalf("dm create: %+v", res)
	}
	ci := res.Channels[0]
	if ci.Name != "@ann+ben" || ci.Kind != kindDM || !ci.E2E || ci.Epoch != 1 || ci.Role != "member" {
		t.Fatalf("dm info: %+v", ci)
	}
	if inv := ben.recvT("invited"); inv.Ch != "@ann+ben" || inv.By != "ann" || len(inv.Channels) != 1 || inv.Channels[0].Kind != kindDM {
		t.Fatalf("peer push: %+v", inv)
	}
	if inv := ann2.recvT("invited"); inv.Ch != "@ann+ben" {
		t.Fatalf("own other device push: %+v", inv)
	}

	// reopening from either side returns the same DM and never claims to create it
	for _, r := range []Msg{ann.cmd("dm", "", map[string]string{"name": "ben"}), ben.cmd("dm", "", map[string]string{"name": "ann"})} {
		if !r.OK || r.Args["created"] != "" || r.Channels[0].Name != "@ann+ben" {
			t.Fatalf("reopen: %+v", r)
		}
	}

	// messages flow between the two
	ann.sub("@ann+ben")
	ben.sub("@ann+ben")
	ann.send(Msg{T: "msg", Ch: "@ann+ben", Text: "hi"})
	if m := ben.recvT("msg"); m.Text != "hi" || m.From != "ann" {
		t.Fatalf("dm msg: %+v", m)
	}

	// either can leave, and /dm puts them back with the history intact
	mustOK(t, ben.cmd("leave", "@ann+ben", nil))
	ben.recvT("removed")
	ben.send(Msg{T: "sub", Ch: "@ann+ben"})
	if m := ben.recvT("err", "synced"); m.Code != codeNoChan {
		t.Fatalf("left member still subscribes: %+v", m)
	}
	r := mustOK(t, ben.cmd("dm", "", map[string]string{"name": "ann"}))
	if r.Args["created"] != "" {
		t.Fatalf("rejoin claimed create: %+v", r)
	}
	ben.send(Msg{T: "sub", Ch: "@ann+ben"})
	if m := ben.recvT("msg", "err"); m.Text != "hi" || !m.Hist {
		t.Fatalf("history after rejoin: %+v", m)
	}

	// e2e=off makes a plain DM
	_, _ = dmUser(t, th, owner, "cy")
	r = mustOK(t, ann.cmd("dm", "", map[string]string{"name": "cy", "e2e": "off"}))
	if r.Channels[0].E2E {
		t.Fatalf("e2e=off: %+v", r.Channels[0])
	}

	// DMs are not channels: hidden from the default_channel setting and max_channels
	if m := owner.cmd("set", "", map[string]string{"default_channel": "@ann+ben"}); m.OK {
		t.Fatalf("a dm became the default channel: %+v", m)
	}
	if n := func() int { th.h.mu.Lock(); defer th.h.mu.Unlock(); return th.h.channelCount() }(); n != 1 {
		t.Fatalf("channelCount = %d, want 1 (#general)", n)
	}
}

func TestDMRefusals(t *testing.T) {
	th := startHub(t)
	owner := th.dial(t)
	owner.login("owner", th.pass)
	ann, _ := dmUser(t, th, owner, "ann")
	dmUser(t, th, owner, "ben")
	dmUser(t, th, owner, "dave")
	mustOK(t, owner.cmd("kick", "general", map[string]string{"user": "dave"})) // dave shares nothing with ann

	if m := ann.cmd("dm", "", map[string]string{"name": "ann"}); m.OK || m.Code != codeBadArg {
		t.Fatalf("dm self: %+v", m)
	}
	if m := ann.cmd("dm", "", map[string]string{}); m.OK || m.Code != codeBadArg {
		t.Fatalf("dm nobody: %+v", m)
	}

	// THE ORACLE RULE for people: unknown, unreachable and bad-link replies are identical
	unknown := ann.cmd("dm", "", map[string]string{"name": "nosuchperson"})
	if unknown.Code != codeNotFound || unknown.Text != textNoUser {
		t.Fatalf("unknown user: %+v", unknown)
	}
	sameBytes(t, "no shared channel", ann.cmd("dm", "", map[string]string{"name": "dave"}), unknown)
	sameBytes(t, "bad link", ann.cmd("dm", "", map[string]string{"link": "abcd-efghi"}), unknown)

	// a used link
	dave := th.dial(t)
	dave.login("dave", "granite-willow-6")
	code := dmCode(t, mustOK(t, dave.cmd("dmlink", "", nil)))
	ben := th.dial(t)
	ben.login("ben", "granite-willow-6")
	mustOK(t, ben.cmd("dm", "", map[string]string{"link": code}))
	sameBytes(t, "used link", ann.cmd("dm", "", map[string]string{"link": code}), unknown)

	// an expired link
	code = dmCode(t, mustOK(t, dave.cmd("dmlink", "", nil)))
	th.h.mu.Lock()
	for _, l := range th.h.st.DMLinks {
		l.Expires = 1
	}
	th.h.mu.Unlock()
	sameBytes(t, "expired link", ann.cmd("dm", "", map[string]string{"link": code}), unknown)

	// your own link
	code = dmCode(t, mustOK(t, dave.cmd("dmlink", "", nil)))
	if m := dave.cmd("dm", "", map[string]string{"link": code}); m.OK || m.Code != codeBadArg {
		t.Fatalf("own link: %+v", m)
	}

	// guests can do neither
	th.h.mu.Lock()
	th.h.st.Settings.GuestAccess, th.h.st.Settings.LegacyToken = true, "tok123"
	th.h.mu.Unlock()
	g := th.dial(t)
	g.send(Msg{T: "hello", Name: "oldpc", Token: "tok123"})
	g.recvT("ok")
	for _, name := range []string{"dm", "dmlink"} {
		if m := g.cmd(name, "", map[string]string{"name": "ann"}); m.OK || m.Code != codePerm {
			t.Fatalf("guest %s: %+v", name, m)
		}
	}
}

func TestDMLinkRoundTrip(t *testing.T) {
	th := startHub(t)
	owner := th.dial(t)
	owner.login("owner", th.pass)
	ann, _ := dmUser(t, th, owner, "ann")
	zed, _ := dmUser(t, th, owner, "zed")
	mustOK(t, owner.cmd("kick", "general", map[string]string{"user": "zed"}))

	// before the link, zed can't reach ann
	if m := zed.cmd("dm", "", map[string]string{"name": "ann"}); m.Code != codeNotFound {
		t.Fatalf("zed reached ann without a link: %+v", m)
	}
	res := mustOK(t, ann.cmd("dmlink", "", nil))
	if !strings.HasPrefix(res.Link, "bch://dm?c=") {
		t.Fatalf("link shape: %q", res.Link)
	}
	code := dmCode(t, res)
	th.h.mu.Lock()
	for k := range th.h.st.DMLinks {
		if strings.Contains(k, strings.ReplaceAll(code, "-", "")) {
			t.Error("state holds the code itself")
		}
	}
	th.h.mu.Unlock()

	// codes are accepted with or without the dash, and in the stored form only once
	r := mustOK(t, zed.cmd("dm", "", map[string]string{"link": strings.ReplaceAll(code, "-", "")}))
	if r.Channels[0].Name != "@ann+zed" || r.Args["created"] != "on" {
		t.Fatalf("redeem: %+v", r)
	}
	if inv := ann.recvT("invited"); inv.By != "zed" {
		t.Fatalf("link owner push: %+v", inv)
	}
	// the pair is remembered: after leaving, both can reopen by name though they share no channel
	mustOK(t, zed.cmd("leave", "@ann+zed", nil))
	mustOK(t, zed.cmd("dm", "", map[string]string{"name": "ann"}))
	th.h.mu.Lock()
	ok := th.h.canDM(th.h.userByName("ann"), th.h.userByName("zed"))
	th.h.mu.Unlock()
	if !ok {
		t.Fatal("DM link did not record the pair")
	}
}

// Every channel-scoped command and frame, sent by a third account and by the server
// owner, must answer exactly as for a channel that does not exist.
func TestDMInvisible(t *testing.T) {
	th := startHub(t)
	owner := th.dial(t)
	ownerOK := owner.login("owner", th.pass)
	ann, annOK := dmUser(t, th, owner, "ann")
	ben, _ := dmUser(t, th, owner, "ben")
	carl, carlOK := dmUser(t, th, owner, "carl")
	const dm, ghost = "@ann+ben", "@nobody+noone"

	mustOK(t, ann.cmd("dm", "", map[string]string{"name": "ben"}))
	ben.recvT("invited")
	ann.sub(dm)
	ben.sub(dm)
	ann.send(Msg{T: "msg", Ch: dm, Text: "secret"})
	ann.recvT("msg")
	ben.recvT("msg")

	// a file posted only in the DM
	httpAddr := fmt.Sprintf("127.0.0.1:%d", th.port+1)
	dial := func(a string) (net.Conn, error) { return net.DialTimeout("tcp", a, 2*time.Second) }
	httpReq := func(sess, method, target string, body []byte) (int, string) {
		st, _, rd, conn, err := httpDo(dial, httpAddr, method, target, map[string]string{"Authorization": "Bearer " + sess}, bytes.NewReader(body), int64(len(body)))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		b, _ := io.ReadAll(rd)
		return st, string(b)
	}
	st, body := httpReq(annOK.Session, "PUT", "/up?ch="+escape(dm)+"&name=a.txt", []byte("dm only file"))
	if st != 200 {
		t.Fatalf("dm upload: %d %s", st, body)
	}
	var up struct{ FID string }
	json.Unmarshal([]byte(body), &up)
	ann.recvT("file")
	ben.recvT("file")

	cmds := []struct {
		name string
		args map[string]string
	}{
		{"topic", map[string]string{"text": "x"}}, {"members", nil},
		{"invite", map[string]string{}}, {"invites", nil}, {"revoke", map[string]string{"code": "x"}},
		{"leave", nil}, {"del", map[string]string{"id": "1"}}, {"purge", map[string]string{"n": "10"}},
		{"settings", nil}, {"settings", map[string]string{"readonly": "on"}},
		{"kick", map[string]string{"user": "ann"}}, {"ban", map[string]string{"user": "ann"}},
		{"unban", map[string]string{"user": "ann"}}, {"bans", nil}, {"mute", map[string]string{"user": "ann", "min": "5"}},
		{"role", map[string]string{"user": "ann", "role": "mod"}}, {"add", map[string]string{"user": "carl"}},
		{"transfer", map[string]string{"user": "ann"}}, {"delete", map[string]string{"confirm": dm}},
		{"e2epeers", nil}, {"e2erotate", nil},
	}
	for _, who := range []struct {
		name string
		c    *tc
		sess string
	}{{"carl", carl, carlOK.Session}, {"owner", owner, ownerOK.Session}} {
		c := who.c
		for _, k := range cmds {
			a := c.cmd(k.name, dm, k.args)
			args := k.args
			if k.name == "delete" {
				args = map[string]string{"confirm": ghost}
			}
			b := c.cmd(k.name, ghost, args)
			if a.OK || a.Code != codeNoChan {
				t.Errorf("%s: cmd %s on a dm: %+v", who.name, k.name, a)
			}
			sameBytes(t, who.name+" cmd "+k.name, a, b)
		}
		// frames that answer with an error
		for _, ty := range []string{"sub", "msg", "who"} {
			c.send(Msg{T: ty, Ch: dm, RID: "f", Text: "x"})
			a := c.recvT("err", "synced", "who", "msg")
			c.send(Msg{T: ty, Ch: ghost, RID: "f", Text: "x"})
			b := c.recvT("err", "synced", "who", "msg")
			if a.Code != codeNoChan {
				t.Errorf("%s: frame %s on a dm: %+v", who.name, ty, a)
			}
			sameBytes(t, who.name+" frame "+ty, a, b)
		}
		// frames that are silently dropped: nobody hears anything
		c.send(Msg{T: "read", Ch: dm, ID: 1})
		c.send(Msg{T: "keyreq", Ch: dm, Epoch: 1})
		c.send(Msg{T: "keyshare", Ch: dm, Epoch: 1, ToUser: "ann", ToDevice: "test", FromPub: "x", Wrapped: "y"})
		c.expectNone(300 * time.Millisecond)
		ann.expectNone(50 * time.Millisecond)
		ben.expectNone(50 * time.Millisecond)

		// the file: the same 404 as a file that doesn't exist
		st1, b1 := httpReq(who.sess, "GET", "/f/"+up.FID, nil)
		st2, b2 := httpReq(who.sess, "GET", "/f/"+strings.Repeat("0", len(up.FID)), nil)
		if st1 != 404 || st1 != st2 || b1 != b2 {
			t.Errorf("%s: dm file download %d %q vs %d %q", who.name, st1, b1, st2, b2)
		}
		// and uploading into it
		st1, b1 = httpReq(who.sess, "PUT", "/up?ch="+escape(dm)+"&name=b.txt", []byte("x"))
		st2, b2 = httpReq(who.sess, "PUT", "/up?ch="+escape(ghost)+"&name=b.txt", []byte("x"))
		if st1 != 404 || st1 != st2 || b1 != b2 {
			t.Errorf("%s: dm upload %d %q vs %d %q", who.name, st1, b1, st2, b2)
		}

		// not in the channel list
		for _, ci := range mustOK(t, c.cmd("channels", "", nil)).Channels {
			if ci.Kind == kindDM || strings.HasPrefix(ci.Name, "@") {
				t.Errorf("%s sees %s in channels", who.name, ci.Name)
			}
		}
	}
	// the members still read it
	if st, b := httpReq(annOK.Session, "GET", "/f/"+up.FID, nil); st != 200 || b != "dm only file" {
		t.Fatalf("member download: %d %q", st, b)
	}

	// admin views: a count, never names
	stats := strings.Join(mustOK(t, owner.cmd("stats", "", nil)).Lines, "\n")
	if !strings.Contains(stats, "1 DMs") || strings.Contains(stats, dm) {
		t.Errorf("stats:\n%s", stats)
	}
	audit := strings.Join(mustOK(t, owner.cmd("audit", "", map[string]string{"n": "200"})).Lines, "\n")
	if !strings.Contains(audit, "dm created") {
		t.Errorf("audit has no dm record:\n%s", audit)
	}
	for _, line := range strings.Split(audit, "\n") {
		if strings.Contains(line, "dm") && (strings.Contains(line, "ann") || strings.Contains(line, "ben")) {
			t.Errorf("audit names DM people: %s", line)
		}
	}
	if strings.Contains(audit, "@ann") {
		t.Errorf("audit names the DM:\n%s", audit)
	}
}

// A v2 client (no caps in hello) still logs in, and the hub announces its caps to v3.
func TestHelloCaps(t *testing.T) {
	th := startHub(t)
	old := th.dial(t)
	if ok := old.login("owner", th.pass); ok.T != "ok" || !hasCap(ok.Caps, capDM) {
		t.Fatalf("v2 hello: %+v", ok)
	}
	c := th.dial(t)
	c.send(Msg{T: "hello", V: protoVersion, Device: "new", Caps: clientCaps, Auth: &Auth{User: "owner", Pass: th.pass}})
	ok := c.recvT("ok", "err")
	if ok.T != "ok" || !hasCap(ok.Caps, capDM) {
		t.Fatalf("v3 hello: %+v", ok)
	}
	th.h.mu.Lock()
	defer th.h.mu.Unlock()
	found := false
	for s := range th.h.sessions {
		if s.device == "new" {
			found = s.has(capDM)
		}
	}
	if !found {
		t.Fatal("hub did not keep the session's caps")
	}
}
