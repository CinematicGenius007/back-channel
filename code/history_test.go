package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// shownOnce fails unless the channel's message lines are exactly one per wanted text.
func shownOnce(t *testing.T, ch *chanState, want ...string) {
	t.Helper()
	var got []string
	ids := map[int64]int{}
	for _, ln := range ch.lines {
		if ln.id != 0 {
			ids[ln.id]++
			got = append(got, ch.texts[ln.id]+ch.files[ln.id].Name)
		}
	}
	for id, n := range ids {
		if n != 1 {
			t.Fatalf("#%s: message %d shown %d times", ch.name, id, n)
		}
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("#%s shows %q, want %q", ch.name, got, want)
	}
}

// replayed asks for everything again and waits for the hub to finish.
func replayed(t *testing.T, l *liveApp, ch *chanState) {
	t.Helper()
	ch.synced = false
	l.c.write(Msg{T: "sub", Ch: ch.name, Since: 0})
	pump(t, "replay of "+ch.name, func() bool { return ch.synced }, l)
}

func posterIn(t *testing.T, th *testHub, channels ...string) (owner *tc, post func(ch, text string)) {
	t.Helper()
	owner = th.dial(t)
	owner.login("owner", th.pass)
	ann, _ := dmUser(t, th, owner, "ann")
	for _, name := range channels {
		if name != "general" {
			mustOK(t, owner.cmd("create", "", map[string]string{"name": name}))
			mustOK(t, owner.cmd("add", name, map[string]string{"user": "ann"}))
		}
		ann.sub(name)
	}
	return owner, func(ch, text string) {
		t.Helper()
		ann.send(Msg{T: "msg", Ch: ch, Text: text})
		ann.untilMsg("own echo", text)
	}
}

// A device with nothing at all gets what the hub keeps, counts unread from the account's
// read marker, and stays quiet about it.
func TestFreshDeviceReceivesHistory(t *testing.T) {
	th := startHub(t)
	_, post := posterIn(t, th, "general", "design")
	post("general", "g1")
	post("design", "d1 @owner")
	post("design", "d2 @owner")

	l := startLiveApp(t, th, "new-laptop")
	var gen, des *chanState
	pump(t, "history", func() bool {
		gen, des = l.c.chanByName("general"), l.c.chanByName("design")
		return gen != nil && des != nil && gen.synced && des.synced
	}, l)
	shownOnce(t, gen, "g1")
	shownOnce(t, des, "d1 @owner", "d2 @owner")
	other := des
	if l.c.active == des {
		other = gen
	}
	want := map[string]int{"general": 1, "design": 2}[other.name] // nothing read yet
	if other.unread != want || l.c.active.unread != 0 {
		t.Fatalf("unread: #%s %d (want %d), active %d", other.name, other.unread, want, l.c.active.unread)
	}
	if des.belled || gen.belled {
		t.Fatal("history on a new device rang the bell")
	}
	replayed(t, l, des)
	shownOnce(t, des, "d1 @owner", "d2 @owner")
	if l.c.active != des && des.unread != 2 {
		t.Fatalf("replay changed unread: %d", des.unread)
	}
}

// Channels that are never archived (self-destruct, keep=off) still catch up after a
// disconnect, from the last message this device received.
func TestReconnectFillsGapWithoutArchive(t *testing.T) {
	for _, kind := range []string{"expire", "keep=off"} {
		t.Run(kind, func(t *testing.T) {
			th := startHub(t)
			owner, post := posterIn(t, th, "general", "ops")
			if kind == "expire" {
				mustOK(t, owner.cmd("settings", "ops", map[string]string{"expire": "1h"}))
			}
			l := startLiveApp(t, th, "laptop")
			var ops *chanState
			pump(t, "joined", func() bool { ops = l.c.chanByName("ops"); return ops != nil && ops.synced }, l)
			if kind == "keep=off" {
				l.c.handleInput("/archive keep=off ops device")
			}
			post("ops", "before")
			pump(t, "live message", func() bool { return len(ops.texts) == 1 }, l)
			if l.c.archives(ops) {
				t.Fatal("channel is archived")
			}

			l.c.mu.Lock()
			l.c.conn.Close()
			l.c.mu.Unlock()
			ops.synced = false
			for i := 1; i <= 3; i++ { // posted before the client can have resubscribed
				post("ops", fmt.Sprint("gap", i))
			}
			pump(t, "gap", func() bool { return ops.synced && len(ops.texts) == 4 }, l)
			shownOnce(t, ops, "before", "gap1", "gap2", "gap3")
			if got := l.c.subSince(ops); got != ops.got || got == 0 {
				t.Fatalf("since %d, received up to %d", got, ops.got)
			}
			replayed(t, l, ops)
			shownOnce(t, ops, "before", "gap1", "gap2", "gap3")
		})
	}
}

// The hub's `last` is not something this device has.
func TestSubSinceIgnoresHubLast(t *testing.T) {
	c, _ := offlineClient(t, t.TempDir())
	ch := c.applyInfo(ChanInfo{Name: "ops", Last: 40})
	if got := c.subSince(ch); got != 0 {
		t.Fatalf("since %d with nothing received", got)
	}
	c.handleEvent(Msg{T: "msg", Ch: "ops", ID: 7, TS: time.Now().UnixMilli(), From: "ben", Text: "x", Hist: true})
	c.applyInfo(ChanInfo{Name: "ops", Last: 90})
	if got := c.subSince(ch); got != 7 {
		t.Fatalf("since %d, want 7", got)
	}
}
