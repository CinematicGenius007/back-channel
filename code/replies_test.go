package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestHubReplyTargetAndReplay(t *testing.T) {
	th, stop := startHubInDir(t, t.TempDir())
	owner, ok := dialPeers(t, th, "owner", th.pass, "owner")
	if !hasCap(ok.Caps, capReply) {
		t.Fatal("hub did not announce replies")
	}
	mustOK(t, owner.cmd("useradd", "", map[string]string{"name": "ann", "pass": "amber-river-19"}))
	mustOK(t, owner.cmd("add", "general", map[string]string{"user": "ann"}))
	mustOK(t, owner.cmd("create", "", map[string]string{"name": "private"}))
	owner.sub("private")
	owner.send(Msg{T: "msg", Ch: "private", Text: "private target"})
	hidden := owner.recvT("msg").ID

	ann, _ := dialPeers(t, th, "ann", "amber-river-19", "ann")
	ann.sub("general")
	ann.send(Msg{T: "msg", Ch: "general", Text: "original"})
	target := ann.recvT("msg").ID
	ann.send(Msg{T: "msg", Ch: "general", Text: "answer", Re: target})
	reply := ann.recvT("msg", "err")
	if reply.T != "msg" || reply.Re != target {
		t.Fatalf("reply lost its target: %+v", reply)
	}
	reject := func(id int64) []byte {
		t.Helper()
		ann.send(Msg{T: "msg", Ch: "general", Text: "answer", Re: id, RID: "bad"})
		m := ann.recvT("err", "msg")
		if m.T != "err" || m.Code != codeBadArg || m.RID != "bad" {
			t.Fatalf("accepted invalid target %d: %+v", id, m)
		}
		return bytes.Clone(ann.sc.Bytes())
	}
	if a, b := reject(hidden), reject(reply.ID+100); !bytes.Equal(a, b) {
		t.Fatalf("hidden target leaked: %s vs %s", a, b)
	}
	reject(-1)
	mustOK(t, ann.cmd("del", "general", map[string]string{"id": strconv.FormatInt(target, 10)}))
	reject(target)

	stop()
	restarted, _ := startHubInDir(t, th.dir)
	reader := restarted.dial(t)
	if m := reader.login("ann", "amber-river-19"); m.T != "ok" {
		t.Fatalf("login after restart: %+v", m)
	}
	reader.send(Msg{T: "sub", Ch: "general"})
	if m := reader.recvT("msg", "synced"); m.ID != reply.ID || m.Re != target || !m.Hist {
		t.Fatalf("stored reply lost its deleted target's ID: %+v", m)
	}
}

func TestReplyRenderingInBothTerminals(t *testing.T) {
	output, err := os.CreateTemp(t.TempDir(), "classic-output")
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	readClassic := func() string {
		t.Helper()
		b, err := os.ReadFile(output.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	classic := newTUI()
	classic.out = output
	c := newClient(Config{}, t.TempDir())
	c.ui = classic
	ch := c.ensureChan("general")
	c.active = ch
	const targetID = 12
	c.renderMsg(ch, Msg{T: "msg", ID: targetID, TS: nowMs() - 2000, From: "ann", Text: "first line\nsecond line"})
	reply := Msg{T: "msg", ID: 13, TS: nowMs(), From: "ann", Text: "answer", Re: targetID}
	c.renderMsg(ch, reply)
	check := func(screen, quote string) {
		t.Helper()
		q, r := strings.Index(screen, quote), strings.Index(screen, "answer")
		if q < 0 || r <= q || strings.Contains(screen, "> second line") {
			t.Fatalf("expected %q above the reply in %q", quote, screen)
		}
	}
	check(readClassic(), "> first line")
	app := newApp()
	app.c = c
	appScreen := func() string {
		var screen strings.Builder
		rows, _ := app.msgRows(80)
		for _, row := range rows {
			for _, cell := range row {
				screen.WriteRune(cell.r)
			}
			screen.WriteByte('\n')
		}
		return screen.String()
	}
	check(appScreen(), "> first line")
	before := len(readClassic())
	c.handleEvent(Msg{T: "purged", Ch: ch.name, IDs: []int64{targetID}, Hist: true})
	check(readClassic()[before:], unavailableQuote)
	check(appScreen(), unavailableQuote)
	if strings.Contains(appScreen(), "first line") {
		t.Fatal("purged message still visible")
	}
	// A late catch-up can make another quote visible until its target expires locally.
	ch.expire = 60
	c.renderMsg(ch, Msg{T: "msg", ID: 21, TS: nowMs(), From: "ann", Text: "later reply", Re: 20})
	lateTarget := Msg{T: "msg", ID: 20, TS: nowMs() - 2000, From: "ann", Text: "late target"}
	c.renderMsg(ch, lateTarget)
	if !strings.Contains(appScreen(), "> late target") {
		t.Fatal("late target did not update the quote")
	}
	ch.expire = 1
	if ch.expireLocal() == 0 {
		t.Fatal("expiry did not refresh the quote")
	}
	c.renderMsg(ch, lateTarget)
	if got := appScreen(); strings.Count(got, unavailableQuote) != 2 || strings.Contains(got, "late target") {
		t.Fatalf("expired message still visible: %q", got)
	}
}

func TestReplyArchiveAndExport(t *testing.T) {
	c := newClient(Config{}, t.TempDir())
	ch := c.ensureChan("general")
	ts := nowMs() - int64(time.Minute/time.Millisecond)
	c.archiveMsg(ch, Msg{T: "msg", ID: 12, TS: ts}, "first line\nsecond line", "")
	c.archiveMsg(ch, Msg{T: "msg", ID: 13, TS: ts + 1, Re: 12}, "answer", "")
	s := c.archive()
	msgs, err := s.all(ch.name, 0)
	if err != nil || len(msgs) != 2 || msgs[1].Re != 12 {
		t.Fatalf("archive lost reply: %+v, %v", msgs, err)
	}
	c.showArchived(ch, msgs[1:])
	if got := ch.rendered()[0]; !strings.Contains(got, "> first line") || strings.Contains(got, "second line") {
		t.Fatalf("quote outside loaded history: %q", got)
	}
	var out bytes.Buffer
	if err := writeExport(&out, ch.label(), "jsonl", msgs[1:]); err != nil {
		t.Fatal(err)
	}
	var exported Msg
	if err := json.Unmarshal(out.Bytes(), &exported); err != nil || exported.Re != 12 {
		t.Fatalf("JSONL reply: %+v, %v", exported, err)
	}
	out.Reset()
	if err := writeExport(&out, ch.label(), "md", msgs[1:]); err != nil || !strings.Contains(out.String(), "(reply to #12)") {
		t.Fatalf("Markdown reply: %q, %v", out.String(), err)
	}
}
