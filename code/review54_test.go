package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A hub that has just restarted lists no public address until the router answers. The
// one learned before must survive that, but not for ever.
func TestPublicAddressSurvivesHubRestart(t *testing.T) {
	const public, lan = "203.0.113.9:7777", "192.168.1.20:7777"
	dir := t.TempDir()
	c := newClient(Config{Hub: "tls://" + lan, TLS: true, FP: "AB", Name: "x"}, dir)
	hello := func(addrs ...string) Config {
		c.learnRoutes(Msg{T: "ok", Addrs: addrs}, route{addr: lan})
		return c.snapshot()
	}
	hello(public, "10.0.0.5:7777", lan)
	got := hello(lan) // mapping pending
	if !slices.Equal(got.HubAddrs, []string{lan, public}) {
		t.Fatalf("after a hello without it: %v", got.HubAddrs)
	}
	since := got.HubKept[public]
	if since == 0 || loadConfig(dir).HubKept[public] != since {
		t.Fatalf("kept %v, saved %v", got.HubKept, loadConfig(dir).HubKept)
	}
	if got = hello(lan); got.HubKept[public] != since {
		t.Fatal("a later hello restarted the expiry clock")
	}
	if got = hello(public, lan); len(got.HubKept) != 0 || !slices.Equal(got.HubAddrs, []string{public, lan}) {
		t.Fatalf("listed again: %v %v", got.HubAddrs, got.HubKept)
	}
	hello(lan)
	c.update(func(cf *Config) {
		cf.HubKept = map[string]int64{public: time.Now().Add(-keptAddrTTL - time.Minute).UnixMilli()}
	})
	if got = hello(lan); !slices.Equal(got.HubAddrs, []string{lan}) || len(got.HubKept) != 0 {
		t.Fatalf("not expired: %v %v", got.HubAddrs, got.HubKept)
	}
}

func TestKeptAddressesAreBounded(t *testing.T) {
	now := time.Now()
	var addrs []string
	var kept map[string]int64
	for i := range 20 { // a public address that changes at every restart
		addrs, kept = mergeAddrs([]string{fmt.Sprintf("203.0.113.%d:7777", i)}, addrs, kept, now.Add(time.Duration(i)*time.Minute))
	}
	want := []string{"203.0.113.19:7777", "203.0.113.18:7777", "203.0.113.17:7777", "203.0.113.16:7777", "203.0.113.15:7777"}
	if !slices.Equal(addrs, want) || len(kept) != maxKeptAddrs {
		t.Fatalf("%v (%d kept)", addrs, len(kept))
	}
	// A new invite link or another hub starts again.
	cf := Config{HubAddrs: addrs, HubKept: kept}
	pointAt(&cf, joinLink{FP: "AB", Addrs: []string{"192.0.2.1:7777"}}, "192.0.2.1:7777", "")
	if cf.HubKept != nil {
		t.Fatal("kept addresses carried to a link's list")
	}
}

// Downloads of one file name that overlap must not share a temporary file or replace
// each other.
func TestConcurrentDownloadsOfOneName(t *testing.T) {
	for _, links := range []bool{true, false} {
		t.Run(fmt.Sprintf("hardlinks=%v", links), func(t *testing.T) {
			if !links {
				hardLink = func(string, string) error { return errors.New("not supported") }
				defer func() { hardLink = os.Link }()
			}
			dir := t.TempDir()
			want := filepath.Join(dir, "report.txt")
			bodies := []string{strings.Repeat("a", 100_000), strings.Repeat("b", 60_000)}
			names := make([]string, 2)
			errs := make([]error, 2)
			writers := make([]*io.PipeWriter, 2)
			var wg sync.WaitGroup
			for i := range bodies {
				r, w := io.Pipe()
				writers[i] = w
				wg.Add(1)
				go func() {
					defer wg.Done()
					names[i], errs[i] = saveDownload(want, r)
					r.CloseWithError(errors.New("done"))
				}()
			}
			// Both downloads are under way before either ends.
			for i, w := range writers {
				io.WriteString(w, bodies[i][:50_000])
			}
			for i, w := range writers {
				io.WriteString(w, bodies[i][50_000:])
				w.Close()
			}
			wg.Wait()
			for i := range bodies {
				if errs[i] != nil {
					t.Fatalf("download %d: %v", i, errs[i])
				}
				if got, _ := os.ReadFile(names[i]); string(got) != bodies[i] {
					t.Fatalf("download %d (%s) holds %d bytes, not its own %d", i, filepath.Base(names[i]), len(got), len(bodies[i]))
				}
			}
			// A failed download leaves neither a file nor a temporary one.
			r, w := io.Pipe()
			w.CloseWithError(errors.New("cut off"))
			if _, err := saveDownload(want, r); err == nil {
				t.Fatal("a cut off download was saved")
			}
			if ents, _ := os.ReadDir(dir); len(ents) != 2 {
				t.Fatalf("left behind: %v", ents)
			}
		})
	}
}

// guessAtOnce makes every login attempt in flight before any of them is answered, and
// returns how many got as far as having their password judged.
func guessAtOnce(t *testing.T, th *testHub, attempts int, ip string, name func(int) string) int {
	t.Helper()
	arrived := make(chan bool, attempts) // true: reached the password check
	release := make(chan struct{})
	th.h.mu.Lock()
	th.h.afterHash = func() { arrived <- true; <-release }
	th.h.mu.Unlock()
	var wg sync.WaitGroup
	for i := range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, errm := th.h.authenticate(nil, ip, Msg{T: "hello", V: protoVersion, Auth: &Auth{User: name(i), Pass: "wrong-password-1"}})
			if errm != nil && errm.Code == codeRateLimit {
				arrived <- false
			}
		}()
	}
	judged := 0
	for range attempts {
		if <-arrived {
			judged++
		}
	}
	close(release)
	wg.Wait()
	th.h.mu.Lock()
	th.h.afterHash = nil
	th.h.mu.Unlock()
	return judged
}

func TestParallelGuessesAreLimited(t *testing.T) {
	const rate = 2
	start := func(t *testing.T) *testHub {
		th := startHub(t)
		th.h.mu.Lock()
		th.h.st.Settings.Limits.LoginRate = rate
		th.h.mu.Unlock()
		return th
	}
	owner := func(int) string { return "owner" }
	many := func(i int) string { return fmt.Sprintf("name%d", i) }

	t.Run("one name, direct and relay", func(t *testing.T) {
		th := start(t)
		direct := guessAtOnce(t, th, 20, "192.0.2.7", owner)
		relayed := guessAtOnce(t, th, 20, relayIP, owner)
		if direct != rate || relayed != rate {
			t.Fatalf("judged %d direct and %d relayed, want %d each", direct, relayed, rate)
		}
		if n := guessAtOnce(t, th, 5, "192.0.2.8", owner); n != 0 {
			t.Fatalf("%d more from another address", n)
		}
	})
	t.Run("one address", func(t *testing.T) {
		if n := guessAtOnce(t, start(t), 30, "192.0.2.7", many); n != 4*rate {
			t.Fatalf("judged %d, want %d", n, 4*rate)
		}
	})
	t.Run("relay pool", func(t *testing.T) {
		if n := guessAtOnce(t, start(t), 60, relayIP, many); n != 4*relayLoginShare*rate {
			t.Fatalf("judged %d, want %d", n, 4*relayLoginShare*rate)
		}
	})
	t.Run("success costs nothing", func(t *testing.T) {
		th := start(t)
		for i := range 4*rate + 3 {
			_, _, errm := th.h.authenticate(nil, "192.0.2.7", Msg{T: "hello", V: protoVersion, Auth: &Auth{User: "owner", Pass: th.pass}})
			if errm != nil {
				t.Fatalf("login %d: %+v", i, errm)
			}
		}
		// A refusal at the address leaves the name's budget alone.
		guessAtOnce(t, th, 30, "192.0.2.9", many)
		guessAtOnce(t, th, 3, "192.0.2.9", owner)
		if n := guessAtOnce(t, th, 20, "192.0.2.10", owner); n != rate {
			t.Fatalf("judged %d, want %d", n, rate)
		}
	})
}
