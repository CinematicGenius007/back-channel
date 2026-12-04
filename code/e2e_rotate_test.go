package main

// Key rotation with real clients on a real hub: a mod's kick and ban, rotation inside a
// DM, a device that was offline during a rotation, and two rotations at once.

import (
	"bytes"
	"strings"
	"testing"
)

const rotPass = "granite-willow-6"

// rotUsers creates accounts and a live client for each.
func rotUsers(t *testing.T, th *testHub, names ...string) (*tc, map[string]*liveApp) {
	t.Helper()
	owner := th.dial(t)
	owner.login("owner", th.pass)
	apps := map[string]*liveApp{}
	for _, n := range names {
		mustOK(t, owner.cmd("useradd", "", map[string]string{"name": n, "pass": rotPass}))
		apps[n] = startLiveUser(t, th, n, rotPass, n+"-pc")
	}
	for _, l := range apps {
		pump(t, "connected", func() bool { return l.c.online.Load() && l.c.chanByName("general") != nil }, l)
	}
	return owner, apps
}

// hasKey: the app knows the channel is at epoch and holds that key.
func hasKey(l *liveApp, ch string, epoch int) bool {
	s := l.c.chanByName(ch)
	if s == nil || s.epoch != epoch {
		return false
	}
	_, ok := l.c.chanKey(ch, epoch)
	return ok
}

func reads(l *liveApp, ch, text string) bool {
	s := l.c.chanByName(ch)
	if s == nil {
		return false
	}
	for _, t := range s.texts {
		if t == text {
			return true
		}
	}
	return false
}

func openIn(t *testing.T, l *liveApp, ch string) {
	t.Helper()
	l.c.switchTo(l.c.chanByName(ch))
}

func TestModKickAndBanRotateTheKey(t *testing.T) {
	th := startHub(t)
	owner, u := rotUsers(t, th, "mona", "ben", "carl", "dora")
	mona, ben, carl, dora := u["mona"], u["ben"], u["carl"], u["dora"]
	all := []*liveApp{mona, ben, carl, dora}

	mustOK(t, owner.cmd("create", "", map[string]string{"name": "vault", "e2e": "on"}))
	// the raw owner connection holds no key, so mona's first rotation makes one
	for _, n := range []string{"mona", "ben", "carl", "dora"} {
		mustOK(t, owner.cmd("add", "vault", map[string]string{"user": n}))
	}
	mustOK(t, owner.cmd("role", "vault", map[string]string{"user": "mona", "role": "mod"}))
	pump(t, "everyone in #vault", func() bool {
		for _, l := range all {
			if l.c.chanByName("vault") == nil {
				return false
			}
		}
		return true
	}, all...)
	for _, l := range all {
		l.c.subscribe(l.c.chanByName("vault"))
	}
	openIn(t, mona, "vault")
	mona.a.submit("/e2e rotate") // manual rotation by a mod
	pump(t, "epoch 2 everywhere", func() bool {
		return hasKey(mona, "vault", 2) && hasKey(ben, "vault", 2) && hasKey(carl, "vault", 2) && hasKey(dora, "vault", 2)
	}, all...)

	mona.a.submit("/kick carl")
	pump(t, "kick rotated to epoch 3", func() bool {
		return hasKey(mona, "vault", 3) && hasKey(ben, "vault", 3) && hasKey(dora, "vault", 3)
	}, all...)
	mona.a.submit("/ban dora")
	pump(t, "ban rotated to epoch 4", func() bool { return hasKey(mona, "vault", 4) && hasKey(ben, "vault", 4) }, all...)

	slot := keySlot("vault", mona.c.chanByName("vault").uid)
	if k := carl.c.snapshot().E2EKeys[slot]; k["3"] != "" || k["4"] != "" {
		t.Fatalf("kicked carl got a later key: %v", k)
	}
	if k := dora.c.snapshot().E2EKeys[slot]; k["4"] != "" {
		t.Fatal("banned dora got the new key")
	}

	// a plain member and a readonly member still can't rotate
	raw := th.dial(t)
	raw.login("ben", rotPass)
	for _, role := range []string{"member", "readonly"} {
		mustOK(t, owner.cmd("role", "vault", map[string]string{"user": "ben", "role": role}))
		if m := raw.cmd("e2erotate", "vault", nil); m.OK || m.Code != codePerm {
			t.Fatalf("%s rotated: %+v", role, m)
		}
	}
}

func TestDMRotationOfflinePeerAndBothAtOnce(t *testing.T) {
	th := startHub(t)
	owner, u := rotUsers(t, th, "ann", "ben")
	ann, ben := u["ann"], u["ben"]
	const dm = "@ann+ben"

	ann.a.submit("/dm ben")
	pump(t, "DM keyed on both sides", func() bool { return hasKey(ann, dm, 1) && hasKey(ben, dm, 1) }, ann, ben)
	openIn(t, ann, dm)
	openIn(t, ben, dm)
	ann.a.submit("under epoch one")
	pump(t, "ben reads epoch 1", func() bool { return reads(ben, dm, "under epoch one") }, ann, ben)
	key1, _ := ben.c.chanKey(dm, 1)

	// ben goes offline: no credentials parks the connect loop
	session := ben.c.snapshot().Session
	ben.c.update(func(cf *Config) { cf.Session = "" })
	ben.c.mu.Lock()
	ben.c.conn.Close()
	ben.c.mu.Unlock()
	pump(t, "ben offline", func() bool { return ben.c.authWait.Load() }, ann, ben)

	ann.a.submit("/e2e rotate")
	pump(t, "ann at epoch 2", func() bool { return hasKey(ann, dm, 2) }, ann)
	ann.a.submit("under epoch two")
	pump(t, "ann sent", func() bool { return reads(ann, dm, "under epoch two") }, ann)

	ben.c.update(func(cf *Config) { cf.Session = session })
	ben.c.wake <- struct{}{}
	pump(t, "ben gets the new key and reads", func() bool {
		return hasKey(ben, dm, 2) && reads(ben, dm, "under epoch two")
	}, ann, ben)
	if got, ok := ben.c.chanKey(dm, 1); !ok || !bytes.Equal(got, key1) || !reads(ben, dm, "under epoch one") {
		t.Fatal("old key or old message lost")
	}

	// the other member may rotate too
	ben.a.submit("/e2e rotate")
	pump(t, "ben's rotation reaches ann", func() bool { return hasKey(ann, dm, 3) && hasKey(ben, dm, 3) }, ann, ben)

	// both at once: two epochs, each with one key, and both end on the later one
	ann.c.rotateAndReshare(dm)
	ben.c.rotateAndReshare(dm)
	pump(t, "both hold epochs 4 and 5", func() bool {
		for _, l := range []*liveApp{ann, ben} {
			if _, ok := l.c.chanKey(dm, 4); !ok || !hasKey(l, dm, 5) {
				return false
			}
		}
		return true
	}, ann, ben)
	for _, e := range []int{4, 5} {
		a, _ := ann.c.chanKey(dm, e)
		b, _ := ben.c.chanKey(dm, e)
		if !bytes.Equal(a, b) {
			t.Fatalf("epoch %d: the two devices hold different keys", e)
		}
	}
	ann.a.submit("ann after both")
	ben.a.submit("ben after both")
	pump(t, "both directions readable", func() bool {
		return reads(ben, dm, "ann after both") && reads(ann, dm, "ben after both")
	}, ann, ben)

	// the server owner still gets "no such channel", and the audit log names nobody
	if m := owner.cmd("e2erotate", dm, nil); m.OK || m.Code != codeNoChan {
		t.Fatalf("owner on a dm: %+v", m)
	}
	th.h.mu.Lock()
	defer th.h.mu.Unlock()
	n := 0
	for _, r := range th.h.auditLog {
		if r.Action == "e2erotate" {
			n++
			if r.Actor != "system" || r.Ch != "" || r.User != "" || strings.Contains(r.Detail, "ann") {
				t.Errorf("audit entry names something: %+v", r)
			}
		}
	}
	if n != 4 {
		t.Errorf("%d rotation audit entries, want 4", n)
	}
}
