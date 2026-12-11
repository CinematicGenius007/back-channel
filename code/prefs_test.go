package main

// Profile sync: the hub stores a profile and pushes it to the account's other sessions
// that listed the prefs cap; long profiles travel in parts and come back byte for byte;
// device overrides beat the account; older configs migrate; exports never hold a secret.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func prefsUsers(t *testing.T, th *testHub) (login func(user, dev string, caps []string) *tc) {
	t.Helper()
	owner := th.dial(t)
	owner.login("owner", th.pass)
	pass := "granite-willow-6"
	for _, u := range []string{"ann", "ben"} {
		mustOK(t, owner.cmd("useradd", "", map[string]string{"name": u, "pass": pass}))
	}
	return func(user, dev string, caps []string) *tc {
		c := th.dial(t)
		if ok := c.loginCaps(user, pass, dev, caps); ok.T != "ok" || !hasCap(ok.Caps, capPrefs) {
			t.Fatalf("login %s: %+v", user, ok)
		}
		return c
	}
}

// cmdText is cmd with a text body.
func (c *tc) cmdText(name, text string, args map[string]string) Msg {
	c.rid++
	rid := "p" + strings.Repeat("x", c.rid)
	c.send(Msg{T: "cmd", RID: rid, Name: name, Text: text, Args: args})
	for i := 0; i < 200; i++ {
		m := c.recvNet()
		if m.T == "res" && m.RID == rid {
			return m
		}
		c.queue = append(c.queue, m)
	}
	c.t.Fatal("no res")
	return Msg{}
}

// getParts asks for the profile and reassembles a split reply.
func (c *tc) getParts() (string, int) {
	c.rid++
	rid := "g" + strings.Repeat("x", c.rid)
	c.send(Msg{T: "cmd", RID: rid, Name: "prefs", Args: map[string]string{"op": "get"}})
	var p partBuf
	frames := 0
	for i := 0; i < 500; i++ {
		m := c.recvNet()
		if m.T != "res" || m.RID != rid {
			c.queue = append(c.queue, m)
			continue
		}
		frames++
		if !m.OK {
			c.t.Fatalf("get: %+v", m)
		}
		text, done, bad := p.add(m.Text, m.Args)
		if bad {
			c.t.Fatal("get parts out of order")
		}
		if done {
			return text, frames
		}
	}
	c.t.Fatal("get never finished")
	return "", 0
}

// pushParts reads prefs push frames until one whole profile is in.
func (c *tc) pushParts() (string, int) {
	var p partBuf
	frames := 0
	for i := 0; i < 500; i++ {
		m := c.recv()
		if m.T != "prefs" {
			continue
		}
		frames++
		text, done, bad := p.add(m.Text, m.Args)
		if bad {
			c.t.Fatal("push parts out of order")
		}
		if done {
			return text, frames
		}
	}
	c.t.Fatal("push never finished")
	return "", 0
}

func TestPrefsStoreAndPushToOtherSessionsOnly(t *testing.T) {
	th := startHub(t)
	login := prefsUsers(t, th)
	ann, ann2 := login("ann", "mac", clientCaps), login("ann", "win", clientCaps)
	annOld := login("ann", "old", []string{capDM, capTyping}) // did not list prefs
	ben := login("ben", "mac", clientCaps)

	if text, _ := ann.getParts(); text != "{}" {
		t.Fatalf("empty profile reads %q", text)
	}
	if r := ann.cmdText("prefs", "[1,2]", map[string]string{"op": "set"}); r.OK || r.Code != codeBadArg {
		t.Fatalf("non-object accepted: %+v", r)
	}
	if r := ann.cmdText("prefs", "null", map[string]string{"op": "set"}); r.OK || r.Code != codeBadArg {
		t.Fatalf("null accepted: %+v", r)
	}
	prof := `{"theme":"amber", "future":{"x":1}}`
	mustOK(t, ann.cmdText("prefs", prof, map[string]string{"op": "set"}))

	if got, _ := ann2.pushParts(); got != prof {
		t.Fatalf("push to the other device: %q", got)
	}
	ann.expectNone(150 * time.Millisecond)
	annOld.expectNone(50 * time.Millisecond)
	ben.expectNone(50 * time.Millisecond)

	if text, _ := ann2.getParts(); text != prof {
		t.Fatalf("stored %q", text)
	}
	if text, _ := ben.getParts(); text != "{}" {
		t.Fatalf("another account sees %q", text)
	}
	th.h.mu.Lock()
	stored := th.h.byName["ann"].Prefs
	th.h.mu.Unlock()
	if stored != prof {
		t.Fatalf("User.Prefs %q", stored)
	}
}

func TestPrefsSplitReassemblesExactly(t *testing.T) {
	th := startHub(t)
	th.h.mu.Lock()
	th.h.st.Settings.Limits.MaxMsgKB = 1
	th.h.mu.Unlock()
	login := prefsUsers(t, th)
	ann, ann2 := login("ann", "mac", clientCaps), login("ann", "win", clientCaps)

	// ~6 KB, with multi-byte characters straddling every cut point a byte split would use
	var watch []string
	for i := 0; i < 300; i++ {
		watch = append(watch, "chän-ü€😀"+strings.Repeat("x", i%7))
	}
	b, _ := json.Marshal(map[string]any{"theme": "telex", "watch": watch, "aliases": map[string]string{"g": "/get"}})
	prof := string(b)
	if len(prof) < 5000 {
		t.Fatalf("profile too small to split: %d", len(prof))
	}
	frames := partFrames(Msg{T: "cmd", Name: "prefs", Args: map[string]string{"op": "set"}}, prof, 1024)
	if len(frames) < 5 {
		t.Fatalf("expected several parts, got %d", len(frames))
	}
	for i, f := range frames {
		r := ann.cmdText("prefs", f.Text, f.Args)
		if !r.OK {
			t.Fatalf("part %d: %+v", i+1, r)
		}
	}
	got, n := ann2.pushParts()
	if got != prof || n != len(frames) {
		t.Fatalf("push: %d frames, equal=%v", n, got == prof)
	}
	got, n = ann.getParts()
	if got != prof || n < 5 {
		t.Fatalf("get: %d frames, equal=%v", n, got == prof)
	}

	// a part out of order is refused and nothing is stored
	if r := ann.cmdText("prefs", "{}", map[string]string{"op": "set", "part": "2", "parts": "3"}); r.OK || r.Code != codeBadArg {
		t.Fatalf("out-of-order part accepted: %+v", r)
	}
	if got, _ := ann.getParts(); got != prof {
		t.Fatal("profile changed by a refused part")
	}
}

func TestSplitTextKeepsRunes(t *testing.T) {
	s := strings.Repeat("a€😀", 50)
	for n := 4; n < 20; n++ {
		parts := splitText(s, n)
		if strings.Join(parts, "") != s {
			t.Fatalf("n=%d lost bytes", n)
		}
		for _, p := range parts {
			if len(p) > n || !json.Valid(rawJSON(p)) || strings.ContainsRune(p, '\uFFFD') {
				t.Fatalf("n=%d bad part %q", n, p)
			}
		}
	}
}

func TestDeviceOverrideBeatsAccount(t *testing.T) {
	cf := Config{PrefsCache: json.RawMessage(`{"theme":"amber","notify":"desktop","watch":["a","b"],"typing":"off"}`)}
	cf.resolvePrefs()
	if cf.Theme != "amber" || cf.Notify != "desktop" || strings.Join(cf.Watch, ",") != "a,b" || cf.Typing != "off" || cf.Mouse != "" {
		t.Fatalf("account: %+v", cf)
	}
	cf.setDevicePref("theme", rawJSON("telex"))
	cf.setDevicePref("watch", rawJSON([]string{}))
	cf.setDevicePref("typing", rawJSON("on"))
	cf.resolvePrefs()
	if cf.Theme != "telex" || len(cf.Watch) != 0 || cf.Typing != "" || cf.Notify != "desktop" {
		t.Fatalf("device: %+v", cf)
	}
	cf.setDevicePref("theme", nil)
	cf.resolvePrefs()
	if cf.Theme != "amber" {
		t.Fatalf("reset device: %q", cf.Theme)
	}
	cf = Config{}
	cf.resolvePrefs()
	if cf.Theme != "" || cf.Notify != "" || cf.Watch != nil || cf.Mouse != "" || cf.Typing != "" {
		t.Fatalf("defaults: %+v", cf)
	}
}

func TestLegacyPrefsMigrate(t *testing.T) {
	dir := t.TempDir()
	old := `{"hub":"h:7777","name":"mac","user":"ann","auto_mb":50,"theme":"amber","notify":"desktop","watch":["ops"],"mouse":"off","typing":"off"}`
	os.WriteFile(filepath.Join(dir, "config.json"), []byte(old), 0o600)

	cf := loadConfig(dir)
	if cf.Theme != "amber" || cf.Notify != "desktop" || strings.Join(cf.Watch, ",") != "ops" || cf.Mouse != "off" || cf.Typing != "off" {
		t.Fatalf("not as before: %+v", cf)
	}
	if len(cf.Device) != 5 || len(cf.DeviceUnsynced) != 5 {
		t.Fatalf("device %v unsynced %v", cf.Device, cf.DeviceUnsynced)
	}
	saveConfig(dir, cf)
	raw, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	var top map[string]json.RawMessage
	json.Unmarshal(raw, &top)
	for _, k := range prefKeys {
		if _, ok := top[k]; ok {
			t.Fatalf("top-level %q still written:\n%s", k, raw)
		}
	}
	again := loadConfig(dir)
	if again.Theme != "amber" || len(again.Device) != 5 || len(again.DeviceUnsynced) != 5 {
		t.Fatalf("second load: %+v", again)
	}

	// first sync with an empty account: everything goes up, no overrides stay
	acct, dev, changed := firstSync(map[string]json.RawMessage{}, again.Device, again.DeviceUnsynced, nil)
	if !changed || len(acct) != 5 || dev != nil || rawString(acct["theme"]) != "amber" {
		t.Fatalf("empty account: %v %v %v", acct, dev, changed)
	}
	// the account already has values: different ones stay overrides, equal ones drop,
	// missing ones go up
	have := prefsObj([]byte(`{"theme":"telex","notify":"desktop","keys":{"x":"y"}}`))
	acct, dev, changed = firstSync(have, again.Device, again.DeviceUnsynced, nil)
	if !changed || rawString(acct["theme"]) != "telex" || rawString(dev["theme"]) != "amber" {
		t.Fatalf("theme: %v %v", acct, dev)
	}
	if _, ok := dev["notify"]; ok {
		t.Fatal("an override equal to the account was kept")
	}
	if _, ok := acct["keys"]; !ok || rawString(acct["mouse"]) != "off" || len(dev) != 1 {
		t.Fatalf("acct %v dev %v", acct, dev)
	}
	// nothing unsynced and nothing pending: nothing to upload
	if _, _, changed := firstSync(have, map[string]json.RawMessage{"theme": rawJSON("amber")}, nil, nil); changed {
		t.Fatal("a plain override was uploaded")
	}
}

// prefsClient is a client "connected" to a counting writer on a hub that has the cap.
func prefsClient(t *testing.T) (*client, *countConn) {
	t.Helper()
	_, c, cc, _ := typingApp(t)
	c.update(func(cf *Config) { cf.User = "ann" })
	return c, cc
}

func TestClientFirstSyncUploadsAndPushApplies(t *testing.T) {
	c, cc := prefsClient(t)
	c.update(func(cf *Config) {
		cf.setUnsyncedPref("theme", rawJSON("amber"))
		cf.resolvePrefs()
	})
	c.fetchPrefs()
	if !strings.Contains(cc.buf.String(), `"name":"prefs","args":{"op":"get"}`) {
		t.Fatalf("no get: %s", cc.buf.String())
	}
	rid := "c1"
	cc.buf.Reset()
	c.handleEvent(Msg{T: "res", RID: rid, OK: true, Text: `{"keys":{"k":"v"}}`})
	var set Msg
	json.Unmarshal([]byte(strings.TrimSpace(cc.buf.String())), &set)
	if set.Name != "prefs" || set.Args["op"] != "set" || set.Text != `{"keys":{"k":"v"},"theme":"amber"}` {
		t.Fatalf("upload: %s", cc.buf.String())
	}
	if c.snapshot().Theme != "amber" {
		t.Fatal("look changed during the upload")
	}
	c.handleEvent(Msg{T: "res", RID: set.RID, OK: true})
	cfg := c.snapshot()
	if len(cfg.Device) != 0 || cfg.DeviceUnsynced != nil || cfg.Theme != "amber" {
		t.Fatalf("after upload: %+v", cfg)
	}

	// a push from another device, in parts, applies
	prof := `{"theme":"telex","typing":"off"}`
	for _, f := range partFrames(Msg{T: "prefs"}, prof, 8) {
		c.handleEvent(f)
	}
	if cfg := c.snapshot(); cfg.Theme != "telex" || cfg.Typing != "off" || string(cfg.PrefsCache) != prof {
		t.Fatalf("push: %+v", cfg)
	}

	// /typing on writes the account and sends the whole profile; device writes stay local
	cc.buf.Reset()
	c.handleInput("/typing on")
	if !strings.Contains(cc.buf.String(), `\"typing\":\"on\"`) || c.typingOff() {
		t.Fatalf("/typing on: %s", cc.buf.String())
	}
	cc.buf.Reset()
	c.handleInput("/notify off device")
	if cc.buf.Len() != 0 || c.snapshot().Notify != "off" || rawString(c.snapshot().Device["notify"]) != "off" {
		t.Fatalf("/notify off device: %q %+v", cc.buf.String(), c.snapshot().Device)
	}
	c.handleInput("/notify reset device")
	if c.snapshot().Notify != "" || c.snapshot().Device != nil {
		t.Fatalf("reset device: %+v", c.snapshot())
	}

	// a reply in parts reaches the callback whole
	var got string
	c.waiting["c99"] = func(m Msg) { got = m.Text }
	for _, f := range partFrames(Msg{T: "res", RID: "c99", OK: true}, prof, 5) {
		c.handleEvent(f)
	}
	if got != prof {
		t.Fatalf("reassembled reply %q", got)
	}

	// offline: the device value is written and the line says so
	c.online.Store(false)
	cc.buf.Reset()
	c.handleInput("/watch ops")
	if cc.buf.Len() != 0 || !c.watched("ops") || c.snapshot().Device["watch"] == nil {
		t.Fatalf("offline watch: %+v", c.snapshot().Device)
	}
}

func TestConfigExportHoldsNoSecrets(t *testing.T) {
	dir := t.TempDir()
	cf := secretCfg()
	cf.Device = map[string]json.RawMessage{"theme": rawJSON("amber")}
	cf.PrefsCache = json.RawMessage(`{"notify":"desktop","watch":["ops"]}`)
	saveConfig(dir, cf)
	loaded := loadConfig(dir)
	if loaded.Session == "" {
		t.Fatal("secrets did not load; the test would prove nothing")
	}
	b, _ := json.Marshal(exportConfig(loaded, false, false))
	out := string(b)
	sb := blobOf(loaded)
	secrets := []string{sb.Session, sb.Token, sb.E2EPriv}
	for _, eps := range sb.E2EKeys {
		for _, k := range eps {
			secrets = append(secrets, k)
		}
	}
	for _, s := range secrets {
		if s != "" && strings.Contains(out, s) {
			t.Fatalf("export holds a secret %q:\n%s", s, out)
		}
	}
	if !strings.Contains(out, `"version":1`) || !strings.Contains(out, "amber") || !strings.Contains(out, "desktop") {
		t.Fatalf("export: %s", out)
	}
	if p := string(rawJSON(exportConfig(loaded, true, false))); strings.Contains(p, `"device"`) {
		t.Fatalf("-profile included the device: %s", p)
	}

	// import: device now, profile pending; anything else in the file is ignored
	dir2 := t.TempDir()
	in := `{"version":1,"profile":{"theme":"telex"},"device":{"mouse":"off"},"session":"stolen","token":"x"}`
	cf2 := Config{Hub: "h"}
	dk, pk, err := importConfig(&cf2, []byte(in))
	if err != nil || strings.Join(dk, ",") != "mouse" || strings.Join(pk, ",") != "theme" {
		t.Fatalf("import: %v %v %v", dk, pk, err)
	}
	if cf2.Session != "" || cf2.Token != "" || cf2.Mouse != "off" || rawString(prefsObj(cf2.PrefsPending)["theme"]) != "telex" {
		t.Fatalf("imported: %+v", cf2)
	}
	saveConfig(dir2, cf2)
	if _, _, err := importConfig(&cf2, []byte(`{"version":2}`)); err == nil {
		t.Fatal("unknown version accepted")
	}
	if _, _, err := importConfig(&cf2, []byte(`{"version":1,"device":[1]}`)); err == nil {
		t.Fatal("non-object device accepted")
	}
}
