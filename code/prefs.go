package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Profile sync. An account's profile is one JSON object kept by the hub (User.Prefs) and
// pushed to the account's other devices when it changes. Each device can override any
// key for itself (Config.Device). A setting is looked up on the device first, then in
// the account profile, then falls back to the default.
//
// Keys used today: theme, notify, watch ([]string), mouse, typing ("on"/"off") and
// archive (channel → forever|90d|30d|off). keys, aliases and packs are reserved for later
// phases. Unknown keys are kept and sent back untouched, so an older client never drops
// what a newer one wrote.
//
// The hub bounds an upload: at most maxPrefsBytes assembled, in at most maxPrefsParts
// parts. The stored profile counts toward the account's storage quota.
//
// The hub treats the profile as opaque text: it checks that it is a JSON object, stores
// it, and relays it. A profile larger than the hub's max_msg_kb travels in parts
// (args.part = "1".."n", args.parts = "n"), in both directions.

const (
	maxPrefsBytes = 16 << 20
	maxPrefsParts = 4096
)

// prefKeys are the keys this client reads. Order is the order they are listed in.
var prefKeys = []string{"theme", "notify", "watch", "mouse", "typing"}

// ---- splitting long texts -----------------------------------------------------------

// splitText cuts s into pieces of at most n bytes, never inside a UTF-8 sequence.
func splitText(s string, n int) []string {
	if n < utf8.UTFMax {
		n = utf8.UTFMax
	}
	var out []string
	for len(s) > n {
		cut := n
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		if cut == 0 {
			cut = n
		}
		out = append(out, s[:cut])
		s = s[cut:]
	}
	return append(out, s)
}

// partFrames returns base carrying text, or, when text is longer than max bytes, one
// copy of base per piece with args.part and args.parts set.
func partFrames(base Msg, text string, max int) []Msg {
	pieces := splitText(text, max)
	if len(pieces) == 1 {
		base.Text = text
		return []Msg{base}
	}
	out := make([]Msg, len(pieces))
	for i, p := range pieces {
		m := base
		m.Text = p
		m.Args = map[string]string{}
		for k, v := range base.Args {
			m.Args[k] = v
		}
		m.Args["part"] = strconv.Itoa(i + 1)
		m.Args["parts"] = strconv.Itoa(len(pieces))
		out[i] = m
	}
	return out
}

// partBuf puts a split text back together.
type partBuf struct {
	parts int
	got   []string
	size  int // bytes collected so far
}

// add takes one frame's text and args. It returns the whole text once the last part is
// in (a frame without parts is whole on its own). A part out of order drops what was
// collected and reports bad.
func (p *partBuf) add(text string, args map[string]string) (whole string, done, bad bool) {
	part, parts := 1, 1
	if args["parts"] != "" {
		var e1, e2 error
		part, e1 = strconv.Atoi(args["part"])
		parts, e2 = strconv.Atoi(args["parts"])
		if e1 != nil || e2 != nil || parts < 1 || part < 1 || part > parts {
			*p = partBuf{}
			return "", false, true
		}
	}
	if part == 1 {
		*p = partBuf{parts: parts}
	} else if parts != p.parts || part != len(p.got)+1 {
		*p = partBuf{}
		return "", false, true
	}
	p.got = append(p.got, text)
	p.size += len(text)
	if part < parts {
		return "", false, false
	}
	whole = strings.Join(p.got, "")
	*p = partBuf{}
	return whole, true, false
}

// ---- hub ----------------------------------------------------------------------------

// handlePrefs answers `cmd prefs`. op=get returns the stored profile ("{}" when there is
// none), split when long. op=set takes the profile, possibly in parts; each part before
// the last gets an empty ok. When the last part is in, the hub checks the whole text is
// a JSON object, stores it, and pushes it to the account's other sessions that listed
// the prefs capability. Nothing here hashes a password, and the JSON check runs before
// the lock is taken.
func (h *hub) handlePrefs(s *session, m Msg) {
	reply := func(r Msg) {
		h.mu.Lock()
		s.push(r)
		h.mu.Unlock()
	}
	fail := func(code, text string) { reply(Msg{T: "res", RID: m.RID, Code: code, Text: text}) }
	if s.guest {
		fail(codeGuest, "guests have no profile — ask for an account")
		return
	}
	switch strings.TrimSpace(m.Args["op"]) {
	case "get":
		h.mu.Lock()
		defer h.mu.Unlock()
		text := s.user.Prefs
		if text == "" {
			text = "{}"
		}
		for _, f := range partFrames(Msg{T: "res", RID: m.RID, OK: true}, text, h.maxMsgBytes()) {
			s.push(f)
		}
	case "set":
		first := m.Args["parts"] == "" || m.Args["part"] == "1"
		if first { // one upload costs one token, however many parts it takes
			h.mu.Lock()
			L := h.lim()
			ok := h.msgLim.allowRate(fmt.Sprintf("prefs/%d", s.user.ID), L.MsgRate, L.MsgBurst, 1)
			h.mu.Unlock()
			if !ok {
				s.prefsIn = partBuf{}
				fail(codeRateLimit, "slow down — rate limited")
				return
			}
		}
		held := s.prefsIn.size
		if first {
			held = 0
		}
		if n, _ := strconv.Atoi(m.Args["parts"]); n > maxPrefsParts || held+len(m.Text) > maxPrefsBytes {
			s.prefsIn = partBuf{}
			fail(codeTooLong, fmt.Sprintf("prefs too large (max %s in at most %d parts)", humanSize(maxPrefsBytes), maxPrefsParts))
			return
		}
		whole, done, bad := s.prefsIn.add(m.Text, m.Args)
		if bad {
			fail(codeBadArg, "prefs: part out of order; send again from part 1")
			return
		}
		if !done {
			reply(Msg{T: "res", RID: m.RID, OK: true})
			return
		}
		var obj map[string]json.RawMessage
		if json.Unmarshal([]byte(whole), &obj) != nil || obj == nil {
			fail(codeBadArg, "prefs must be a JSON object")
			return
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		u := s.user
		if h.st.Users[u.ID] != u {
			s.push(Msg{T: "res", RID: m.RID, Code: codeAuth, Text: "account no longer exists"})
			return
		}
		delta := int64(len(whole) - len(u.Prefs))
		if q := h.quotaFor(u); q > 0 && delta > 0 && h.used[u.ID]+delta > q {
			s.push(Msg{T: "res", RID: m.RID, Code: codeLimit, Text: "prefs: storage quota exceeded"})
			return
		}
		h.used[u.ID] = max(0, h.used[u.ID]+delta)
		u.Prefs = whole
		h.markDirty()
		frames := partFrames(Msg{T: "prefs"}, whole, h.maxMsgBytes())
		for other := range h.sessions {
			if other != s && other.user.ID == s.user.ID && other.has(capPrefs) {
				for _, f := range frames {
					other.push(f)
				}
			}
		}
		s.push(Msg{T: "res", RID: m.RID, OK: true})
	default:
		fail(codeBadArg, "prefs: op must be get or set")
	}
}

// ---- config: effective values, device overrides, migration ---------------------------

// prefsObj parses a profile; anything that is not a JSON object reads as empty.
func prefsObj(b []byte) map[string]json.RawMessage {
	var m map[string]json.RawMessage
	if len(b) == 0 || json.Unmarshal(b, &m) != nil || m == nil {
		return map[string]json.RawMessage{}
	}
	return m
}

func rawString(r json.RawMessage) string {
	var s string
	json.Unmarshal(r, &s)
	return s
}

func rawJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// accountPrefs is a fresh copy of the cached account profile.
func (cf *Config) accountPrefs() map[string]json.RawMessage { return prefsObj(cf.PrefsCache) }

// pref looks a key up: this device first, then the account.
func (cf *Config) pref(key string) json.RawMessage {
	if v, ok := cf.Device[key]; ok {
		return v
	}
	return cf.accountPrefs()[key]
}

// resolvePrefs sets the effective Theme, Notify, Watch, Mouse and Typing fields.
func (cf *Config) resolvePrefs() {
	acct := cf.accountPrefs()
	get := func(k string) json.RawMessage {
		if v, ok := cf.Device[k]; ok {
			return v
		}
		return acct[k]
	}
	cf.Theme = rawString(get("theme"))
	cf.Notify = ""
	if v := rawString(get("notify")); v == "desktop" || v == "off" {
		cf.Notify = v
	}
	cf.Mouse, cf.Typing = "", ""
	if rawString(get("mouse")) == "off" {
		cf.Mouse = "off"
	}
	if rawString(get("typing")) == "off" {
		cf.Typing = "off"
	}
	cf.Watch = nil
	json.Unmarshal(get("watch"), &cf.Watch)
}

// setDevicePref writes (raw != nil) or clears one device override. The map is replaced,
// never changed in place, because snapshots share it.
func (cf *Config) setDevicePref(key string, raw json.RawMessage) {
	d := map[string]json.RawMessage{}
	for k, v := range cf.Device {
		d[k] = v
	}
	if raw == nil {
		delete(d, key)
	} else {
		d[key] = raw
	}
	if len(d) == 0 {
		d = nil
	}
	cf.Device = d
	var keep []string
	for _, k := range cf.DeviceUnsynced {
		if k != key {
			keep = append(keep, k)
		}
	}
	cf.DeviceUnsynced = keep
}

// setUnsyncedPref writes a value chosen on this device before it has synced with the
// account (first-run setup): it is a device override now, and on the first sync it
// moves to the account if the account has no value for it.
func (cf *Config) setUnsyncedPref(key string, raw json.RawMessage) {
	cf.setDevicePref(key, raw)
	if raw != nil {
		cf.DeviceUnsynced = append(cf.DeviceUnsynced, key)
	}
}

// legacyPrefs are the settings older versions kept at the top level of config.json.
type legacyPrefs struct {
	Theme  string   `json:"theme"`
	Notify string   `json:"notify"`
	Watch  []string `json:"watch"`
	Mouse  string   `json:"mouse"`
	Typing string   `json:"typing"`
}

// migrateLegacyPrefs moves top-level theme/notify/watch/mouse/typing from an older
// config.json into device overrides marked unsynced. They were set on this device, so
// they keep applying here; on the first sync each one moves to the account if the
// account has no value for it (firstSync). A key that already has a device override is
// left alone, so running this twice changes nothing. Default values are not migrated.
func (cf *Config) migrateLegacyPrefs(b []byte) {
	var l legacyPrefs
	if json.Unmarshal(b, &l) != nil {
		return
	}
	vals := map[string]json.RawMessage{}
	if l.Theme != "" {
		vals["theme"] = rawJSON(l.Theme)
	}
	if l.Notify == "desktop" || l.Notify == "off" {
		vals["notify"] = rawJSON(l.Notify)
	}
	if len(l.Watch) > 0 {
		vals["watch"] = rawJSON(l.Watch)
	}
	if l.Mouse == "off" {
		vals["mouse"] = rawJSON("off")
	}
	if l.Typing == "off" {
		vals["typing"] = rawJSON("off")
	}
	for _, k := range prefKeys {
		if v, ok := vals[k]; ok {
			if _, have := cf.Device[k]; !have {
				cf.setUnsyncedPref(k, v)
			}
		}
	}
}

// firstSync works out the account profile after fetching it on connect. Each unsynced
// device value moves to the account when the account has no value for that key, and is
// dropped as an override when it equals the account's; otherwise it stays an override on
// this device. An imported profile (pending) is then merged over the account, key by key.
// changed says whether the result has to be uploaded.
func firstSync(acct, device map[string]json.RawMessage, unsynced []string, pending json.RawMessage) (newAcct, newDevice map[string]json.RawMessage, changed bool) {
	newAcct = map[string]json.RawMessage{}
	for k, v := range acct {
		newAcct[k] = v
	}
	newDevice = map[string]json.RawMessage{}
	for k, v := range device {
		newDevice[k] = v
	}
	for _, k := range unsynced {
		dv, ok := newDevice[k]
		if !ok {
			continue
		}
		av, have := newAcct[k]
		switch {
		case !have:
			newAcct[k] = dv
			delete(newDevice, k)
			changed = true
		case jsonEqual(av, dv):
			delete(newDevice, k)
		}
	}
	for k, v := range prefsObj(pending) {
		newAcct[k] = v
		changed = true
	}
	if len(newDevice) == 0 {
		newDevice = nil
	}
	return newAcct, newDevice, changed
}

func jsonEqual(a, b json.RawMessage) bool {
	var x, y bytes.Buffer
	if json.Compact(&x, a) != nil || json.Compact(&y, b) != nil {
		return bytes.Equal(a, b)
	}
	return bytes.Equal(x.Bytes(), y.Bytes())
}

// ---- client -------------------------------------------------------------------------

// prefEdit is an account change made after connecting but before the hub's copy of the
// profile arrived; it is applied on top of that copy.
type prefEdit struct {
	key string
	raw json.RawMessage
}

// prefsLocalOnly says why a setting can only be saved on this device, or "" when it can
// go to the account.
func (c *client) prefsLocalOnly() string {
	switch {
	case c.snapshot().User == "":
		return "guests have no account profile"
	case !c.online.Load():
		return "offline"
	case c.legacy || !c.hubHas(capPrefs):
		return "this hub doesn't sync settings (it is older than 2.1)"
	}
	return ""
}

// fetchPrefs asks for the account profile; called when a connection is established.
func (c *client) fetchPrefs() {
	c.prefsReady = false
	c.resParts = nil
	c.pushIn = partBuf{}
	if c.legacy || !c.hubHas(capPrefs) || c.snapshot().User == "" {
		return
	}
	c.cmd("prefs", map[string]string{"op": "get"}, c.onPrefsGet)
}

// onPrefsGet takes the account profile fetched on connect: device values set before the
// first sync and an imported profile are uploaded, then edits made while it was on its
// way are applied.
func (c *client) onPrefsGet(m Msg) {
	if !m.OK {
		c.sys("couldn't load your settings from the hub: " + m.Text)
		return
	}
	cfg := c.snapshot()
	archBefore := cfg.pref("archive")
	acct, device, changed := firstSync(prefsObj([]byte(m.Text)), cfg.Device, cfg.DeviceUnsynced, cfg.PrefsPending)
	for _, e := range c.prefsEdits {
		if e.raw == nil {
			delete(acct, e.key)
		} else {
			acct[e.key] = e.raw
		}
		changed = true
	}
	c.prefsEdits = nil
	text := string(rawJSON(acct))
	uploaded := map[string]json.RawMessage{}
	for _, k := range cfg.DeviceUnsynced {
		if _, still := device[k]; !still {
			if v, ok := cfg.Device[k]; ok {
				uploaded[k] = v
			}
		}
	}
	imported := len(cfg.PrefsPending) > 0
	c.update(func(cf *Config) {
		cf.PrefsCache = json.RawMessage(text)
		if !changed {
			cf.Device, cf.DeviceUnsynced, cf.PrefsPending = device, nil, nil
		}
		cf.resolvePrefs()
	})
	c.prefsReady = true
	c.lookChanged()
	c.archPrefsChanged(archBefore)
	if !changed {
		return
	}
	c.sendPrefs(text, func(r Msg) {
		if !r.OK {
			c.sys("✗ settings not saved to your account: " + r.Text)
			return
		}
		c.update(func(cf *Config) {
			// Drop the overrides that went to the account, unless they changed meanwhile.
			for k, v := range uploaded {
				if cur, ok := cf.Device[k]; ok && jsonEqual(cur, v) {
					cf.setDevicePref(k, nil)
				}
			}
			cf.DeviceUnsynced = nil
			if imported {
				cf.PrefsPending = nil
			}
			cf.resolvePrefs()
		})
		if imported {
			c.sys("imported profile saved to your account")
		}
		c.lookChanged()
	})
}

// onPrefsPush takes a profile pushed after another device of this account changed it.
func (c *client) onPrefsPush(m Msg) {
	text, done, _ := c.pushIn.add(m.Text, m.Args)
	if !done {
		return
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal([]byte(text), &obj) != nil || obj == nil {
		return
	}
	cfg := c.snapshot()
	archBefore := cfg.pref("archive")
	c.update(func(cf *Config) {
		cf.PrefsCache = json.RawMessage(text)
		cf.resolvePrefs()
	})
	c.lookChanged()
	c.archPrefsChanged(archBefore)
}

// sendPrefs uploads the whole account profile, in parts when it is longer than the hub
// takes in one message. cb gets the reply to the last part.
func (c *client) sendPrefs(text string, cb func(Msg)) {
	frames := partFrames(Msg{T: "cmd", Name: "prefs", Args: map[string]string{"op": "set"}}, text, int(c.maxMsg.Load()))
	for i, f := range frames {
		c.rid++
		f.RID = fmt.Sprintf("c%d", c.rid)
		if i == len(frames)-1 && cb != nil {
			c.waiting[f.RID] = cb
		}
		if err := c.write(f); err != nil {
			delete(c.waiting, f.RID)
			c.sys("offline — settings not sent to the hub")
			return
		}
	}
}

// lookChanged hands the theme and mouse setting to the screen after a change.
func (c *client) lookChanged() {
	if c.ui != nil {
		cfg := c.snapshot()
		c.ui.applyLook(cfg.Theme, cfg.Mouse != "off")
	}
}

// setPref changes one setting and returns where it was saved, for the confirmation line.
// val nil clears it. device writes this device's override; otherwise the account profile
// is changed and uploaded, or, when that is not possible right now, the device override
// is written instead and the reason is part of the answer.
func (c *client) setPref(key string, val any, device bool) string {
	var raw json.RawMessage
	if val != nil {
		raw = rawJSON(val)
	}
	why := ""
	if !device {
		why = c.prefsLocalOnly()
	}
	if device || why != "" {
		c.update(func(cf *Config) {
			cf.setDevicePref(key, raw)
			cf.resolvePrefs()
		})
		c.lookChanged()
		if why != "" {
			return "this device only — " + why
		}
		return "this device"
	}
	var text string
	var override bool
	c.update(func(cf *Config) {
		acct := cf.accountPrefs()
		if raw == nil {
			delete(acct, key)
		} else {
			acct[key] = raw
		}
		text = string(rawJSON(acct))
		cf.PrefsCache = json.RawMessage(text)
		cf.resolvePrefs()
		_, override = cf.Device[key]
	})
	if c.prefsReady {
		c.sendPrefs(text, func(r Msg) {
			if !r.OK {
				c.sys("✗ settings not saved to your account: " + r.Text)
			}
		})
	} else {
		c.prefsEdits = append(c.prefsEdits, prefEdit{key, raw}) // sent once the hub's copy is in
	}
	c.lookChanged()
	if override {
		return "your account; this device keeps its own value — /" + key + " reset device to follow the account"
	}
	return "your account"
}

// prefArgs splits a trailing "device" off a command's arguments.
func prefArgs(arg string) (rest string, device bool) {
	f := strings.Fields(arg)
	if n := len(f); n > 0 && strings.EqualFold(f[n-1], "device") {
		return strings.Join(f[:n-1], " "), true
	}
	return strings.Join(f, " "), false
}

// overrides lists the keys this device overrides, in prefKeys order.
func (cf *Config) overrides() []string {
	var out []string
	for _, k := range prefKeys {
		if _, ok := cf.Device[k]; ok {
			out = append(out, k)
		}
	}
	return out
}

// watchCmd is /watch [NAME|#NAME|reset] [device]: toggle whether a channel's files
// auto-download while it is not open.
func (c *client) watchCmd(arg string) {
	rest, device := prefArgs(arg)
	if rest == "reset" {
		c.sys("auto-download list reset (" + c.setPref("watch", nil, device) + ")")
		return
	}
	name := strings.TrimPrefix(rest, "#")
	if name == "" && c.active != nil {
		name = c.active.name
	}
	if name == "" || name == "…" {
		c.sys("usage: /watch [NAME] [device]")
		return
	}
	cfg := c.snapshot()
	var base []string
	if device {
		base = cfg.Watch
	} else {
		json.Unmarshal(cfg.accountPrefs()["watch"], &base)
	}
	on := true
	var list []string
	for _, x := range base {
		if strings.EqualFold(x, name) {
			on = false
			continue
		}
		list = append(list, x)
	}
	if on {
		list = append(list, name)
	}
	var val any = list
	if len(list) == 0 {
		val = []string{}
		if !device {
			val = nil
		}
	}
	scope := c.setPref("watch", val, device)
	if on {
		c.sys("#" + name + ": files now auto-download even when it's not the active channel (" + scope + ")")
	} else {
		c.sys("#" + name + ": auto-download only while active (" + scope + ")")
	}
}

// notifyCmd is /notify on|desktop|off|reset [device], and /notify test.
func (c *client) notifyCmd(arg string) {
	rest, device := prefArgs(arg)
	switch rest {
	case "test":
		go func() {
			if err := desktopNotify(appName, "test notification from "+c.snapshot().Name); err != nil {
				c.events <- Msg{T: "_sys", Text: "desktop notification failed: " + err.Error()}
			}
		}()
		c.sys("sent a test notification")
		return
	case "reset":
		c.sys("notifications follow the default again (" + c.setPref("notify", nil, device) + ")")
		return
	case "", "on":
		rest = "on"
	case "off", "desktop":
	default:
		c.sys("usage: /notify on|desktop|off|test|reset [device]")
		return
	}
	scope := c.setPref("notify", rest, device)
	c.sys(map[string]string{"off": "notifications off", "desktop": "desktop notifications on (bell too)",
		"on": "bell on, desktop notifications off"}[rest] + " (" + scope + ")")
}

// ---- bch config export / import ------------------------------------------------------

// configExport is the file `bch config export` writes and `bch config import` reads. It
// holds settings only: the profile and this device's overrides. Never a secret.
type configExport struct {
	Version int                        `json:"version"`
	Profile map[string]json.RawMessage `json:"profile,omitempty"`
	Device  map[string]json.RawMessage `json:"device,omitempty"`
}

// exportConfig builds the export. The profile is the cached account profile with any
// not-yet-uploaded import merged over it.
func exportConfig(cf Config, profile, device bool) configExport {
	if !profile && !device {
		profile, device = true, true
	}
	out := configExport{Version: 1}
	if profile {
		p := cf.accountPrefs()
		for k, v := range prefsObj(cf.PrefsPending) {
			p[k] = v
		}
		out.Profile = p
	}
	if device {
		out.Device = map[string]json.RawMessage{}
		for k, v := range cf.Device {
			out.Device[k] = v
		}
	}
	return out
}

// importConfig merges an export into cf: device keys apply now, the profile is kept as
// pending and uploaded on the next connect. Only `version`, `profile` and `device` are
// read; nothing in the file can reach a secret field.
func importConfig(cf *Config, b []byte) (devKeys, profKeys []string, err error) {
	var in struct {
		Version int             `json:"version"`
		Profile json.RawMessage `json:"profile"`
		Device  json.RawMessage `json:"device"`
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, nil, fmt.Errorf("not a bch config export: %v", err)
	}
	if in.Version != 1 {
		return nil, nil, fmt.Errorf("unsupported export version %d (this bch reads version 1)", in.Version)
	}
	isObj := func(r json.RawMessage) bool {
		if len(r) == 0 || string(r) == "null" {
			return true
		}
		var m map[string]json.RawMessage
		return json.Unmarshal(r, &m) == nil
	}
	if !isObj(in.Profile) || !isObj(in.Device) {
		return nil, nil, fmt.Errorf("profile and device must be JSON objects")
	}
	for k, v := range prefsObj(in.Device) {
		cf.setDevicePref(k, v)
		devKeys = append(devKeys, k)
	}
	if p := prefsObj(in.Profile); len(p) > 0 {
		pend := prefsObj(cf.PrefsPending)
		for k, v := range p {
			pend[k] = v
			profKeys = append(profKeys, k)
		}
		cf.PrefsPending = rawJSON(pend)
	}
	cf.resolvePrefs()
	sort.Strings(devKeys)
	sort.Strings(profKeys)
	return devKeys, profKeys, nil
}

// runConfigCmd is `bch config export|import`.
func runConfigCmd(args []string) {
	usage := func() {
		fmt.Fprintln(os.Stderr, "usage: bch config export [-profile] [-device] [-o FILE] [-dir D]\n       bch config import [-dir D] FILE")
		os.Exit(2)
	}
	if len(args) == 0 {
		usage()
	}
	switch args[0] {
	case "export":
		fs := flag.NewFlagSet("config export", flag.ExitOnError)
		dir := fs.String("dir", defaultDir(), "data dir")
		prof := fs.Bool("profile", false, "include the account profile")
		dev := fs.Bool("device", false, "include this device's overrides")
		out := fs.String("o", "", "write to FILE instead of standard output")
		fs.Parse(args[1:])
		b, _ := json.MarshalIndent(exportConfig(loadConfig(*dir), *prof, *dev), "", "  ")
		b = append(b, '\n')
		if *out == "" {
			os.Stdout.Write(b)
			return
		}
		if err := os.WriteFile(*out, b, 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "wrote", *out)
	case "import":
		fs := flag.NewFlagSet("config import", flag.ExitOnError)
		dir := fs.String("dir", defaultDir(), "data dir")
		fs.Parse(args[1:])
		if fs.NArg() != 1 {
			usage()
		}
		b, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		cf := loadConfig(*dir)
		devKeys, profKeys, err := importConfig(&cf, b)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		saveConfig(*dir, cf)
		fmt.Printf("device settings applied: %s\n", listOrNone(devKeys))
		fmt.Printf("profile saved for the next connect: %s\n", listOrNone(profKeys))
		fmt.Println("config:", filepath.Join(*dir, "config.json"))
	default:
		usage()
	}
}

func listOrNone(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}
