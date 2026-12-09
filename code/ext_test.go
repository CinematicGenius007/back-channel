package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func validExtension() extension {
	return extension{ID: "sample", Name: "Sample", Version: "1.0.0", Command: map[string][]string{"default": {"python3", "extension.py"}}, Caps: []string{"read:#a"}}
}

func TestExtensionManifest(t *testing.T) {
	for name, change := range map[string]func(*extension){
		"id":               func(e *extension) { e.ID = "bad_ID" },
		"long id":          func(e *extension) { e.ID = strings.Repeat("x", 41) },
		"name":             func(e *extension) { e.Name = "\x1b" },
		"long name":        func(e *extension) { e.Name = strings.Repeat("x", 121) },
		"version":          func(e *extension) { e.Version = "1.0" },
		"prerelease":       func(e *extension) { e.Version = "1.2.3-01" },
		"missing command":  func(e *extension) { e.Command = nil },
		"unknown OS":       func(e *extension) { e.Command["freebsd"] = []string{"python3"} },
		"no argv":          func(e *extension) { e.Command["default"] = nil },
		"long argv":        func(e *extension) { e.Command["default"] = make([]string, 65) },
		"shell string":     func(e *extension) { e.Command["default"] = []string{"python3 extension.py"} },
		"unix absolute":    func(e *extension) { e.Command["default"][0] = "/bin/sh" },
		"windows absolute": func(e *extension) { e.Command["default"][0] = `C:\Windows\cmd.exe` },
		"escape":           func(e *extension) { e.Command["default"][0] = "bin/../run" },
		"control argument": func(e *extension) { e.Command["default"][1] = "\x00" },
		"unknown cap":      func(e *extension) { e.Caps = []string{"net"} },
		"missing caps":     func(e *extension) { e.Caps = nil },
		"duplicate cap":    func(e *extension) { e.Caps = append(e.Caps, e.Caps[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			e := validExtension()
			change(&e)
			if err := e.validate(); err == nil {
				t.Fatal("accepted invalid manifest")
			}
		})
	}
	e := validExtension()
	e.Command["linux"] = []string{"./bin/run", "spaces are allowed in arguments"}
	if err := e.validate(); err != nil {
		t.Fatal(err)
	}
	for name, manifest := range map[string]string{
		"size":           strings.Repeat(" ", (64<<10)+1),
		"command string": `{"id":"sample","command":{"default":"python3 script.py"}}`,
		"trailing value": `{} {}`,
		"duplicate key":  `{"id":"foo","ID":"foo"}`,
		"unknown field":  `{"secret":"x"}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			packWrite(t, dir, "extension.json", manifest)
			if _, err := loadExtension(dir); err == nil {
				t.Fatal("loaded invalid manifest")
			}
		})
	}
}

func TestExtensionCapabilityGrammar(t *testing.T) {
	for cap, want := range map[string]bool{
		"commands": true, "read:#a": true, "read:#with_under-score": true, "read:*": true,
		"send:#b": true, "send:*": true, "files": true, "transport": true, "ui:panel": true,
		"read:": false, "read:a": false, "read:##a": false, "read:@dm": false,
		"send:#A": false, "send:#one,two": false, "send:#a*": false, "read:#": false,
		"files:*": false, "ui:panels": false, "read:#" + strings.Repeat("a", 33): false,
	} {
		if got := extensionCap(cap); got != want {
			t.Errorf("extensionCap(%q) = %v", cap, got)
		}
	}
}

func extFixture(t *testing.T, e extension) string {
	t.Helper()
	dir := t.TempDir()
	manifest, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile("testdata/extension.py")
	if err != nil {
		t.Fatal(err)
	}
	packWrite(t, dir, "extension.json", string(manifest))
	packWrite(t, dir, "extension.py", string(script))
	return dir
}

func extCLI(t *testing.T, dir, reply string, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	if err := runExtCLI(append(args, "-dir", dir), strings.NewReader(reply), &out); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestExtensionCLI(t *testing.T) {
	dir := t.TempDir()
	e := validExtension()
	source := extFixture(t, e)
	if out := extCLI(t, dir, "n\n", "add", source); !strings.Contains(out, "Read messages in #a") {
		t.Fatal(out)
	}
	if out := extCLI(t, dir, "", "list"); !strings.Contains(out, "No extensions") {
		t.Fatal(out)
	}
	extCLI(t, dir, "y\n", "add", source)
	if out := extCLI(t, dir, "", "list"); !strings.Contains(out, "enabled") {
		t.Fatal(out)
	}
	extCLI(t, dir, "", "disable", e.ID)
	if out := extCLI(t, dir, "", "list"); !strings.Contains(out, "disabled") {
		t.Fatal(out)
	}
	e.Caps = []string{"send:#a"}
	data, _ := json.Marshal(e)
	packWrite(t, source, "extension.json", string(data))
	if out := extCLI(t, dir, "", "update", e.ID, "-y"); !strings.Contains(out, "[y/N]") || !strings.Contains(out, "Added: Send") || !strings.Contains(out, "Removed: Read") {
		t.Fatal(out)
	}
	pins, _ := readInstallLock(dir, "extensions")
	before, err := installedExtension(dir, e.ID, pins[e.ID])
	if err != nil || !slices.Equal(before.Caps, []string{"read:#a"}) {
		t.Fatalf("update applied without consent: %v", err)
	}
	extCLI(t, dir, "y\n", "update", e.ID, "-y")
	if out := extCLI(t, dir, "", "list"); !strings.Contains(out, "disabled") {
		t.Fatal(out)
	}
	extCLI(t, dir, "", "enable", e.ID)
	packWrite(t, extensionDir(dir, e.ID), "extension.py", "changed")
	if out := extCLI(t, dir, "", "list"); !strings.Contains(out, "files differ") {
		t.Fatal(out)
	}
	c := extensionTestClient(t, dir)
	c.extensions.configure("any")
	if c.extensions.refused[e.ID] == "" || len(c.extensions.processes) != 0 {
		t.Fatal("started changed extension")
	}
	extCLI(t, dir, "", "remove", e.ID)
	if out := extCLI(t, dir, "", "list"); !strings.Contains(out, "No extensions") {
		t.Fatal(out)
	}
}

func extensionTestClient(t *testing.T, dir string) *client {
	t.Helper()
	c := &client{dir: dir, events: make(chan Msg, 512), ui: &packTestUI{}, active: &chanState{name: "a"}, packs: []*pack{{aliases: map[string]string{"shortcut": "/who"}}}}
	c.extensions = newExtHost(c)
	t.Cleanup(c.extensions.close)
	return c
}

func pythonExtension(t *testing.T, dir, id string, caps []string, args ...string) {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable")
	}
	e := validExtension()
	e.ID, e.Caps = id, append([]string{}, caps...)
	e.Command[runtime.GOOS] = append(e.Command["default"], args...)
	extCLI(t, dir, "", "add", extFixture(t, e), "-y")
}

func awaitExtension(t *testing.T, c *client, ready func() bool) {
	t.Helper()
	timeout := time.NewTimer(6 * time.Second)
	defer timeout.Stop()
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for !ready() {
		select {
		case m := <-c.events:
			c.handleEvent(m)
		case <-poll.C:
		case <-timeout.C:
			t.Fatal("timed out waiting for extension")
		}
	}
}

func TestExtensionHostCapabilities(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BCH_TEST_SECRET", "must stay in parent")
	pythonExtension(t, dir, "specific", []string{"read:#a", "send:#a", "commands"})
	pythonExtension(t, dir, "wildcard", []string{"read:*"})
	c := extensionTestClient(t, dir)
	h := c.extensions
	h.configure("none")
	if len(h.processes) != 0 {
		t.Fatal("policy none starts extensions")
	}
	h.configure("specific,wildcard")
	specific, wildcard := h.processes["specific"], h.processes["wildcard"]
	awaitExtension(t, c, func() bool { return len(c.active.lines) > 0 && strings.Contains(wildcard.log.text(), "started") })
	key := make([]byte, 32)
	c.cfg.E2EKeys = map[string]map[string]string{
		"a": {"1": encodeKey(key)},
		"c": {"1": encodeKey(key)},
	}
	for i, event := range []struct {
		channel, text string
		encrypted     bool
	}{
		{"a", "allowed-a", false},
		{"a", "replayed-history", false},
		{"b", "b-secret", false},
		{"a", "explicit-e2e", true},
		{"c", "e2e-secret", true},
		{"a", "barrier", false},
	} {
		ch := c.ensureChan(event.channel)
		ch.e2e = event.encrypted
		m := Msg{T: "msg", Ch: ch.name, From: "alice", Text: event.text, Hist: event.text == "replayed-history", ID: int64(i + 1)}
		if ch.e2e {
			var err error
			m.Epoch = 1
			m.Text, err = encryptText(key, ch.name, m.Epoch, m.Text)
			if err != nil {
				t.Fatal(err)
			}
		}
		c.handleEvent(m)
		if ch.texts[m.ID] != event.text {
			t.Fatal("client did not render plaintext")
		}
	}
	awaitExtension(t, c, func() bool {
		return strings.Contains(specific.log.text(), "barrier") && strings.Contains(wildcard.log.text(), "barrier")
	})
	for _, str := range []string{"allowed-a", "explicit-e2e", `"error": "capability", "id": 1`, `"error": "conflict", "id": 2`, `"error": "conflict", "id": 3`, `"id": 4, "ok": true`, `"error": "conflict", "id": 5`} {
		if !strings.Contains(specific.log.text(), str) {
			t.Errorf("missing %q in log %s", str, specific.log.text())
		}
	}
	if log := specific.log.text(); strings.Contains(log, "b-secret") || strings.Contains(log, "e2e-secret") || strings.Contains(log, "replayed-history") {
		t.Fatal("ungranted message delivered:", log)
	}
	if log := wildcard.log.text(); !strings.Contains(log, "b-secret") || strings.Contains(log, "e2e-secret") || strings.Contains(log, "explicit-e2e") {
		t.Fatal("wildcard filtering failed:", log)
	}
	if !c.handleInput("/custom hello world") {
		t.Fatal("command quit client")
	}
	awaitExtension(t, c, func() bool { return strings.Contains(specific.log.text(), `"type": "command"`) })
	if !strings.Contains(specific.log.text(), `"args": "hello world", "channel": "#a"`) {
		t.Fatal(specific.log.text())
	}
	h.configure("none")
	<-specific.done
	<-wildcard.done
	if len(h.processes) != 0 {
		t.Fatal("policy change retained extensions")
	}
}

func TestExtensionOversizedLineAndRestartLimit(t *testing.T) {
	dir := t.TempDir()
	pythonExtension(t, dir, "oversized", nil)
	c := extensionTestClient(t, dir)
	h := c.extensions
	h.configure("any")
	p := h.processes["oversized"]
	awaitExtension(t, c, func() bool {
		select {
		case <-p.done:
			return true
		default:
			return false
		}
	})
	if log := p.log.text(); strings.Count(log, "started") != 4 || strings.Count(log, "token too long") != 4 {
		t.Fatal(log)
	}
	if !p.failed {
		t.Fatal("failed state missing")
	}
}

func TestExtensionRoutesUsePin(t *testing.T) {
	th := startTLSHub(t)
	dir := t.TempDir()
	pythonExtension(t, dir, "provider", []string{"transport"}, th.addr())
	c := newClient(Config{Hub: "tls://127.0.0.1:1", TLS: true, FP: th.h.fp}, dir)
	c.extensions = newExtHost(c)
	t.Cleanup(c.extensions.close)
	c.extensions.configure("any")
	p := c.extensions.processes["provider"]
	awaitExtension(t, c, func() bool { return strings.Contains(p.log.text(), "started") })
	addrs := c.extensions.routes()
	if !reflect.DeepEqual(addrs, []string{th.addr()}) {
		t.Fatal(addrs)
	}
	baseline := routeCandidates(c.snapshot(), c.tcpAddr)
	if got := appendExtensionRoutes(baseline, addrs, ""); !reflect.DeepEqual(got, baseline) {
		t.Fatal("extension routes used without a pin")
	}
	conn, r, err := c.connect(false, false)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if r.addr != th.addr() {
		t.Fatalf("extension route did not win: %+v", r)
	}
	c.update(func(cfg *Config) { cfg.FP = strings.Repeat("0", 64) })
	conn, _, err = c.connect(false, false)
	if conn != nil {
		conn.Close()
	}
	var mismatch *errFingerprint
	if err == nil {
		t.Fatal("path race accepted the wrong fingerprint")
	}
	_, err = dialRoute(context.Background(), r, false, c.snapshot().FP)
	if !errors.As(err, &mismatch) {
		t.Fatalf("expected fingerprint refusal on the extension route, got %v", err)
	}
}

func TestTailscaleExtension(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake CLI uses Unix executable scripts")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	for _, tc := range []struct {
		name, output, status string
		routes               []string
	}{
		{"running", `{"BackendState":"Running","TailscaleIPs":["100.64.0.1"],"Peer":{"hub":{"HostName":"hub","DNSName":"hub.example.ts.net.","TailscaleIPs":["100.64.0.2","fd7a:115c:a1e0::2"]},"other":{"HostName":"other","TailscaleIPs":["100.64.0.3"]}}}`,
			"Device IP: 100.64.0.1. Matching hub peers: hub.", []string{"100.64.0.2:7787", "[fd7a:115c:a1e0::2]:7787"}},
		{"logged out", `{"BackendState":"NeedsLogin","Peer":null}`, "This device is not connected to a tailnet.", nil},
		{"malformed", "{", "Tailscale returned invalid status JSON.", nil},
		{"missing", "", "Tailscale CLI not found.", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := t.TempDir()
			t.Setenv("PATH", bin)
			launcher := filepath.Join(bin, "python3")
			if tc.name == "missing" {
				// Hide the macOS app-bundle fallback without touching the installed app.
				wrapper := "#!/bin/sh\nexec '" + strings.ReplaceAll(python, "'", "'\"'\"'") + "' -c 'import runpy, sys; sys.platform = \"linux\"; runpy.run_path(sys.argv[1], run_name=\"__main__\")' \"$@\"\n"
				if err := os.WriteFile(launcher, []byte(wrapper), 0700); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Symlink(python, launcher); err != nil {
					t.Fatal(err)
				}
				fake := "#!/bin/sh\n[ \"$*\" = 'status --json' ] || exit 1\nprintf '%s\\n' '" + tc.output + "'\n"
				if err := os.WriteFile(filepath.Join(bin, "tailscale"), []byte(fake), 0700); err != nil {
					t.Fatal(err)
				}
			}
			dir := t.TempDir()
			extCLI(t, dir, "", "add", "../examples/extensions/tailscale", "-y")
			c := extensionTestClient(t, dir)
			c.tcpAddr = "hub.example.ts.net:7787"
			c.extensions.configure("any")
			awaitExtension(t, c, func() bool { return len(c.extensions.commandHelp("tailscale")) == 1 })
			addrs := c.extensions.routes()
			if !slices.Equal(addrs, tc.routes) {
				t.Fatalf("routes = %v, want %v", addrs, tc.routes)
			}
			baseline := routeCandidates(c.snapshot(), c.tcpAddr)
			for _, pin := range []string{"", strings.Repeat("a", 64)} {
				candidates := appendExtensionRoutes(slices.Clone(baseline), addrs, pin)
				for _, addr := range tc.routes {
					if slices.ContainsFunc(candidates, func(r route) bool { return r.addr == addr }) != (pin != "") {
						t.Fatalf("unexpected candidate list with pin %q: %v", pin, candidates)
					}
				}
			}
			c.handleInput("/tailscale")
			awaitExtension(t, c, func() bool {
				return slices.ContainsFunc(c.active.lines, func(l line) bool { return strings.Contains(l.text, tc.status) })
			})
		})
	}
}

func TestExtensionPolicySettings(t *testing.T) {
	h := &hub{st: &State{}}
	for value, want := range map[string]bool{"any": true, "none": true, "a,xyz-42": true, "": false, "a,": false, "a, xyz": false, "A": false, "#a": false} {
		t.Run(fmt.Sprintf("%q", value), func(t *testing.T) {
			if got := h.applySetting("ext_policy", value) == ""; got != want {
				t.Fatalf("accepted=%t", got)
			}
		})
	}
}
