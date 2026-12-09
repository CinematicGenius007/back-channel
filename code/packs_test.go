package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func packFixture(t *testing.T, dir string, m packManifest, files map[string]string) {
	t.Helper()
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	packWrite(t, dir, "pack.json", string(data))
	for name, value := range files {
		packWrite(t, dir, name, value)
	}
}

func packWrite(t *testing.T, dir, name, value string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPackValidation(t *testing.T) {
	for _, tc := range []struct {
		name, id, version, kind, file, data, expect string
	}{
		{"traversal", "", "", "", "../theme.json", "", "invalid or duplicate pack path"},
		{"absolute", "", "", "", "/theme.json", "", "invalid or duplicate pack path"},
		{"drive path", "", "", "", "C:\\theme.json", "", "invalid or duplicate pack path"},
		{"oversize", "", "", "", "", strings.Repeat(" ", packFileLimit+1), "256 KiB"},
		{"bad id", "Good", "", "", "", "", "invalid pack id"},
		{"long id", strings.Repeat("x", 41), "", "", "", "", "invalid pack id"},
		{"bad version", "", "1.2", "", "", "", "semantic version"},
		{"leading zero", "", "1.2.3-01", "", "", "", "semantic version"},
		{"unknown kind", "", "", "script", "", "", "unknown pack kind"},
		{"bad colour", "", "", "", "", `{"bg":"red"}`, "invalid colour"},
		{"unknown token", "", "", "", "", `{"background":"#112233"}`, "unknown theme token"},
		{"duplicate key", "", "", "", "", `{"bg":"red","bg":"#112233"}`, "duplicate JSON key"},
		{"alias shadow", "", "", "aliases", "", `{"join":"/who"}`, "shadows"},
		{"alias numeric", "", "", "aliases", "", `{"1":"/who"}`, "shadows"},
		{"alias chain", "", "", "aliases", "", `{"first":"/second","second":"/who"}`, "allowed built-in"},
		{"alias access", "", "", "aliases", "", `{"ship":"/send file"}`, "allowed built-in"},
		{"preset credentials", "", "", "preset", "", `{"hub":"example.com"}`, "unsupported preset"},
		{"sound missing", "", "", "sounds", "", `{"ping":"ping.wav"}`, "must name a listed"},
		{"snippet escape", "", "", "snippets", "", `{"test":"\u001b[2J"}`, "invalid name or value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			m := packManifest{ID: "fixture", Name: "Fixture", Version: "1.2.3-beta.1+build", Kind: "theme"}
			if tc.id != "" {
				m.ID = tc.id
			}
			if tc.version != "" {
				m.Version = tc.version
			}
			if tc.kind != "" {
				m.Kind = tc.kind
			}
			file := m.Kind + ".json"
			if tc.file != "" {
				file = tc.file
			}
			m.Files = []string{file}
			data := tc.data
			if data == "" {
				data = "{}"
			}
			packFixture(t, dir, m, map[string]string{m.Kind + ".json": data})
			if _, err := loadPack(dir); err == nil || !strings.Contains(err.Error(), tc.expect) {
				t.Fatalf("expected %q, got %v", tc.expect, err)
			}
		})
	}
	t.Run("total limit", func(t *testing.T) {
		dir := t.TempDir()
		m := packManifest{ID: "sounds", Name: "Sounds", Version: "1.0.0", Kind: "sounds", Files: []string{"sounds.json"}}
		files := map[string]string{"sounds.json": "{}"}
		for _, name := range strings.Fields("a b c d e f g h") {
			name += ".wav"
			m.Files = append(m.Files, name)
			files[name] = strings.Repeat("x", packFileLimit)
		}
		packFixture(t, dir, m, files)
		if _, err := loadPack(dir); err == nil || !strings.Contains(err.Error(), "2 MiB") {
			t.Fatalf("expected total size rejection, got %v", err)
		}
	})
	t.Run("symlink escape", func(t *testing.T) {
		dir, outside := t.TempDir(), t.TempDir()
		packFixture(t, dir, packManifest{ID: "fixture", Name: "Fixture", Version: "1.0.0", Kind: "theme", Files: []string{"linked/theme.json"}}, nil)
		packWrite(t, outside, "theme.json", "{}")
		if err := os.Symlink(outside, filepath.Join(dir, "linked")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := loadPack(dir); err == nil {
			t.Fatal("accepted symlink escape")
		}
	})
}

func TestPackExamplesAndLocalCLI(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	run := func(reply string, args ...string) string {
		t.Helper()
		out.Reset()
		if err := runPackCLI(append(args, "-dir", dir), strings.NewReader(reply), &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	for _, id := range []string{"midnight", "starter"} {
		path := filepath.Join("..", "examples", "packs", id)
		if _, err := loadPack(path); err != nil {
			t.Fatal(err)
		}
		if got := run("\n", "add", path); !strings.Contains(got, "pack.json") || !strings.Contains(got, "[y/N]") {
			t.Fatalf("missing install preview or confirmation: %s", got)
		}
		if got := run("", "list"); strings.Contains(got, id) {
			t.Fatal("declined install is listed")
		}
		run("", "add", path, "-y")
		if got := run("", "list"); !strings.Contains(got, id+" 1.0.0  local") {
			t.Fatalf("missing pack: %s", got)
		}
	}
	pins, err := readPackLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	packs := clientPacks(dir, func(s string) { t.Error(s) })
	t.Cleanup(func() { setPackThemes(nil) })
	setPackThemes(packs)
	got := themeByID("midnight")
	if got.bg != hexColor("#101522") || got.warn != builtinThemes[0].warn {
		t.Fatal("theme override or fallback missing")
	}
	packWrite(t, filepath.Join(dir, "packs", "midnight"), "theme.json", `{"bg":"#001122"}`)
	if _, err := installedPack(dir, "midnight", pins["midnight"]); err == nil || !strings.Contains(err.Error(), "differ") {
		t.Fatalf("expected hash verification failure, got %v", err)
	}
	run("", "remove", "midnight")
	if _, err := os.Stat(filepath.Join(dir, "packs", "midnight")); !os.IsNotExist(err) {
		t.Fatalf("pack directory still present: %v", err)
	}
}

func TestPackGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git unavailable")
	}
	repo, bare, config := t.TempDir(), t.TempDir(), t.TempDir()
	git := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "core.hooksPath=" + os.DevNull}, args...)...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git(repo, "init")
	git(bare, "init", "--bare")
	packFixture(t, repo, packManifest{ID: "fixture", Name: "Fixture", Version: "1.0.0", Kind: "theme", Files: []string{"theme.json"}}, map[string]string{"theme.json": "{}"})
	git(repo, "add", ".")
	git(repo, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "commit", "-m", "pack")
	commit := git(repo, "rev-parse", "HEAD")
	git(repo, "tag", "v1")
	git(repo, "push", bare, "HEAD:refs/heads/test-branch", "refs/tags/v1")
	for _, ref := range []string{"v1", commit} {
		p, resolved, err := fetchPack(config, bare, ref)
		if err != nil || resolved != commit || p.ID != "fixture" {
			t.Fatalf("fetch %s: resolved %s, error %v", ref, resolved, err)
		}
		pin := p.pin("github.com/owner/repo@"+ref, resolved)
		if err := changePack(config, p.ID, p, pin, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := installedPack(config, p.ID, pin); err != nil {
			t.Fatal(err)
		}
		if err := changePack(config, p.ID, nil, packPin{}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := fetchPack(config, bare, "test-branch"); err == nil {
		t.Fatal("accepted branch-only ref")
	}
}

type packTestUI struct {
	ui
	draft string
}

func (u *packTestUI) insertDraft(s string) { u.draft = s }
func (u *packTestUI) print(string)         {}
func (u *packTestUI) setBar(string)        {}
func (u *packTestUI) bell()                {}

func TestPackInput(t *testing.T) {
	p, err := loadPack(filepath.Join("..", "examples", "packs", "starter"))
	if err != nil {
		t.Fatal(err)
	}
	u := &packTestUI{}
	c := &client{packs: []*pack{p}, active: &chanState{name: "main"}, ui: u}
	for _, input := range []string{"/snippet heads-up", "/Heads-Up"} {
		u.draft = ""
		if !c.handleInput(input) || u.draft != p.snippets["heads-up"] || len(c.active.lines) != 0 {
			t.Fatalf("%q did not produce an unsent draft: %q", input, u.draft)
		}
	}
}

func TestPackApp(t *testing.T) {
	r := newRig(t, 100, 28)
	r.c.active = r.c.chanByName("general")
	starter, err := loadPack(filepath.Join("..", "examples", "packs", "starter"))
	if err != nil {
		t.Fatal(err)
	}
	midnight, err := loadPack(filepath.Join("..", "examples", "packs", "midnight"))
	if err != nil {
		t.Fatal(err)
	}
	r.c.packs = []*pack{starter, midnight}
	setPackThemes(r.c.packs)
	t.Cleanup(func() { setPackThemes(nil) })
	r.a.submit("/theme midnight device")
	if r.a.th != midnight.look {
		t.Fatal("pack theme was not selected")
	}
	var selectTheme func()
	for _, section := range r.a.sections() {
		if section.id == "appearance" {
			for _, action := range section.actions {
				if action.desc == "/theme midnight" {
					selectTheme = action.run
				}
			}
		}
	}
	if selectTheme == nil {
		t.Fatal("pack theme is missing from Manage")
	}
	r.a.submit("/theme reset device")
	selectTheme()
	if r.a.th != midnight.look {
		t.Fatal("Manage did not select the pack theme")
	}
	starter.snippets["heads-up"] = "/quit"
	r.a.submit("/heads-up")
	if r.a.in.String() != "/quit" || len(r.sent()) != 0 {
		t.Fatal("snippet was not staged as an unsent draft")
	}
	r.a.submitEditor()
	frames := r.sent()
	if r.a.quit || len(frames) != 1 || frames[0].T != "msg" || frames[0].Text != "/quit" {
		t.Fatalf("snippet did not send as a literal message: %+v", frames)
	}
}
