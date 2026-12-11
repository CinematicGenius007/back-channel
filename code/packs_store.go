package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

type packPin struct {
	ID       string            `json:"id"`
	Version  string            `json:"version"`
	Source   string            `json:"source"`
	Commit   string            `json:"commit,omitempty"`
	Disabled bool              `json:"disabled,omitempty"`
	Files    map[string]string `json:"sha256"`
}

func (p *pack) pin(source, commit string) packPin {
	pin := packPin{ID: p.ID, Version: p.Version, Source: source, Commit: commit, Files: make(map[string]string, len(p.data))}
	for name, data := range p.data {
		pin.Files[name] = fmt.Sprintf("%x", sha256.Sum256(data))
	}
	return pin
}

func readPackLock(dir string) (map[string]packPin, error) {
	return readInstallLock(dir, "packs")
}

func readInstallLock(dir, kind string) (map[string]packPin, error) {
	pins := map[string]packPin{}
	data, err := os.ReadFile(filepath.Join(dir, kind+".lock"))
	if errors.Is(err, os.ErrNotExist) {
		return pins, nil
	}
	if err != nil {
		return nil, err
	}
	if err := packJSON(data, &pins); err != nil {
		return nil, fmt.Errorf("%s.lock: %w", kind, err)
	}
	if pins == nil {
		return nil, fmt.Errorf("%s.lock: expected a JSON object", kind)
	}
	return pins, nil
}

func installedPack(dir, id string, pin packPin) (*pack, error) {
	if !packID.MatchString(id) || pin.ID != id {
		return nil, fmt.Errorf("invalid locked id %q", id)
	}
	p, err := loadPack(filepath.Join(dir, "packs", id))
	if err != nil {
		return nil, err
	}
	actual := p.pin(pin.Source, pin.Commit)
	if actual.ID != pin.ID || actual.Version != pin.Version || !maps.Equal(actual.Files, pin.Files) {
		return nil, fmt.Errorf("files differ from packs.lock")
	}
	return p, nil
}

func listPacks(dir string, print func(string)) error {
	pins, err := readPackLock(dir)
	if err != nil {
		return err
	}
	if len(pins) == 0 {
		print("No packs installed.")
	}
	for _, id := range slices.Sorted(maps.Keys(pins)) {
		pin := pins[id]
		if _, err := installedPack(dir, id, pin); err != nil {
			print(fmt.Sprintf("pack %q refused: %q", id, err.Error()))
			continue
		}
		print(fmt.Sprintf("%s %s  %s %s", id, pin.Version, pin.Source, pin.Commit))
	}
	return nil
}

// changePack serializes CLI and TUI mutations, stages the copied bytes, and rolls
// the directory swap back if publishing the lock fails.
func changePack(dir, id string, p *pack, pin packPin, expected *packPin) error {
	return changeInstall(dir, "packs", id, p, pin, expected, nil)
}

func changeInstall(dir, kind, id string, p *pack, pin packPin, expected *packPin, enabled *bool) error {
	item := strings.TrimSuffix(kind, "s")
	if !packID.MatchString(id) {
		return fmt.Errorf("invalid %s id %q", item, id)
	}
	installDir := filepath.Join(dir, kind)
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		return err
	}
	guard := filepath.Join(dir, "."+kind+"-changing")
	if err := os.Mkdir(guard, 0o700); err != nil {
		return fmt.Errorf("cannot lock %s: %w", kind, err)
	}
	defer os.Remove(guard)
	pins, err := readInstallLock(dir, kind)
	if err != nil {
		return err
	}
	old, exists := pins[id]
	if enabled != nil {
		if !exists {
			return fmt.Errorf("%q is not installed", id)
		}
		old.Disabled = !*enabled
		pins[id] = old
		data, err := json.MarshalIndent(pins, "", "  ")
		if err != nil {
			return err
		}
		return writeFileAtomic(filepath.Join(dir, kind+".lock"), append(data, 10), 0600)
	}
	if expected != nil && (!exists || old.Source != expected.Source || old.Commit != expected.Commit || !maps.Equal(old.Files, expected.Files)) {
		return fmt.Errorf("%s %q changed during update", item, id)
	}
	if p == nil && !exists {
		return fmt.Errorf("%s %q is not installed", item, id)
	}
	if p != nil && expected == nil && exists {
		command := "pack"
		if kind == "extensions" {
			command = "ext"
		}
		return fmt.Errorf("%s %q already installed; use %s update", item, id, command)
	}
	work, err := os.MkdirTemp(installDir, ".change-")
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			os.RemoveAll(work)
		}
	}()
	dst, staged, backup := filepath.Join(installDir, id), filepath.Join(work, "new"), filepath.Join(work, "old")
	if p != nil {
		mode := os.FileMode(0600)
		if kind == "extensions" {
			mode = 0700
		}
		if expected != nil {
			pin.Disabled = old.Disabled
		}
		for name, data := range p.data {
			path := filepath.Join(staged, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(path, data, mode); err != nil {
				return err
			}
		}
		pins[id] = pin
	} else {
		delete(pins, id)
	}
	data, err := json.MarshalIndent(pins, "", "  ")
	if err != nil {
		return err
	}
	moved := false
	if err := os.Rename(dst, backup); err == nil {
		moved = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if p != nil {
		err = os.Rename(staged, dst)
	}
	if err == nil {
		err = writeFileAtomic(filepath.Join(dir, kind+".lock"), append(data, '\n'), 0o600)
		if err != nil && p != nil {
			err = errors.Join(err, os.RemoveAll(dst))
		}
	}
	if err != nil && moved {
		if restoreErr := os.Rename(backup, dst); restoreErr != nil {
			cleanup = false
			return errors.Join(err, restoreErr, fmt.Errorf("backup at %s", backup))
		}
	}
	return err
}

var (
	githubPack = regexp.MustCompile(`^(?:https://)?github\.com/([A-Za-z0-9_-]+/[A-Za-z0-9_][A-Za-z0-9_.-]*)@(.+)$`)
	packCommit = regexp.MustCompile(`^[a-fA-F0-9]{40}$`)
)

func fetchPack(dir, remote, ref string) (*pack, string, error) {
	return fetchInstall(dir, remote, ref, loadPack)
}

func fetchInstall[T any](dir, remote, ref string, load func(string) (*T, error)) (*T, string, error) {
	if !packText(ref) {
		return nil, "", fmt.Errorf("invalid Git ref")
	}
	tmp, err := os.MkdirTemp(dir, ".pack-fetch-")
	if err != nil {
		return nil, "", err
	}
	defer os.RemoveAll(tmp)
	git := func(args ...string) (string, error) {
		cmd := exec.Command("git", append([]string{"-c", "core.hooksPath=" + os.DevNull, "-c", "http.followRedirects=false"}, args...)...)
		cmd.Dir = tmp
		for _, env := range os.Environ() {
			if !strings.HasPrefix(strings.ToUpper(env), "GIT_") {
				cmd.Env = append(cmd.Env, env)
			}
		}
		cmd.Env = append(cmd.Env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_TERMINAL_PROMPT=0")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("git %s: %w (%q)", args[0], err, strings.TrimSpace(string(out)))
		}
		return strings.TrimSpace(string(out)), nil
	}
	if _, err := git("init", "--quiet", "--template="); err != nil {
		return nil, "", err
	}
	wanted := ref
	if !packCommit.MatchString(ref) {
		wanted = "refs/tags/" + ref
		if _, err := git("check-ref-format", wanted); err != nil {
			return nil, "", err
		}
	}
	if _, err := git("fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules", "--", remote, wanted); err != nil {
		return nil, "", fmt.Errorf("fetch a full commit or existing tag: %w", err)
	}
	commit, err := git("rev-parse", "--verify", "FETCH_HEAD^{commit}")
	if err != nil {
		return nil, "", err
	}
	if !packCommit.MatchString(commit) || (packCommit.MatchString(ref) && !strings.EqualFold(ref, commit)) {
		return nil, "", fmt.Errorf("Git resolved an unexpected commit")
	}
	if _, err := git("checkout", "--quiet", "--detach", "--no-recurse-submodules", commit); err != nil {
		return nil, "", err
	}
	p, err := load(tmp)
	return p, commit, err
}

func runPackCLI(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: bch pack add|list|remove|update")
	}
	operation := args[0]
	flags := flag.NewFlagSet("pack "+operation, flag.ContinueOnError)
	dir := flags.String("dir", defaultDir(), "client config directory")
	yes := flags.Bool("y", false, "skip confirmation")
	// Accept -y on either side of the source or id.
	var opts, positional []string
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "-y", "--y":
			opts = append(opts, args[i])
		case "-dir", "--dir":
			if i+1 >= len(args) {
				return fmt.Errorf("-dir requires a directory")
			}
			opts = append(opts, args[i:i+2]...)
			i++
		default:
			positional = append(positional, args[i])
		}
	}
	if err := flags.Parse(opts); err != nil {
		return err
	}
	if operation == "list" && len(positional) == 0 {
		return listPacks(*dir, func(s string) { fmt.Fprintln(out, s) })
	}
	if len(positional) != 1 {
		return fmt.Errorf("usage: bch pack add PATH|URL@REF, list, remove ID, or update ID")
	}
	arg := positional[0]
	source := arg
	var previous *packPin
	switch operation {
	case "remove":
		return changePack(*dir, arg, nil, packPin{}, nil)
	case "update":
		pins, err := readPackLock(*dir)
		if err != nil {
			return err
		}
		pin, ok := pins[arg]
		if !ok {
			return fmt.Errorf("pack %q is not installed", arg)
		}
		if pin.Source == "local" {
			return fmt.Errorf("local packs have no update source; remove and add again")
		}
		previous, source = &pin, pin.Source
	case "add":
	default:
		return fmt.Errorf("unknown pack operation %q", operation)
	}
	var p *pack
	var commit string
	var err error
	if _, statErr := os.Stat(source); operation == "add" && statErr == nil {
		p, err = loadPack(source)
		source = "local"
	} else if m := githubPack.FindStringSubmatch(source); m != nil {
		if err := os.MkdirAll(*dir, 0o700); err != nil {
			return err
		}
		source = "github.com/" + m[1] + "@" + m[2]
		p, commit, err = fetchPack(*dir, "https://github.com/"+m[1], m[2])
	} else {
		return fmt.Errorf("expected an existing directory or github.com/owner/repo@COMMIT_OR_TAG")
	}
	if err != nil {
		return err
	}
	if previous != nil && p.ID != arg {
		return fmt.Errorf("updated pack id %q does not match %q", p.ID, arg)
	}
	fmt.Fprintf(out, "%s %s (%s)\n", p.ID, p.Version, strings.Join(p.Kinds, ", "))
	if commit != "" {
		fmt.Fprintf(out, "Commit %s\n", commit)
	}
	for _, name := range slices.Sorted(maps.Keys(p.data)) {
		fmt.Fprintln(out, " ", name)
	}
	if !*yes {
		if !confirmInstall(in, out, "Install this pack?") {
			return nil
		}
	}
	return changePack(*dir, p.ID, p, p.pin(source, commit), previous)
}

func confirmInstall(in io.Reader, out io.Writer, prompt string) bool {
	fmt.Fprint(out, prompt+" [y/N] ")
	reply, _ := bufio.NewReader(in).ReadString(10)
	return strings.EqualFold(strings.TrimSpace(reply), "y")
}
