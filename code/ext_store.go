package main

import (
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

type extension struct {
	ID      string              `json:"id"`
	Name    string              `json:"name"`
	Version string              `json:"version"`
	Command map[string][]string `json:"command"`
	Caps    []string            `json:"capabilities"`
	data    map[string][]byte
}

func extensionChannel(s string) bool {
	return strings.HasPrefix(s, "#") && validName(s[1:], 1, 32, false)
}

func extensionCap(s string) bool {
	switch s {
	case "commands", "files", "transport", "ui:panel":
		return true
	}
	op, target, ok := strings.Cut(s, ":")
	return ok && (op == "read" || op == "send") && (target == "*" || extensionChannel(target))
}

func (e *extension) argv() []string {
	if argv := e.Command[runtime.GOOS]; len(argv) > 0 {
		return argv
	}
	return e.Command["default"]
}

func (e *extension) validate() error {
	if !packID.MatchString(e.ID) || !packText(e.Name) || len(e.Name) > 120 || !packVersion.MatchString(e.Version) {
		return fmt.Errorf("invalid extension id, name or version")
	}
	_, suffix, _ := strings.Cut(strings.SplitN(e.Version, "+", 2)[0], "-")
	for _, part := range strings.Split(suffix, ".") {
		if len(part) > 1 && part[0] == '0' && packNumeric.MatchString(part) {
			return fmt.Errorf("invalid version prerelease")
		}
	}
	if len(e.Command) == 0 {
		return fmt.Errorf("command is required")
	}
	if e.Caps == nil {
		return fmt.Errorf("capabilities must be an array")
	}
	for platform, argv := range e.Command {
		switch platform {
		case "darwin", "linux", "windows", "default":
		default:
			return fmt.Errorf("unknown platform %q", platform)
		}
		if len(argv) == 0 || len(argv) > 64 || !packPath(strings.TrimPrefix(argv[0], "./")) {
			return fmt.Errorf("invalid %s command", platform)
		}
		for _, arg := range argv {
			if arg != "" && !packText(arg) {
				return fmt.Errorf("invalid command argument")
			}
		}
	}
	seen := map[string]bool{}
	for _, cap := range e.Caps {
		if !extensionCap(cap) || seen[cap] {
			return fmt.Errorf("invalid or duplicate capability %q", cap)
		}
		seen[cap] = true
	}
	return nil
}

func loadExtension(dir string) (*extension, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	manifest, err := readInstallFile(root, "extension.json", 64<<10)
	if err != nil {
		return nil, err
	}

	e := &extension{data: map[string][]byte{}}
	if err := packJSON(manifest, e); err != nil {
		return nil, err
	}
	if err := e.validate(); err != nil {
		return nil, err
	}
	total := 0
	err = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == "." {
			return nil
		}
		if path == ".git" && d.IsDir() {
			return fs.SkipDir
		}
		if !filepath.IsLocal(filepath.FromSlash(path)) || strings.ContainsAny(path, "\\:") {
			return fmt.Errorf("invalid path %q", path)
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("expected a regular file: %q", path)
		}
		data, err := readInstallFile(root, path, 32<<20)
		if err != nil {
			return err
		}
		total += len(data)
		if total > 64<<20 || len(e.data) >= 2048 {
			return fmt.Errorf("extension exceeds installation limits")
		}
		e.data[path] = data
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !slices.Equal(manifest, e.data["extension.json"]) {
		return nil, fmt.Errorf("manifest changed while reading")
	}
	return e, nil
}

func (e *extension) payload() *pack {
	return &pack{packManifest: packManifest{ID: e.ID, Version: e.Version}, data: e.data}
}

func extensionDir(dir, id string) string { return filepath.Join(dir, "extensions", id) }

func installedExtension(dir, id string, pin packPin) (*extension, error) {
	if !packID.MatchString(id) || pin.ID != id {
		return nil, fmt.Errorf("invalid locked id")
	}
	path := extensionDir(dir, id)
	if info, err := os.Lstat(path); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("expected an installed directory")
	}
	if _, err := os.Lstat(filepath.Join(path, ".git")); !os.IsNotExist(err) {
		return nil, fmt.Errorf("unexpected Git metadata in installed directory")
	}
	e, err := loadExtension(path)
	if err != nil {
		return nil, err
	}
	if e.ID != id || e.Version != pin.Version || !maps.Equal(e.payload().pin("", "").Files, pin.Files) {
		return nil, fmt.Errorf("files differ from extensions.lock")
	}
	return e, nil
}

func extPolicyValid(policy string) bool {
	if policy == "any" || policy == "none" {
		return true
	}
	ids := strings.Split(policy, ",")
	return len(policy) <= 1024 && !slices.ContainsFunc(ids, func(id string) bool { return !packID.MatchString(id) })
}

func extAllowed(policy, id string) bool {
	return policy == "any" || (policy != "none" && policy != "" && slices.Contains(strings.Split(policy, ","), id))
}

func listExtensions(dir string, status func(string) string, print func(string)) error {
	pins, err := readInstallLock(dir, "extensions")
	if err != nil {
		return err
	}
	if len(pins) == 0 {
		print("No extensions installed.")
	}
	for _, id := range slices.Sorted(maps.Keys(pins)) {
		pin := pins[id]
		state := "enabled"
		if _, err := installedExtension(dir, id, pin); err != nil {
			state = fmt.Sprintf("refused (%q)", err.Error())
		} else if pin.Disabled {
			state = "disabled"
		} else if status != nil {
			state = status(id)
		}
		print(fmt.Sprintf("%q %s  %s", id, pin.Version, state))
	}
	return nil
}

func changeExtensionState(dir, op, id string) error {
	var enabled *bool
	if op != "remove" {
		v := op == "enable"
		enabled = &v
	}
	return changeInstall(dir, "extensions", id, nil, packPin{}, nil, enabled)
}

func runExtCLI(args []string, in io.Reader, out io.Writer) error {
	usage := fmt.Errorf("usage: bch ext add PATH|github.com/owner/repo@REF, list, or remove|update|enable|disable ID")
	if len(args) == 0 {
		return usage
	}
	dir, yes := defaultDir(), false
	var positional []string
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "-y":
			yes = true
		case "-dir":
			i++
			if i >= len(args) {
				return usage
			}
			dir = args[i]
		default:
			positional = append(positional, args[i])
		}
	}
	op := args[0]
	if op == "list" && len(positional) == 0 {
		return listExtensions(dir, nil, func(s string) { fmt.Fprintln(out, s) })
	}
	if len(positional) != 1 {
		return usage
	}
	source := positional[0]
	var previous *packPin
	var old *extension
	switch op {
	case "enable", "disable", "remove":
		return changeExtensionState(dir, op, source)
	case "update":
		pins, err := readInstallLock(dir, "extensions")
		if err != nil {
			return err
		}
		pin, ok := pins[source]
		if !ok {
			return fmt.Errorf("extension %q is not installed", source)
		}
		old, err = installedExtension(dir, source, pin)
		if err != nil {
			return err
		}
		previous, source = &pin, pin.Source
	case "add":
	default:
		return usage
	}
	var e *extension
	var err error
	var commit string
	if m := githubPack.FindStringSubmatch(source); m != nil {
		if err = os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		e, commit, err = fetchInstall(dir, "https://github.com/"+m[1], m[2], loadExtension)
	} else {
		source, err = filepath.Abs(source)
		if err == nil {
			e, err = loadExtension(source)
		}
	}
	if err != nil {
		return err
	}
	if old != nil && old.ID != e.ID {
		return fmt.Errorf("update changed extension id")
	}
	fmt.Fprintf(out, "%s %s\nCommand: %q\n", e.ID, e.Version, e.argv())
	if commit != "" {
		fmt.Fprintln(out, "Commit", commit)
	}
	added := false
	for _, cap := range e.Caps {
		prefix := ""
		if old != nil && !slices.Contains(old.Caps, cap) {
			prefix = "Added: "
			added = true
		}
		fmt.Fprintln(out, prefix+describeExtCap(cap))
	}
	if old != nil {
		for _, cap := range old.Caps {
			if !slices.Contains(e.Caps, cap) {
				fmt.Fprintln(out, "Removed: "+describeExtCap(cap))
			}
		}
	}
	if (!yes || added) && !confirmInstall(in, out, "Apply this extension change?") {
		return nil
	}
	return changeInstall(dir, "extensions", e.ID, e.payload(), e.payload().pin(source, commit), previous, nil)
}

func describeExtCap(cap string) string {
	switch cap {
	case "commands":
		return "Register slash commands"
	case "files":
		return "List files visible in the current channel"
	case "transport":
		return "Supply pinned TLS connection addresses"
	case "ui:panel":
		return "Request a panel (currently unused)"
	}
	verb, target, _ := strings.Cut(cap, ":")
	if target == "*" {
		target = "all eligible channels"
	}
	return fmt.Sprintf("%s messages in %s", map[string]string{"read": "Read", "send": "Send"}[verb], target)
}

func extensionPolicy(s string) string {
	if s == "" {
		return "any"
	}
	return s
}
