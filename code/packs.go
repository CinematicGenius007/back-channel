package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	packFileLimit = 256 << 10
	packSizeLimit = 2 << 20
)

var (
	packID        = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	packVersion   = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-([0-9A-Za-z-]+)(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
	packColor     = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	packNumeric   = regexp.MustCompile(`^[0-9]+$`)
	packComponent = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]*$`)
)

type packManifest struct {
	ID      string   `json:"id"`
	Version string   `json:"version"`
	Name    string   `json:"name"`
	Kind    string   `json:"kind,omitempty"`
	Kinds   []string `json:"kinds,omitempty"`
	Files   []string `json:"files"`
}

type pack struct {
	packManifest
	data                      map[string][]byte
	look                      *theme
	aliases, snippets, preset map[string]string
}

func packJSON(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("expected UTF-8 JSON")
	}
	if err := checkPackJSON(json.NewDecoder(bytes.NewReader(data)), 0); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("expected one JSON value")
	}
	return nil
}

func checkPackJSON(d *json.Decoder, depth int) error {
	if depth > 16 {
		return fmt.Errorf("JSON nested too deeply")
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			name := strings.ToLower(key.(string))
			if seen[name] {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[name] = true
			if err := checkPackJSON(d, depth+1); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for d.More() {
			if err := checkPackJSON(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = d.Token()
	return err
}

func packText(s string) bool {
	return strings.TrimSpace(s) != "" && strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	}) < 0
}

func packPath(s string) bool {
	if s == "." || !fs.ValidPath(s) {
		return false
	}
	for _, part := range strings.Split(s, "/") {
		if !packComponent.MatchString(part) || strings.HasSuffix(part, ".") {
			return false
		}
	}
	return filepath.IsLocal(filepath.FromSlash(s))
}

func readPackFile(root *os.Root, name string) ([]byte, error) {
	return readInstallFile(root, name, packFileLimit)
}

func readInstallFile(root *os.Root, name string, limit int64) ([]byte, error) {
	size := fmt.Sprintf("%d bytes", limit)
	if limit == packFileLimit {
		size = "256 KiB"
	}
	info, err := root.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("expected a regular file of at most %s", size)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file exceeds %s", size)
	}
	return data, err
}

func loadPack(dir string) (*pack, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	data, err := readPackFile(root, "pack.json")
	if err != nil {
		return nil, fmt.Errorf("pack.json: %w", err)
	}
	p := &pack{data: map[string][]byte{"pack.json": data}}
	if err := packJSON(data, &p.packManifest); err != nil {
		return nil, fmt.Errorf("pack.json: %w", err)
	}
	if !packID.MatchString(p.ID) || !packText(p.Name) || len(p.Name) > 80 {
		return nil, fmt.Errorf("invalid pack id or name")
	}
	if !packVersion.MatchString(p.Version) {
		return nil, fmt.Errorf("invalid semantic version")
	}
	pre, _, _ := strings.Cut(p.Version, "+")
	if _, pre, ok := strings.Cut(pre, "-"); ok {
		for _, part := range strings.Split(pre, ".") {
			if len(part) > 1 && part[0] == '0' && packNumeric.MatchString(part) {
				return nil, fmt.Errorf("invalid semantic version prerelease")
			}
		}
	}
	if p.Kind != "" && p.Kinds == nil {
		p.Kinds = []string{p.Kind}
	} else if p.Kind != "" || len(p.Kinds) == 0 {
		return nil, fmt.Errorf("specify kind or kinds")
	}
	total := len(data)
	paths := map[string]bool{"pack.json": true}
	for _, name := range p.Files {
		folded := strings.ToLower(name)
		if !packPath(name) || paths[folded] {
			return nil, fmt.Errorf("invalid or duplicate pack path %q", name)
		}
		paths[folded] = true
		data, err := readPackFile(root, filepath.FromSlash(name))
		if err != nil {
			return nil, fmt.Errorf("%q: %w", name, err)
		}
		total += len(data)
		if total > packSizeLimit {
			return nil, fmt.Errorf("pack exceeds 2 MiB")
		}
		p.data[name] = data
	}
	used := map[string]bool{"pack.json": true}
	for _, kind := range p.Kinds {
		name := kind + ".json"
		switch kind {
		case "theme", "aliases", "snippets", "preset", "sounds":
		default:
			return nil, fmt.Errorf("unknown pack kind %q", kind)
		}
		if used[name] || p.data[name] == nil {
			return nil, fmt.Errorf("missing or duplicate %s", name)
		}
		used[name] = true
		if err := p.loadKind(kind, p.data[name], used); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	for name := range p.data {
		if !used[name] {
			return nil, fmt.Errorf("unused pack file %q", name)
		}
	}
	return p, nil
}

func (p *pack) loadKind(kind string, data []byte, used map[string]bool) error {
	if kind == "theme" {
		return p.loadTheme(data)
	}
	values := map[string]string{}
	if err := packJSON(data, &values); err != nil {
		return err
	}
	if values == nil {
		return fmt.Errorf("expected a JSON object")
	}
	for name, value := range values {
		if !packID.MatchString(name) || !packText(value) {
			return fmt.Errorf("invalid name or value for %q", name)
		}
		switch kind {
		case "aliases":
			if isBuiltin(name) || packNumeric.MatchString(name) {
				return fmt.Errorf("alias %q shadows a built-in command", name)
			}
			// Keep shortcuts away from commands that change hub state, send
			// data, access files, or invoke the OS. Targets are always built-ins.
			target, _, _ := strings.Cut(value, " ")
			switch target {
			case "/channels", "/c", "/who", "/members", "/find", "/snippet":
			default:
				return fmt.Errorf("alias %q must target an allowed built-in command", name)
			}
		case "preset":
			if (name != "mouse" && name != "typing") || (value != "on" && value != "off") {
				return fmt.Errorf("unsupported preset value for %q", name)
			}
		case "sounds":
			ext := strings.ToLower(filepath.Ext(value))
			if p.data[value] == nil || (ext != ".wav" && ext != ".ogg" && ext != ".mp3") {
				return fmt.Errorf("sound %q must name a listed WAV, Ogg or MP3 file", name)
			}
			used[value] = true
		}
	}
	switch kind {
	case "aliases":
		p.aliases = values
	case "snippets":
		p.snippets = values
	case "preset":
		p.preset = values
	}
	return nil
}

func (p *pack) loadTheme(data []byte) error {
	var tokens map[string]json.RawMessage
	if err := packJSON(data, &tokens); err != nil {
		return err
	}
	if tokens == nil || p.ID == "reset" {
		return fmt.Errorf("expected a theme object and a selectable id")
	}
	for _, t := range builtinThemes {
		if p.ID == t.id || p.ID == strings.ToLower(strings.ReplaceAll(t.name, " ", "-")) {
			return fmt.Errorf("theme id %q shadows a built-in theme", p.ID)
		}
	}
	t := *builtinThemes[0]
	t.id, t.name = p.ID, p.Name
	colors := map[string]*colorV{
		"bg": &t.bg, "panel": &t.panel, "ink": &t.ink, "copy": &t.copy,
		"muted": &t.muted, "rule": &t.rule, "sig": &t.sig, "sigText": &t.sigText,
		"sigInk": &t.sigInk, "warn": &t.warn, "danger": &t.danger,
	}
	for name, raw := range tokens {
		if name == "nicks" {
			var nicks []string
			if json.Unmarshal(raw, &nicks) != nil || len(nicks) != len(t.nicks) {
				return fmt.Errorf("nicks must contain eight colours")
			}
			for i, value := range nicks {
				if !packColor.MatchString(value) {
					return fmt.Errorf("invalid colour nicks[%d]: expected #RRGGBB", i)
				}
				t.nicks[i] = hexColor(value)
			}
			continue
		}
		color := colors[name]
		if color == nil {
			return fmt.Errorf("unknown theme token %q", name)
		}
		var value string
		if json.Unmarshal(raw, &value) != nil || !packColor.MatchString(value) {
			return fmt.Errorf("invalid colour for %q: expected #RRGGBB", name)
		}
		*color = hexColor(value)
	}
	p.look = &t
	return nil
}
