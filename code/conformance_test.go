package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The conformance suite: scripted exchanges with a real hub, kept as JSON in
// conformance/ so that any client implementation can replay them. This file is the Go
// runner. The Rust runner in client/bch-core replays the same files against a `bch serve`
// built from the same commit, and the two must agree on every step. The format is
// described in conformance/README.md.

type confScript struct {
	Name  string     `json:"name"`
	Ref   string     `json:"ref"`
	Steps []confStep `json:"steps"`
}

type confStep struct {
	Open   string            `json:"open,omitempty"`   // connection name: dial the chat port
	Close  string            `json:"close,omitempty"`  // connection name
	Send   string            `json:"send,omitempty"`   // connection name; writes Frame
	Expect string            `json:"expect,omitempty"` // connection name; reads until a frame matches Frame
	None   string            `json:"none,omitempty"`   // connection name; no frame matching Frame within MS
	Frame  json.RawMessage   `json:"frame,omitempty"`
	Raw    string            `json:"raw,omitempty"`  // expect: keep the matched line's bytes under this name
	Same   []string          `json:"same,omitempty"` // two names kept with raw; their bytes must be equal
	Save   map[string]string `json:"save,omitempty"` // var -> dotted path in the matched frame or JSON reply
	MS     int               `json:"ms,omitempty"`
	HTTP   *confHTTP         `json:"http,omitempty"`
	Note   string            `json:"note,omitempty"`
}

type confHTTP struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Auth   string          `json:"auth,omitempty"` // session; sent as Authorization: Bearer
	Body   string          `json:"body,omitempty"`
	Status int             `json:"status"`
	JSON   json.RawMessage `json:"json,omitempty"`  // partial match of a JSON reply
	Equal  *string         `json:"equal,omitempty"` // the reply body, exactly
}

const confTimeout = 5 * time.Second

func TestConformance(t *testing.T) {
	files, err := filepath.Glob("conformance/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no conformance scripts: %v", err)
	}
	sort.Strings(files)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var sc confScript
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&sc); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		t.Run(strings.TrimSuffix(filepath.Base(f), ".json"), func(t *testing.T) {
			th := startHub(t)
			runConf(t, th, sc)
		})
	}
}

type confConn struct {
	c net.Conn
	r *bufio.Reader
}

func runConf(t *testing.T, th *testHub, sc confScript) {
	vars := map[string]string{
		"owner_pass": th.pass,
		"http":       fmt.Sprintf("127.0.0.1:%d", th.port+1),
	}
	conns := map[string]*confConn{}
	raws := map[string][]byte{}
	t.Cleanup(func() {
		for _, c := range conns {
			c.c.Close()
		}
	})
	for i, st := range sc.Steps {
		where := fmt.Sprintf("step %d", i+1)
		if st.Note != "" {
			where += " (" + st.Note + ")"
		}
		switch {
		case st.Open != "":
			c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", th.port))
			if err != nil {
				t.Fatalf("%s: %v", where, err)
			}
			conns[st.Open] = &confConn{c: c, r: bufio.NewReaderSize(c, 1<<20)}
		case st.Close != "":
			conns[st.Close].c.Close()
			delete(conns, st.Close)
		case st.Send != "":
			line := confSubst(t, where, st.Frame, vars)
			if _, err := conns[st.Send].c.Write(append(line, '\n')); err != nil {
				t.Fatalf("%s: send: %v", where, err)
			}
		case st.Expect != "":
			want := confDecode(t, where, confSubst(t, where, st.Frame, vars))
			cc := conns[st.Expect]
			var seen []string
			deadline := time.Now().Add(confTimeout)
			for {
				line, got, ok := confRead(cc, deadline)
				if !ok {
					t.Fatalf("%s: no frame matching %s on %q; saw:\n%s", where, st.Frame, st.Expect, strings.Join(seen, "\n"))
				}
				seen = append(seen, string(line))
				if confMatch(want, got) {
					if st.Raw != "" {
						raws[st.Raw] = line
					}
					confSave(t, where, st.Save, got, vars)
					break
				}
			}
		case st.None != "":
			want := confDecode(t, where, confSubst(t, where, st.Frame, vars))
			ms := st.MS
			if ms == 0 {
				ms = 300
			}
			deadline := time.Now().Add(time.Duration(ms) * time.Millisecond)
			for {
				line, got, ok := confRead(conns[st.None], deadline)
				if !ok {
					break
				}
				if confMatch(want, got) {
					t.Fatalf("%s: unexpected frame on %q: %s", where, st.None, line)
				}
			}
		case len(st.Same) == 2:
			a, b := raws[st.Same[0]], raws[st.Same[1]]
			if a == nil || b == nil || !bytes.Equal(a, b) {
				t.Fatalf("%s: %s and %s differ:\n%s\n%s", where, st.Same[0], st.Same[1], a, b)
			}
		case st.HTTP != nil:
			confDoHTTP(t, where, st, vars)
		default:
			t.Fatalf("%s: empty step", where)
		}
	}
}

// confRead reads one line before the deadline. ok is false on timeout or close.
func confRead(cc *confConn, deadline time.Time) ([]byte, any, bool) {
	cc.c.SetReadDeadline(deadline)
	line, err := cc.r.ReadBytes('\n')
	if err != nil {
		return nil, nil, false
	}
	line = bytes.TrimRight(line, "\r\n")
	var v any
	if json.Unmarshal(line, &v) != nil {
		return line, nil, true
	}
	return line, v, true
}

func confDoHTTP(t *testing.T, where string, st confStep, vars map[string]string) {
	h := st.HTTP
	path := confSubstStr(t, where, h.Path, vars)
	req, err := http.NewRequest(h.Method, "http://"+vars["http"]+path, strings.NewReader(confSubstStr(t, where, h.Body, vars)))
	if err != nil {
		t.Fatalf("%s: %v", where, err)
	}
	if h.Auth != "" {
		req.Header.Set("Authorization", "Bearer "+confSubstStr(t, where, h.Auth, vars))
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s: %v", where, err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != h.Status {
		t.Fatalf("%s: HTTP %d, want %d: %s", where, res.StatusCode, h.Status, body)
	}
	if h.Equal != nil && string(body) != confSubstStr(t, where, *h.Equal, vars) {
		t.Fatalf("%s: body %q, want %q", where, body, *h.Equal)
	}
	if len(h.JSON) > 0 || len(st.Save) > 0 {
		var got any
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("%s: reply is not JSON: %s", where, body)
		}
		if len(h.JSON) > 0 && !confMatch(confDecode(t, where, confSubst(t, where, h.JSON, vars)), got) {
			t.Fatalf("%s: reply %s does not match %s", where, body, h.JSON)
		}
		confSave(t, where, st.Save, got, vars)
	}
}

var confVarRE = regexp.MustCompile(`\$\{([a-z0-9_]+)\}`)
var confNumRE = regexp.MustCompile(`^#\{([a-z0-9_]+)\}$`)

func confSubstStr(t *testing.T, where, s string, vars map[string]string) string {
	return confVarRE.ReplaceAllStringFunc(s, func(m string) string {
		k := m[2 : len(m)-1]
		v, ok := vars[k]
		if !ok {
			t.Fatalf("%s: ${%s} is not set", where, k)
		}
		return v
	})
}

// confSubst replaces ${var} in every string of a JSON value.
func confSubst(t *testing.T, where string, raw json.RawMessage, vars map[string]string) []byte {
	v := confDecode(t, where, raw)
	var walk func(any) any
	walk = func(x any) any {
		switch x := x.(type) {
		case string:
			if m := confNumRE.FindStringSubmatch(x); m != nil { // "#{id}": the value as JSON, not a string
				return json.RawMessage(confSubstStr(t, where, "${"+m[1]+"}", vars))
			}
			return confSubstStr(t, where, x, vars)
		case map[string]any:
			for k, e := range x {
				x[k] = walk(e)
			}
		case []any:
			for i, e := range x {
				x[i] = walk(e)
			}
		}
		return x
	}
	b, _ := json.Marshal(walk(v))
	return b
}

func confDecode(t *testing.T, where string, b []byte) any {
	var v any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		t.Fatalf("%s: bad JSON %s: %v", where, b, err)
	}
	return v
}

// confMatch: every key of an expected object is present in got and matches; the
// string "*" matches any value that is present; "!" as a value requires the key to be
// absent; an expected array matches when each of its elements matches some element of
// got's array; numbers compare by value.
func confMatch(want, got any) bool {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			return false
		}
		for k, wv := range w {
			gv, present := g[k]
			if wv == "!" {
				if present {
					return false
				}
				continue
			}
			if !present || !confMatch(wv, gv) {
				return false
			}
		}
		return true
	case []any:
		g, ok := got.([]any)
		if !ok {
			return false
		}
		for _, we := range w {
			found := false
			for _, ge := range g {
				if confMatch(we, ge) {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		return true
	case string:
		if w == "*" {
			return true
		}
		g, ok := got.(string)
		return ok && g == w
	case json.Number:
		wf, _ := w.Float64()
		g, ok := got.(float64)
		return ok && g == wf
	default:
		return want == got
	}
}

func confSave(t *testing.T, where string, save map[string]string, got any, vars map[string]string) {
	for name, path := range save {
		v := got
		for _, p := range strings.Split(path, ".") {
			switch x := v.(type) {
			case map[string]any:
				v = x[p]
			case []any:
				i, err := strconv.Atoi(p)
				if err != nil || i >= len(x) {
					t.Fatalf("%s: save %s: no %s", where, name, path)
				}
				v = x[i]
			default:
				t.Fatalf("%s: save %s: no %s", where, name, path)
			}
		}
		switch x := v.(type) {
		case string:
			vars[name] = x
		case float64:
			vars[name] = strconv.FormatFloat(x, 'f', -1, 64)
		case nil:
			t.Fatalf("%s: save %s: no %s", where, name, path)
		default:
			b, _ := json.Marshal(x)
			vars[name] = string(b)
		}
	}
}
