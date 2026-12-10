package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const extensionLineLimit = 64 << 10

type extHost struct {
	c         *client
	mu        sync.Mutex
	routesMu  sync.Mutex
	workers   sync.WaitGroup
	policy    string
	closed    bool
	processes map[string]*extProcess
	refused   map[string]string
	commands  map[string]extCommand
}

type extProcess struct {
	host     *extHost
	manifest *extension
	pin      packPin
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
	log      extLog
	limiter  *bucket
	run      *extRun // guarded by host.mu
	failed   bool    // guarded by host.mu
}

type extRun struct {
	process  *extProcess
	ctx      context.Context
	out      chan []byte
	routes   chan []string
	awaiting atomic.Bool
	cancel   context.CancelFunc
}

type extCommand struct {
	run  *extRun
	help string
}

type extLog struct {
	mu   sync.Mutex
	tail []byte
}

func (l *extLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	const limit = 8192
	if len(p) >= limit {
		l.tail = append(l.tail[:0], p[len(p)-limit:]...)
	} else {
		if drop := len(l.tail) + len(p) - limit; drop > 0 {
			l.tail = l.tail[:copy(l.tail, l.tail[drop:])]
		}
		l.tail = append(l.tail, p...)
	}
	return len(p), nil
}

func (l *extLog) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return string(l.tail)
}

type extRequest struct {
	ID      int64    `json:"id"`
	Op      string   `json:"op"`
	Channel string   `json:"channel"`
	Text    string   `json:"text"`
	Name    string   `json:"name"`
	Help    string   `json:"help"`
	Addrs   []string `json:"addrs"`
}

type extFrame map[string]any

func newExtHost(c *client) *extHost {
	return &extHost{c: c, processes: map[string]*extProcess{}, refused: map[string]string{}, commands: map[string]extCommand{}}
}

func (h *extHost) configure(policy string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.policy = policy
	pins, err := readInstallLock(h.c.dir, "extensions")
	if err != nil {
		h.c.sys(fmt.Sprintf("extensions refused: %q", err.Error()))
	}
	clear(h.refused)
	for id, p := range h.processes {
		pin, ok := pins[id]
		if !ok || pin.Disabled || !extAllowed(policy, id) || !maps.Equal(pin.Files, p.pin.Files) {
			p.cancel()
			delete(h.processes, id)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(pins)) {
		pin := pins[id]
		if pin.Disabled || !extAllowed(policy, id) {
			continue
		}
		e, err := installedExtension(h.c.dir, id, pin)
		if err == nil && len(e.argv()) == 0 {
			err = fmt.Errorf("no command for this platform")
		}
		if err != nil {
			h.refused[id] = err.Error()
			if p := h.processes[id]; p != nil {
				p.cancel()
				delete(h.processes, id)
			}
			h.c.sys(fmt.Sprintf("extension %q refused: %q", id, err.Error()))
			continue
		}
		if h.processes[id] != nil {
			continue
		}
		e.data = nil // running instances need the manifest and pinned hashes only
		ctx, cancel := context.WithCancel(context.Background())
		p := &extProcess{host: h, manifest: e, pin: pin, ctx: ctx, cancel: cancel, done: make(chan struct{}), limiter: newBucket(5, 10)}
		h.processes[id] = p
		h.workers.Add(1)
		go func() { defer h.workers.Done(); p.supervise() }()
	}
}

func (h *extHost) close() {
	h.mu.Lock()
	h.closed = true
	processes := slices.Collect(maps.Values(h.processes))
	for _, p := range processes {
		p.cancel()
	}
	h.mu.Unlock()
	h.workers.Wait()
}

func (p *extProcess) supervise() {
	defer close(p.done)
	for attempt := 0; attempt <= 3; attempt++ {
		if p.ctx.Err() != nil {
			return
		}
		if _, err := installedExtension(p.host.c.dir, p.manifest.ID, p.pin); err != nil {
			fmt.Fprintf(&p.log, "extension refused: %q\n", err.Error())
			break
		}
		if err := p.execute(); err != nil {
			fmt.Fprintln(&p.log, err)
		}
		if attempt == 3 {
			break
		}
		timer := time.NewTimer(time.Duration(1<<attempt) * 250 * time.Millisecond)
		select {
		case <-p.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
	p.host.mu.Lock()
	p.failed = true
	p.host.mu.Unlock()
}

func (p *extProcess) execute() error {
	ctx, cancel := context.WithCancel(p.ctx)
	defer cancel()
	e := p.manifest
	dir, err := filepath.Abs(extensionDir(p.host.c.dir, e.ID))
	if err != nil {
		return err
	}
	argv := e.argv()
	path := argv[0]
	if strings.Contains(path, "/") {
		path = filepath.Join(dir, filepath.FromSlash(path))
	} else {
		path, err = exec.LookPath(path)
		if err != nil {
			return err
		}
	}
	cmd := exec.CommandContext(ctx, path, argv[1:]...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "BCH_EXTENSION_ID=" + e.ID}
	if runtime.GOOS == "windows" {
		// Winsock, temporary files and PATH lookups fail without these.
		for _, k := range []string{"SystemRoot", "USERPROFILE", "TEMP", "TMP", "PATHEXT"} {
			cmd.Env = append(cmd.Env, k+"="+os.Getenv(k))
		}
	}
	cmd.WaitDelay = time.Second
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	defer stdout.Close()
	cmd.Stderr = &p.log
	release, err := startExtensionProcess(cmd)
	if err != nil {
		return err
	}
	stopRead := context.AfterFunc(ctx, func() { stdout.Close() })
	defer stopRead()
	r := &extRun{process: p, ctx: ctx, out: make(chan []byte, 32), routes: make(chan []string, 1), cancel: cancel}
	r.queue(extFrame{"type": "hello", "protocol": 1, "id": e.ID, "caps": append([]string{}, e.Caps...)})
	h := p.host
	h.mu.Lock()
	p.run = r
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		p.run = nil
		maps.DeleteFunc(h.commands, func(_ string, cmd extCommand) bool { return cmd.run == r })
		h.mu.Unlock()
	}()
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		defer stdin.Close()
		for {
			select {
			case <-ctx.Done():
				return
			case data := <-r.out:
				if _, err := stdin.Write(data); err != nil {
					cancel()
					return
				}
			}
		}
	}()
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 4096), extensionLineLimit+1)
	for scanner.Scan() {
		var req extRequest
		if len(scanner.Bytes()) > extensionLineLimit {
			break
		}
		if json.Unmarshal(scanner.Bytes(), &req) != nil {
			r.reply(req.ID, "invalid", "expected a JSON request", nil)
			continue
		}
		if !p.limiter.take(1) {
			r.reply(req.ID, "limit", "request rate exceeded", nil)
			continue
		}
		if req.Op == "routes" {
			if !r.has("transport") {
				r.reply(req.ID, "capability", "transport capability required", nil)
				continue
			}
			if !r.awaiting.CompareAndSwap(true, false) {
				r.reply(req.ID, "invalid", "no routes request pending", nil)
				continue
			}
			select {
			case r.routes <- validExtensionRoutes(req.Addrs):
			default:
			}
			continue
		}
		select {
		case h.c.events <- Msg{T: "_extension", extAction: func() { h.handle(r, req) }}:
		case <-ctx.Done():
		default:
			r.reply(req.ID, "limit", "client is busy", nil)
		}
	}
	cancel()
	// Closing stdin also unblocks a writer when the child left descendants
	// holding its pipe open.
	stdin.Close()
	<-writerDone
	release()
	waitErr := cmd.Wait()
	if err := scanner.Err(); err != nil && ctx.Err() != nil && p.ctx.Err() == nil {
		return fmt.Errorf("extension stdout: %w", err)
	}
	if waitErr != nil && p.ctx.Err() == nil {
		return fmt.Errorf("extension exited: %w", waitErr)
	}
	return nil
}

func (r *extRun) queue(frame extFrame) bool {
	data, err := json.Marshal(frame)
	if err != nil || len(data) > extensionLineLimit {
		return false
	}
	select {
	case r.out <- append(data, 10):
		return true
	default:
		return false
	}
}

func (r *extRun) has(cap string) bool { return slices.Contains(r.process.manifest.Caps, cap) }

func (r *extRun) covers(op, channel string, encrypted bool) bool {
	if !extensionChannel(channel) {
		return false
	}
	return r.has(op+":"+channel) || (!encrypted && r.has(op+":*"))
}

func (r *extRun) reply(id int64, code, message string, extra extFrame) {
	frame := extFrame{"id": id}
	if code != "" {
		frame["error"], frame["message"] = code, message
		if code == "capability" {
			fmt.Fprintf(&r.process.log, "capability: %s\n", message)
		}
	} else {
		frame["ok"] = true
		maps.Copy(frame, extra)
	}
	if !r.queue(frame) {
		r.cancel()
	}
}

func (h *extHost) handle(r *extRun, q extRequest) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := r.process
	if p.run != r || r.ctx.Err() != nil || h.processes[p.manifest.ID] != p {
		return
	}
	c := h.c
	switch q.Op {
	case "send":
		if !r.covers("send", q.Channel, false) {
			r.reply(q.ID, "capability", "send capability does not cover this channel", nil)
			return
		}
		ch := c.chanByName(strings.TrimPrefix(q.Channel, "#"))
		if ch == nil || ch.kind == "dm" {
			r.reply(q.ID, "invalid", "channel unavailable", nil)
			return
		}
		if err := c.sendChannelText(ch, q.Text, 0); err != nil {
			r.reply(q.ID, "send", err.Error(), nil)
			return
		}
	case "register_command":
		if !r.has("commands") {
			r.reply(q.ID, "capability", "commands capability required", nil)
			return
		}
		alias := slices.ContainsFunc(c.packs, func(p *pack) bool { return p.aliases[q.Name] != "" })
		if !validName(q.Name, 1, 40, false) || len(q.Help) > 200 || (q.Help != "" && !packText(q.Help)) || isBuiltin(q.Name) || alias || h.commands[q.Name].run != nil || q.Name[0] < 'a' || q.Name[0] > 'z' {
			r.reply(q.ID, "conflict", "invalid or unavailable command name", nil)
			return
		}
		if len(h.commands) >= 128 {
			r.reply(q.ID, "limit", "command limit reached", nil)
			return
		}
		h.commands[q.Name] = extCommand{run: r, help: q.Help}
	case "print":
		if len(q.Text) > 1024 || !packText(q.Text) {
			r.reply(q.ID, "invalid", "expected a plain text line of at most 1024 bytes", nil)
			return
		}
		c.sys(p.manifest.ID + ": " + q.Text)
	case "files":
		if !r.has("files") {
			r.reply(q.ID, "capability", "files capability required", nil)
			return
		}
		ids := []int64{}
		if c.active != nil && c.active.kind != "dm" {
			ids = slices.Sorted(maps.Keys(c.active.files))
			ids = ids[max(0, len(ids)-100):]
		}
		r.reply(q.ID, "", "", extFrame{"files": ids})
		return
	default:
		r.reply(q.ID, "capability", "operation is unavailable", nil)
		return
	}
	r.reply(q.ID, "", "", nil)
}

func (h *extHost) message(channel, from, text string, ts int64, encrypted bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, p := range h.processes {
		if r := p.run; r != nil && r.ctx.Err() == nil && r.covers("read", channel, encrypted) {
			r.queue(extFrame{"type": "msg", "channel": channel, "from": from, "text": text, "ts": ts})
		}
	}
}

func (h *extHost) command(name, args, channel string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.commands[name].run
	if r == nil || r.ctx.Err() != nil {
		return false
	}
	frame := extFrame{"type": "command", "name": name, "args": args, "channel": channel}
	if r.has("transport") {
		frame["hub_addrs"] = h.hubAddresses()
	}
	if !r.queue(frame) {
		h.c.sys("extension command could not be delivered")
	}
	return true
}

func (h *extHost) commandHelp(topic string) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var lines []string
	for _, name := range slices.Sorted(maps.Keys(h.commands)) {
		cmd := h.commands[name]
		if cmd.run.ctx.Err() == nil && (topic == "" || topic == name) {
			line := "/" + name + " (" + cmd.run.process.manifest.ID + ")"
			if cmd.help != "" {
				line += "  " + cmd.help
			}
			lines = append(lines, line)
		}
	}
	return lines
}

func validExtensionRoutes(addrs []string) []string {
	var valid []string
	for _, addr := range addrs {
		host, port, err := net.SplitHostPort(addr)
		n, portErr := strconv.Atoi(port)
		if err == nil && portErr == nil && n > 0 && n <= 65535 && host != "" && len(addr) <= 300 && packText(host) && !strings.ContainsAny(host, " /\\@?#") && !slices.Contains(valid, addr) {
			valid = append(valid, addr)
			if len(valid) == 8 {
				break
			}
		}
	}
	return valid
}

func (h *extHost) hubAddresses() []string {
	return append([]string{}, validExtensionRoutes(append([]string{h.c.tcpAddr}, h.c.snapshot().HubAddrs...))...)
}

func (h *extHost) routes() []string {
	h.routesMu.Lock()
	defer h.routesMu.Unlock()
	frame := extFrame{"type": "routes", "hub_addrs": h.hubAddresses()}
	h.mu.Lock()
	var waiting []*extRun
	for _, id := range slices.Sorted(maps.Keys(h.processes)) {
		p := h.processes[id]
		if r := p.run; r != nil && r.ctx.Err() == nil && r.has("transport") && r.awaiting.CompareAndSwap(false, true) {
			if r.queue(frame) {
				waiting = append(waiting, r)
			} else {
				r.awaiting.Store(false)
			}
		}
	}
	h.mu.Unlock()
	if len(waiting) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var addrs []string
	for _, r := range waiting {
		select {
		case addr := <-r.routes:
			if r.ctx.Err() == nil {
				addrs = append(addrs, addr...)
			}
		case <-ctx.Done():
			// Restart an unresponsive provider so a late answer cannot satisfy a later request.
			r.cancel()
		}
	}
	return addrs[:min(len(addrs), maxHubAddrs)]
}

func (c *client) extensionCommand(args []string) {
	h := c.extensions
	if h == nil {
		return
	}
	var err error
	switch {
	case len(args) == 0 || (len(args) == 1 && args[0] == "list"):
		err = listExtensions(c.dir, func(id string) string {
			h.mu.Lock()
			defer h.mu.Unlock()
			switch {
			case h.policy == "":
				return "waiting for hub policy"
			case !extAllowed(h.policy, id):
				return "blocked by hub policy"
			case h.refused[id] != "":
				return fmt.Sprintf("refused (%q)", h.refused[id])
			case h.processes[id] != nil && h.processes[id].failed:
				return "failed"
			case h.processes[id] != nil && h.processes[id].run != nil:
				return "running"
			default:
				return "enabled"
			}
		}, c.sys)
	case len(args) == 2 && slices.Contains([]string{"enable", "disable", "remove"}, args[0]):
		if args[0] == "remove" {
			h.mu.Lock()
			p := h.processes[args[1]]
			if p != nil {
				p.cancel()
				delete(h.processes, args[1])
			}
			h.mu.Unlock()
			if p != nil {
				<-p.done
			}
		}
		err = changeExtensionState(c.dir, args[0], args[1])
		h.configure(h.policy)
	case len(args) == 2 && args[0] == "log":
		h.mu.Lock()
		p := h.processes[args[1]]
		h.mu.Unlock()
		if p == nil {
			c.sys("no extension log available")
			return
		}
		for _, line := range strings.Split(strings.TrimSpace(p.log.text()), "\n") {
			if line != "" {
				c.sys(strconv.QuoteToGraphic(line))
			}
		}
	default:
		c.sys("/ext list | enable ID | disable ID | remove ID | log ID")
	}
	if err != nil {
		c.sys(fmt.Sprintf("extension: %q", err.Error()))
	}
}
