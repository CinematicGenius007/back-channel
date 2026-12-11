package main

// The client side of the local archive (archive.go): what gets archived and when, loading
// history into a channel at start and on demand, offline start, retention sweeps, and the
// /archive, /export and /find all commands. Everything here runs on the UI goroutine.
// There is no timer: records are written as frames arrive, and sweeps run at start-up
// and when a retention setting changes.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// archive returns this hub's archive, making the archive key on first use. nil means the
// archive can't be used right now; the reason has been shown once.
func (c *client) archive() *archStore {
	if c.dir == "" { // a client without a data directory (some tests) keeps no archive
		return nil
	}
	cfg := c.snapshot()
	id := archiveHubID(cfg.FP, c.tcpAddr)
	if s := c.archs[id]; s != nil {
		return s
	}
	key, err := hex.DecodeString(cfg.ArchiveKey)
	if err != nil || len(key) != 32 {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			c.archFail(err)
			return nil
		}
		c.update(func(cf *Config) { cf.ArchiveKey = hex.EncodeToString(key) })
	}
	base := filepath.Join(c.dir, "archive")
	sum := sha256.Sum256(key)
	keyID := hex.EncodeToString(sum[:8])
	if b, err := os.ReadFile(filepath.Join(base, "key.id")); err == nil && strings.TrimSpace(string(b)) != keyID {
		// Sealed under a key this device no longer has (secrets.bin was lost or copied in
		// from another machine). Nothing in it can be opened; move it aside, keep going.
		aside := base + "-unreadable-" + time.Now().Format("20060102-150405")
		if os.Rename(base, aside) == nil {
			c.sys("the local archive was sealed with a key this device no longer has; moved to " + aside)
		}
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		c.archFail(err)
		return nil
	}
	if _, err := os.Stat(filepath.Join(base, "key.id")); err != nil {
		os.WriteFile(filepath.Join(base, "key.id"), []byte(keyID+"\n"), 0o600)
	}
	s, err := openArchStore(filepath.Join(base, id), key)
	if err != nil {
		c.archFail(err)
		return nil
	}
	if c.archs == nil {
		c.archs = map[string]*archStore{}
	}
	c.archs[id] = s
	return s
}

// archFail reports an archive error once per run; chat keeps working without it.
func (c *client) archFail(err error) {
	if c.archWarned {
		return
	}
	c.archWarned = true
	c.sys("local archive unavailable: " + err.Error())
}

// archKeep is a channel's retention: forever (the default), 90d, 30d or off.
func (c *client) archKeep(name string) string {
	cfg := c.snapshot()
	return archKeepIn(cfg.pref("archive"), name)
}

func archKeepIn(raw json.RawMessage, name string) string {
	var m map[string]string
	json.Unmarshal(raw, &m)
	if v := m[strings.ToLower(name)]; validKeep(v) {
		return v
	}
	return "forever"
}

// archives says whether messages in ch are written to the archive. Self-destruct
// channels never are, nor v1 hubs (one unnamed channel).
func (c *client) archives(ch *chanState) bool {
	return ch != nil && !c.legacy && ch.name != "…" && ch.name != "" && ch.expire == 0 && c.archKeep(ch.name) != "off"
}

// archiveMsg writes one msg or file frame after it has been decrypted: text and name are
// the plaintext. A msg is stored without its epoch; a file keeps it, because /get still
// downloads the hub's ciphertext and needs to know which key opens it.
func (c *client) archiveMsg(ch *chanState, m Msg, text, name string) {
	if m.ID <= 0 || !c.archives(ch) {
		return
	}
	s := c.archive()
	if s == nil {
		return
	}
	if cut, _ := keepCutoff(c.archKeep(ch.name), time.Now()); m.TS < cut {
		return // replayed history older than this channel's retention
	}
	rec := Msg{T: m.T, Ch: ch.name, ID: m.ID, Seq: m.Seq, TS: m.TS, From: m.From, Device: m.Device, Bot: m.Bot, Sig: m.Sig}
	if m.T == "msg" {
		rec.Text = text
		rec.Re = m.Re
		if ch.isPeers() && ch.e2e && m.Sig != "" {
			rec.Epoch = m.Epoch
			rec.WireText = m.Text
		}
	} else {
		rec.Name, rec.Size, rec.FID, rec.Sha, rec.Epoch = name, m.Size, m.FID, m.Sha, m.Epoch
		if ch.isPeers() && ch.e2e && m.T == "fileoffer" && m.Sig != "" {
			rec.WireName = m.Name
		}
	}
	s.bind(ch.name, ch.uid) // drops an older channel's records under this name
	if _, err := s.add(ch.name, ch.kind, ch.e2e, rec); err != nil {
		c.archFail(err)
		return
	}
	s.bind(ch.name, ch.uid) // stamps a new directory
	ch.archLast = max(ch.archLast, m.ID)
}

// archTomb records deletions the hub announced. In peer-stored channels, sweep right
// away so deleted copies leave disk immediately and are never served to another peer.
func (c *client) archTomb(ch *chanState, ids []int64) {
	if ch == nil || c.legacy || len(ids) == 0 {
		return
	}
	if s := c.archive(); s != nil {
		if err := s.tombstone(ch.name, ids); err != nil {
			c.archFail(err)
			return
		}
		if ch.isPeers() {
			if err := s.sweep(ch.name, c.archKeep(ch.name), time.Now()); err != nil {
				c.archFail(err)
			}
		}
	}
}

// archDropIfExpiring deletes the archive of a channel that has become self-destructing.
func (c *client) archDropIfExpiring(ch *chanState) {
	if ch == nil || ch.expire <= 0 || c.legacy {
		return
	}
	ch.archivedQuotes = nil
	if s := c.archive(); s != nil {
		s.remove(ch.name)
		ch.archLast = 0
	}
}

func (c *client) loadArchivedQuote(ch *chanState, id int64) {
	if id <= 0 || ch.peerDeadID[id] || !c.archives(ch) {
		return
	}
	if _, ok := ch.texts[id]; ok {
		return
	}
	if _, ok := ch.archivedQuotes[id]; ok {
		return
	}
	s := c.archive()
	if s == nil {
		return
	}
	cut, _ := keepCutoff(c.archKeep(ch.name), time.Now())
	if text, ok := s.quote(ch.name, id, cut); ok {
		if ch.archivedQuotes == nil {
			ch.archivedQuotes = map[int64]string{}
		}
		ch.archivedQuotes[id] = text
	}
}

// archDrop deletes a channel's archive and what this client remembers about replaying it.
func (c *client) archDrop(ch *chanState) {
	if c.legacy {
		return
	}
	if s := c.archive(); s != nil {
		if err := s.remove(ch.name); err != nil {
			c.archFail(err)
		}
	}
	ch.held, ch.pendingEnc, ch.synced = nil, nil, true
	c.saveHeld(ch)
}

// checkIdentity compares the hub's identity for a channel with the one this client and
// its archive hold. A mismatch means the name was deleted and used again (perhaps while
// this device was offline): nothing of the old channel may be shown as the new one.
func (c *client) checkIdentity(ch *chanState, uid string) {
	if uid == "" || c.legacy {
		return
	}
	prior := "" // the identity this device last saw under the name, if another one
	if ch.uid != "" && ch.uid != uid {
		prior = ch.uid
	}
	if s := c.archive(); s != nil {
		if old := s.identity(ch.name); old != "" && old != uid {
			prior = old
		}
	}
	c.adoptChanKeys(ch.name, uid, prior)
	if prior != "" {
		c.archDrop(ch)
		*ch = chanState{name: ch.name, texts: map[int64]string{}, files: map[int64]Msg{}, saved: map[int64]string{}}
		delete(c.readDirty, ch.name)
		if ch == c.active && c.ui != nil {
			c.ui.redraw(nil)
		}
	} else if s := c.archive(); s != nil {
		s.bind(ch.name, uid)
	}
	ch.uid = uid
}

// ---- messages we can't read yet -------------------------------------------------------
//
// The archive only holds what could be read, so its newest id can pass a message still
// waiting for its key. The lowest such id is kept in config.json, and the next sub
// starts before it, in this run or a later one.

func (c *client) heldKey(ch *chanState) string {
	return archiveHubID(c.snapshot().FP, c.tcpAddr) + "/" + strings.ToLower(ch.name)
}

func (c *client) holdPending(ch *chanState, m Msg) {
	c.hold(ch, m.ID)
	for _, p := range ch.pendingEnc {
		if m.ID > 0 && p.ID == m.ID {
			return
		}
	}
	ch.pendingEnc = append(ch.pendingEnc, m)
}

func (c *client) hold(ch *chanState, id int64) {
	if id <= 0 {
		return
	}
	if ch.held == nil {
		ch.held = map[int64]bool{}
	}
	ch.held[id] = true
	c.saveHeld(ch)
}

func (c *client) release(ch *chanState, id int64) {
	if ch.held[id] {
		delete(ch.held, id)
		c.saveHeld(ch)
	}
}

// saveHeld records the lowest unread id. While a replay is still running the mark only
// moves down: a held message from an earlier run may not have arrived yet.
func (c *client) saveHeld(ch *chanState) {
	var low int64
	for id := range ch.held {
		if low == 0 || id < low {
			low = id
		}
	}
	k := c.heldKey(ch)
	cur := c.snapshot().PendingEnc[k]
	if low == cur || (!ch.synced && cur > 0 && (low == 0 || low > cur)) {
		return
	}
	c.update(func(cf *Config) {
		m := map[string]int64{} // replaced, not changed in place: snapshots share it
		for key, v := range cf.PendingEnc {
			m[key] = v
		}
		if low == 0 {
			delete(m, k)
		} else {
			m[k] = low
		}
		cf.PendingEnc = m
	})
}

// subSince is where the hub's replay starts: after the newest message this device
// actually has, received this run or (archived channels) on disk. With neither it is 0
// and the hub sends the history it keeps. The channel's `last` from `ok` says what the
// hub has, not what this device has, so it plays no part. It never passes a message
// that could not be read yet.
func (c *client) subSince(ch *chanState) int64 {
	since := ch.got
	if c.archives(ch) {
		since = max(since, ch.archLast)
	}
	if low := c.snapshot().PendingEnc[c.heldKey(ch)]; low > 0 {
		since = min(since, low-1)
	}
	return since
}

// subscribe loads the channel's archive (once) and asks the hub for what is newer.
func (c *client) subscribe(ch *chanState) {
	c.loadArchived(ch)
	ch.synced = false
	ch.resume, ch.belled = c.subSince(ch), false
	c.write(Msg{T: "sub", Ch: ch.name, Since: ch.resume})
}

// loadArchived puts up to archLoad archived messages in front of the channel's
// scrollback, once per channel per run.
func (c *client) loadArchived(ch *chanState) {
	if ch == nil {
		return
	}
	if ch.expire > 0 { // also when it was opened from the archive and has since become self-destructing
		c.archDropIfExpiring(ch)
		return
	}
	if ch.archLoaded {
		return
	}
	if !c.archives(ch) {
		return
	}
	s := c.archive()
	if s == nil {
		return
	}
	if old := s.identity(ch.name); old != "" && ch.uid != "" && old != ch.uid {
		return // another channel's records under this name
	}
	ch.archLoaded = true
	ch.archLast = max(ch.archLast, s.lastID(ch.name))
	cut, _ := keepCutoff(c.archKeep(ch.name), time.Now())
	if ch.isPeers() {
		if seqs := s.peerSeqs(ch.name, cut); len(seqs) > 0 {
			if ch.peerHaveSeq == nil {
				ch.peerHaveSeq = map[int64]bool{}
			}
			for seq := range seqs {
				ch.peerHaveSeq[seq] = true
			}
			ch.peerAdvanceContig()
		}
	}
	msgs, more, err := s.recent(ch.name, archLoad, 0, cut)
	if err != nil {
		c.sysIn(ch, "archive: "+err.Error())
	}
	ch.archMore = more
	// The screen may already show this channel (onOK draws it before subscribing), and
	// nothing else redraws it until the next input or frame.
	if c.showArchived(ch, msgs) > 0 && ch == c.active && c.ui != nil {
		c.ui.redraw(ch.rendered())
	}
}

// loadOlder is scrolling back past the loaded window (app TUI): the next archLoad
// messages before the oldest one shown. Returns how many lines were added.
func (c *client) loadOlder(ch *chanState) int {
	if ch == nil || !ch.archMore || ch.archOldest == 0 || !c.archives(ch) {
		return 0
	}
	s := c.archive()
	if s == nil {
		return 0
	}
	cut, _ := keepCutoff(c.archKeep(ch.name), time.Now())
	msgs, more, err := s.recent(ch.name, archLoad, ch.archOldest, cut)
	ch.archMore = more && err == nil
	return c.showArchived(ch, msgs)
}

// showArchived prepends archived messages (oldest first) to the scrollback, skipping
// any id the channel already shows.
func (c *client) showArchived(ch *chanState, msgs []Msg) int {
	me := c.me
	if me == "" {
		me = c.snapshot().User
	}
	var ls []line
	for _, m := range msgs {
		if _, ok := ch.texts[m.ID]; ok {
			continue
		}
		if _, ok := ch.files[m.ID]; ok {
			continue
		}
		if ch.archOldest == 0 || m.ID < ch.archOldest {
			ch.archOldest = m.ID
		}
		if m.From != "" {
			if ch.authors == nil {
				ch.authors = map[string]bool{}
			}
			ch.authors[m.From] = true
		}
		var text string
		if isFileMsg(m.T) {
			ch.files[m.ID] = m
			text = fmtFile(m)
		} else {
			ch.rememberText(m.ID, m.TS, m.Text)
			mention := me != "" && !strings.EqualFold(m.From, me) && strings.Contains(strings.ToLower(m.Text), "@"+strings.ToLower(me))
			text = fmtMsg(m, mention)
		}
		ls = append(ls, line{id: m.ID, seq: m.Seq, ts: m.TS, re: m.Re, text: text})
	}
	if len(ls) == 0 {
		return 0
	}
	ch.lines = append(ls, ch.lines...)
	ch.keep = max(ch.keep, len(ch.lines))
	for _, l := range ls {
		c.loadArchivedQuote(ch, l.re)
	}
	return len(ls)
}

// startFromArchive runs once at start, before the hub answers: it sweeps retention,
// then opens every archived channel of this hub with its history, so a client that
// cannot reach the hub still shows what it had. When the hub answers, onOK keeps these
// channels (matched by name) and subscribes from the newest archived id.
func (c *client) startFromArchive() {
	s := c.archive()
	if s == nil {
		return
	}
	now := time.Now()
	for _, ai := range s.list() {
		if err := s.sweep(ai.Name, c.archKeep(ai.Name), now); err != nil {
			c.archFail(err)
		}
	}
	cfg := c.snapshot()
	placeholder := c.chanByName("…")
	var first *chanState
	for _, ai := range s.list() {
		if c.archKeep(ai.Name) == "off" {
			continue
		}
		ch := c.ensureChan(ai.Name)
		ch.kind, ch.e2e = ai.Kind, ai.E2E
		if ch.kind == kindDM {
			ch.peer = dmPeer(ai.Name, cfg.User)
		}
		c.loadArchived(ch)
		if first == nil {
			first = ch
		}
	}
	if first == nil {
		return
	}
	act := c.chanByName(cfg.Active)
	if act == nil || act == placeholder {
		act = first
	}
	if placeholder != nil {
		act.lines = append(act.lines, placeholder.lines...)
		c.removeChan(placeholder)
	}
	c.active = act
	c.archShown.Store(true)
	if c.ui != nil {
		c.ui.redraw(act.rendered())
		c.drawBar()
		c.ui.setStatus(fmt.Sprintf("offline — showing archive · connecting to %s…", c.tcpAddr))
	}
}

// archPrefsChanged sweeps every channel whose retention differs from before.
func (c *client) archPrefsChanged(before json.RawMessage) {
	cfg := c.snapshot()
	after := cfg.pref("archive")
	if bytes.Equal(before, after) {
		return
	}
	names := map[string]bool{}
	for _, raw := range []json.RawMessage{before, after} {
		var m map[string]string
		json.Unmarshal(raw, &m)
		for k := range m {
			names[k] = true
		}
	}
	s := c.archive()
	if s == nil {
		return
	}
	now := time.Now()
	for name := range names {
		was, is := archKeepIn(before, name), archKeepIn(after, name)
		if was == is {
			continue
		}
		if err := s.sweep(name, is, now); err != nil {
			c.archFail(err)
		}
		if ch := c.chanByName(name); ch != nil {
			if is == "off" {
				ch.archLast, ch.archMore = 0, false
			}
			if len(ch.archivedQuotes) > 0 {
				ch.archivedQuotes = nil
				for _, l := range ch.lines {
					c.loadArchivedQuote(ch, l.re)
				}
				if ch == c.active && c.ui != nil {
					c.ui.redraw(ch.rendered())
				}
			}
		}
	}
}

// ---- commands ----------------------------------------------------------------------

// archChanName resolves a channel argument (#name, name, @peer, or a DM's pair name)
// to the name the archive uses; "" means the active channel.
func (c *client) archChanName(arg string) string {
	arg = strings.TrimPrefix(strings.TrimSpace(arg), "#")
	if arg == "" {
		if c.active == nil || c.active.name == "…" {
			return ""
		}
		return c.active.name
	}
	if ch := c.chanByName(arg); ch != nil {
		return ch.name
	}
	return strings.ToLower(arg)
}

// archLabel shows an archived channel name the way the channel bar does.
func (c *client) archLabel(name string) string {
	if strings.HasPrefix(name, "@") {
		me := c.me
		if me == "" {
			me = c.snapshot().User
		}
		return "@" + dmPeer(name, me)
	}
	return "#" + name
}

// archiveCmd is /archive [status] and /archive keep=forever|90d|30d|off [channel] [device].
func (c *client) archiveCmd(arg string) {
	rest, device := prefArgs(arg)
	opts, plain := kv(fields(rest))
	keep, setting := opts["keep"]
	if !setting {
		if len(plain) > 0 && plain[0] != "status" {
			c.sys("usage: /archive [status]   ·   /archive keep=forever|90d|30d|off [channel] [device]")
			return
		}
		c.archiveStatus()
		return
	}
	if !validKeep(keep) {
		c.sys("keep must be forever, 90d, 30d or off")
		return
	}
	name := c.archChanName(strings.Join(plain, " "))
	if name == "" {
		c.sys("which channel? /archive keep=" + keep + " NAME")
		return
	}
	cfg := c.snapshot()
	before := cfg.pref("archive")
	base := cfg.accountPrefs()["archive"]
	if device {
		base = cfg.Device["archive"]
	}
	m := map[string]string{}
	json.Unmarshal(base, &m)
	if keep == "forever" {
		delete(m, name)
	} else {
		m[name] = keep
	}
	var val any = m
	if len(m) == 0 {
		val = nil
	}
	scope := c.setPref("archive", val, device)
	c.archPrefsChanged(before)
	what := "kept forever"
	switch keep {
	case "90d", "30d":
		what = "kept for " + strings.TrimSuffix(keep, "d") + " days"
	case "off":
		what = "not archived; its archive on this device was deleted"
	}
	c.sys(fmt.Sprintf("%s: %s (%s)", c.archLabel(name), what, scope))
}

func (c *client) archiveStatus() {
	s := c.archive()
	if s == nil {
		return
	}
	c.sys("local archive: " + s.root)
	list := s.list()
	if len(list) == 0 {
		c.addLine(c.active, "  nothing archived yet")
	}
	for _, ai := range list {
		lock := ""
		if ai.E2E {
			lock = "  e2e (stored decrypted, sealed with this device's archive key)"
		}
		c.addLine(c.active, fmt.Sprintf("  %-20s %6d messages  %3d months  %8s  keep %s%s",
			c.archLabel(ai.Name), ai.Count, ai.Months, humanSize(ai.Bytes), c.archKeep(ai.Name), lock))
	}
	c.addLine(c.active, dim("  /archive keep=forever|90d|30d|off [channel] [device]   ·   /export [channel] [format=md|jsonl]   ·   /find all TEXT"))
}

// exportCmd is /export [channel] [format=md|jsonl]: the channel's archive as a file
// under <dir>/exports/.
func (c *client) exportCmd(arg string) {
	opts, plain := kv(fields(arg))
	format := opts["format"]
	if format == "" {
		format = "md"
	}
	if format != "md" && format != "jsonl" {
		c.sys("format must be md or jsonl")
		return
	}
	name := c.archChanName(strings.Join(plain, " "))
	if name == "" {
		c.sys("which channel? /export NAME")
		return
	}
	s := c.archive()
	if s == nil {
		return
	}
	cut, _ := keepCutoff(c.archKeep(name), time.Now())
	msgs, err := s.all(name, cut)
	if err != nil {
		c.sys("archive: " + err.Error())
	}
	if len(msgs) == 0 {
		c.sys("nothing archived for " + c.archLabel(name) + " on this device")
		return
	}
	p, err := c.writeArchiveExport(name, format, msgs)
	if err != nil {
		c.sys("export failed: " + err.Error())
		return
	}
	c.sys(fmt.Sprintf("exported %d messages from %s to %s", len(msgs), c.archLabel(name), p))
}

func (c *client) writeArchiveExport(name, format string, msgs []Msg) (string, error) {
	dir := filepath.Join(c.dir, "exports")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	dest := uniquePath(filepath.Join(dir, fmt.Sprintf("%s-%s.%s", archDirName(name), time.Now().Format("20060102"), format)))
	var buf bytes.Buffer
	if err := writeExport(&buf, c.archLabel(name), format, msgs); err != nil {
		return "", err
	}
	// 0600: an e2e channel's export is plaintext.
	return dest, os.WriteFile(dest, buf.Bytes(), 0o600)
}

// findAll is /find all TEXT: every archived channel of this hub, newest first.
func (c *client) findAll(q string) {
	q = strings.TrimSpace(q)
	if q == "" {
		c.sys("usage: /find all TEXT")
		return
	}
	s := c.archive()
	if s == nil {
		return
	}
	now := time.Now()
	hits := s.search(q, archMaxHits, func(ch string) (int64, bool) { return keepCutoff(c.archKeep(ch), now) })
	if len(hits) == 0 {
		c.sys(fmt.Sprintf("no archived message contains %q", q))
		return
	}
	note := ""
	if len(hits) == archMaxHits {
		note = " (newest " + fmt.Sprint(archMaxHits) + ")"
	}
	c.sys(fmt.Sprintf("%d archived match(es) for %q%s:", len(hits), q, note))
	for _, h := range hits {
		body := h.M.Text
		if isFileMsg(h.M.T) {
			body = "📎 " + h.M.Name
		}
		body = strings.ReplaceAll(body, "\n", " ")
		if r := []rune(body); len(r) > 120 {
			body = string(r[:119]) + "…"
		}
		t := time.UnixMilli(h.M.TS).Format("2006-01-02 15:04")
		c.addLine(c.active, fmt.Sprintf("  %s %s %s %s %s", dim(t), c.archLabel(h.Ch), colorNick(h.M.From), dim(fmt.Sprintf("#%d", h.M.ID)), body))
	}
}
