package main

// Your data: /me, account export, account delete and /admin restore.
//
//	cmd me              → res.lines: account, devices, storage, channels
//	cmd export          → res.args {token, size}; then GET /export/TOKEN on the file port
//	cmd deleteaccount   {confirm: NAME} → the account and what it put on the hub are removed
//	POST /restore       a server admin uploads an export zip; the account comes back
//
// An export is a zip the hub builds in <data dir>/exports and serves once, to the account
// that asked, within 10 minutes. It holds what the hub has: the account record (with the
// password hash, never a session token or a device's private key, which the hub never
// has), the messages the person sent that the hub still holds, and the files they
// uploaded. Messages in e2e channels are in it as the hub holds them: ciphertext.
//
// The hub signs each export with an HMAC, under a random key only it holds, over every
// entry in the zip. A user holds their own export and can edit it, so restore believes
// roles, memberships, limits, DMs and timestamps only from a zip that verifies.
//
// Building the zip and reading files happen outside h.mu: the handler copies what it
// needs under the lock, then works on the copy. Restore parses and extracts outside the
// lock too, and takes it once to commit.

import (
	"archive/zip"
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const exportLife = 10 * 60 * 1000 // ms an export waits for its download

// exportSigEntry is the zip entry holding the hex HMAC over all the other entries.
const exportSigEntry = "signature"

// exportMAC signs the SHA-256 of every entry, by name.
func exportMAC(key []byte, sums map[string][]byte) string {
	names := make([]string, 0, len(sums))
	for n := range sums {
		names = append(names, n)
	}
	sort.Strings(names)
	mac := hmac.New(sha256.New, key)
	io.WriteString(mac, "bch-export-v1\n")
	for _, n := range names {
		fmt.Fprintf(mac, "%d:%s %x\n", len(n), n, sums[n])
	}
	return hex.EncodeToString(mac.Sum(nil))
}

// exportKey returns the hub's signing key, making it on first use. Caller holds h.mu.
func (h *hub) exportKey() []byte {
	if h.st.ExportKey == "" {
		h.st.ExportKey = randHex(32)
		h.save()
	}
	k, _ := hex.DecodeString(h.st.ExportKey)
	return k
}

// verifyExport reports whether zr is, entry for entry, an export this hub signed. It
// reads at most budget bytes. No lock needed.
func verifyExport(zr *zip.Reader, key []byte, budget int64) bool {
	sums := map[string][]byte{}
	sig, signed := "", false
	for _, f := range zr.File {
		if _, dup := sums[f.Name]; dup || (signed && f.Name == exportSigEntry) {
			return false
		}
		rc, err := f.Open()
		if err != nil {
			return false
		}
		if f.Name == exportSigEntry {
			b, err := io.ReadAll(io.LimitReader(rc, 128))
			rc.Close()
			if err != nil {
				return false
			}
			sig, signed = string(b), true
			continue
		}
		hs := sha256.New()
		n, err := io.Copy(hs, io.LimitReader(rc, budget+1))
		rc.Close()
		budget -= n
		if err != nil || budget < 0 {
			return false
		}
		sums[f.Name] = hs.Sum(nil)
	}
	return signed && hmac.Equal([]byte(sig), []byte(exportMAC(key, sums)))
}

// exportTicket is one export waiting for its download. In memory only: a hub restart
// drops the tickets and the files with them.
type exportTicket struct {
	userID  int64
	path    string
	expires int64
}

// exportAccount is account.json inside an export zip.
type exportAccount struct {
	Bot         bool               `json:"bot,omitempty"`
	Version     int                `json:"version"`
	Name        string             `json:"name"`
	Pass        string             `json:"pass"` // the PBKDF2 hash the hub stores, never a password
	Role        string             `json:"role"`
	CreatedAt   int64              `json:"created_at"`
	QuotaMB     int64              `json:"quota_mb,omitempty"`
	MsgRate     float64            `json:"msg_rate,omitempty"`
	UploadRate  float64            `json:"upload_rate,omitempty"`
	Prefs       string             `json:"prefs,omitempty"`
	KeyBackup   *exportKeyBackup   `json:"key_backup,omitempty"`
	Memberships []exportMembership `json:"memberships"`
	DMPeers     []string           `json:"dm_peers,omitempty"` // people a DM link connected them with
	Exported    int64              `json:"exported"`
}

type exportKeyBackup struct {
	KeyBackup
	AccountID string `json:"account_id"`
	HubPub    string `json:"hub_pub"`
}

type exportMembership struct {
	Channel string `json:"channel"`
	Kind    string `json:"kind,omitempty"` // "" channel, "dm"
	Role    string `json:"role"`
	Joined  int64  `json:"joined"`
	Peer    string `json:"peer,omitempty"` // dm: the other person
	E2E     bool   `json:"e2e,omitempty"`
}

// exportFile is one row of files.json; the bytes are at files/<sha256>.
type exportFile struct {
	Sha       string `json:"sha256"`
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	CreatedAt int64  `json:"at"`
}

// ---- /me --------------------------------------------------------------------

// cmdMe answers `cmd me`: the account, its devices, storage against quota, and its
// channels. Caller holds h.mu; s is not a guest.
func (h *hub) cmdMe(s *session, m Msg) Msg {
	u := s.user
	lines := []string{fmt.Sprintf("account   %s · server role %s · since %s", u.Name, u.Role,
		time.UnixMilli(u.CreatedAt).Format("2006-01-02"))}

	type dev struct {
		seen   int64
		online bool
	}
	devs := map[string]*dev{}
	get := func(label string) *dev {
		if devs[label] == nil {
			devs[label] = &dev{}
		}
		return devs[label]
	}
	prefix := fmt.Sprintf("%d:", u.ID)
	for k, dk := range h.st.DeviceKeys {
		if label, ok := strings.CutPrefix(k, prefix); ok {
			d := get(label)
			d.seen = max(d.seen, dk.Updated)
		}
	}
	for _, se := range h.st.Sessions {
		if se.UserID == u.ID {
			d := get(se.Device)
			d.seen = max(d.seen, se.LastSeen)
		}
	}
	for ses := range h.sessions {
		if ses.user.ID == u.ID {
			d := get(ses.device)
			d.online, d.seen = true, nowMs()
		}
	}
	labels := make([]string, 0, len(devs))
	for l := range devs {
		labels = append(labels, l)
	}
	sort.Strings(labels)
	lines = append(lines, "devices")
	for _, l := range labels {
		d := devs[l]
		state := "last seen " + humanDur(time.Since(time.UnixMilli(d.seen))) + " ago"
		if d.online {
			state = "online now"
		} else if d.seen == 0 {
			state = "never seen"
		}
		lines = append(lines, fmt.Sprintf("  %-16s %s", l, state))
	}

	quota := "unlimited"
	if q := h.quotaFor(u); q > 0 {
		quota = humanSize(q)
	}
	lines = append(lines, fmt.Sprintf("storage   %s of %s", humanSize(h.used[u.ID]), quota))

	var chans []string
	for _, ci := range h.channelsFor(u) {
		ch := h.chanByName(ci.Name)
		if ch == nil || ch.Members[u.ID] == nil { // server admins see every channel; list memberships
			continue
		}
		if ch.isDM() {
			chans = append(chans, "@"+h.dmPeerName(ch, u.ID))
			continue
		}
		chans = append(chans, "#"+ch.Name+" "+ci.Role)
	}
	if len(chans) == 0 {
		chans = []string{"none"}
	}
	lines = append(lines, "channels  "+strings.Join(chans, " · "))
	return Msg{T: "res", RID: m.RID, OK: true, Lines: lines}
}

// dmPeerName is the other person in a DM, as a name. Caller holds h.mu.
func (h *hub) dmPeerName(ch *Channel, me int64) string {
	for _, id := range ch.DMUsers {
		if id != me {
			return h.nameOf(id)
		}
	}
	return "?"
}

// ---- export -----------------------------------------------------------------

type exportSnap struct {
	acct  exportAccount
	msgs  []Msg
	files []FileMeta
	key   []byte // signs the zip
}

// snapshotForExport copies what an export needs. Caller holds h.mu.
func (h *hub) snapshotForExport(u *User) exportSnap {
	a := exportAccount{Version: 1, Name: u.Name, Pass: u.Pass, Role: u.Role, Bot: u.Bot, CreatedAt: u.CreatedAt,
		QuotaMB: u.QuotaMB, MsgRate: u.MsgRate, UploadRate: u.UploadRate, Prefs: u.Prefs, Exported: nowMs()}
	if u.KeyBackup != nil {
		a.KeyBackup = &exportKeyBackup{*u.KeyBackup, strconv.FormatInt(u.ID, 10), encodeEdPub(h.signPub)}
	}
	// Messages come from every channel, left or not (delete removes them everywhere),
	// and from DMs this account is one of the two people of.
	cids := map[int64]bool{}
	for _, ch := range h.st.Channels {
		if ch.isDM() && !canUseDM(u) {
			continue
		}
		if !ch.isDM() || containsID(ch.DMUsers, u.ID) {
			cids[ch.ID] = true
		}
		mem := ch.Members[u.ID]
		if mem == nil {
			continue
		}
		em := exportMembership{Channel: ch.Name, Role: mem.Role, Joined: mem.JoinedAt, E2E: ch.E2E}
		if ch.isDM() {
			em.Kind, em.Peer, em.Role = kindDM, h.dmPeerName(ch, u.ID), "member"
		}
		a.Memberships = append(a.Memberships, em)
	}
	sort.Slice(a.Memberships, func(i, j int) bool { return a.Memberships[i].Channel < a.Memberships[j].Channel })
	for k := range h.st.DMPairs {
		x, y, _ := strings.Cut(k, ":")
		ix, _ := strconv.ParseInt(x, 10, 64)
		iy, _ := strconv.ParseInt(y, 10, 64)
		switch u.ID {
		case ix:
			if p := h.st.Users[iy]; p != nil {
				a.DMPeers = append(a.DMPeers, p.Name)
			}
		case iy:
			if p := h.st.Users[ix]; p != nil {
				a.DMPeers = append(a.DMPeers, p.Name)
			}
		}
	}
	sort.Strings(a.DMPeers)

	snap := exportSnap{acct: a, key: h.exportKey()}
	fids := map[string]bool{}
	for cid := range cids {
		for _, x := range h.msgs[cid] {
			if x.From != u.Name || (x.T != "msg" && x.T != "file") {
				continue
			}
			x.CID, x.Hist = 0, false
			snap.msgs = append(snap.msgs, x)
			if x.T == "file" && x.FID != "" {
				fids[x.FID] = true
			}
		}
	}
	sort.Slice(snap.msgs, func(i, j int) bool { return snap.msgs[i].ID < snap.msgs[j].ID })
	for fid, meta := range h.st.Files {
		if meta.Owner == u.ID {
			fids[fid] = true
		}
	}
	for fid := range fids {
		if meta := h.st.Files[fid]; meta != nil {
			snap.files = append(snap.files, *meta)
		}
	}
	sort.Slice(snap.files, func(i, j int) bool { return snap.files[i].CreatedAt < snap.files[j].CreatedAt })
	return snap
}

func (h *hub) exportDir() string { return filepath.Join(h.dir, "exports") }

// filePath finds a stored file's bytes on disk ("" if gone). No lock needed.
func (h *hub) filePath(fid string) string {
	matches, _ := filepath.Glob(filepath.Join(h.dir, "files", fid+"_*"))
	if len(matches) == 0 {
		return ""
	}
	return matches[0]
}

// writeExport builds the zip from a snapshot. Runs without h.mu.
func (h *hub) writeExport(snap exportSnap) (string, int64, error) {
	if err := os.MkdirAll(h.exportDir(), 0o700); err != nil {
		return "", 0, err
	}
	f, err := os.CreateTemp(h.exportDir(), "export-*.zip")
	if err != nil {
		return "", 0, err
	}
	path := f.Name()
	fail := func(err error) (string, int64, error) {
		f.Close()
		os.Remove(path)
		return "", 0, err
	}
	now := time.Now()
	zw := zip.NewWriter(f)
	hashes := map[string]hash.Hash{}
	entry := func(name string, method uint16) (io.Writer, error) {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: method, Modified: now})
		if err != nil {
			return nil, err
		}
		hashes[name] = sha256.New()
		return io.MultiWriter(w, hashes[name]), nil
	}

	var files []exportFile
	seen := map[string]bool{}
	for _, meta := range snap.files {
		p := h.filePath(meta.FID)
		if p == "" {
			continue // deleted since the snapshot
		}
		sha := meta.Sha
		if sha == "" { // a v1 upload adopted without a hash: work it out
			sum, err := hashFile(p)
			if err != nil {
				continue
			}
			sha = sum
		}
		if seen[sha] {
			continue
		}
		src, err := os.Open(p)
		if err != nil {
			continue
		}
		w, err := entry("files/"+sha, zip.Store) // mostly compressed or e2e ciphertext already
		if err == nil {
			_, err = io.Copy(w, src)
		}
		src.Close()
		if err != nil {
			return fail(err)
		}
		seen[sha] = true
		files = append(files, exportFile{Sha: sha, Name: meta.Name, Size: meta.Size, CreatedAt: meta.CreatedAt})
	}

	w, err := entry("account.json", zip.Deflate)
	if err != nil {
		return fail(err)
	}
	b, _ := json.MarshalIndent(snap.acct, "", " ")
	if _, err := w.Write(b); err != nil {
		return fail(err)
	}
	w, err = entry("messages.jsonl", zip.Deflate)
	if err != nil {
		return fail(err)
	}
	bw := bufio.NewWriter(w)
	for _, m := range snap.msgs {
		b, _ := json.Marshal(m)
		bw.Write(append(b, '\n'))
	}
	if err := bw.Flush(); err != nil {
		return fail(err)
	}
	w, err = entry("files.json", zip.Deflate)
	if err != nil {
		return fail(err)
	}
	if files == nil {
		files = []exportFile{}
	}
	b, _ = json.MarshalIndent(files, "", " ")
	if _, err := w.Write(b); err != nil {
		return fail(err)
	}
	sums := map[string][]byte{}
	for n, hs := range hashes {
		sums[n] = hs.Sum(nil)
	}
	w, err = zw.CreateHeader(&zip.FileHeader{Name: exportSigEntry, Method: zip.Store, Modified: now})
	if err != nil {
		return fail(err)
	}
	if _, err := io.WriteString(w, exportMAC(snap.key, sums)); err != nil {
		return fail(err)
	}
	if err := zw.Close(); err != nil {
		return fail(err)
	}
	st, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return "", 0, err
	}
	return path, st.Size(), nil
}

func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	hs := sha256.New()
	if _, err := io.Copy(hs, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(hs.Sum(nil)), nil
}

// cmdExport answers `cmd export`. Called WITHOUT h.mu, from its own goroutine (the zip
// can take a while for someone with many files); it takes the lock only to copy and to
// register the ticket.
func (h *hub) cmdExport(s *session, m Msg) Msg {
	fail := func(code, text string) Msg { return Msg{T: "res", RID: m.RID, Code: code, Text: text} }
	h.mu.Lock()
	if s.guest {
		h.mu.Unlock()
		return fail(codeGuest, "guests have no account to export")
	}
	u := h.st.Users[s.user.ID]
	if u == nil {
		h.mu.Unlock()
		return fail(codeAuth, "account no longer exists")
	}
	if h.exporting[u.ID] {
		h.mu.Unlock()
		return fail(codeRateLimit, "an export is already being built — wait for it")
	}
	h.exporting[u.ID] = true
	snap := h.snapshotForExport(u)
	h.mu.Unlock()

	path, size, err := h.writeExport(snap)

	h.mu.Lock()
	hook := h.exportBuilt
	h.mu.Unlock()
	if hook != nil {
		hook()
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.exporting, u.ID)
	if err != nil {
		return fail(codeLimit, "export failed on the hub: "+err.Error())
	}
	if h.st.Users[u.ID] != u { // deleted while the zip was being built
		os.Remove(path)
		return fail(codeAuth, "account no longer exists")
	}
	for tok, t := range h.exports { // one waiting export per account: a new one replaces it
		if t.userID == u.ID {
			os.Remove(t.path)
			delete(h.exports, tok)
		}
	}
	tok := randHex(16)
	h.exports[tok] = &exportTicket{userID: u.ID, path: path, expires: nowMs() + exportLife}
	h.audit(u, "export", u.Name, nil, humanSize(size))
	return Msg{T: "res", RID: m.RID, OK: true, Size: size,
		Text: fmt.Sprintf("export ready (%s) — download within 10 minutes", humanSize(size)),
		Args: map[string]string{"token": tok, "size": strconv.FormatInt(size, 10)}}
}

// sweepExports drops tickets past their life and the files with them. Caller holds h.mu.
func (h *hub) sweepExports(now int64) {
	for tok, t := range h.exports {
		if t.expires < now {
			os.Remove(t.path)
			delete(h.exports, tok)
		}
	}
}

const textNoExport = "no such export\n"

// serveExport answers GET /export/TOKEN. A token is good once, for the account that
// asked for it; an unknown, used or expired token and someone else's token all get the
// same 404 bytes.
func (h *hub) serveExport(conn net.Conn, u *User, guest bool, tok string) {
	h.mu.Lock()
	h.sweepExports(nowMs())
	t := h.exports[tok]
	if t == nil || guest || t.userID != u.ID {
		h.mu.Unlock()
		writeText(conn, 404, textNoExport)
		return
	}
	delete(h.exports, tok)
	h.mu.Unlock()
	defer os.Remove(t.path)
	f, err := os.Open(t.path)
	if err != nil {
		writeText(conn, 404, textNoExport)
		return
	}
	defer f.Close()
	st, _ := f.Stat()
	writeResponse(conn, 200, "application/zip", st.Size(), "Content-Disposition: attachment; filename=\"export.zip\"\r\n", f)
}

// ---- delete -----------------------------------------------------------------

// cmdDeleteAccount answers `cmd deleteaccount {confirm: NAME}`. Caller holds h.mu; s
// is not a guest. Order: audit line; end sessions; remove saved sessions, device keys,
// invites they made, DM links and DM pairs; hand over or delete the channels they own;
// delete their DMs; tombstone their messages everywhere else and tell each channel;
// delete files only they referenced; delete the account.
func (h *hub) cmdDeleteAccount(s *session, m Msg, args map[string]string) Msg {
	fail := func(code, text string) Msg { return Msg{T: "res", RID: m.RID, Code: code, Text: text} }
	u := h.st.Users[s.user.ID]
	if u == nil {
		return fail(codeAuth, "account no longer exists")
	}
	owners := 0
	for _, x := range h.st.Users {
		if isServerOwner(x) {
			owners++
		}
	}
	if !canDeleteAccount(u, owners) {
		return fail(codePerm, "you own this hub: transfer ownership first (/admin mod NAME role=owner)")
	}
	if !strings.EqualFold(strings.TrimSpace(args["confirm"]), u.Name) {
		return fail(codeBadArg, "type your account name to confirm: /me delete")
	}
	uid, name := u.ID, u.Name

	// 1. audit, while the account still exists
	h.audit(u, "deleteaccount", name, nil, "")

	// 2. end live sessions: leave channels now (presence, part events), close shortly
	for ses := range h.sessions {
		if ses.user.ID != uid {
			continue
		}
		for cid := range ses.subs {
			h.unsub(ses, cid, false)
		}
		if ses != s {
			ses.push(Msg{T: "err", Code: codeAuth, Text: "this account was deleted"})
		}
		go func(c net.Conn) { time.Sleep(300 * time.Millisecond); c.Close() }(ses.conn)
	}

	// 3. waiting exports, saved sessions, device keys, invites, DM links, DM pairs
	for tok, t := range h.exports {
		if t.userID == uid {
			os.Remove(t.path)
			delete(h.exports, tok)
		}
	}
	for k, se := range h.st.Sessions {
		if se.UserID == uid {
			delete(h.st.Sessions, k)
		}
	}
	prefix := fmt.Sprintf("%d:", uid)
	for k := range h.st.DeviceKeys {
		if strings.HasPrefix(k, prefix) {
			delete(h.st.DeviceKeys, k)
		}
	}
	for code, inv := range h.st.Invites {
		if inv.CreatedBy == uid {
			delete(h.st.Invites, code)
		}
	}
	for k, l := range h.st.DMLinks {
		if l.UserID == uid {
			delete(h.st.DMLinks, k)
		}
	}
	for k := range h.st.DMPairs {
		x, y, _ := strings.Cut(k, ":")
		if x == strconv.FormatInt(uid, 10) || y == strconv.FormatInt(uid, 10) {
			delete(h.st.DMPairs, k)
		}
	}

	// 4. channels: hand over what they own, delete what only they were in; 5. DMs go
	var chans, dms []*Channel
	for _, ch := range h.st.Channels {
		if ch.isDM() {
			if ch.Members[uid] != nil || containsID(ch.DMUsers, uid) {
				dms = append(dms, ch)
			}
			continue
		}
		chans = append(chans, ch)
	}
	sort.Slice(chans, func(i, j int) bool { return chans[i].ID < chans[j].ID })
	handed, gone := 0, 0
	for _, ch := range chans {
		mem := ch.Members[uid]
		delete(ch.Bans, uid)
		if mem == nil {
			continue
		}
		if mem.Role == "owner" {
			if heir := h.heirOf(ch, uid); heir != 0 {
				ch.Members[heir].Role = "owner"
				h.toChan(ch.ID, Msg{T: "role", Ch: ch.Name, From: h.nameOf(heir), By: name, Role: "owner"})
				h.audit(u, "transfer", h.nameOf(heir), ch, "account deleted")
				handed++
			} else if !ch.Default {
				h.deleteChannel(ch, u)
				gone++
				continue
			}
		}
		delete(ch.Members, uid)
		h.toChan(ch.ID, Msg{T: "part", Ch: ch.Name, From: name})
	}
	// No audit line each: it would tell admins how many DMs the person had.
	for _, ch := range dms {
		h.removeChannel(ch, u)
	}

	// 6. tombstone their messages in every channel left, and tell each channel
	tomb := 0
	for _, ch := range h.st.Channels {
		var ids, seqs []int64
		for _, x := range h.msgs[ch.ID] {
			if x.From == name && (x.T == "msg" || x.T == "file") {
				ids = append(ids, x.ID)
			}
		}
		for _, id := range ids {
			h.tombstone(ch, id, name) // drops a file reference; the last one frees the bytes
		}
		var peerDels []PeerDel
		for _, pm := range ch.PeerMeta {
			if pm.From == name {
				peerDels = append(peerDels, PeerDel{ID: pm.ID, Seq: pm.Seq})
			}
		}
		for _, d := range peerDels {
			h.peerMarkDeleted(ch, d.ID, d.Seq)
			ids = append(ids, d.ID)
			seqs = append(seqs, d.Seq)
		}
		if len(ids) > 0 {
			h.toChan(ch.ID, Msg{T: "purged", Ch: ch.Name, IDs: ids, Seqs: seqs, By: name})
			tomb += len(ids)
		}
	}

	// 7. files they uploaded that nothing references any more
	for fid, meta := range h.st.Files {
		if meta.Owner == uid && h.fileRefCount(fid) == 0 {
			h.deleteFile(fid)
		}
	}

	// 8. the account itself. The User value stays referenced by the closing sessions
	// for a moment; strip it so they can do nothing in that time.
	delete(h.st.Users, uid)
	delete(h.byName, strings.ToLower(name))
	delete(h.used, uid)
	u.KeyBackup = nil
	u.Role, u.Status = "user", "disabled"
	h.save()
	h.compactLog() // the tombstoned text leaves the disk now, not at the next compaction
	return Msg{T: "res", RID: m.RID, OK: true, Text: fmt.Sprintf(
		"account %s deleted · %d messages removed · %d channels handed over · %d channels and %d DMs deleted",
		name, tomb, handed, gone, len(dms))}
}

// heirOf picks who inherits a channel from a departing owner: the highest-ranked other
// member, ties to whoever joined first, then to the older account. 0 = nobody left.
func (h *hub) heirOf(ch *Channel, leaving int64) int64 {
	var best int64
	var bm *Membership
	for id, mem := range ch.Members {
		if u := h.st.Users[id]; id == leaving || u == nil || !canGrantChannelRole(u, "owner") {
			continue
		}
		if bm == nil || roleRank[mem.Role] > roleRank[bm.Role] ||
			(roleRank[mem.Role] == roleRank[bm.Role] && (mem.JoinedAt < bm.JoinedAt || (mem.JoinedAt == bm.JoinedAt && id < best))) {
			best, bm = id, mem
		}
	}
	return best
}

func containsID(ids []int64, id int64) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

// ---- restore ----------------------------------------------------------------

// restoreCap is the largest export zip POST /restore accepts: four times the largest
// single upload. Caller holds h.mu.
func (h *hub) restoreCap() int64 { return 4 * h.lim().MaxFileMB << 20 }

// restoreHTTP answers POST /restore: a server admin uploads an export zip. The body is
// saved to a temp file and parsed without h.mu; the lock is taken once to commit.
func (h *hub) restoreHTTP(conn net.Conn, req *httpReq, u *User, guest bool) {
	if req.method != "POST" && req.method != "PUT" {
		writeText(conn, 405, "use POST\n")
		return
	}
	if req.header["content-length"] == "" {
		writeText(conn, 411, "Content-Length required\n")
		return
	}
	h.mu.Lock()
	allowed := !guest && canRestore(u)
	limit := h.restoreCap()
	h.mu.Unlock()
	if !allowed {
		writeText(conn, 403, "server admins only\n")
		return
	}
	if req.length > limit {
		writeText(conn, 413, fmt.Sprintf("export too large (max %s: 4 × max_file_mb)\n", humanSize(limit)))
		return
	}
	if strings.EqualFold(req.header["expect"], "100-continue") {
		io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n")
	}
	os.MkdirAll(h.exportDir(), 0o700)
	f, err := os.CreateTemp(h.exportDir(), "restore-*.zip")
	if err != nil {
		writeText(conn, 500, err.Error()+"\n")
		return
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	conn.SetReadDeadline(time.Now().Add(time.Duration(10+req.length/(256<<10)) * time.Second))
	n, err := io.Copy(f, req.body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil || n != req.length {
		writeText(conn, 500, "upload incomplete\n")
		return
	}
	status, lines := h.restoreZip(tmp, u, limit)
	writeText(conn, status, strings.Join(lines, "\n")+"\n")
}

// restored is one file extracted from an export, waiting for the commit.
type restored struct {
	meta exportFile
	path string // files/<fid>_<name>, already in place
	fid  string
}

// restoreZip restores an account from the export at path. Returns an HTTP status and
// the report lines. budget caps the bytes read out of the zip (zip bombs).
func (h *hub) restoreZip(path string, actor *User, budget int64) (int, []string) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return 400, []string{"not an export zip: " + err.Error()}
	}
	defer zr.Close()
	h.mu.Lock()
	key := h.exportKey()
	h.mu.Unlock()
	verified := verifyExport(&zr.Reader, key, budget)
	entries := map[string]*zip.File{}
	for _, f := range zr.File {
		entries[f.Name] = f
	}
	read := func(name string) ([]byte, error) {
		f := entries[name]
		if f == nil {
			return nil, fmt.Errorf("%s missing", name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		b, err := io.ReadAll(io.LimitReader(rc, budget+1))
		if err == nil && int64(len(b)) > budget {
			err = fmt.Errorf("%s is too large", name)
		}
		budget -= int64(len(b))
		return b, err
	}

	var acct exportAccount
	b, err := read("account.json")
	if err == nil {
		err = json.Unmarshal(b, &acct)
	}
	if err != nil {
		return 400, []string{"not an export zip: account.json: " + err.Error()}
	}
	acct.Name = strings.ToLower(strings.TrimSpace(acct.Name))
	if !validName(acct.Name, 2, 24, true) || acct.Pass == "" || hashIterOf(acct.Pass) > 4*600_000 {
		return 400, []string{"not an export zip: account.json has no valid name and password hash"}
	}
	var skipped []string
	var msgs []Msg
	if f := entries["messages.jsonl"]; f != nil {
		if rc, err := f.Open(); err != nil {
			skipped = append(skipped, "all messages (messages.jsonl is unreadable)")
		} else {
			lr := &io.LimitedReader{R: rc, N: budget + 1}
			sc := bufio.NewScanner(lr) // line by line: the entry can be large
			sc.Buffer(make([]byte, 64<<10), 16<<20)
			for sc.Scan() {
				var m Msg
				if json.Unmarshal(sc.Bytes(), &m) == nil && (m.T == "msg" || m.T == "file") && m.Ch != "" {
					msgs = append(msgs, m)
				}
			}
			rc.Close()
			budget = lr.N - 1
			if sc.Err() != nil || budget < 0 {
				skipped = append(skipped, "the rest of messages.jsonl (damaged or over the size cap)")
			}
		}
	}
	sort.SliceStable(msgs, func(i, j int) bool { return msgs[i].ID < msgs[j].ID })
	var files []exportFile
	if b, err := read("files.json"); err != nil || json.Unmarshal(b, &files) != nil {
		files = nil
		skipped = append(skipped, "all files (files.json is missing or damaged)")
	}

	h.mu.Lock()
	taken := h.userByName(acct.Name) != nil
	h.mu.Unlock()
	if taken {
		return 409, []string{"exists: that username is taken — " + acct.Name + " was not restored"}
	}

	// Extract file bytes into files/ while hashing; the commit decides which to keep.
	var got []restored
	for _, fm := range files {
		zf := entries["files/"+fm.Sha]
		if zf == nil || len(fm.Sha) != 64 {
			skipped = append(skipped, "file "+fm.Name+" (not in the zip)")
			continue
		}
		fid := randHex(8)
		name := sanitizeName(fm.Name)
		if name == "" {
			name = "file"
		}
		dst := filepath.Join(h.dir, "files", fid+"_"+name)
		rc, err := zf.Open()
		if err != nil {
			skipped = append(skipped, "file "+fm.Name+" (unreadable)")
			continue
		}
		out, err := os.Create(dst)
		if err != nil {
			rc.Close()
			skipped = append(skipped, "file "+fm.Name+" ("+err.Error()+")")
			continue
		}
		hs := sha256.New()
		n, err := io.Copy(io.MultiWriter(out, hs), io.LimitReader(rc, budget+1))
		rc.Close()
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		budget -= n
		if err != nil || budget < 0 || hex.EncodeToString(hs.Sum(nil)) != fm.Sha {
			os.Remove(dst)
			skipped = append(skipped, "file "+fm.Name+" (damaged or over the size cap)")
			continue
		}
		fm.Size, fm.Name = n, name
		got = append(got, restored{meta: fm, path: dst, fid: fid})
	}
	cleanup := func(keep map[string]bool) {
		for _, r := range got {
			if !keep[r.fid] {
				os.Remove(r.path)
			}
		}
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.st.Users[actor.ID] == nil || !canRestore(h.st.Users[actor.ID]) {
		cleanup(nil)
		return 403, []string{"server admins only"}
	}
	actor = h.st.Users[actor.ID]
	if h.userByName(acct.Name) != nil {
		cleanup(nil)
		return 409, []string{"exists: that username is taken — " + acct.Name + " was not restored"}
	}
	if len(h.st.Users) >= h.st.Settings.MaxUsers {
		cleanup(nil)
		return 403, []string{"limit: user limit reached"}
	}

	role := "user"
	if verified && !acct.Bot {
		role = restoreServerRole(acct.Role, actor)
	}
	nu := h.newUserHashed(acct.Name, acct.Pass, role, actor.ID)
	if verified {
		nu.Bot = acct.Bot
		if acct.CreatedAt > 0 {
			nu.CreatedAt = acct.CreatedAt
		}
		nu.QuotaMB, nu.MsgRate, nu.UploadRate = acct.QuotaMB, acct.MsgRate, acct.UploadRate
	}
	if acct.Prefs != "" {
		q := h.quotaFor(nu)
		if len(acct.Prefs) > maxPrefsBytes || len(prefsObj([]byte(acct.Prefs))) == 0 || (q > 0 && int64(len(acct.Prefs)) > q) {
			skipped = append(skipped, "profile (empty, not a JSON object, or over the limit)")
		} else {
			nu.Prefs = acct.Prefs
			h.used[nu.ID] += int64(len(nu.Prefs))
		}
	}
	if acct.Role != "" && acct.Role != nu.Role {
		skipped = append(skipped, "server role "+acct.Role+" (restored as "+nu.Role+")")
	}

	// files: through the same dedup and quota path as an upload
	bySha := map[string]string{} // sha256 → fid on this hub
	keep := map[string]bool{}
	quota := h.quotaFor(nu)
	for _, r := range got {
		if existing, dup := h.hashes[r.meta.Sha]; dup && h.st.Files[existing] != nil {
			bySha[r.meta.Sha] = existing // identical bytes already stored: reuse, charge nobody
			continue
		}
		if !verified && r.meta.Size > h.maxFileFor(nil) {
			skipped = append(skipped, "file "+r.meta.Name+" (larger than max_file_mb)")
			continue
		}
		if quota > 0 && h.used[nu.ID]+r.meta.Size > quota {
			skipped = append(skipped, "file "+r.meta.Name+" (over quota)")
			continue
		}
		h.hashes[r.meta.Sha] = r.fid
		h.st.Files[r.fid] = &FileMeta{FID: r.fid, Sha: r.meta.Sha, Name: r.meta.Name, Size: r.meta.Size, Owner: nu.ID, CreatedAt: r.meta.CreatedAt}
		h.used[nu.ID] += r.meta.Size
		h.totalBytes += r.meta.Size
		os.WriteFile(filepath.Join(h.dir, "files", r.fid+".sha256"), []byte(r.meta.Sha), 0o644)
		bySha[r.meta.Sha] = r.fid
		keep[r.fid] = true
	}
	cleanup(keep)

	// memberships: channels that still exist, DMs with people who still exist
	target := map[string]*Channel{} // exported channel name → channel here
	var done []string
	var newDMs []*Channel
	for _, em := range acct.Memberships {
		if em.Kind == kindDM {
			if !verified {
				skipped = append(skipped, "DM with "+em.Peer+" (zip not verified)")
				continue
			}
			peer := h.userByName(em.Peer)
			if !canUseDM(nu) || !canUseDM(peer) || peer.ID == nu.ID {
				skipped = append(skipped, "DM with "+em.Peer+" (account gone)")
				continue
			}
			if h.dmBetween(nu.ID, peer.ID) != nil || h.chanByName(dmName(nu.Name, peer.Name)) != nil {
				skipped = append(skipped, "DM with "+em.Peer+" (an old DM is in the way)")
				continue
			}
			ch := h.newDM(nu, peer, em.E2E)
			ch.Members[nu.ID].JoinedAt = em.Joined
			target[em.Channel] = ch
			newDMs = append(newDMs, ch)
			done = append(done, "@"+peer.Name)
			continue
		}
		ch := h.chanByName(em.Channel)
		if ch == nil || ch.isDM() {
			skipped = append(skipped, "#"+em.Channel+" (channel gone)")
			continue
		}
		ownerTaken := false
		for _, mem := range ch.Members {
			if mem.Role == "owner" {
				ownerTaken = true
			}
		}
		rank := h.rankIn(actor, ch)
		if !canRestoreInto(verified, rank) {
			skipped = append(skipped, "#"+em.Channel+" (you can't invite there)")
			continue
		}
		role, joined := "member", nowMs() // join order decides who inherits a channel
		if verified {
			role, joined = restoreChanRole(em.Role, rank, ownerTaken), em.Joined
			if !canGrantChannelRole(nu, role) {
				role = "member"
			}
		}
		ch.Members[nu.ID] = &Membership{Role: role, JoinedAt: joined, JoinedSeq: ch.Seq, InvitedBy: actor.ID}
		target[em.Channel] = ch
		done = append(done, "#"+ch.Name+" "+role)
		if role != em.Role {
			skipped = append(skipped, "#"+ch.Name+" role "+em.Role+" (restored as "+role+")")
		}
	}
	peers := acct.DMPeers
	if !verified && len(peers) > 0 {
		skipped = append(skipped, "DM link contacts (zip not verified)")
		peers = nil
	}
	for _, p := range peers {
		if peer := h.userByName(p); peer != nil && peer.ID != nu.ID {
			h.st.DMPairs[dmPairKey(nu.ID, peer.ID)] = nowMs()
		}
	}

	// Messages get new IDs and keep their original time. Drop reply references
	// because the original IDs need not refer to the same messages on this hub.
	nmsg, nskip := 0, 0
	maxEpoch := map[int64]int{}
	for _, x := range msgs {
		ch := target[x.Ch]
		if ch == nil || ch.isPeers() {
			nskip++
			continue
		}
		out := Msg{T: x.T, From: nu.Name, Text: x.Text, Epoch: x.Epoch, TS: x.TS, Device: x.Device}
		if x.T == "file" {
			fid := bySha[x.Sha]
			if fid == "" {
				nskip++
				continue
			}
			out.Name, out.Size, out.FID, out.Sha = x.Name, x.Size, fid, x.Sha
			if !verified {
				out.Name, out.Size = sanitizeName(x.Name), h.st.Files[fid].Size
			}
		}
		if !verified { // a claim, not a record: no backdating, and only what a member may post
			if !canSend(rankMember, ch) || len(out.Text) > h.maxMsgBytes() {
				nskip++
				continue
			}
			out.TS = 0
		}
		if out.TS == 0 {
			out.TS = nowMs()
		}
		h.appendRestored(ch, out)
		nmsg++
		maxEpoch[ch.ID] = max(maxEpoch[ch.ID], x.Epoch)
	}
	for _, ch := range newDMs { // the restored ciphertext was sealed under this epoch
		if ch.E2E && maxEpoch[ch.ID] > ch.KeyEpoch {
			ch.KeyEpoch = maxEpoch[ch.ID]
		}
		peer := h.st.Users[ch.DMUsers[0]]
		if peer == nil || peer.ID == nu.ID {
			peer = h.st.Users[ch.DMUsers[1]]
		}
		if peer != nil {
			h.toUser(peer.ID, Msg{T: "invited", Ch: ch.Name, Channels: []ChanInfo{h.chanInfoFor(peer, ch)}}, nil)
		}
	}
	if nskip > 0 {
		skipped = append(skipped, fmt.Sprintf("%d messages (not restorable: channel or file did not come back, read-only, or too long)", nskip))
	}

	how := "verified"
	if !verified {
		how = "not verified"
	}
	h.audit(actor, "restore", nu.Name, nil, fmt.Sprintf("%s, %d messages, %d files, %d skipped", how, nmsg, len(keep), len(skipped)))
	h.save()

	lines := []string{fmt.Sprintf("restored %s (%s) · %d messages · %d files", nu.Name, nu.Role, nmsg, len(bySha))}
	if !verified {
		lines = append(lines, "  NOT VERIFIED: no valid signature from this hub. Restored as a plain user and channel member; quota and rate settings ignored; DMs skipped; messages stamped with the time of this restore")
	}
	if len(done) > 0 {
		lines = append(lines, "  channels: "+strings.Join(done, " · "))
	}
	for _, s := range skipped {
		lines = append(lines, "  skipped: "+s)
	}
	lines = append(lines, "  they sign in with their old password; device keys and sessions do not come back")
	return 200, lines
}

// appendRestored adds a message to a channel's log with a new id and the time it was
// first sent. Not fanned out: subscribers get it with their next replay. Caller holds h.mu.
func (h *hub) appendRestored(ch *Channel, m Msg) {
	if ch.isPeers() {
		return // never write message bodies of a peer-stored channel to hub disk
	}
	h.nextID++
	h.st.NextMsg = h.nextID
	m.ID, m.Ch, m.CID = h.nextID, ch.Name, ch.ID
	ms := append(h.msgs[ch.ID], m)
	if len(ms) > h.keep+h.keep/4 {
		ms = append([]Msg(nil), ms[len(ms)-h.keep:]...)
	}
	h.msgs[ch.ID] = ms
	h.appendLog(m)
	if m.T == "file" && m.FID != "" {
		h.refFile(m.FID, ch.ID)
	}
}
