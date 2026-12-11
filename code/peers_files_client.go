package main

// Client side of peer-stored files (Phase 5.5b):
//   - Offering a file in a `store=peers` channel sends a signed `fileoffer` without
//     uploading bytes to the hub.
//   - Local copies are tracked in memory (`peerLocal`) for files this user sent or
//     downloaded for that channel, and rediscovered on restart inside `<dir>/inbox/<ch>/`
//     by matching size + SHA-256 against archived `fileoffer`s.
//   - A hostile hub request (`filepull`) can never make the client read any path outside
//     what the user themselves sent or downloaded for that channel.
//   - For `e2e=on store=peers` channels, plaintext never leaves the client: the client
//     re-seals with the offer's 12-byte GCM nonce, checks SHA-256 against the signed
//     offer before transmitting a single byte, and refuses with `filenack` on any mismatch.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const maxClientPeerServes = 4

type peerLocalFile struct {
	chName string
	uid    string
	id     int64
	seq    int64
	ts     int64
	fid    string
	path   string
	size   int64
	sha    string
	epoch  int
	nonce  []byte // 12-byte AES-GCM nonce for e2e peer files; nil for plaintext
}

type peerChanMeta struct {
	name   string
	store  string
	e2e    bool
	epoch  int
	uid    string
	expire int64
}

func sha256BytesHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func sha256File(path string) (size int64, sum string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, "", err
	}
	if !st.Mode().IsRegular() {
		return 0, "", fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func (c *client) syncPeerChanMeta(ch *chanState) {
	if ch == nil || ch.name == "" || ch.name == "…" {
		return
	}
	c.peerFileMu.Lock()
	if c.peerChans == nil {
		c.peerChans = map[string]peerChanMeta{}
	}
	c.peerChans[strings.ToLower(ch.name)] = peerChanMeta{
		name:   ch.name,
		store:  ch.store,
		e2e:    ch.e2e,
		epoch:  ch.epoch,
		uid:    ch.uid,
		expire: ch.expire,
	}
	c.peerFileMu.Unlock()
}

func (c *client) dropPeerChanMeta(name string) {
	c.peerFileMu.Lock()
	delete(c.peerChans, strings.ToLower(name))
	c.peerFileMu.Unlock()
}

func (c *client) peerChanInfo(name string) (peerChanMeta, bool) {
	c.peerFileMu.Lock()
	defer c.peerFileMu.Unlock()
	m, ok := c.peerChans[strings.ToLower(name)]
	return m, ok
}

func (c *client) addPeerLocal(entry *peerLocalFile) {
	if entry == nil || entry.fid == "" {
		return
	}
	cp := *entry
	if len(entry.nonce) > 0 {
		cp.nonce = append([]byte(nil), entry.nonce...)
	}
	c.peerFileMu.Lock()
	if c.peerLocal == nil {
		c.peerLocal = map[string]*peerLocalFile{}
	}
	c.peerLocal[cp.fid] = &cp
	c.peerFileMu.Unlock()
}

func (c *client) getPeerLocal(fid string) *peerLocalFile {
	c.peerFileMu.Lock()
	defer c.peerFileMu.Unlock()
	e := c.peerLocal[fid]
	if e == nil {
		return nil
	}
	cp := *e
	if len(e.nonce) > 0 {
		cp.nonce = append([]byte(nil), e.nonce...)
	}
	return &cp
}

func (c *client) dropPeerLocal(fid string) {
	c.peerFileMu.Lock()
	delete(c.peerLocal, fid)
	c.peerFileMu.Unlock()
}

func (c *client) dropPeerLocalByIDs(chName string, ids, seqs []int64) []string {
	if len(ids) == 0 && len(seqs) == 0 {
		return nil
	}
	idSet := map[int64]bool{}
	for _, id := range ids {
		if id > 0 {
			idSet[id] = true
		}
	}
	seqSet := map[int64]bool{}
	for _, seq := range seqs {
		if seq > 0 {
			seqSet[seq] = true
		}
	}
	var dropped []string
	c.peerFileMu.Lock()
	for fid, e := range c.peerLocal {
		if !strings.EqualFold(e.chName, chName) {
			continue
		}
		if (e.id > 0 && idSet[e.id]) || (e.seq > 0 && seqSet[e.seq]) {
			delete(c.peerLocal, fid)
			dropped = append(dropped, fid)
		}
	}
	c.peerFileMu.Unlock()
	return dropped
}

func (c *client) dropPeerLocalForChan(chName string) {
	c.peerFileMu.Lock()
	for fid, e := range c.peerLocal {
		if strings.EqualFold(e.chName, chName) {
			delete(c.peerLocal, fid)
		}
	}
	c.peerFileMu.Unlock()
}

func (c *client) dropPeerLocalExpired(ch *chanState) {
	if ch == nil || ch.expire <= 0 {
		return
	}
	cut := c.clock().UnixMilli() - ch.expire*1000
	c.peerFileMu.Lock()
	for fid, e := range c.peerLocal {
		if strings.EqualFold(e.chName, ch.name) && e.ts > 0 && e.ts < cut {
			delete(c.peerLocal, fid)
		}
	}
	c.peerFileMu.Unlock()
}

func (c *client) updatePeerLocalPath(oldPath, newPath string) {
	if oldPath == "" || newPath == "" {
		return
	}
	c.peerFileMu.Lock()
	for _, e := range c.peerLocal {
		if e.path == oldPath {
			e.path = newPath
		}
	}
	c.peerFileMu.Unlock()
}

// ---- offering a peer-stored file --------------------------------------------

func (c *client) offerPeerFile(meta peerChanMeta, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	if st.IsDir() {
		f.Close()
		return fmt.Errorf("%s is a directory (zip it first)", filepath.Base(path))
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}

	var (
		wireName string
		size     int64
		sha      string
		epoch    int
		nonce    []byte
	)
	if meta.e2e {
		key, ok := c.chanKey(meta.name, meta.epoch)
		if !ok {
			f.Close()
			return fmt.Errorf("no channel key for #%s yet — /e2e status", meta.name)
		}
		plain, err := io.ReadAll(f)
		f.Close()
		if err != nil {
			return err
		}
		nonce = make([]byte, 12)
		if _, err := rand.Read(nonce); err != nil {
			return err
		}
		ct, err := encryptFileWithNonce(key, meta.name, meta.epoch, nonce, plain)
		if err != nil {
			return err
		}
		encName, err := encryptName(key, meta.name, meta.epoch, filepath.Base(path))
		if err != nil {
			return err
		}
		wireName, size, sha, epoch = encName, int64(len(ct)), sha256BytesHex(ct), meta.epoch
	} else {
		h := sha256.New()
		n, err := io.Copy(h, f)
		f.Close()
		if err != nil {
			return err
		}
		wireName, size, sha = sanitizeName(filepath.Base(path)), n, hex.EncodeToString(h.Sum(nil))
	}

	cfg := c.snapshot()
	rid := "fo-" + randHex(8)
	waitCh := make(chan Msg, 1)
	pending := &peerLocalFile{
		chName: meta.name,
		uid:    meta.uid,
		path:   path,
		size:   size,
		sha:    sha,
		epoch:  epoch,
		nonce:  nonce,
	}

	c.peerFileMu.Lock()
	if c.peerOfferWait == nil {
		c.peerOfferWait = map[string]chan Msg{}
	}
	if c.peerOfferPending == nil {
		c.peerOfferPending = map[string]*peerLocalFile{}
	}
	c.peerOfferWait[rid] = waitCh
	c.peerOfferPending[rid] = pending
	c.peerFileMu.Unlock()

	if err := c.write(Msg{
		T: "fileoffer", Ch: meta.name, RID: rid,
		Name: wireName, Size: size, Sha: sha, Device: cfg.Name, Epoch: epoch,
	}); err != nil {
		c.peerFileMu.Lock()
		delete(c.peerOfferWait, rid)
		delete(c.peerOfferPending, rid)
		c.peerFileMu.Unlock()
		return err
	}

	reply := <-waitCh
	if reply.T == "err" || !reply.OK {
		if reply.Text == "" {
			return fmt.Errorf("file offer failed")
		}
		return fmt.Errorf("hub: %s", reply.Text)
	}
	return nil
}

// deliverPeerOfferReply runs on the UI goroutine before any subsequent filepull frame
// can be dispatched, so the sender's peerLocal entry is always registered before any
// peer can fetch it.
func (c *client) deliverPeerOfferReply(m Msg) bool {
	if m.RID == "" {
		return false
	}
	c.peerFileMu.Lock()
	waitCh, ok := c.peerOfferWait[m.RID]
	if !ok {
		c.peerFileMu.Unlock()
		return false
	}
	pending := c.peerOfferPending[m.RID]
	delete(c.peerOfferWait, m.RID)
	delete(c.peerOfferPending, m.RID)
	if m.T == "res" && m.OK && m.FID != "" && pending != nil {
		pending.fid = m.FID
		pending.id = m.ID
		pending.seq = m.Seq
		pending.ts = c.clock().UnixMilli()
		if c.peerLocal == nil {
			c.peerLocal = map[string]*peerLocalFile{}
		}
		c.peerLocal[m.FID] = pending
	}
	c.peerFileMu.Unlock()

	if m.T == "res" && m.OK && m.FID != "" && pending != nil && len(pending.nonce) == 12 {
		if ch := c.chanByName(pending.chName); ch != nil && ch.e2e && c.archives(ch) {
			if s := c.archive(); s != nil {
				s.setFileNonce(ch.name, m.FID, pending.nonce)
			}
		}
	}
	select {
	case waitCh <- m:
	default:
	}
	return true
}

func (c *client) cancelPeerOfferWaits() {
	c.peerFileMu.Lock()
	waits := c.peerOfferWait
	c.peerOfferWait = nil
	c.peerOfferPending = nil
	c.peerFileMu.Unlock()
	for _, ch := range waits {
		select {
		case ch <- Msg{T: "err", Text: "disconnected"}:
		default:
		}
	}
}

// ---- announcing held files after download or subscribe ----------------------

func (c *client) onPeerFileSaved(ch *chanState, m Msg) {
	if ch == nil || !ch.isPeers() || m.FID == "" || m.Text == "" {
		return
	}
	ts := m.TS
	if ts == 0 {
		if orig, ok := ch.files[m.ID]; ok {
			ts = orig.TS
		}
	}
	c.addPeerLocal(&peerLocalFile{
		chName: ch.name,
		uid:    ch.uid,
		id:     m.ID,
		seq:    m.Seq,
		ts:     ts,
		fid:    m.FID,
		path:   m.Text,
		size:   m.Size,
		sha:    m.Sha,
		epoch:  m.Epoch,
		nonce:  m.localNonce,
	})
	if ch.e2e && len(m.localNonce) == 12 && c.archives(ch) {
		if s := c.archive(); s != nil {
			s.setFileNonce(ch.name, m.FID, m.localNonce)
		}
	}
	if c.hubHas(capPeers) {
		c.write(Msg{T: "filehave", Ch: ch.name, FID: m.FID})
	}
}

func (c *client) sendFileHaveBatches(chName string, fids []string) {
	if len(fids) == 0 {
		return
	}
	for i := 0; i < len(fids); i += maxPeerFileHaveBatch {
		end := min(i+maxPeerFileHaveBatch, len(fids))
		c.write(Msg{T: "filehave", Ch: chName, FIDs: fids[i:end]})
	}
}

// announcePeerFiles announces files already tracked in memory for ch, and scans
// <dir>/inbox/<ch>/ in the background for downloaded copies of archived fileoffers.
func (c *client) announcePeerFiles(ch *chanState) {
	if ch == nil || !ch.isPeers() || !c.hubHas(capPeers) {
		return
	}
	cut := int64(0)
	if ch.expire > 0 {
		cut = c.clock().UnixMilli() - ch.expire*1000
	}

	// 1. Re-announce in-memory held files (e.g. after reconnect without restart).
	have := map[string]bool{}
	var immediate []string
	c.peerFileMu.Lock()
	for fid, e := range c.peerLocal {
		if !strings.EqualFold(e.chName, ch.name) || e.uid != ch.uid {
			continue
		}
		if (e.id > 0 && ch.peerDeadID[e.id]) || (e.seq > 0 && ch.peerDeadSeq[e.seq]) || (cut > 0 && e.ts > 0 && e.ts < cut) {
			delete(c.peerLocal, fid)
			continue
		}
		have[fid] = true
		immediate = append(immediate, fid)
	}
	c.peerFileMu.Unlock()
	c.sendFileHaveBatches(ch.name, immediate)

	// 2. Discover downloaded copies in <dir>/inbox/<ch>/ for archived fileoffers.
	if !c.archives(ch) {
		return
	}
	s := c.archive()
	if s == nil {
		return
	}
	archCut, _ := keepCutoff(c.archKeep(ch.name), c.clock())
	if cut > archCut {
		archCut = cut
	}
	archived := s.peerFileOffers(ch.name, archCut)
	if len(archived) == 0 {
		return
	}
	var offers []Msg
	nonces := map[string][]byte{}
	for _, o := range archived {
		if have[o.FID] || ch.peerDeadID[o.ID] || ch.peerDeadSeq[o.Seq] {
			continue
		}
		if ch.e2e {
			n := s.fileNonce(ch.name, o.FID)
			if len(n) != 12 {
				continue
			}
			nonces[o.FID] = n
		}
		offers = append(offers, o)
	}
	if len(offers) == 0 {
		return
	}
	go c.scanPeerInbox(ch.name, ch.uid, ch.e2e, offers, nonces)
}

// scanPeerInbox checks only regular files inside <dir>/inbox/<sanitizeName(chName)>/
// against archived fileoffers (matching exact size + SHA-256) and announces matches.
func (c *client) scanPeerInbox(chName, chUID string, e2e bool, offers []Msg, nonces map[string][]byte) {
	inboxDir := filepath.Join(c.dir, "inbox", sanitizeName(chName))
	ents, err := os.ReadDir(inboxDir)
	if err != nil || len(ents) == 0 {
		return
	}
	type candidate struct {
		name string
		path string
		size int64
	}
	bySize := map[int64][]candidate{}
	for _, e := range ents {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") || strings.HasSuffix(e.Name(), ".part") {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		p := filepath.Join(inboxDir, e.Name())
		bySize[info.Size()] = append(bySize[info.Size()], candidate{name: e.Name(), path: p, size: info.Size()})
	}

	var found []string
	for _, o := range offers {
		wantDiskSize := o.Size
		if e2e {
			// AES-256-GCM ciphertext = 12-byte nonce + plaintext + 16-byte tag.
			if o.Size < 28 {
				continue
			}
			wantDiskSize = o.Size - 28
		}
		cands := bySize[wantDiskSize]
		if len(cands) == 0 {
			continue
		}
		wantName := sanitizeName(o.Name)
		// Check exact name match first, then any same-size file in this channel's inbox.
		var ordered []candidate
		for _, cd := range cands {
			if cd.name == wantName {
				ordered = append(ordered, cd)
			}
		}
		for _, cd := range cands {
			if cd.name != wantName {
				ordered = append(ordered, cd)
			}
		}

		for _, cd := range ordered {
			if e2e {
				key, ok := c.chanKey(chName, o.Epoch)
				nonce := nonces[o.FID]
				if !ok || len(nonce) != 12 {
					break
				}
				plain, err := os.ReadFile(cd.path)
				if err != nil || int64(len(plain)) != wantDiskSize {
					continue
				}
				ct, err := encryptFileWithNonce(key, chName, o.Epoch, nonce, plain)
				if err != nil || int64(len(ct)) != o.Size || sha256BytesHex(ct) != o.Sha {
					continue
				}
				c.addPeerLocal(&peerLocalFile{
					chName: chName, uid: chUID, id: o.ID, seq: o.Seq, ts: o.TS,
					fid: o.FID, path: cd.path, size: o.Size, sha: o.Sha, epoch: o.Epoch, nonce: nonce,
				})
				found = append(found, o.FID)
				break
			}
			sz, sum, err := sha256File(cd.path)
			if err != nil || sz != o.Size || sum != o.Sha {
				continue
			}
			c.addPeerLocal(&peerLocalFile{
				chName: chName, uid: chUID, id: o.ID, seq: o.Seq, ts: o.TS,
				fid: o.FID, path: cd.path, size: o.Size, sha: o.Sha,
			})
			found = append(found, o.FID)
			break
		}
	}
	c.sendFileHaveBatches(chName, found)
}

// ---- serving a filepull from the hub ----------------------------------------

func (c *client) onFilePull(m Msg) {
	if m.RID == "" || m.FID == "" {
		return
	}
	nack := func() {
		c.write(Msg{T: "filenack", Ch: m.Ch, FID: m.FID, RID: m.RID})
	}
	ch := c.chanByName(m.Ch)
	if ch == nil || !ch.isPeers() {
		nack()
		return
	}
	entry := c.getPeerLocal(m.FID)
	if entry == nil || !strings.EqualFold(entry.chName, ch.name) || entry.uid != ch.uid {
		// Never serve any file outside what this user sent or downloaded for this channel.
		nack()
		return
	}
	if (entry.id > 0 && ch.peerDeadID[entry.id]) || (entry.seq > 0 && ch.peerDeadSeq[entry.seq]) {
		c.dropPeerLocal(m.FID)
		nack()
		return
	}
	if ch.expire > 0 && entry.ts > 0 && entry.ts < c.clock().UnixMilli()-ch.expire*1000 {
		c.dropPeerLocal(m.FID)
		nack()
		return
	}
	if m.Size != entry.size || (m.Sha != "" && m.Sha != entry.sha) {
		nack()
		return
	}
	select {
	case c.peerServeSem <- struct{}{}:
		go c.servePeerFile(m, *entry, ch.e2e)
	default:
		// Busy is not "I do not have it": the hub keeps this device as a holder.
		c.write(Msg{T: "filenack", Ch: m.Ch, FID: m.FID, RID: m.RID, Code: codeBusy})
	}
}

func (c *client) servePeerFile(m Msg, entry peerLocalFile, e2e bool) {
	defer func() { <-c.peerServeSem }()
	nack := func() {
		c.write(Msg{T: "filenack", Ch: m.Ch, FID: m.FID, RID: m.RID})
	}
	f, err := os.Open(entry.path)
	if err != nil {
		c.dropPeerLocal(entry.fid)
		nack()
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		c.dropPeerLocal(entry.fid)
		nack()
		return
	}

	var body io.Reader
	if e2e {
		key, ok := c.chanKey(entry.chName, entry.epoch)
		if !ok || len(entry.nonce) != 12 {
			// Never send plaintext of an e2e file through the hub.
			nack()
			return
		}
		plain, err := io.ReadAll(f)
		if err != nil {
			nack()
			return
		}
		ct, err := encryptFileWithNonce(key, entry.chName, entry.epoch, entry.nonce, plain)
		if err != nil || int64(len(ct)) != entry.size || sha256BytesHex(ct) != entry.sha {
			c.dropPeerLocal(entry.fid)
			nack()
			return
		}
		body = bytes.NewReader(ct)
	} else {
		if st.Size() != entry.size {
			c.dropPeerLocal(entry.fid)
			nack()
			return
		}
		h := sha256.New()
		n, err := io.Copy(h, f)
		if err != nil || n != entry.size || hex.EncodeToString(h.Sum(nil)) != entry.sha {
			c.dropPeerLocal(entry.fid)
			nack()
			return
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			nack()
			return
		}
		body = f
	}

	status, _, respBody, conn, err := httpDo(c.dial, c.httpAddr, "PUT", "/pf/"+escape(m.RID), c.authHeaders(), body, entry.size)
	if err != nil {
		nack()
		return
	}
	io.Copy(io.Discard, respBody)
	conn.Close()
	if status != 200 {
		nack()
	}
}
