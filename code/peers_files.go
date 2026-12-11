package main

// Peer-stored files (Phase 5.5b): in a `store=peers` channel, sending a file never
// uploads bytes to the hub. The sender announces a signed `fileoffer` frame and keeps
// the file on their device. When another member fetches GET /f/<fid>, the hub asks one
// online holder at a time (`filepull`) to stream the file over PUT /pf/<tid>, piping
// the bytes directly to the receiver with a 32 KiB copy buffer — never touching hub disk
// and never buffering the whole file in memory.
//
// Integrity without buffering: the hub computes SHA-256 on the fly and withholds the
// final byte of the Content-Length response until the digest matches the hub-signed
// offer. A tampered or truncated stream therefore ends short by at least one byte on
// the receiver, forcing every Content-Length-checking client to reject it, and evicts
// the misbehaving holder.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"time"
)

const (
	maxPeerFileName          = 1024 // covers encrypted base64 filenames for 255-byte names
	maxPeerHoldersPerSession = 2000 // matches peerMetaCap
	maxPeerFileHaveBatch     = 256
	maxPeerStreams           = 64 // global concurrent hub-piped peer file transfers
	maxPeerPullCandidates    = 32
	emptySHA256              = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

var (
	// A holder hashes the whole file before it starts to send, and over a relay it needs
	// a new stream and handshake. A holder that disconnects is skipped at once.
	peerPullTimeout       = 15 * time.Second
	peerStreamIdleTimeout = 30 * time.Second
)

// peerFileEntry is the in-memory index entry for one live peer-stored file offer.
// Rebuilt on start from Channel.PeerMeta (no filenames or file bytes ever touch disk).
type peerFileEntry struct {
	fid  string
	cid  int64
	id   int64
	seq  int64
	ts   int64
	size int64
	sha  string
}

type peerPullEvent int

const (
	pullClaimed peerPullEvent = iota + 1
	pullFailed
	pullDeleted
	pullBusy
)

type peerFilePull struct {
	tid      string
	fid      string
	cid      int64
	chName   string
	size     int64
	sha      string
	asked    *session
	recvConn net.Conn
	claimed  bool
	aborted  bool
	eventCh  chan peerPullEvent
	doneCh   chan error
}

func (p *peerFilePull) notify(ev peerPullEvent) {
	select {
	case p.eventCh <- ev:
	default:
	}
}

// ---- hub index and holder tracking (all called under h.mu) ------------------

func (h *hub) indexPeerFiles() {
	h.peerFiles = map[string]*peerFileEntry{}
	for _, ch := range h.st.Channels {
		for _, pm := range ch.PeerMeta {
			if pm.FID != "" && !h.peerIsDeleted(ch, pm.ID, pm.Seq) {
				h.indexPeerFileLocked(ch.ID, pm)
			}
		}
	}
}

func (h *hub) indexPeerFileLocked(cid int64, pm PeerMsg) {
	if pm.FID == "" {
		return
	}
	h.peerFiles[pm.FID] = &peerFileEntry{
		fid:  pm.FID,
		cid:  cid,
		id:   pm.ID,
		seq:  pm.Seq,
		ts:   pm.TS,
		size: pm.Size,
		sha:  pm.Sha,
	}
}

func (h *hub) addPeerHolderLocked(s *session, cid int64, fid string) {
	if s == nil || s.closed || !s.subs[cid] || !s.has(capPeers) {
		return
	}
	if s.peerFiles == nil {
		s.peerFiles = map[string]int64{}
	}
	if _, already := s.peerFiles[fid]; !already && len(s.peerFiles) >= maxPeerHoldersPerSession {
		return
	}
	s.peerFiles[fid] = cid
	hs := h.peerHolders[fid]
	if hs == nil {
		hs = map[*session]struct{}{}
		h.peerHolders[fid] = hs
	}
	hs[s] = struct{}{}
}

func (h *hub) removePeerHolderLocked(s *session, fid string) {
	if s != nil && s.peerFiles != nil {
		delete(s.peerFiles, fid)
	}
	if hs := h.peerHolders[fid]; hs != nil {
		delete(hs, s)
		if len(hs) == 0 {
			delete(h.peerHolders, fid)
		}
	}
}

// dropPeerFileLocked removes a deleted, expired, or evicted peer file from the index
// and holder tables and cancels any unclaimed pull waiting for it.
func (h *hub) dropPeerFileLocked(fid string) {
	delete(h.peerFiles, fid)
	if hs := h.peerHolders[fid]; hs != nil {
		for s := range hs {
			if s.peerFiles != nil {
				delete(s.peerFiles, fid)
			}
		}
		delete(h.peerHolders, fid)
	}
	for tid, pull := range h.peerPulls {
		if pull.fid == fid && !pull.claimed {
			pull.aborted = true
			delete(h.peerPulls, tid)
			pull.notify(pullDeleted)
		}
	}
}

func (h *hub) dropPeerFilesForChanLocked(cid int64) {
	var fids []string
	for fid, pf := range h.peerFiles {
		if pf.cid == cid {
			fids = append(fids, fid)
		}
	}
	for _, fid := range fids {
		h.dropPeerFileLocked(fid)
	}
}

// onPeerFileSessionUnsubLocked drops s from every peer file in cid and immediately
// advances any unclaimed pull that was waiting on s.
func (h *hub) onPeerFileSessionUnsubLocked(s *session, cid int64) {
	if s != nil && len(s.peerFiles) > 0 {
		for fid, fcid := range s.peerFiles {
			if fcid == cid {
				h.removePeerHolderLocked(s, fid)
			}
		}
	}
	for tid, pull := range h.peerPulls {
		if pull.cid == cid && pull.asked == s && !pull.claimed {
			pull.aborted = true
			delete(h.peerPulls, tid)
			pull.notify(pullFailed)
		}
	}
}

// ---- TCP chat frame handlers: fileoffer, filehave, filenack -----------------

func (h *hub) handleFileOffer(s *session, m Msg) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ch := h.chanFor(s, m.Ch)
	if ch == nil {
		s.push(errNoChan(m.RID, m.Ch))
		return
	}
	if !ch.isPeers() {
		s.push(Msg{T: "err", Code: codeBadArg, RID: m.RID, Ch: ch.Name, Text: "fileoffer is only for peer-stored channels"})
		return
	}
	rank := h.rankIn(s.user, ch)
	if !canOfferFile(rank, ch) {
		code, text := codePerm, "you can't post in #"+ch.Name
		if ch.Readonly || rank == rankReadonly {
			code, text = codeReadonly, "#"+ch.Name+" is read-only for you"
		}
		s.push(Msg{T: "err", Code: code, RID: m.RID, Ch: ch.Name, Text: text})
		return
	}
	if mem := ch.Members[s.user.ID]; mem != nil && mem.MutedUntil > nowMs() {
		s.push(Msg{T: "err", Code: codeMuted, RID: m.RID, Ch: ch.Name, Until: mem.MutedUntil,
			Text: "you are muted in #" + ch.Name + " for another " + humanDur(time.Until(time.UnixMilli(mem.MutedUntil)))})
		return
	}
	name := sanitizeName(m.Name)
	if len(name) > maxPeerFileName {
		s.push(Msg{T: "err", Code: codeBadArg, RID: m.RID, Ch: ch.Name, Text: "file name too long"})
		return
	}
	if m.Size < 0 {
		s.push(Msg{T: "err", Code: codeBadArg, RID: m.RID, Ch: ch.Name, Text: "invalid file size"})
		return
	}
	if !isLowerHex(m.Sha, 64) {
		s.push(Msg{T: "err", Code: codeBadArg, RID: m.RID, Ch: ch.Name, Text: "invalid sha256"})
		return
	}
	if m.Size == 0 && m.Sha != emptySHA256 {
		s.push(Msg{T: "err", Code: codeBadArg, RID: m.RID, Ch: ch.Name, Text: "invalid sha256 for empty file"})
		return
	}
	epoch := 0
	if ch.E2E {
		if m.Epoch <= 0 {
			s.push(Msg{T: "err", Code: codeBadArg, RID: m.RID, Ch: ch.Name, Text: "epoch required for e2e channel"})
			return
		}
		epoch = m.Epoch
	}
	if maxSize := h.maxFileFor(ch); m.Size > maxSize {
		s.push(Msg{T: "err", Code: codeLimit, RID: m.RID, Ch: ch.Name,
			Text: fmt.Sprintf("file too large (max %s in #%s)", humanSize(maxSize), ch.Name)})
		return
	}
	if !h.upLim.allowRate(fmt.Sprintf("up/%d", s.user.ID), h.uploadRateFor(s.user)/60, 5, 1) {
		s.push(Msg{T: "err", Code: codeRateLimit, RID: m.RID, Ch: ch.Name, Text: "too many uploads — slow down"})
		h.noteRateHit(s.user, ch)
		return
	}

	fid := randHex(8)
	for h.st.Files[fid] != nil || h.peerFiles[fid] != nil {
		fid = randHex(8)
	}
	dev := strings.TrimSpace(m.Device)
	if dev == "" {
		dev = s.device
	}
	posted := h.post(ch, Msg{
		T: "fileoffer", From: s.user.Name, Device: dev,
		Name: name, Size: m.Size, FID: fid, Sha: m.Sha, Epoch: epoch, Bot: s.user.Bot,
	})
	if s.subs[ch.ID] && s.has(capPeers) {
		h.addPeerHolderLocked(s, ch.ID, posted.FID)
	}
	if m.RID != "" {
		s.push(Msg{
			T: "res", RID: m.RID, OK: true, Ch: ch.Name,
			ID: posted.ID, Seq: posted.Seq, FID: posted.FID, Size: posted.Size, Sha: posted.Sha,
		})
	}
}

// handleFileHave records that s holds one or more live peer files in ch.
// Silent no-op for non-members, non-peers channels, unsubscribed sessions, or unknown fids.
func (h *hub) handleFileHave(s *session, m Msg) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ch := h.chanFor(s, m.Ch)
	if ch == nil || !ch.isPeers() || !s.subs[ch.ID] || !s.has(capPeers) {
		return
	}
	if !can(h.rankIn(s.user, ch), actFileFetch) {
		return
	}
	// A dropped announcement makes a file look unavailable until the holder reconnects,
	// so the limit is far above what a client sends: one frame per 256 held files per
	// channel, and one per download.
	if !h.msgLim.allowRate(fmt.Sprintf("filehave/%d", s.user.ID), 50, 500, 1) {
		return
	}
	h.peerExpireChan(ch, nowMs())
	addOne := func(fid string) {
		pf := h.peerFiles[fid]
		if pf == nil || pf.cid != ch.ID || h.peerIsDeleted(ch, pf.id, pf.seq) {
			return
		}
		h.addPeerHolderLocked(s, ch.ID, fid)
	}
	if m.FID != "" {
		addOne(m.FID)
	}
	for i, fid := range m.FIDs {
		if i >= maxPeerFileHaveBatch {
			break
		}
		if fid != "" {
			addOne(fid)
		}
	}
}

// handleFileNack lets a holder immediately decline a filepull (e.g. file moved or edited),
// removing it from the holder set and advancing to the next online holder without waiting
// for the hub timeout. Unsolicited frames are silent no-ops.
func (h *hub) handleFileNack(s *session, m Msg) {
	if m.RID == "" || !s.has(capPeers) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	pull := h.peerPulls[m.RID]
	if pull == nil || pull.asked != s || pull.claimed || pull.aborted {
		return
	}
	ev := pullBusy
	if m.Code != codeBusy {
		h.removePeerHolderLocked(s, pull.fid)
		ev = pullFailed
	}
	pull.aborted = true
	delete(h.peerPulls, m.RID)
	pull.notify(ev)
}

// ---- HTTP file port handlers: GET /f/<fid> (peer) and PUT /pf/<tid> ---------

func (h *hub) servePeerGet(conn net.Conn, req *httpReq, s *session, fid string) {
	u := s.user
	h.mu.Lock()
	pf := h.peerFiles[fid]
	var ch *Channel
	if pf != nil {
		ch = h.st.Channels[pf.cid]
		if ch != nil && ch.ExpireSec > 0 {
			if pids, pseqs := h.peerExpireChan(ch, nowMs()); len(pids) > 0 {
				h.markDirty()
				h.toChan(ch.ID, Msg{T: "expired", Ch: ch.Name, IDs: pids, Seqs: pseqs})
			}
			pf = h.peerFiles[fid]
		}
	}
	// Identical 404 for unknown file, deleted/expired file, or non-member (no oracle).
	if pf == nil || ch == nil || !can(h.rankIn(u, ch), actFileFetch) || h.peerIsDeleted(ch, pf.id, pf.seq) {
		h.mu.Unlock()
		writeText(conn, 404, "no such file\n")
		return
	}
	if maxSize := h.maxFileFor(ch); pf.size > maxSize {
		h.mu.Unlock()
		writeText(conn, 413, fmt.Sprintf("file too large (max %s in #%s)\n", humanSize(maxSize), ch.Name))
		return
	}
	if !h.upLim.allowRate(fmt.Sprintf("pfget/%d", u.ID), h.uploadRateFor(u)/60, 10, 1) {
		h.mu.Unlock()
		writeText(conn, 429, "too many downloads — slow down\n")
		return
	}
	L := h.lim()
	if L.MaxUploads > 0 && h.peerStreamsUser[u.ID] >= L.MaxUploads {
		h.mu.Unlock()
		writeText(conn, 429, fmt.Sprintf("too many concurrent file transfers (max %d)\n", L.MaxUploads))
		return
	}
	if h.peerStreamsTotal >= maxPeerStreams {
		h.mu.Unlock()
		writeText(conn, 429, "hub busy — too many concurrent file transfers\n")
		return
	}

	reqDev := strings.TrimSpace(req.query["device"])
	var candidates, selfCands []*session
	for hs := range h.peerHolders[fid] {
		if hs.closed || !hs.subs[ch.ID] || !hs.has(capPeers) || !can(h.rankIn(hs.user, ch), actFileFetch) {
			continue
		}
		if reqDev != "" && hs.user.ID == u.ID && strings.EqualFold(hs.device, reqDev) {
			selfCands = append(selfCands, hs)
		} else {
			candidates = append(candidates, hs)
		}
	}
	sortSessions := func(xs []*session) {
		sort.Slice(xs, func(i, j int) bool {
			if xs[i].user.ID != xs[j].user.ID {
				return xs[i].user.ID < xs[j].user.ID
			}
			return xs[i].device < xs[j].device
		})
	}
	sortSessions(candidates)
	sortSessions(selfCands)
	if len(candidates) > 1 {
		h.peerPullN++
		rot := int(h.peerPullN % int64(len(candidates)))
		if rot > 0 {
			candidates = append(candidates[rot:], candidates[:rot]...)
		}
	}
	candidates = append(candidates, selfCands...)
	if len(candidates) > maxPeerPullCandidates {
		candidates = candidates[:maxPeerPullCandidates]
	}
	if len(candidates) == 0 {
		h.mu.Unlock()
		writeText(conn, 503, "no online device holds this file\n")
		return
	}

	// Copy immutable fields and reserve a stream slot.
	entry := *pf
	h.peerStreamsUser[u.ID]++
	h.peerStreamsTotal++
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		h.peerStreamsUser[u.ID]--
		if h.peerStreamsUser[u.ID] <= 0 {
			delete(h.peerStreamsUser, u.ID)
		}
		h.peerStreamsTotal--
		h.mu.Unlock()
	}()

	busy := false
	for _, holder := range candidates {
		h.mu.Lock()
		ch := h.st.Channels[entry.cid]
		if ch == nil || h.peerFiles[fid] == nil || h.peerIsDeleted(ch, entry.id, entry.seq) {
			h.mu.Unlock()
			writeText(conn, 404, "no such file\n")
			return
		}
		if holder.closed || !holder.subs[ch.ID] || !holder.has(capPeers) || !can(h.rankIn(holder.user, ch), actFileFetch) {
			h.mu.Unlock()
			continue
		}
		tid := randHex(16)
		pull := &peerFilePull{
			tid:      tid,
			fid:      fid,
			cid:      ch.ID,
			chName:   ch.Name,
			size:     entry.size,
			sha:      entry.sha,
			asked:    holder,
			recvConn: conn,
			eventCh:  make(chan peerPullEvent, 2),
			doneCh:   make(chan error, 1),
		}
		h.peerPulls[tid] = pull
		holder.push(Msg{T: "filepull", Ch: ch.Name, FID: fid, RID: tid, Size: entry.size, Sha: entry.sha})
		h.mu.Unlock()

		timer := time.NewTimer(peerPullTimeout)
		var ev peerPullEvent
		select {
		case ev = <-pull.eventCh:
			timer.Stop()
		case <-timer.C:
			ev = pullFailed
		}

		// Re-check under h.mu so a timeout racing with PUT /pf/<tid> claiming the pull
		// never double-writes to conn or abandons an active stream.
		h.mu.Lock()
		claimed := pull.claimed
		if !claimed {
			pull.aborted = true
			delete(h.peerPulls, tid)
		}
		h.mu.Unlock()

		if claimed {
			<-pull.doneCh
			return
		}
		busy = busy || ev == pullBusy
		if ev == pullDeleted {
			writeText(conn, 404, "no such file\n")
			return
		}
	}
	if busy {
		writeText(conn, 429, "the devices holding this file are busy — try again\n")
		return
	}
	writeText(conn, 503, "no online device holds this file\n")
}

// servePeerPush accepts PUT /pf/<tid> from the currently-asked holder and pipes the
// bytes directly to the waiting receiver without touching disk or buffering the file.
func (h *hub) servePeerPush(conn net.Conn, req *httpReq, s *session, tid string) {
	if req.method != "PUT" {
		writeText(conn, 405, "use PUT\n")
		return
	}
	if req.header["content-length"] == "" {
		writeText(conn, 411, "Content-Length required\n")
		return
	}
	u := s.user

	h.mu.Lock()
	pull := h.peerPulls[tid]
	if pull == nil || pull.claimed || pull.aborted || pull.asked == nil || pull.asked.user.ID != u.ID {
		h.mu.Unlock()
		writeText(conn, 404, "no such transfer\n")
		return
	}
	ch := h.st.Channels[pull.cid]
	pf := h.peerFiles[pull.fid]
	if ch == nil || pf == nil || !can(h.rankIn(u, ch), actFileFetch) || h.peerIsDeleted(ch, pf.id, pf.seq) {
		pull.aborted = true
		delete(h.peerPulls, tid)
		pull.notify(pullDeleted)
		h.mu.Unlock()
		writeText(conn, 404, "no such transfer\n")
		return
	}
	if req.length != pull.size {
		h.removePeerHolderLocked(pull.asked, pull.fid)
		pull.aborted = true
		delete(h.peerPulls, tid)
		pull.notify(pullFailed)
		h.mu.Unlock()
		writeText(conn, 400, "size mismatch\n")
		return
	}
	pull.claimed = true
	delete(h.peerPulls, tid)
	pull.notify(pullClaimed)
	h.mu.Unlock()

	var streamErr error
	defer func() {
		pull.doneCh <- streamErr
	}()

	if pull.size == 0 {
		if pull.sha != emptySHA256 {
			h.mu.Lock()
			h.removePeerHolderLocked(pull.asked, pull.fid)
			h.mu.Unlock()
			streamErr = fmt.Errorf("sha256 mismatch")
			writeText(conn, 400, "sha256 mismatch\n")
			return
		}
		if strings.EqualFold(req.header["expect"], "100-continue") {
			io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n")
		}
		hdr := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 0\r\nConnection: close\r\nContent-Disposition: attachment; filename=\"%s\"\r\n\r\n", pull.fid)
		pull.recvConn.SetWriteDeadline(time.Now().Add(peerStreamIdleTimeout))
		if _, err := io.WriteString(pull.recvConn, hdr); err != nil {
			streamErr = err
			writeText(conn, 502, "receiver disconnected\n")
			return
		}
		writeText(conn, 200, "ok\n")
		return
	}

	if strings.EqualFold(req.header["expect"], "100-continue") {
		if _, err := io.WriteString(conn, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			streamErr = err
			return
		}
	}
	hdr := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\nConnection: close\r\nContent-Disposition: attachment; filename=\"%s\"\r\n\r\n",
		pull.size, pull.fid)
	pull.recvConn.SetWriteDeadline(time.Now().Add(peerStreamIdleTimeout))
	if _, err := io.WriteString(pull.recvConn, hdr); err != nil {
		streamErr = err
		writeText(conn, 502, "receiver disconnected\n")
		return
	}

	err, badHolder := pipeAndVerify(conn, req.body, pull.recvConn, pull.size, pull.sha)
	if err != nil {
		streamErr = err
		if badHolder {
			h.mu.Lock()
			h.removePeerHolderLocked(pull.asked, pull.fid)
			h.mu.Unlock()
			writeText(conn, 400, err.Error()+"\n")
		} else {
			writeText(conn, 502, "receiver disconnected\n")
		}
		return
	}
	writeText(conn, 200, "ok\n")
}

// pipeAndVerify streams exactly size (> 0) bytes from src to dst in 32 KiB chunks while
// computing SHA-256, withholding only the final byte until the digest matches wantSha.
// Zero bytes touch disk and at most 32 KiB is held in memory.
func pipeAndVerify(srcConn net.Conn, src io.Reader, dstConn net.Conn, size int64, wantSha string) (err error, badHolder bool) {
	buf := make([]byte, 32<<10)
	hasher := sha256.New()
	var total int64
	var lastByte byte
	var haveLast bool

	for {
		srcConn.SetReadDeadline(time.Now().Add(peerStreamIdleTimeout))
		n, rerr := src.Read(buf)
		if n > 0 {
			hasher.Write(buf[:n])
			toWrite := buf[:n]
			if total+int64(n) == size {
				lastByte = buf[n-1]
				haveLast = true
				toWrite = buf[:n-1]
			}
			total += int64(n)
			if len(toWrite) > 0 {
				dstConn.SetWriteDeadline(time.Now().Add(peerStreamIdleTimeout))
				if _, werr := dstConn.Write(toWrite); werr != nil {
					return fmt.Errorf("receiver write: %w", werr), false
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return fmt.Errorf("holder read: %w", rerr), true
		}
	}
	if total != size || !haveLast {
		return fmt.Errorf("size mismatch: got %d want %d", total, size), true
	}
	if got := hex.EncodeToString(hasher.Sum(nil)); got != wantSha {
		return fmt.Errorf("sha256 mismatch"), true
	}
	dstConn.SetWriteDeadline(time.Now().Add(peerStreamIdleTimeout))
	if _, werr := dstConn.Write([]byte{lastByte}); werr != nil {
		return fmt.Errorf("receiver final write: %w", werr), false
	}
	return nil, false
}
