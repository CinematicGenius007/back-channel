package main

// Peer storage (Phase 5.5a): messages in a `store=peers` channel are relayed live and
// signed by the hub, never written to messages.jsonl or any other file on the hub.
// Devices keep history in their own encrypted local archive (archive.go) or in memory
// when archiving is off, and replay missed ranges to each other through histreq/histdata.
//
// Design of histreq/histdata relay:
//   - The hub coordinates one online peer at a time for each (requester, channel) request.
//   - If a peer replies with empty msgs, disconnects, or times out, the hub advances to
//     the next online peer automatically; when none have the range, the hub replies with
//     `done: true` and empty msgs so the requester can report the gap immediately without
//     any idle timer on the client.
//   - Only the currently asked peer may answer an outstanding request; unsolicited
//     histdata frames and requests/responses from non-members are dropped silently.
//   - Neither histreq nor histdata is ever persisted or replayed.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"time"
)

const (
	// msgSigDomain separates hub message-header signatures from any other Ed25519 use.
	msgSigDomain = "bch-msg-sig-v1\x00"

	histBatchMaxMsgs  = 50
	histBatchMaxBytes = 48 << 10 // 48 KiB target batch cap (fits well inside the 64 KiB default frame budget)
	peerMetaCap       = 2000     // bounded per-channel metadata entries (id, seq, from, ts; never body)
	peerDelCap        = 2000     // bounded per-channel deleted (id, seq) entries
	peerReqTimeout    = 4 * time.Second
)

// ---- Ed25519 hub signing key & message header signatures --------------------

// loadOrCreateSignKey loads <dir>/sign.key (0600 PKCS8 PEM) or creates a new Ed25519 key.
func loadOrCreateSignKey(dir string) (ed25519.PrivateKey, error) {
	path := filepath.Join(dir, "sign.key")
	b, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, errors.New("sign.key is not valid PEM")
		}
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse sign.key: %w", err)
		}
		priv, ok := k.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("sign.key is not an Ed25519 private key")
		}
		return priv, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := writeFileAtomic(path, pemBytes, 0o600); err != nil {
		return nil, err
	}
	return priv, nil
}

func (h *hub) loadSignKey() error {
	priv, err := loadOrCreateSignKey(h.dir)
	if err != nil {
		return err
	}
	h.signPriv = priv
	h.signPub = priv.Public().(ed25519.PublicKey)
	return nil
}

func encodeEdPub(pub ed25519.PublicKey) string { return base64.RawStdEncoding.EncodeToString(pub) }

func parseEdPub(s string) (ed25519.PublicKey, error) {
	b, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("expected %d-byte Ed25519 public key, got %d", ed25519.PublicKeySize, len(b))
	}
	return ed25519.PublicKey(b), nil
}

// msgSigPayload encodes the canonical, unambiguous byte sequence signed by the hub for a
// peer-stored message or file offer (see PROTOCOL.md for the byte-for-byte layout and test vectors):
//
// Common prefix:
//
//	"bch-msg-sig-v1\x00"        (15 bytes domain separation)
//	u32be(len(uid))  || uid     (channel UID)
//	u64be(seq)                  (per-channel sequence number)
//	u64be(id)                   (hub-assigned message id)
//	u64be(ts)                   (unix milliseconds UTC)
//	u32be(len(kind)) || kind    (frame type m.T: "msg" or "fileoffer")
//	u32be(len(from)) || from    (sender username)
//	u8(bot)                     (0x01 if bot else 0x00)
//	u32be(epoch)                (e2e key epoch; 0 if not e2e)
//
// Payload suffix by kind:
//
//	kind == "msg":
//	  sha256(text)                (32 bytes: SHA-256 of m.Text as relayed)
//	  u64be(re)                   (only when re is nonzero)
//	kind == "fileoffer":
//	  u32be(len(fid))  || fid     (hub-assigned file id)
//	  u32be(len(name)) || name    (file name; encrypted name for e2e)
//	  u64be(size)                 (wire byte length; ciphertext length for e2e)
//	  u32be(len(sha))  || sha     (64-char lowercase hex SHA-256 of wire bytes)
func msgSigPayload(uid string, m Msg) []byte {
	n := len(msgSigDomain) + 4 + len(uid) + 8 + 8 + 8 + 4 + len(m.T) + 4 + len(m.From) + 1 + 4
	if m.T == "fileoffer" {
		n += 4 + len(m.FID) + 4 + len(m.Name) + 8 + 4 + len(m.Sha)
	} else {
		n += sha256.Size
		if m.Re != 0 {
			n += 8
		}
	}
	buf := make([]byte, 0, n)
	buf = append(buf, msgSigDomain...)
	buf = appendLenStr(buf, uid)
	buf = binary.BigEndian.AppendUint64(buf, uint64(m.Seq))
	buf = binary.BigEndian.AppendUint64(buf, uint64(m.ID))
	buf = binary.BigEndian.AppendUint64(buf, uint64(m.TS))
	buf = appendLenStr(buf, m.T)
	buf = appendLenStr(buf, m.From)
	if m.Bot {
		buf = append(buf, 1)
	} else {
		buf = append(buf, 0)
	}
	buf = binary.BigEndian.AppendUint32(buf, uint32(m.Epoch))
	if m.T == "fileoffer" {
		buf = appendLenStr(buf, m.FID)
		buf = appendLenStr(buf, m.Name)
		buf = binary.BigEndian.AppendUint64(buf, uint64(m.Size))
		buf = appendLenStr(buf, m.Sha)
		return buf
	}
	sum := sha256.Sum256([]byte(m.Text))
	buf = append(buf, sum[:]...)
	if m.Re != 0 {
		buf = binary.BigEndian.AppendUint64(buf, uint64(m.Re))
	}
	return buf
}

func appendLenStr(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s)))
	return append(dst, s...)
}

func signMsg(priv ed25519.PrivateKey, uid string, m Msg) string {
	sig := ed25519.Sign(priv, msgSigPayload(uid, m))
	return base64.RawStdEncoding.EncodeToString(sig)
}

func verifyMsgSig(pub ed25519.PublicKey, uid string, m Msg) bool {
	if len(pub) != ed25519.PublicKeySize || uid == "" || m.Seq <= 0 || m.ID <= 0 || m.TS <= 0 || m.Epoch < 0 || m.Sig == "" {
		return false
	}
	switch m.T {
	case "msg":
		if m.Re < 0 || m.Re >= m.ID {
			return false
		}
	case "fileoffer":
		if m.Re != 0 || m.FID == "" || m.Name == "" || m.Size < 0 || !isLowerHex(m.Sha, 64) {
			return false
		}
	default:
		return false
	}
	sig, err := base64.RawStdEncoding.DecodeString(m.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, msgSigPayload(uid, m), sig)
}

// ---- hub-side peer metadata & deletion tracking -----------------------------

// peerMinAfter is the lowest `after` value user u may request in a peers channel:
// never past PeerDelBase (expired or pruned deletions), and for a member who joined at
// JoinedSeq, at most replayCap messages before their join (matching hub-storage replay).
func (h *hub) peerMinAfter(u *User, ch *Channel) int64 {
	floor := ch.PeerDelBase
	if mem := ch.Members[u.ID]; mem != nil {
		if mem.JoinedSeq > int64(replayCap) {
			floor = max(floor, mem.JoinedSeq-int64(replayCap))
		}
	} else if ch.Seq > int64(replayCap) {
		floor = max(floor, ch.Seq-int64(replayCap))
	}
	return floor
}

// peerRecordMsg keeps bounded header metadata (never the body, filename, or file bytes)
// so /del, /purge, expire, and peer file verification work on peers channels. Caller holds h.mu.
func (h *hub) peerRecordMsg(ch *Channel, m Msg) {
	pm := PeerMsg{ID: m.ID, Seq: m.Seq, From: m.From, TS: m.TS}
	if m.T == "fileoffer" && m.FID != "" {
		pm.FID, pm.Size, pm.Sha = m.FID, m.Size, m.Sha
		h.indexPeerFileLocked(ch.ID, pm)
	}
	ch.PeerMeta = append(ch.PeerMeta, pm)
	if len(ch.PeerMeta) > peerMetaCap {
		drop := ch.PeerMeta[:len(ch.PeerMeta)-peerMetaCap]
		for _, ev := range drop {
			if ev.FID != "" {
				h.dropPeerFileLocked(ev.FID)
			}
		}
		ch.PeerMeta = append([]PeerMsg(nil), ch.PeerMeta[len(ch.PeerMeta)-peerMetaCap:]...)
	}
}

// peerMarkDeleted records one deleted peer-stored message and drops it from PeerMeta.
// PeerDeleted is bounded at peerDelCap; evicted oldest entries advance PeerDelBase so
// evicted deletions can never be resurrected or reported as gaps. Caller holds h.mu.
func (h *hub) peerMarkDeleted(ch *Channel, id, seq int64) {
	if len(ch.PeerMeta) > 0 {
		kept := ch.PeerMeta[:0]
		for _, pm := range ch.PeerMeta {
			if pm.ID != id {
				kept = append(kept, pm)
			} else if pm.FID != "" {
				h.dropPeerFileLocked(pm.FID)
			}
		}
		ch.PeerMeta = kept
	}
	if seq <= 0 || seq <= ch.PeerDelBase {
		return
	}
	for _, d := range ch.PeerDeleted {
		if d.ID == id || d.Seq == seq {
			return
		}
	}
	ch.PeerDeleted = append(ch.PeerDeleted, PeerDel{ID: id, Seq: seq})
	sort.Slice(ch.PeerDeleted, func(i, j int) bool { return ch.PeerDeleted[i].Seq < ch.PeerDeleted[j].Seq })
	for len(ch.PeerDeleted) > peerDelCap {
		evicted := ch.PeerDeleted[0]
		ch.PeerDeleted = ch.PeerDeleted[1:]
		if evicted.Seq > ch.PeerDelBase {
			ch.PeerDelBase = evicted.Seq
		}
	}
}

// peerExpireChan drops expired entries from PeerMeta and advances PeerDelBase past them.
// Caller holds h.mu.
func (h *hub) peerExpireChan(ch *Channel, now int64) (ids, seqs []int64) {
	if !ch.isPeers() || ch.ExpireSec <= 0 {
		return nil, nil
	}
	cut := now - ch.ExpireSec*1000
	if len(ch.PeerMeta) > 0 {
		i := 0
		for i < len(ch.PeerMeta) && ch.PeerMeta[i].TS < cut {
			ids = append(ids, ch.PeerMeta[i].ID)
			seqs = append(seqs, ch.PeerMeta[i].Seq)
			if ch.PeerMeta[i].FID != "" {
				h.dropPeerFileLocked(ch.PeerMeta[i].FID)
			}
			if ch.PeerMeta[i].Seq > ch.PeerDelBase {
				ch.PeerDelBase = ch.PeerMeta[i].Seq
			}
			i++
		}
		if i > 0 {
			ch.PeerMeta = append([]PeerMsg(nil), ch.PeerMeta[i:]...)
		}
	}
	if ch.PeerDelBase > 0 && len(ch.PeerDeleted) > 0 {
		kept := ch.PeerDeleted[:0]
		for _, d := range ch.PeerDeleted {
			if d.Seq > ch.PeerDelBase {
				kept = append(kept, d)
			}
		}
		ch.PeerDeleted = kept
	}
	return ids, seqs
}

func (h *hub) peerIsDeleted(ch *Channel, id, seq int64) bool {
	if seq <= ch.PeerDelBase {
		return true
	}
	for _, d := range ch.PeerDeleted {
		if d.ID == id || d.Seq == seq {
			return true
		}
	}
	return false
}

func (h *hub) peerDeletedLists(ch *Channel) (ids, seqs []int64) {
	if len(ch.PeerDeleted) == 0 {
		return nil, nil
	}
	ids = make([]int64, 0, len(ch.PeerDeleted))
	seqs = make([]int64, 0, len(ch.PeerDeleted))
	for _, d := range ch.PeerDeleted {
		ids = append(ids, d.ID)
		seqs = append(seqs, d.Seq)
	}
	return ids, seqs
}

// ---- hub-side histreq / histdata coordinator --------------------------------

type peerReqKey struct {
	s   *session
	cid int64
}

type peerHistReq struct {
	rid    string
	s      *session
	cid    int64
	chName string
	after  int64
	before int64
	queue  []*session
	asked  *session
	timer  *time.Timer
}

// handleHistReq accepts a catch-up request from a subscribed member of a peers channel and
// asks one other subscribed peers-capable member at a time. Non-members and non-peers
// channels get a silent no-op (preserving the identical-errors / no-oracle invariant).
func (h *hub) handleHistReq(s *session, m Msg) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ch := h.chanFor(s, m.Ch)
	if ch == nil || !ch.isPeers() || !s.subs[ch.ID] || !s.has(capPeers) {
		return
	}
	// A client has no timers, so a dropped request would stall its catch-up until it
	// reconnects. Over the limit, keep the newest request and run it later.
	L := h.lim()
	key := peerReqKey{s: s, cid: ch.ID}
	if !h.msgLim.allowRate(fmt.Sprintf("histreq/%d", s.user.ID), L.MsgRate, L.MsgBurst, 1) {
		if _, waiting := h.peerWait[key]; !waiting {
			time.AfterFunc(peerRetryDelay(L.MsgRate), func() { h.retryHistReq(key) })
		}
		h.peerWait[key] = m
		return
	}
	delete(h.peerWait, key)
	h.peerExpireChan(ch, nowMs())
	after := max(m.After, h.peerMinAfter(s.user, ch))
	before := m.Before
	if ch.Seq <= after || (before > 0 && before <= after+1) {
		s.push(Msg{T: "histdata", Ch: ch.Name, RID: m.RID, After: after, Before: before, Done: true})
		return
	}
	// Cancel any previous in-flight request from this session on this channel.
	h.clearPeerReqLocked(peerReqKey{s: s, cid: ch.ID})

	var candidates []*session
	for other := range h.sessions {
		if other != s && !other.closed && other.subs[ch.ID] && other.has(capPeers) && h.rankIn(other.user, ch) != rankNone {
			candidates = append(candidates, other)
		}
	}
	if len(candidates) == 0 {
		s.push(Msg{T: "histdata", Ch: ch.Name, RID: m.RID, After: after, Before: before, Done: true})
		return
	}
	// Deterministic ordering rotated by peerReqN so repeated batches spread across peers.
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].user.ID != candidates[j].user.ID {
			return candidates[i].user.ID < candidates[j].user.ID
		}
		return candidates[i].device < candidates[j].device
	})
	h.peerReqN++
	rot := int(h.peerReqN % int64(len(candidates)))
	if rot > 0 {
		candidates = append(candidates[rot:], candidates[:rot]...)
	}
	rid := m.RID
	if rid == "" {
		rid = fmt.Sprintf("hr-%d", h.peerReqN)
	}
	req := &peerHistReq{
		rid: rid, s: s, cid: ch.ID, chName: ch.Name,
		after: after, before: before, queue: candidates,
	}
	h.peerReqs[peerReqKey{s: s, cid: ch.ID}] = req
	h.advancePeerReqLocked(req)
}

// peerRetryDelay is the time one token takes to refill at rate per second.
func peerRetryDelay(rate float64) time.Duration {
	if rate <= 0 {
		return time.Second
	}
	return time.Duration(float64(time.Second)/rate) + 10*time.Millisecond
}

func (h *hub) retryHistReq(key peerReqKey) {
	h.mu.Lock()
	m, ok := h.peerWait[key]
	delete(h.peerWait, key)
	ok = ok && !key.s.closed && key.s.subs[key.cid]
	h.mu.Unlock()
	if ok {
		h.handleHistReq(key.s, m)
	}
}

// handleHistData relays a peer's history batch to the single requester that currently has
// an outstanding request assigned to this peer. Unsolicited frames, oversized batches,
// and non-member frames are dropped silently.
func (h *hub) handleHistData(s *session, m Msg, rawBytes int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ch := h.chanFor(s, m.Ch)
	if ch == nil || !ch.isPeers() || !s.subs[ch.ID] || !s.has(capPeers) {
		return
	}
	maxFrame := max(histBatchMaxBytes+4096, h.maxMsgBytes()+4096)
	if len(m.Msgs) > histBatchMaxMsgs || rawBytes > maxFrame {
		return
	}
	target := h.userByName(m.ToUser)
	if target == nil || h.rankIn(target, ch) == rankNone {
		return
	}
	var req *peerHistReq
	for _, r := range h.peerReqs {
		if r.cid == ch.ID && r.asked == s && r.s.user.ID == target.ID && r.s.device == m.ToDevice &&
			(m.RID == "" || r.rid == m.RID) {
			req = r
			break
		}
	}
	if req == nil {
		return // no outstanding request assigned to this peer: drop unsolicited histdata
	}
	if req.timer != nil {
		req.timer.Stop()
		req.timer = nil
	}
	h.peerExpireChan(ch, nowMs())
	expireCut := int64(0)
	if ch.ExpireSec > 0 {
		expireCut = nowMs() - ch.ExpireSec*1000
	}
	maxText := h.maxMsgBytes()
	var filtered []Msg
	for _, x := range m.Msgs {
		if x.Seq <= req.after || (req.before > 0 && x.Seq >= req.before) {
			continue
		}
		if h.peerIsDeleted(ch, x.ID, x.Seq) {
			continue
		}
		if expireCut > 0 && x.TS < expireCut {
			continue
		}
		switch x.T {
		case "msg":
			if len(x.Text) > maxText {
				continue
			}
			filtered = append(filtered, Msg{
				T: "msg", Ch: ch.Name, ID: x.ID, Seq: x.Seq, TS: x.TS,
				From: x.From, Bot: x.Bot, Epoch: x.Epoch, Text: x.Text, Sig: x.Sig, Hist: true, Re: x.Re,
			})
		case "fileoffer":
			if x.FID == "" || x.Name == "" || len(x.Name) > maxPeerFileName || x.Size < 0 || !isLowerHex(x.Sha, 64) {
				continue
			}
			filtered = append(filtered, Msg{
				T: "fileoffer", Ch: ch.Name, ID: x.ID, Seq: x.Seq, TS: x.TS,
				From: x.From, Bot: x.Bot, Epoch: x.Epoch, FID: x.FID, Name: x.Name,
				Size: x.Size, Sha: x.Sha, Sig: x.Sig, Hist: true, Re: x.Re,
			})
		}
	}
	// A batch with nothing the hub signed counts as empty, so one bad peer cannot stop
	// the others from being asked. The requester still verifies every entry itself.
	uid := chanUID(ch)
	if slices.ContainsFunc(filtered, func(x Msg) bool { return verifyMsgSig(h.signPub, uid, x) }) {
		delete(h.peerReqs, peerReqKey{s: req.s, cid: req.cid})
		req.s.push(Msg{T: "histdata", Ch: ch.Name, RID: req.rid, After: req.after, Before: req.before, Msgs: filtered})
		return
	}
	// This peer had no usable messages in the range; try the next online peer.
	h.advancePeerReqLocked(req)
}

func (h *hub) advancePeerReqLocked(req *peerHistReq) {
	if req.timer != nil {
		req.timer.Stop()
		req.timer = nil
	}
	for len(req.queue) > 0 {
		next := req.queue[0]
		req.queue = req.queue[1:]
		if next.closed || !next.subs[req.cid] {
			continue
		}
		req.asked = next
		asked := next
		req.timer = time.AfterFunc(peerReqTimeout, func() { h.onPeerReqTimeout(req, asked) })
		next.push(Msg{
			T: "histreq", Ch: req.chName, RID: req.rid,
			After: req.after, Before: req.before,
			FromUser: req.s.user.Name, FromDev: req.s.device,
		})
		return
	}
	// Every online candidate has been tried with no messages found.
	delete(h.peerReqs, peerReqKey{s: req.s, cid: req.cid})
	if !req.s.closed && req.s.subs[req.cid] {
		req.s.push(Msg{T: "histdata", Ch: req.chName, RID: req.rid, After: req.after, Before: req.before, Done: true})
	}
}

func (h *hub) onPeerReqTimeout(req *peerHistReq, asked *session) {
	h.mu.Lock()
	defer h.mu.Unlock()
	cur := h.peerReqs[peerReqKey{s: req.s, cid: req.cid}]
	if cur != req || cur.asked != asked {
		return
	}
	cur.timer = nil
	h.advancePeerReqLocked(cur)
}

func (h *hub) clearPeerReqLocked(key peerReqKey) {
	if req := h.peerReqs[key]; req != nil {
		if req.timer != nil {
			req.timer.Stop()
			req.timer = nil
		}
		delete(h.peerReqs, key)
	}
}

// onPeerSessionUnsub cleans up requests owned by s and advances any other request that
// was waiting on s to answer. Caller holds h.mu.
func (h *hub) onPeerSessionUnsub(s *session, cid int64) {
	h.clearPeerReqLocked(peerReqKey{s: s, cid: cid})
	delete(h.peerWait, peerReqKey{s: s, cid: cid})
	h.onPeerFileSessionUnsubLocked(s, cid)
	var toAdvance []*peerHistReq
	for _, req := range h.peerReqs {
		if req.cid != cid {
			continue
		}
		if len(req.queue) > 0 {
			kept := req.queue[:0]
			for _, q := range req.queue {
				if q != s {
					kept = append(kept, q)
				}
			}
			req.queue = kept
		}
		if req.asked == s {
			toAdvance = append(toAdvance, req)
		}
	}
	for _, req := range toAdvance {
		h.advancePeerReqLocked(req)
	}
}

func (h *hub) cancelPeerReqsForChan(cid int64) {
	for k, req := range h.peerReqs {
		if k.cid == cid {
			if req.timer != nil {
				req.timer.Stop()
				req.timer = nil
			}
			delete(h.peerReqs, k)
		}
	}
	h.dropPeerFilesForChanLocked(cid)
}
