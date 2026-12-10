package main

// Client side of peer storage (Phase 5.5a): hub signing-key pinning, signature
// verification, event-driven catch-up via histreq/histdata, gap tracking and reporting,
// and serving local archive / in-memory history to other members.
//
// Everything except hubSignPub reads/writes runs on the UI goroutine. Zero idle timers.

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

const peerMemCap = 500 // wire-signed messages kept in memory per peers channel (serves histreq when archive is off)

// errHubSignKey is returned when a hub's Ed25519 signing key differs from the pinned one.
type errHubSignKey struct{ want, got string }

func (e *errHubSignKey) Error() string {
	return fmt.Sprintf(
		"HUB SIGNING KEY CHANGED — refusing to connect.\n"+
			"  pinned: %s (%s)\n"+
			"  got:    %s (%s)\n"+
			"  Only if the hub's owner confirms the signing key was replaced, reconnect with -hub-key %q (or -hub-key reset)",
		keyFingerprint(e.want), e.want, keyFingerprint(e.got), e.got, e.got)
}

func (c *client) hubSignID() string {
	cfg := c.snapshot()
	return archiveHubID(cfg.FP, c.tcpAddr)
}

func (c *client) getHubSignPub() ed25519.PublicKey {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	if len(c.hubSignPub) == 0 {
		return nil
	}
	return append(ed25519.PublicKey(nil), c.hubSignPub...)
}

func (c *client) setHubSignPub(pub ed25519.PublicKey) {
	c.cfgMu.Lock()
	if len(pub) == 0 {
		c.hubSignPub = nil
	} else {
		c.hubSignPub = append(ed25519.PublicKey(nil), pub...)
	}
	c.cfgMu.Unlock()
}

// checkHubSignPub validates and pins the hub's Ed25519 signing public key per hub.
// Over TLS the key is learned over the pinned TLS connection; over plaintext it is
// trust-on-first-use. Any subsequent change is refused loudly.
func (c *client) checkHubSignPub(hubPub string) (tofu bool, err error) {
	if hubPub == "" {
		return false, nil
	}
	pub, err := parseEdPub(hubPub)
	if err != nil {
		return false, fmt.Errorf("hub sent an invalid signing key: %w", err)
	}
	cfg := c.snapshot()
	id := archiveHubID(cfg.FP, c.tcpAddr)
	if pinned := cfg.HubSignPubs[id]; pinned != "" {
		if pinned != hubPub {
			return false, &errHubSignKey{want: pinned, got: hubPub}
		}
		c.setHubSignPub(pub)
		return false, nil
	}
	c.update(func(cf *Config) {
		m := map[string]string{}
		for k, v := range cf.HubSignPubs {
			m[k] = v
		}
		m[id] = hubPub
		cf.HubSignPubs = m
	})
	c.setHubSignPub(pub)
	return !cfg.TLS, nil
}

// ---- per-channel peer state helpers -----------------------------------------

func (ch *chanState) isPeers() bool { return ch != nil && ch.store == storePeers }

func (ch *chanState) peerAdvanceContig() {
	if ch.peerContig < ch.peerFloor {
		ch.peerContig = ch.peerFloor
	}
	for ch.peerHaveSeq[ch.peerContig+1] || ch.peerDeadSeq[ch.peerContig+1] {
		ch.peerContig++
	}
}

// peerRecord remembers that we hold seq and caches the wire-signed frame in peerMem so
// devices with archiving turned off (or self-destruct channels in memory) can still serve
// recent messages to peers.
func (ch *chanState) peerRecord(m Msg) {
	if m.Seq <= 0 {
		return
	}
	if ch.peerHaveSeq == nil {
		ch.peerHaveSeq = map[int64]bool{}
	}
	ch.peerHaveSeq[m.Seq] = true
	if m.Seq > ch.peerSeq {
		ch.peerSeq = m.Seq
	}
	if (m.T == "msg" || m.T == "fileoffer") && m.Sig != "" {
		if ch.peerMem == nil {
			ch.peerMem = map[int64]Msg{}
		}
		wire := Msg{
			T: m.T, Ch: ch.name, ID: m.ID, Seq: m.Seq, TS: m.TS,
			From: m.From, Bot: m.Bot, Epoch: m.Epoch, Sig: m.Sig,
		}
		if m.T == "msg" {
			wire.Text, wire.Re = m.Text, m.Re
		} else {
			wire.FID, wire.Name, wire.Size, wire.Sha = m.FID, m.Name, m.Size, m.Sha
		}
		ch.peerMem[m.Seq] = wire
		if len(ch.peerMem) > peerMemCap {
			var oldest int64
			for seq := range ch.peerMem {
				if oldest == 0 || seq < oldest {
					oldest = seq
				}
			}
			if oldest > 0 {
				delete(ch.peerMem, oldest)
			}
		}
	}
	delete(ch.peerUnavail, m.Seq)
	ch.peerAdvanceContig()
}

// peerMarkDead records deleted or expired ids/seqs so they are dropped from peerMem,
// never accepted from peers, and never reported as missing gaps.
func (ch *chanState) peerMarkDead(ids, seqs []int64) {
	if len(ids) > 0 {
		if ch.peerDeadID == nil {
			ch.peerDeadID = map[int64]bool{}
		}
		for _, id := range ids {
			if id > 0 {
				ch.peerDeadID[id] = true
			}
		}
	}
	if len(seqs) > 0 {
		if ch.peerDeadSeq == nil {
			ch.peerDeadSeq = map[int64]bool{}
		}
		for _, seq := range seqs {
			if seq > 0 {
				ch.peerDeadSeq[seq] = true
				delete(ch.peerUnavail, seq)
				delete(ch.peerMem, seq)
			}
		}
	}
	if len(ids) > 0 && len(ch.peerMem) > 0 {
		for seq, m := range ch.peerMem {
			if ch.peerDeadID[m.ID] {
				delete(ch.peerMem, seq)
				if ch.peerDeadSeq == nil {
					ch.peerDeadSeq = map[int64]bool{}
				}
				ch.peerDeadSeq[seq] = true
				delete(ch.peerUnavail, seq)
			}
		}
	}
	ch.peerAdvanceContig()
}

// peerMissingRanges returns contiguous [lo, hi] inclusive seq ranges in
// (peerFloor, peerSeq] that are neither held, dead, nor in skip.
func (ch *chanState) peerMissingRanges(skip map[int64]bool) [][2]int64 {
	ch.peerAdvanceContig()
	lo := ch.peerContig + 1
	if lo < ch.peerFloor+1 {
		lo = ch.peerFloor + 1
	}
	if lo < 1 {
		lo = 1
	}
	hi := ch.peerSeq
	if lo > hi {
		return nil
	}
	var ranges [][2]int64
	inRange := false
	var start int64
	for seq := lo; seq <= hi; seq++ {
		missing := !ch.peerHaveSeq[seq] && !ch.peerDeadSeq[seq] && (skip == nil || !skip[seq])
		if missing && !inRange {
			start = seq
			inRange = true
		} else if !missing && inRange {
			ranges = append(ranges, [2]int64{start, seq - 1})
			inRange = false
		}
	}
	if inRange {
		ranges = append(ranges, [2]int64{start, hi})
	}
	return ranges
}

func (ch *chanState) peerMissingCount() int {
	n := 0
	for _, r := range ch.peerMissingRanges(nil) {
		n += int(r[1] - r[0] + 1)
	}
	return n
}

func formatGapNotice(n int) string {
	if n == 1 {
		return "1 message is not on any online device"
	}
	return fmt.Sprintf("%d messages are not on any online device", n)
}

// ---- client catch-up and serving --------------------------------------------

// loadPeerSeqs populates ch.peerHaveSeq from the local archive once per peers channel,
// even if the channel was first loaded from the archive offline before onOK arrived.
func (c *client) loadPeerSeqs(ch *chanState) {
	if !ch.isPeers() || ch.peerArchLoaded || !c.archives(ch) {
		return
	}
	s := c.archive()
	if s == nil {
		return
	}
	if old := s.identity(ch.name); old != "" && ch.uid != "" && old != ch.uid {
		return
	}
	ch.peerArchLoaded = true
	cut, _ := keepCutoff(c.archKeep(ch.name), c.clock())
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

// onPeerSynced handles the peers-specific fields of `synced` and begins catching up any
// missing seq ranges from online peers.
func (c *client) onPeerSynced(ch *chanState, m Msg) {
	if !ch.isPeers() {
		return
	}
	c.loadPeerSeqs(ch)
	if m.Seq > ch.peerSeq {
		ch.peerSeq = m.Seq
	}
	if m.After > ch.peerFloor {
		ch.peerFloor = m.After
	}
	ch.peerUnavail = nil
	ch.peerReqActive = false
	ch.peerReqRID = ""
	ch.peerAdvanceContig()
	c.pumpPeerHist(ch)
	c.announcePeerFiles(ch)
}

// pumpPeerHist sends the next histreq for the first unqueried missing seq range, or
// reports the remaining gap when every missing range has been tried against online peers.
func (c *client) pumpPeerHist(ch *chanState) {
	if !ch.isPeers() || !ch.synced || ch.peerReqActive || !c.hubHas(capPeers) {
		return
	}
	if ranges := ch.peerMissingRanges(ch.peerUnavail); len(ranges) > 0 {
		r := ranges[0]
		c.rid++
		rid := fmt.Sprintf("h%d", c.rid)
		ch.peerReqActive = true
		ch.peerReqRID = rid
		ch.peerReqAfter = r[0] - 1
		ch.peerReqBefore = r[1] + 1
		c.write(Msg{T: "histreq", Ch: ch.name, RID: rid, After: ch.peerReqAfter, Before: ch.peerReqBefore})
		return
	}
	if n := ch.peerMissingCount(); n > 0 {
		notice := formatGapNotice(n)
		if ch.peerGapShown != notice {
			ch.peerGapShown = notice
			c.sysIn(ch, notice)
		}
	} else {
		ch.peerGapShown = ""
	}
}

// onPeerJoin retries any previously unavailable gaps when another peer joins the channel.
func (c *client) onPeerJoin(ch *chanState) {
	if !ch.isPeers() || !ch.synced || len(ch.peerUnavail) == 0 {
		return
	}
	ch.peerUnavail = nil
	c.pumpPeerHist(ch)
}

// verifyLivePeerMsg checks the hub signature on a live message or fileoffer in a peers channel.
func (c *client) verifyLivePeerMsg(ch *chanState, m Msg) bool {
	if !ch.isPeers() || (m.T != "msg" && m.T != "fileoffer") || m.Seq <= 0 {
		return true
	}
	pub := c.getHubSignPub()
	if pub == nil {
		return true
	}
	if verifyMsgSig(pub, ch.uid, m) {
		return true
	}
	if !ch.peerTamperWarn {
		ch.peerTamperWarn = true
		c.sysIn(ch, "dropped message with invalid hub signature in "+ch.label())
	}
	return false
}

// onHistData verifies every entry in a replayed batch, inserts valid messages in seq
// order, drops tampered/expired/deleted entries, and continues fetching any remaining gap.
func (c *client) onHistData(m Msg) {
	ch := c.chanByName(m.Ch)
	if ch == nil || !ch.isPeers() || !ch.peerReqActive {
		return
	}
	if ch.peerReqRID != "" && m.RID != "" && m.RID != ch.peerReqRID {
		return
	}
	reqAfter, reqBefore := ch.peerReqAfter, ch.peerReqBefore
	ch.peerReqActive = false
	ch.peerReqRID = ""

	pub := c.getHubSignPub()
	expireCut := int64(0)
	if ch.expire > 0 {
		expireCut = c.clock().UnixMilli() - ch.expire*1000
	}

	msgs := append([]Msg(nil), m.Msgs...)
	sort.Slice(msgs, func(i, j int) bool {
		if msgs[i].Seq != msgs[j].Seq {
			return msgs[i].Seq < msgs[j].Seq
		}
		return msgs[i].ID < msgs[j].ID
	})

	accepted := 0
	tampered := false
	for _, x := range msgs {
		if (x.T != "msg" && x.T != "fileoffer") || x.Seq <= reqAfter || (reqBefore > 0 && x.Seq >= reqBefore) || x.Seq <= ch.peerFloor {
			continue
		}
		if ch.peerDeadSeq[x.Seq] || ch.peerDeadID[x.ID] {
			continue
		}
		if expireCut > 0 && x.TS < expireCut {
			continue
		}
		if pub == nil || !verifyMsgSig(pub, ch.uid, x) {
			tampered = true
			continue
		}
		ch.peerRecord(x)
		x.Ch = ch.name
		x.Hist = true
		c.onPeerReplayMsg(ch, x)
		accepted++
	}

	if tampered && !ch.peerTamperWarn {
		ch.peerTamperWarn = true
		c.sysIn(ch, "dropped tampered history from a peer in "+ch.label())
	}

	if accepted == 0 {
		hi := ch.peerSeq
		if reqBefore > 0 && reqBefore-1 < hi {
			hi = reqBefore - 1
		}
		if ch.peerUnavail == nil {
			ch.peerUnavail = map[int64]bool{}
		}
		for seq := reqAfter + 1; seq <= hi; seq++ {
			if !ch.peerHaveSeq[seq] && !ch.peerDeadSeq[seq] {
				ch.peerUnavail[seq] = true
			}
		}
	} else if ch == c.active && c.ui != nil {
		c.ui.redraw(ch.rendered())
	}

	c.pumpPeerHist(ch)
}

// onPeerReplayMsg delivers one verified peer-replayed message through the same E2E hold
// and render pipeline as live messages.
func (c *client) onPeerReplayMsg(ch *chanState, m Msg) {
	if m.ID > ch.lastID {
		ch.lastID = m.ID
	}
	ch.got = max(ch.got, m.ID)
	if ch.e2e && !c.shown(ch, m.ID) {
		if _, ok := c.chanKey(ch.name, m.Epoch); !ok {
			c.holdPending(ch, m)
			if len(ch.pendingEnc) == 1 {
				c.sysIn(ch, "🔒 waiting for the channel key — /e2e status")
			}
			c.maybeRequestKey(ch)
			return
		}
	}
	c.renderMsg(ch, m)
}

// onHistReq answers another member's catch-up request from the local archive and/or
// in-memory peer cache. Always replies (even with an empty batch) so the hub can
// immediately move on to the next online peer without waiting for a timeout.
func (c *client) onHistReq(m Msg) {
	ch := c.chanByName(m.Ch)
	if ch == nil || !ch.isPeers() {
		return
	}
	expireCut := int64(0)
	if ch.expire > 0 {
		expireCut = c.clock().UnixMilli() - ch.expire*1000
	}
	bySeq := map[int64]Msg{}
	if c.archives(ch) {
		if s := c.archive(); s != nil {
			cut, _ := keepCutoff(c.archKeep(ch.name), c.clock())
			if expireCut > cut {
				cut = expireCut
			}
			for _, x := range s.peerRange(ch.name, m.After, m.Before, cut, ch.peerDeadID, ch.peerDeadSeq) {
				if x.T == "fileoffer" {
					if ch.e2e && x.WireName == "" {
						continue // only the plaintext name is on record: never send that through the hub
					}
					wireName := x.Name
					if x.WireName != "" {
						wireName = x.WireName
					}
					bySeq[x.Seq] = Msg{
						T: "fileoffer", ID: x.ID, Seq: x.Seq, TS: x.TS,
						From: x.From, Bot: x.Bot, Epoch: x.Epoch,
						FID: x.FID, Name: wireName, Size: x.Size, Sha: x.Sha, Sig: x.Sig,
					}
					continue
				}
				if ch.e2e && x.WireText == "" {
					continue // only the plaintext is on record: never send that through the hub
				}
				wire := x.Text
				if x.WireText != "" {
					wire = x.WireText
				}
				bySeq[x.Seq] = Msg{
					T: "msg", ID: x.ID, Seq: x.Seq, TS: x.TS,
					From: x.From, Bot: x.Bot, Epoch: x.Epoch, Text: wire, Sig: x.Sig, Re: x.Re,
				}
			}
		}
	}
	for seq, x := range ch.peerMem {
		if seq <= m.After || (m.Before > 0 && seq >= m.Before) || x.Sig == "" {
			continue
		}
		if ch.peerDeadSeq[seq] || ch.peerDeadID[x.ID] || (expireCut > 0 && x.TS < expireCut) {
			continue
		}
		if _, exists := bySeq[seq]; !exists {
			wire := Msg{
				T: x.T, ID: x.ID, Seq: x.Seq, TS: x.TS,
				From: x.From, Bot: x.Bot, Epoch: x.Epoch, Sig: x.Sig, Re: x.Re,
			}
			if x.T == "fileoffer" {
				wire.FID, wire.Name, wire.Size, wire.Sha = x.FID, x.Name, x.Size, x.Sha
			} else {
				wire.Text = x.Text
			}
			bySeq[seq] = wire
		}
	}

	var all []Msg
	for _, x := range bySeq {
		all = append(all, x)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Seq < all[j].Seq })

	maxSingle := histBatchMaxBytes
	if mm := int(c.maxMsg.Load()); mm+4096 > maxSingle {
		maxSingle = mm + 4096
	}
	var batch []Msg
	totalBytes := 256 // envelope overhead
	for _, x := range all {
		if len(batch) >= histBatchMaxMsgs {
			break
		}
		b, err := json.Marshal(x)
		if err != nil {
			continue
		}
		need := len(b) + 1
		if len(batch) > 0 && totalBytes+need > histBatchMaxBytes {
			break
		}
		if len(batch) == 0 && totalBytes+need > maxSingle {
			continue
		}
		batch = append(batch, x)
		totalBytes += need
	}
	c.write(Msg{
		T: "histdata", Ch: ch.name, RID: m.RID,
		ToUser: m.FromUser, ToDevice: m.FromDev,
		Msgs: batch,
	})
}

// peersSortPending sorts held encrypted messages by seq (for peers channels) or id.
func peersSortPending(ch *chanState, pending []Msg) {
	if !ch.isPeers() {
		return
	}
	sort.SliceStable(pending, func(i, j int) bool {
		if pending[i].Seq != pending[j].Seq {
			return pending[i].Seq < pending[j].Seq
		}
		return pending[i].ID < pending[j].ID
	})
}

func peerResetMsgNote(hub string) string {
	if hub == "" {
		return "-hub-key reset"
	}
	return fmt.Sprintf("bch -hub %s -hub-key reset", strings.TrimSpace(hub))
}
