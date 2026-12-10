package main

// Direct messages. A DM is a channel of kind "dm" with exactly two members, named
// "@" + both usernames sorted and joined by "+" (@ayush+sam). It is a channel in every
// other way (log, replay, files, e2e), with three differences, all enforced by rankIn
// in perms.go: only its two members can see it, the server owner and admins included;
// both are plain members; and nobody can moderate it.
//
// Who can open a DM with whom is canDM (perms.go): people who share a channel, or who
// were connected once by a one-time DM link. Every refusal, whether the name is unknown,
// the two share nothing, or a link is unknown, used or expired, gets the same bytes
// (codeNotFound, textNoUser), so DMs cannot be used to find out who has an account.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

const dmLinkLife = 24 * 3600 * 1000 // ms

// dmLinkKey is the DMLinks map key for a code: sha256 of the code without dashes, so
// the hub's state file never holds a redeemable code.
func dmLinkKey(code string) string {
	sum := sha256.Sum256([]byte(strings.ReplaceAll(strings.TrimSpace(code), "-", "")))
	return hex.EncodeToString(sum[:])
}

// dmBetween returns the DM channel of two accounts, or nil. Found by account ids, not by
// name, because membership is what grants access and the name is only a label. Caller
// holds h.mu.
func (h *hub) dmBetween(a, b int64) *Channel {
	if a > b {
		a, b = b, a
	}
	for _, ch := range h.st.Channels {
		if ch.isDM() && len(ch.DMUsers) == 2 && ch.DMUsers[0] == a && ch.DMUsers[1] == b {
			return ch
		}
	}
	return nil
}

// cmdDM handles `cmd dm`: args.name opens (or creates) the DM with that account,
// args.link redeems a DM link. Caller holds h.mu; s is not a guest.
func (h *hub) cmdDM(s *session, m Msg, args map[string]string) Msg {
	fail := func(code, text string) Msg { return Msg{T: "res", RID: m.RID, Code: code, Text: text} }
	noUser := fail(codeNotFound, textNoUser)
	if !canUseDM(s.user) {
		return noUser
	}
	e2e := strings.TrimSpace(args["e2e"]) != "off"
	// A new DM is peer-stored when the caller's client can handle that. store only
	// matters for the call that creates the DM, like e2e.
	store := strings.ToLower(strings.TrimSpace(args["store"]))
	if store == "" {
		store = storeMode(h.st.Settings.Store)
		if s.has(capPeers) {
			store = storePeers
		}
	}
	if store != storeHub && store != storePeers {
		return fail(codeBadArg, "store: hub or peers")
	}
	if !canUseChannelStore(store, &h.st.Settings) {
		return fail(codeBadArg, "this hub requires store=peers for new channels")
	}

	if code := strings.TrimSpace(args["link"]); code != "" {
		key := dmLinkKey(code)
		l := h.st.DMLinks[key]
		if l != nil && l.Expires < nowMs() {
			delete(h.st.DMLinks, key)
			h.markDirty()
			l = nil
		}
		if l == nil {
			return noUser
		}
		if l.UserID == s.user.ID {
			return fail(codeBadArg, "that is your own DM link — send it to the person you want to talk to")
		}
		peer := h.st.Users[l.UserID]
		if peer == nil {
			delete(h.st.DMLinks, key)
			h.markDirty()
			return noUser
		}
		if !canUseDM(peer) {
			return noUser
		}
		delete(h.st.DMLinks, key)
		h.st.DMPairs[dmPairKey(s.user.ID, peer.ID)] = nowMs()
		h.save()
		return h.openDM(s, peer, e2e, store, m.RID)
	}

	name := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(args["name"]), "@"))
	if name == "" {
		return fail(codeBadArg, "dm whom? /dm NAME, /dm link, or /dm LINK")
	}
	if name == s.user.Name {
		return fail(codeBadArg, "you can't DM yourself")
	}
	peer := h.userByName(name)
	if !canUseDM(peer) {
		return noUser
	}
	// An existing DM is reopened without checking canDM again: it was allowed once, and
	// the caller is one of its two people, so nothing is revealed.
	if h.dmBetween(s.user.ID, peer.ID) == nil && !h.canDM(s.user, peer) {
		return noUser
	}
	return h.openDM(s, peer, e2e, store, m.RID)
}

// openDM returns the DM between s.user and peer, creating it if needed and putting the
// caller back in if they had left. The reply carries the channel like `create`'s does,
// with args.created = "on" when this call made it, so the client knows to generate the
// first e2e key (exactly once, by the creating device). Caller holds h.mu.
func (h *hub) openDM(s *session, peer *User, e2e bool, store, rid string) Msg {
	me := s.user
	now := nowMs()
	ch := h.dmBetween(me.ID, peer.ID)
	created := false
	if ch == nil {
		name := dmName(me.Name, peer.Name)
		if h.chanByName(name) != nil { // a stale DM of an account that had this name
			return Msg{T: "res", RID: rid, Code: codeExists, Text: "an old DM with that name is in the way — ask a server admin"}
		}
		ch = h.newDM(me, peer, e2e)
		if store == storePeers {
			ch.Store = storePeers
		}
		created = true
		h.save()
		info := h.chanInfoFor(peer, ch)
		h.toUser(peer.ID, Msg{T: "invited", Ch: ch.Name, By: me.Name, Channels: []ChanInfo{info}}, nil)
	}
	rejoined := false
	if ch.Members[me.ID] == nil {
		ch.Members[me.ID] = &Membership{Role: "member", JoinedAt: now}
		rejoined = true
		h.save()
	}
	info := h.chanInfoFor(me, ch)
	if created || rejoined {
		// the caller's other devices learn about it now, not at next login
		h.toUser(me.ID, Msg{T: "invited", Ch: ch.Name, Channels: []ChanInfo{info}}, s)
	}
	res := Msg{T: "res", RID: rid, OK: true, Text: "direct messages with " + peer.Name, Channels: []ChanInfo{info}}
	if created {
		res.Args = map[string]string{"created": "on"}
	}
	return res
}

// newDM creates the DM channel of two accounts, both plain members, and records it in
// the audit log without names. The caller has checked that none exists and that the
// name is free, and saves state. Caller holds h.mu.
func (h *hub) newDM(a, b *User, e2e bool) *Channel {
	now := nowMs()
	ch := h.newChannel(dmName(a.Name, b.Name), 0)
	ch.Kind, ch.CreatedBy = kindDM, a.ID
	ids := []int64{a.ID, b.ID}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	ch.DMUsers = ids
	if e2e {
		ch.E2E, ch.KeyEpoch = true, 1
	}
	ch.Members[a.ID] = &Membership{Role: "member", JoinedAt: now}
	ch.Members[b.ID] = &Membership{Role: "member", JoinedAt: now}
	h.audit(nil, "dm", "", ch, "")
	return ch
}

// cmdDMLink handles `cmd dmlink`: mint a one-time DM link that connects whoever redeems
// it with the caller. Caller holds h.mu; s is not a guest.
func (h *hub) cmdDMLink(s *session, m Msg) Msg {
	if !canUseDM(s.user) {
		return Msg{T: "res", RID: m.RID, Code: codeNotFound, Text: textNoUser}
	}
	L := h.lim()
	if !h.inviteLim.allowRate(fmt.Sprintf("dml/%d", s.user.ID), L.InviteRate/3600, L.InviteRate, 1) {
		return Msg{T: "res", RID: m.RID, Code: codeRateLimit, Text: "DM link rate limit — try later"}
	}
	code := randAlnum(4) + "-" + randAlnum(5)
	now := nowMs()
	h.st.DMLinks[dmLinkKey(code)] = &DMLink{UserID: s.user.ID, Created: now, Expires: now + dmLinkLife}
	h.save()
	jl := joinLink{Kind: kindDM, Code: code, FP: h.fp, Addrs: h.inviteAddrs()}
	if h.relay != nil {
		jl.Relay = h.relay.url()
	}
	link := jl.String()
	return Msg{T: "res", RID: m.RID, OK: true, Link: link, Lines: []string{
		"DM link (works once, expires in 24h):",
		"  " + link,
		"  send it to the person some other way; they type  /dm <link>  in bch",
	}}
}

// sweepDMLinks drops expired DM links. Caller holds h.mu.
func (h *hub) sweepDMLinks(now int64) {
	for k, l := range h.st.DMLinks {
		if l.Expires < now {
			delete(h.st.DMLinks, k)
			h.markDirty()
		}
	}
}
