package main

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Typing indicators. A `typing` frame says "this person is composing a message in this
// channel right now". It is a live hint and nothing more: the hub relays it to the
// channel's other current subscribers that listed the `typing` capability and forgets it.
// It is never logged, never replayed, never counts as activity for unread or presence,
// and never touches the message rate limit or auto-mute.
//
// The client sends one only from key handling in the app TUI, at most once every
// typingSendGap per channel, so an idle client sends nothing. Received indicators are
// kept with an expiry time and re-evaluated during redraws that already happen (input,
// frames, resize and the existing 2 s tick); there is no timer for them.

const (
	typingSendGap = 3 * time.Second // client: least time between two typing frames for one channel
	typingHubGap  = 2 * time.Second // hub: frames closer together than this from one session are dropped
	typingShowFor = 5 * time.Second // client: how long an indicator stays up without a fresh frame
)

// ---- hub ------------------------------------------------------------------------

// handleTyping relays a typing frame. Every refusal is silent: no error reply, so a
// non-member learns nothing about the channel (same rule as keyreq/keyshare).
func (h *hub) handleTyping(s *session, m Msg) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.st.Settings.NoTyping {
		return
	}
	ch := h.chanFor(s, m.Ch)
	if ch == nil || !canSend(h.rankIn(s.user, ch), ch) {
		return
	}
	if mem := ch.Members[s.user.ID]; mem != nil && mem.MutedUntil > nowMs() {
		return
	}
	now := nowMs()
	if s.typed == nil {
		s.typed = map[int64]int64{}
	}
	if last, ok := s.typed[ch.ID]; ok && now-last < typingHubGap.Milliseconds() {
		return
	}
	s.typed[ch.ID] = now
	out := Msg{T: "typing", Ch: ch.Name, From: s.user.Name}
	for other := range h.sessions {
		if other.user.ID != s.user.ID && other.subs[ch.ID] && other.has(capTyping) {
			other.push(out)
		}
	}
}

// ---- client: sending ---------------------------------------------------------------

func (c *client) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *client) typingOff() bool { return c.snapshot().Typing == "off" }

// canPostIn reports whether this client may post in ch, as far as it knows.
func canPostIn(ch *chanState) bool {
	if ch.role == "readonly" {
		return false
	}
	if ch.readonly {
		switch ch.role {
		case "mod", "admin", "owner":
		default:
			return false
		}
	}
	return true
}

// typed is called by the app TUI after a keystroke or paste changed the input line to
// text. It sends a typing frame for the active channel when all of these hold: the
// person has not turned typing off, the hub supports it, we are online, no password or
// other prompt is open, the line is a message (non-empty, not a /command), we may post
// in the channel, and no typing frame went to this channel in the last typingSendGap.
func (c *client) typed(text string) {
	if c.typingOff() || c.legacy || c.pending != nil || !c.online.Load() || !c.hubHas(capTyping) || c.hubNoType {
		return
	}
	ch := c.active
	if ch == nil || ch.name == "…" || !canPostIn(ch) {
		return
	}
	t := strings.TrimSpace(text)
	if t == "" || strings.HasPrefix(t, "/") {
		return
	}
	now := c.clock()
	if last, ok := c.typingSent[ch.name]; ok && now.Sub(last) < typingSendGap {
		return
	}
	if c.typingSent == nil {
		c.typingSent = map[string]time.Time{}
	}
	c.typingSent[ch.name] = now
	c.write(Msg{T: "typing", Ch: ch.name})
}

// ---- client: receiving --------------------------------------------------------------

func (c *client) onTyping(m Msg) {
	if c.typingOff() || m.From == "" || c.isMe(m.From) {
		return
	}
	ch := c.chanByName(m.Ch)
	if ch == nil {
		return // never create a channel entry from a typing frame
	}
	if c.typingSeen == nil {
		c.typingSeen = map[string]map[string]time.Time{}
	}
	if c.typingSeen[ch.name] == nil {
		c.typingSeen[ch.name] = map[string]time.Time{}
	}
	c.typingSeen[ch.name][m.From] = c.clock().Add(typingShowFor)
	c.showTyping()
}

// typingDone clears someone's indicator, because their message arrived.
func (c *client) typingDone(ch *chanState, from string) {
	if ch == nil || c.typingSeen[ch.name] == nil {
		return
	}
	if _, ok := c.typingSeen[ch.name][from]; ok {
		delete(c.typingSeen[ch.name], from)
		c.showTyping()
	}
}

// typingText is the indicator for the active channel at the current time, with
// expired entries dropped.
func (c *client) typingText() string {
	if c.active == nil || c.typingOff() {
		return ""
	}
	seen := c.typingSeen[c.active.name]
	now := c.clock()
	var who []string
	for u, until := range seen {
		if !now.Before(until) {
			delete(seen, u)
			continue
		}
		who = append(who, u)
	}
	sort.Strings(who)
	switch len(who) {
	case 0:
		return ""
	case 1:
		return who[0] + " is typing…"
	case 2:
		return who[0] + " and " + who[1] + " are typing…"
	}
	return fmt.Sprintf("%d people are typing…", len(who))
}

// showTyping hands the current indicator to the screen. Both TUIs ignore an unchanged
// value, so calling this on every tick draws nothing while nothing changes.
func (c *client) showTyping() {
	if c.ui != nil {
		c.ui.setTyping(c.typingText())
	}
}

// typingHubNote says when the connected hub overrides the person's own setting.
func (c *client) typingHubNote() string {
	switch {
	case c.legacy || !c.online.Load():
	case !c.hubHas(capTyping):
		return " — but this hub doesn't support typing indicators (it is older than 2.1)"
	case c.hubNoType:
		return " — but this hub has them turned off (typing=off): nothing is sent or shown"
	}
	return ""
}

// typingCmd is /typing [on|off|reset] [device].
func (c *client) typingCmd(arg string) {
	rest, device := prefArgs(arg)
	switch rest {
	case "":
		state := "on"
		if c.typingOff() {
			state = "off"
		}
		c.sys("typing indicators " + state + c.typingHubNote() + "  (/typing on|off [device])")
	case "on", "off", "reset":
		var val any = rest
		if rest == "reset" {
			val = nil
		}
		scope := c.setPref("typing", val, device)
		if c.typingOff() {
			c.typingSeen = nil
			c.showTyping()
			c.sys("typing indicators off: yours are not sent and others' are not shown (" + scope + ")")
			return
		}
		c.sys("typing indicators on" + c.typingHubNote() + " (" + scope + ")")
	default:
		c.sys("usage: /typing on|off|reset [device]")
	}
}
