package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

func clientPacks(dir string, report func(string)) []*pack {
	pins, err := readPackLock(dir)
	if err != nil {
		report(fmt.Sprintf("packs refused: %q", err.Error()))
		return nil
	}
	var packs []*pack
	for _, id := range slices.Sorted(maps.Keys(pins)) {
		p, err := installedPack(dir, id, pins[id])
		if err != nil {
			report(fmt.Sprintf("pack %q refused: %q", id, err.Error()))
			continue
		}
		packs = append(packs, p)
	}
	return packs
}

func setPackThemes(packs []*pack) {
	themes = slices.Clone(builtinThemes)
	for _, p := range packs {
		if p.look != nil {
			themes = append(themes, p.look)
		}
	}
}

func (c *client) expandPackAlias(line string) string {
	name, args, hasArgs := strings.Cut(strings.TrimPrefix(line, "/"), " ")
	if !strings.HasPrefix(line, "/") || (hasArgs && strings.TrimSpace(args) != "") || c.chanByName(name) != nil {
		return line
	}
	for _, p := range c.packs {
		if target := p.aliases[strings.ToLower(name)]; target != "" {
			return target
		}
	}
	return line
}

func (c *client) packSnippet(name string) {
	if c.active == nil || c.active.name == "…" {
		c.sys("not in a channel — /join CODE first")
		return
	}
	for _, p := range c.packs {
		if text := p.snippets[name]; text != "" {
			c.ui.insertDraft(text)
			return
		}
	}
	c.sys(fmt.Sprintf("unknown snippet %q", name))
}

func (c *client) packCommand(args []string) {
	switch {
	case len(args) == 1 && args[0] == "list":
		if err := listPacks(c.dir, c.sys); err != nil {
			c.sys(fmt.Sprintf("packs: %q", err.Error()))
		}
	case len(args) == 2 && args[0] == "remove":
		if err := changePack(c.dir, args[1], nil, packPin{}, nil); err != nil {
			c.sys(fmt.Sprintf("pack removal: %q", err.Error()))
			return
		}
		c.packs = slices.DeleteFunc(c.packs, func(p *pack) bool { return p.ID == args[1] })
		setPackThemes(c.packs)
		c.lookChanged()
		c.sys("removed pack " + args[1])
	case len(args) == 2 && args[0] == "apply":
		for _, p := range c.packs {
			if p.ID == args[1] && p.preset != nil {
				c.update(func(cf *Config) {
					for key, value := range p.preset {
						cf.setDevicePref(key, rawJSON(value))
					}
					cf.resolvePrefs()
				})
				c.lookChanged()
				c.sys("applied preset " + p.ID + " on this device")
				return
			}
		}
		c.sys(fmt.Sprintf("unknown preset pack %q", args[1]))
	default:
		c.sys("usage: /pack list | remove ID | apply ID")
	}
}

// sendTypedText also handles submitted snippet drafts, which are literal text
// even when their contents look like a slash command or local file path.
func (c *client) sendTypedText(line string) {
	if line == "" {
		return
	}
	if c.active == nil || c.active.name == "…" {
		c.sys("not in a channel — /join CODE first")
		return
	}
	if len(line) > int(c.maxMsg.Load()) {
		c.sys(fmt.Sprintf("too long for one message (hub limit %s) — send it as a file", humanSize(c.maxMsg.Load())))
		return
	}
	text, epoch, ok := c.encryptForSend(c.active, line)
	if !ok {
		c.sys("no channel key yet for #" + c.active.name + " — /e2e status")
		return
	}
	ch := ""
	if !c.legacy {
		ch = c.active.name
	}
	if !c.online.Load() {
		c.sys("offline — not sent, and not queued (you are reading the archive until the hub answers): " + line)
		return
	}
	if err := c.write(Msg{T: "msg", Ch: ch, Text: text, Epoch: epoch}); err != nil {
		c.sys("not sent (offline): " + line)
	}
}
