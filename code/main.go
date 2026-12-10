// backchannel (bch) — a tiny self-hosted multi-channel "IRC" for sharing text,
// clipboard and files between your machines and a small group of people you trust.
// Single static binary, stdlib only.
//
//	bch serve                      run the hub (one machine: your Mac, or a VPS)
//	bch                            open the TUI (auto-discovers a hub on the LAN)
//	bch -hub HOST -user alice      connect to a hub with an account
//	bch -hub HOST -token X         connect as a guest (legacy shared token)
//	bch send [-ch NAME] <file|text> one-shot drop into a channel
//	bch discover                   print hubs visible on the LAN
package main

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Config is remembered in <dir>/config.json so the second run needs no flags.
type Config struct {
	Hub     string `json:"hub"`            // host, host:port, or tls://host:port
	Name    string `json:"name"`           // device label (v2) / guest nick (v1 hubs)
	User    string `json:"user,omitempty"` // account name
	Session string `json:"-"`              // session token (revocable; never the password) — secrets.bin
	Token   string `json:"-"`              // legacy shared token for guest access / v1 hubs — secrets.bin
	AutoMB  int    `json:"auto_mb"`        // auto-download files up to this many MB
	TLS     bool   `json:"tls,omitempty"`
	FP      string `json:"fingerprint,omitempty"` // pinned hub certificate (SHA-256)
	// Pinned hub Ed25519 signing public keys, keyed by archiveHubID(FP, tcpAddr). Not secret.
	HubSignPubs map[string]string `json:"hub_sign_pubs,omitempty"`

	// Other ways to a pinned hub, from the invite link and then from the hub (transport.go).
	HubAddrs []string `json:"hub_addrs,omitempty"` // HOST:PORT candidates
	Relay    string   `json:"relay,omitempty"`     // wss://HOST/h/<hub id>
	LastPath string   `json:"last_path,omitempty"` // the address or relay URL that worked last
	// Public addresses in HubAddrs the hub has stopped listing, and since when (unix ms).
	HubKept map[string]int64 `json:"hub_kept,omitempty"`

	E2EPriv string                       `json:"-"`                 // this device's X25519 identity (base64) — secrets.bin
	E2EPub  string                       `json:"e2e_pub,omitempty"` // derived public half, cached
	E2EKeys map[string]map[string]string `json:"-"`                 // keySlot(name, uid) -> epoch (string) -> key (base64) — secrets.bin

	ArchiveKey    string `json:"-"` // 32 random bytes (hex) sealing the local message archive — secrets.bin
	KeyBackupKey  string `json:"-"` // derived backup key, sealed in secrets.bin
	KeyBackupHub  string `json:"-"`
	KeyBackupAcct string `json:"-"`
	KeyBackupRev  int64  `json:"-"`

	// Where the secret fields above are kept (secrets.go). Never the secrets themselves.
	SecretStore string `json:"secrets,omitempty"`    // keychain | dpapi | secret-tool | file
	SecretsID   string `json:"secrets_id,omitempty"` // item id in that store

	ClipSync bool   `json:"clip_sync,omitempty"` // sync clipboard with my other devices
	Active   string `json:"active,omitempty"`    // last active channel
	UI       string `json:"ui,omitempty"`        // "classic" always uses the line-mode TUI

	// Effective preferences, worked out by resolvePrefs (prefs.go) from the device
	// overrides, then the account profile, then the defaults. Never written to
	// config.json under these names; older configs that have them are migrated on load.
	Notify string   `json:"-"` // "" bell, "desktop" bell + system notifications, "off" nothing
	Watch  []string `json:"-"` // channels that auto-download even when not active
	Theme  string   `json:"-"` // app TUI colour theme (theme.go)
	Mouse  string   `json:"-"` // "off" disables mouse/touch input in the app TUI
	Typing string   `json:"-"` // "off": never send typing indicators, never show them

	// Profile sync (prefs.go). None of these is a secret.
	Device         map[string]json.RawMessage `json:"device,omitempty"`          // this device's overrides, by prefs key
	DeviceUnsynced []string                   `json:"device_unsynced,omitempty"` // device keys to offer the account on the next sync
	PrefsCache     json.RawMessage            `json:"prefs_cache,omitempty"`     // the account profile as last received
	PendingEnc     map[string]int64           `json:"pending_enc,omitempty"`     // "<hubid>/<channel>" → oldest message not readable yet; sub starts before it
	PrefsPending   json.RawMessage            `json:"prefs_pending,omitempty"`   // profile from `bch config import`, uploaded on the next connect

	Verified map[string]bool `json:"verified,omitempty"` // "user|fingerprint" device keys compared in person
}

func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "serve", "hub":
			runHub(args[1:])
			return
		case "send":
			runSend(args[1:])
			return
		case "relay":
			runRelayCmd(args[1:])
			return
		case "setup":
			runClient(append([]string{"-setup"}, args[1:]...))
			return
		case "join":
			// bch join LINK [flags]  is  bch -invite LINK [flags]
			if len(args) < 2 || !isJoinLink(args[1]) {
				fmt.Fprintln(os.Stderr, "usage: bch join 'bch://join?...' [-user NAME]")
				os.Exit(2)
			}
			runClient(append([]string{"-invite", args[1]}, args[2:]...))
			return
		case "secrets":
			runSecrets(args[1:])
			return
		case "config":
			runConfigCmd(args[1:])
			return
		case "ext":
			if err := runExtCLI(args[1:], os.Stdin, os.Stdout); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		case "pack":
			if err := runPackCLI(args[1:], os.Stdin, os.Stdout); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		case "discover":
			for _, h := range discover(1500) {
				fmt.Println(h)
			}
			return
		case "help", "-h", "--help":
			usage()
			return
		case "version", "-v", "--version":
			fmt.Println(appName, version)
			return
		}
	}
	runClient(args)
}

func usage() {
	fmt.Print(appName + ` ` + version + ` — private channels for text, clipboard and files

  bch serve [-port 7777] [-dir D]            run the hub (accounts, channels, history, files)
  bch serve -public                          hub for the internet: TLS + fingerprint pin + strict limits
  bch serve -reset-owner                     print a new password for the owner account
  bch relay init [-dir D]                    hub id and secret for your own relay (then: serve -relay wss://…)
  bch                                        open the app (first run: setup — hub, device, account, look)
  bch setup                                  go through setup again
  bch -classic                               the line-mode interface instead of the full-screen one
  bch [-hub [tls://]HOST[:PORT]] -user NAME  join with an account (asks for the password once)
  bch -hub HOST -invite CODE -user NAME      create an account from an invite code
  bch join 'bch://join?...' [-user NAME]     the same, from an invite link (address and pin included)
  bch -hub HOST -token X                     join as a guest (shared token, if the hub allows it)
  bch send [-ch NAME] <file | text...>       one-shot drop into a channel (stdin if no arg)
  bch discover                               find hubs on this LAN
  bch secrets [status|migrate]               where this device keeps its session and keys
  bch config export [-profile] [-device] [-o FILE]   settings as JSON (never secrets)
  bch config import FILE                     device settings now; profile on the next connect
  bch pack add PATH|URL@REF [-y]              install a data pack
  bch pack list | remove ID | update ID      manage installed data packs
  bch ext add PATH|URL@REF [-y]               install a local process extension
  bch ext list | update ID | remove ID       manage process extensions
  bch ext enable ID | disable ID             change whether an extension runs

Inside the app:
  type to chat · drag a file into the window and press Enter to send it
  /  command suggestions · Ctrl-K command list · F2 Manage · F1 keys · /help for everything
  channels:   /1 … /9  /n  /p  /c NAME  /channels  /join CODE  /leave  /create NAME [topic]
  files:      /send PATH  /get [#id]  /open  /watch [NAME]
  clipboard:  /paste  /copy [#id]  /clip on|off|push|pull
  moderate:   /invite  /members  /topic  /kick  /ban  /mute  /role  /del  /purge  /settings
  account:    /login NAME  /passwd  /sessions  /logout  /admin ...
Anything put in <dir>/outbox is sent to the active channel; <dir>/outbox/<channel>/ to that channel.
Received files land in <dir>/inbox/<channel>/.  <dir> is ~/backchannel (or $BCH_DIR).
`)
}

func defaultDir() string {
	if d := os.Getenv("BCH_DIR"); d != "" {
		return d
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, appName)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand: %v", err))
	}
	return hex.EncodeToString(b)
}

const alnum = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789" // no 0/O/1/l/I

// randAlnum returns n characters from an unambiguous alphabet (~5.8 bits each).
func randAlnum(n int) string {
	out := make([]byte, n)
	limit := 256 - (256 % len(alnum))
	for filled := 0; filled < n; {
		b := make([]byte, n-filled)
		if _, err := rand.Read(b); err != nil {
			panic(fmt.Sprintf("crypto/rand: %v", err))
		}
		for _, v := range b {
			if int(v) >= limit {
				continue
			}
			out[filled] = alnum[int(v)%len(alnum)]
			filled++
			if filled == n {
				break
			}
		}
	}
	return string(out)
}

// loadConfig reads config.json and fills the secret fields from secrets.bin (secrets.go).
// A config.json written by an older version still holds its secrets in plain text; they
// are moved into the secret store here and the file is rewritten without them.
func loadConfig(dir string) Config {
	var c Config
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err == nil {
		json.Unmarshal(b, &c)
	}
	secretsMu.Lock()
	loadSecrets(dir, &c)
	secretsMu.Unlock()
	if err == nil {
		c.migrateLegacyPrefs(b)
	}
	c.resolvePrefs()
	var legacy legacyConfig
	if err == nil && json.Unmarshal(b, &legacy) == nil && !legacy.blob().empty() {
		merged := blobOf(c)
		l := legacy.blob()
		if merged.Session == "" {
			merged.Session = l.Session
		}
		if merged.Token == "" {
			merged.Token = l.Token
		}
		if merged.E2EPriv == "" {
			merged.E2EPriv = l.E2EPriv
		}
		for ch, eps := range l.E2EKeys {
			if merged.E2EKeys == nil {
				merged.E2EKeys = map[string]map[string]string{}
			}
			if merged.E2EKeys[ch] == nil {
				merged.E2EKeys[ch] = map[string]string{}
			}
			for ep, k := range eps {
				if merged.E2EKeys[ch][ep] == "" {
					merged.E2EKeys[ch][ep] = k
				}
			}
		}
		merged.into(&c)
		if err := saveConfigErr(dir, &c); err != nil {
			secretsMu.Lock()
			addStartupNote("secrets: could not move secrets out of config.json: " + err.Error())
			secretsMu.Unlock()
		} else {
			secretsMu.Lock()
			addStartupNote("secrets: moved the session and keys out of config.json into " + keyStoreByName(c.SecretStore).where(dir, c.SecretsID))
			secretsMu.Unlock()
		}
	}
	return c
}

// saveConfig writes secrets.bin and config.json, each atomically. config.json never
// holds a secret: those fields are tagged json:"-".
func saveConfig(dir string, c Config) {
	if err := saveConfigErr(dir, &c); err != nil {
		fmt.Fprintln(os.Stderr, "config save failed:", err)
	}
}

func saveConfigErr(dir string, c *Config) error {
	os.MkdirAll(dir, 0o700)
	secretsMu.Lock()
	err := saveSecrets(dir, c)
	secretsMu.Unlock()
	if err != nil {
		// Never fall back to writing secrets into config.json. Save the rest.
		c.SecretStore, c.SecretsID = "", ""
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	if werr := writeFileAtomic(filepath.Join(dir, "config.json"), b, 0o600); werr != nil {
		return werr
	}
	return err
}

// splitHub returns tcp addr, http addr and whether TLS was requested, for
// "host", "host:port", "[v6]:port", "tls://host:port".
func splitHub(hub string, defPort int) (tcpAddr, httpAddr string, useTLS bool) {
	if strings.HasPrefix(hub, "tls://") {
		useTLS = true
		hub = strings.TrimPrefix(hub, "tls://")
	}
	host, port := hub, defPort
	if i := strings.LastIndex(hub, ":"); i > 0 && !strings.Contains(hub[i:], "]") {
		host = hub[:i]
		fmt.Sscanf(hub[i+1:], "%d", &port)
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("%s:%d", host, port), fmt.Sprintf("%s:%d", host, port+1), useTLS
}

// tuneTCP sets low-latency + keepalive options on the underlying TCP socket.
func tuneTCP(c net.Conn) {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
		tc.SetKeepAlive(true)
		tc.SetKeepAlivePeriod(20 * time.Second)
	}
}

func humanSize(n int64) string {
	const k = 1024.0
	f := float64(n)
	switch {
	case f >= k*k*k:
		return fmt.Sprintf("%.1f GB", f/k/k/k)
	case f >= k*k:
		return fmt.Sprintf("%.1f MB", f/k/k)
	case f >= k:
		return fmt.Sprintf("%.0f KB", f/k)
	}
	return fmt.Sprintf("%d B", n)
}

func humanDur(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

func nowMs() int64 { return time.Now().UnixMilli() }

// sanitizeName strips path separators and control chars from a file name.
func sanitizeName(s string) string {
	s = filepath.Base(strings.ReplaceAll(s, "\\", "/"))
	var b strings.Builder
	for _, r := range s {
		if r < 32 || strings.ContainsRune(`<>:"/\|?*`, r) {
			r = '_'
		}
		b.WriteRune(r)
	}
	out := strings.Trim(b.String(), ". ")
	if out == "" {
		out = "file"
	}
	return out
}

// validName checks a channel or user name: lowercase letters, digits and _-. (users may
// also use '.'); length between min and max. Names are compared case-insensitively.
func validName(s string, min, max int, allowDot bool) bool {
	if len(s) < min || len(s) > max {
		return false
	}
	for _, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-' || (allowDot && r == '.')
		if !ok {
			return false
		}
	}
	return true
}

func writeJSON(c net.Conn, m Msg) {
	b, _ := json.Marshal(m)
	c.Write(append(b, '\n'))
}
