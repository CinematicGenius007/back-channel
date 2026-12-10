package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func secretCfg() Config {
	return Config{Hub: "h:7777", Name: "laptop", User: "ayush", Session: "sess-0123456789abcdef", Token: "guesttok",
		E2EPriv: "PRIVATE-KEY-B64", E2EPub: "PUB", E2EKeys: map[string]map[string]string{"design": {"1": "CHANKEY-1", "2": "CHANKEY-2"}},
		ArchiveKey: "ARCHIVEKEY-HEX", KeyBackupKey: "BACKUP-DERIVED-KEY", KeyBackupHub: "hub-id", KeyBackupAcct: "account-id", KeyBackupRev: 7}
}

// config.json must never contain a session token or key material.
func TestConfigJSONHoldsNoSecrets(t *testing.T) {
	dir := t.TempDir()
	saveConfig(dir, secretCfg())
	raw, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"sess-0123456789abcdef", "guesttok", "PRIVATE-KEY-B64", "CHANKEY-1", "CHANKEY-2", "ARCHIVEKEY-HEX", "BACKUP-DERIVED-KEY", `"key_backup_key"`, `"archive_key"`, `"session"`, `"e2e_priv"`, `"e2e_keys"`, `"token"`} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("config.json contains %q:\n%s", s, raw)
		}
	}
	sealed, _ := os.ReadFile(secretsPath(dir))
	for _, s := range []string{"sess-0123456789abcdef", "PRIVATE-KEY-B64", "CHANKEY-1", "ARCHIVEKEY-HEX", "BACKUP-DERIVED-KEY"} {
		if strings.Contains(string(sealed), s) {
			t.Fatalf("secrets.bin contains %q in the clear", s)
		}
	}
	if legacySecretsIn(raw) {
		t.Fatal("legacySecretsIn reports secrets in a clean config.json")
	}
	got := loadConfig(dir)
	want := secretCfg()
	if got.Session != want.Session || got.Token != want.Token || got.E2EPriv != want.E2EPriv || got.E2EKeys["design"]["2"] != "CHANKEY-2" || got.ArchiveKey != "ARCHIVEKEY-HEX" || got.KeyBackupKey != want.KeyBackupKey || got.KeyBackupHub != want.KeyBackupHub || got.KeyBackupAcct != want.KeyBackupAcct || got.KeyBackupRev != want.KeyBackupRev || got.User != "ayush" {
		t.Fatalf("round trip lost data: %+v", got)
	}
	if got.SecretStore != "file" || got.SecretsID == "" {
		t.Fatalf("store reference not recorded: %q %q", got.SecretStore, got.SecretsID)
	}
	// A second save keeps the same item: no new keychain entry per save.
	id := got.SecretsID
	got.Session = "rotated"
	saveConfig(dir, got)
	if again := loadConfig(dir); again.SecretsID != id || again.Session != "rotated" {
		t.Fatalf("second save changed item or lost data: %q %q", again.SecretsID, again.Session)
	}
	takeStartupNotes()
}

// An old config.json with secrets in plain text is migrated on first load.
func TestConfigMigratesLegacySecrets(t *testing.T) {
	dir := t.TempDir()
	legacy := map[string]any{"hub": "h:7777", "name": "laptop", "user": "ayush", "session": "old-session",
		"e2e_priv": "OLD-PRIV", "e2e_pub": "PUB", "e2e_keys": map[string]map[string]string{"ops": {"1": "OLD-CHANKEY"}}, "auto_mb": 50}
	b, _ := json.Marshal(legacy)
	os.WriteFile(filepath.Join(dir, "config.json"), b, 0o600)
	takeStartupNotes()

	c := loadConfig(dir)
	if c.Session != "old-session" || c.E2EPriv != "OLD-PRIV" || c.E2EKeys["ops"]["1"] != "OLD-CHANKEY" {
		t.Fatalf("migration lost secrets: %+v", c)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	if legacySecretsIn(raw) || strings.Contains(string(raw), "OLD-PRIV") {
		t.Fatalf("config.json still holds secrets after migration:\n%s", raw)
	}
	notes := takeStartupNotes()
	if len(notes) != 1 || !strings.Contains(notes[0], "moved the session and keys out of config.json") {
		t.Fatalf("migration note = %q", notes)
	}
	if c2 := loadConfig(dir); c2.Session != "old-session" || c2.E2EKeys["ops"]["1"] != "OLD-CHANKEY" {
		t.Fatalf("reload after migration: %+v", c2)
	}
	if n := takeStartupNotes(); len(n) != 0 {
		t.Fatalf("second load reported %q", n)
	}
}

// Losing the wrap key (keychain item deleted, directory copied to another machine)
// starts clean and keeps the unreadable file aside, rather than failing to start.
func TestConfigLostWrapKey(t *testing.T) {
	dir := t.TempDir()
	saveConfig(dir, secretCfg())
	os.Remove(filepath.Join(dir, "secrets.key"))
	takeStartupNotes()

	c := loadConfig(dir)
	if c.Session != "" || c.E2EPriv != "" || c.User != "ayush" {
		t.Fatalf("expected secrets gone, rest kept: %+v", c)
	}
	notes := takeStartupNotes()
	if len(notes) != 1 || !strings.Contains(notes[0], "Log in again") {
		t.Fatalf("notes = %q", notes)
	}
	m, _ := filepath.Glob(filepath.Join(dir, "secrets.bin.unreadable-*"))
	if len(m) != 1 {
		t.Fatalf("unreadable file not kept: %v", m)
	}
	c.Session = "fresh"
	saveConfig(dir, c)
	if c2 := loadConfig(dir); c2.Session != "fresh" {
		t.Fatalf("new key not usable: %+v", c2)
	}
	takeStartupNotes()
}

func TestWriteFileAtomicLeavesNoTemp(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x.json")
	for i := 0; i < 3; i++ {
		if err := writeFileAtomic(p, []byte(strings.Repeat("a", i+1)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("leftover files: %v", ents)
	}
	if b, _ := os.ReadFile(p); string(b) != "aaa" {
		t.Fatalf("content %q", b)
	}
}

// memKeyStore is an OS store stand-in that never touches the real keychain.
type memKeyStore map[string][]byte

func (memKeyStore) name() string                       { return "mem" }
func (memKeyStore) where(_, id string) string          { return "memory " + id }
func (m memKeyStore) set(_, id string, k []byte) error { m[id] = k; return nil }
func (m memKeyStore) del(_, id string) error           { delete(m, id); return nil }
func (m memKeyStore) get(_, id string) ([]byte, error) {
	if k, ok := m[id]; ok {
		return k, nil
	}
	return nil, errNoKey
}

// `bch secrets migrate` moves a key that fell back to secrets.key into an OS store.
func TestSecretsMigrateLeavesFileStore(t *testing.T) {
	dir := t.TempDir()
	saveConfig(dir, secretCfg())
	if c := loadConfig(dir); c.SecretStore != "file" {
		t.Fatalf("setup: store %q", c.SecretStore)
	}
	mem := memKeyStore{}
	extraKeyStores = []keyStore{mem}
	defer func() { extraKeyStores = nil }()
	t.Setenv("BCH_SECRETS", "mem")

	c := loadConfig(dir)
	if err := upgradeKeyStore(dir, &c); err != nil {
		t.Fatal(err)
	}
	saveConfig(dir, c)
	if _, err := os.Stat(filepath.Join(dir, "secrets.key")); !os.IsNotExist(err) {
		t.Fatalf("secrets.key still there: %v", err)
	}
	if len(mem) != 1 {
		t.Fatalf("mem store holds %d keys", len(mem))
	}
	delete(secretsByDir, dir) // read back from disk and the store, not the cache
	got := loadConfig(dir)
	if got.SecretStore != "mem" || got.Session != secretCfg().Session || got.E2EKeys["design"]["1"] != "CHANKEY-1" {
		t.Fatalf("after migrate: store %q session %q", got.SecretStore, got.Session)
	}
	takeStartupNotes()
}
