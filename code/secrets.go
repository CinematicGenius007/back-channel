package main

// Client secrets: the session token, the legacy guest token, this device's X25519
// private key and every e2e channel key.
//
// None of them is written to config.json. They are kept as one JSON blob, sealed with
// AES-256-GCM, in <dir>/secrets.bin. The 32-byte key that seals it (the "wrap key") is
// the only thing handed to the operating system's secret store:
//
//	macOS    login keychain, through /usr/bin/security           (secrets_darwin.go)
//	Windows  DPAPI (CryptProtectData), blob in <dir>/secrets.key  (secrets_windows.go)
//	Linux    Secret Service, through secret-tool                  (secrets_unix.go)
//	other    <dir>/secrets.key, mode 0600, with a warning          (this file)
//
// One store item per data directory keeps the keychain tidy (no item per channel epoch)
// and keeps every platform backend down to get/set/delete of 32 bytes.
//
// config.json records which backend holds the wrap key ("secrets") and the item's id
// ("secrets_id"). Copying a data directory to another machine therefore copies a
// secrets.bin that cannot be opened there: the device logs in again and gets a new e2e
// identity, which is the point.
//
// An old config.json that still holds secrets is migrated on first load: the secrets
// move into secrets.bin and the file is rewritten without them.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// secretBlob is what secrets.bin holds once opened.
type secretBlob struct {
	Session       string                       `json:"session,omitempty"`
	Token         string                       `json:"token,omitempty"`
	E2EPriv       string                       `json:"e2e_priv,omitempty"`
	E2EKeys       map[string]map[string]string `json:"e2e_keys,omitempty"`
	Archive       string                       `json:"archive_key,omitempty"` // hex; seals the local message archive (archive.go)
	KeyBackupKey  string                       `json:"key_backup_key,omitempty"`
	KeyBackupHub  string                       `json:"key_backup_hub,omitempty"`
	KeyBackupAcct string                       `json:"key_backup_acct,omitempty"`
	KeyBackupRev  int64                        `json:"key_backup_rev,omitempty"`
}

func (b secretBlob) empty() bool {
	return b.Session == "" && b.Token == "" && b.E2EPriv == "" && len(b.E2EKeys) == 0 && b.Archive == "" && b.KeyBackupKey == ""
}

func blobOf(c Config) secretBlob {
	return secretBlob{Session: c.Session, Token: c.Token, E2EPriv: c.E2EPriv, E2EKeys: c.E2EKeys, Archive: c.ArchiveKey, KeyBackupKey: c.KeyBackupKey, KeyBackupHub: c.KeyBackupHub, KeyBackupAcct: c.KeyBackupAcct, KeyBackupRev: c.KeyBackupRev}
}

func (b secretBlob) into(c *Config) {
	c.Session, c.Token, c.E2EPriv, c.E2EKeys = b.Session, b.Token, b.E2EPriv, b.E2EKeys
	c.ArchiveKey = b.Archive
	c.KeyBackupKey, c.KeyBackupHub, c.KeyBackupAcct, c.KeyBackupRev = b.KeyBackupKey, b.KeyBackupHub, b.KeyBackupAcct, b.KeyBackupRev
}

// keyStore keeps one 32-byte wrap key per data directory.
type keyStore interface {
	name() string
	where(dir, id string) string
	get(dir, id string) ([]byte, error) // errNoKey when the item does not exist
	set(dir, id string, key []byte) error
	del(dir, id string) error
}

var errNoKey = errors.New("no such item")

const secretService = "backchannel"

// extraKeyStores is empty in a build; tests add an in-memory store here.
var extraKeyStores []keyStore

// keyStoreByName returns the backend called name, or nil.
func keyStoreByName(name string) keyStore {
	for _, ks := range append(platformKeyStores(), extraKeyStores...) {
		if ks.name() == name {
			return ks
		}
	}
	if name == "file" {
		return fileKeyStore{}
	}
	return nil
}

// preferredKeyStores lists the backends to try for a new wrap key, best first.
// BCH_SECRETS=file (or a backend name) forces one; tests set it to "file".
func preferredKeyStores() []keyStore {
	if v := os.Getenv("BCH_SECRETS"); v != "" {
		if ks := keyStoreByName(v); ks != nil {
			return []keyStore{ks}
		}
	}
	return append(platformKeyStores(), fileKeyStore{})
}

// fileKeyStore is the fallback: the wrap key in a 0600 file beside secrets.bin. It
// protects no better than the old config.json did, and the client says so at start.
type fileKeyStore struct{}

func (fileKeyStore) name() string { return "file" }
func (fileKeyStore) where(dir, _ string) string {
	return filepath.Join(dir, "secrets.key") + " (a file: no OS secret store was available)"
}
func (fileKeyStore) get(dir, _ string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(dir, "secrets.key"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNoKey
	}
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(strings.TrimSpace(string(b)))
}
func (fileKeyStore) set(dir, _ string, key []byte) error {
	return writeFileAtomic(filepath.Join(dir, "secrets.key"), []byte(hex.EncodeToString(key)+"\n"), 0o600)
}
func (fileKeyStore) del(dir, _ string) error {
	err := os.Remove(filepath.Join(dir, "secrets.key"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// ---- per-directory state -------------------------------------------------------

type secretsState struct {
	backend string // keyStore name
	id      string // store item id
	key     []byte // cached wrap key, so a save never spawns a process
}

var (
	secretsMu    sync.Mutex
	secretsByDir = map[string]*secretsState{}
	startupNotes []string // shown once by the client after its UI starts; guarded by secretsMu
)

func addStartupNote(s string) {
	startupNotes = append(startupNotes, s)
}

// takeStartupNotes returns and clears what loading the config had to report.
func takeStartupNotes() []string {
	secretsMu.Lock()
	defer secretsMu.Unlock()
	n := startupNotes
	startupNotes = nil
	return n
}

func secretsPath(dir string) string { return filepath.Join(dir, "secrets.bin") }

// sealSecrets encrypts b under key. The item id is bound in as associated data, so a
// secrets.bin cannot be swapped in from another directory under the same key.
func sealSecrets(key []byte, id string, b secretBlob) ([]byte, error) {
	plain, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte("bchs1"), nonce...)
	return gcm.Seal(out, nonce, plain, []byte("backchannel secrets v1|"+id)), nil
}

func openSecrets(key []byte, id string, data []byte) (secretBlob, error) {
	var b secretBlob
	if len(data) < 5 || string(data[:5]) != "bchs1" {
		return b, errors.New("not a secrets file")
	}
	gcm, err := newGCM(key)
	if err != nil {
		return b, err
	}
	data = data[5:]
	if len(data) < gcm.NonceSize() {
		return b, errors.New("secrets file is truncated")
	}
	plain, err := gcm.Open(nil, data[:gcm.NonceSize()], data[gcm.NonceSize():], []byte("backchannel secrets v1|"+id))
	if err != nil {
		return b, errors.New("secrets file does not open with this device's key")
	}
	return b, json.Unmarshal(plain, &b)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// loadSecrets fills c's secret fields from secrets.bin. Caller holds secretsMu.
func loadSecrets(dir string, c *Config) {
	st := &secretsState{backend: c.SecretStore, id: c.SecretsID}
	secretsByDir[dir] = st
	if st.id == "" {
		return
	}
	data, err := os.ReadFile(secretsPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	ks := keyStoreByName(st.backend)
	if ks == nil {
		addStartupNote(fmt.Sprintf("secrets: config.json names secret store %q, which this build does not have; log in again", st.backend))
		st.backend, st.id = "", ""
		return
	}
	key, err := ks.get(dir, st.id)
	if err == nil {
		var b secretBlob
		if b, err = openSecrets(key, st.id, data); err == nil {
			st.key = key
			b.into(c)
			return
		}
	}
	// The key is gone (keychain item deleted, directory copied from another machine)
	// or secrets.bin is damaged. Keep the file for inspection and start clean: the
	// device logs in again and gets a new e2e identity.
	old := secretsPath(dir) + ".unreadable-" + time.Now().Format("20060102-150405")
	os.Rename(secretsPath(dir), old)
	addStartupNote(fmt.Sprintf("secrets: could not open %s (%v). It was kept as %s. Log in again; e2e keys held only by this device are lost.",
		secretsPath(dir), err, filepath.Base(old)))
	st.backend, st.id = "", ""
}

// saveSecrets writes secrets.bin and sets c.SecretStore/c.SecretsID for config.json.
// Caller holds secretsMu.
// upgradeKeyStore moves a wrap key that fell back to secrets.key into an OS store that
// works now (the keychain was locked at first save, say). It makes a new key, reseals
// secrets.bin under it, and removes the old key file only once nothing needs it. If no
// OS store accepts the key, the fallback file gets the new key and nothing else changes.
func upgradeKeyStore(dir string, c *Config) error {
	st := secretsByDir[dir]
	if st == nil || st.backend != "file" {
		return nil
	}
	st.key = nil
	if err := st.newKey(dir); err != nil {
		return err
	}
	if err := saveSecrets(dir, c); err != nil {
		return err
	}
	// DPAPI keeps its protected key in the same secrets.key path, already overwritten.
	if st.backend != "file" && st.backend != "dpapi" {
		return fileKeyStore{}.del(dir, st.id)
	}
	return nil
}

func saveSecrets(dir string, c *Config) error {
	st := secretsByDir[dir]
	if st == nil {
		st = &secretsState{backend: c.SecretStore, id: c.SecretsID}
		secretsByDir[dir] = st
	}
	b := blobOf(*c)
	if st.id == "" && b.empty() {
		c.SecretStore, c.SecretsID = "", ""
		return nil
	}
	if st.key == nil {
		if err := st.newKey(dir); err != nil {
			return err
		}
	}
	sealed, err := sealSecrets(st.key, st.id, b)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(secretsPath(dir), sealed, 0o600); err != nil {
		return err
	}
	c.SecretStore, c.SecretsID = st.backend, st.id
	return nil
}

// newKey creates a wrap key in the best store that accepts it.
func (st *secretsState) newKey(dir string) error {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	if st.id == "" {
		st.id = randHex(8)
	}
	var errs []string
	for _, ks := range preferredKeyStores() {
		if err := ks.set(dir, st.id, key); err != nil {
			errs = append(errs, ks.name()+": "+err.Error())
			continue
		}
		st.backend, st.key = ks.name(), key
		if ks.name() == "file" && os.Getenv("BCH_SECRETS") != "file" {
			addStartupNote("secrets: no OS secret store was available, so the key is in " + filepath.Join(dir, "secrets.key") +
				" (mode 0600). Anyone who can read that directory can use this device's session and e2e keys.")
		}
		return nil
	}
	return fmt.Errorf("no secret store accepted the key: %s", strings.Join(errs, "; "))
}

// ---- `bch secrets` --------------------------------------------------------------

func runSecrets(args []string) {
	dir := defaultDir()
	sub := "status"
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-dir" && i+1 < len(args):
			dir = args[i+1]
			i++
		case strings.HasPrefix(a, "-dir="):
			dir = strings.TrimPrefix(a, "-dir=")
		case a == "status" || a == "migrate":
			sub = a
		default:
			fmt.Fprintln(os.Stderr, "usage: bch secrets [status|migrate] [-dir D]")
			os.Exit(2)
		}
	}
	// Loading already migrates an old config.json; `migrate` also rewrites a clean one.
	c := loadConfig(dir)
	if sub == "migrate" {
		if c.SecretStore == "file" {
			if err := upgradeKeyStore(dir, &c); err != nil {
				fmt.Fprintln(os.Stderr, "secrets:", err)
			}
		}
		saveConfig(dir, c)
		c = loadConfig(dir)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	for _, n := range takeStartupNotes() {
		fmt.Println(n)
	}
	fmt.Println("data dir:     ", dir)
	switch {
	case c.SecretsID == "":
		fmt.Println("secret store:  none yet (nothing secret saved on this device)")
	default:
		ks := keyStoreByName(c.SecretStore)
		w := c.SecretStore
		if ks != nil {
			w = ks.where(dir, c.SecretsID)
		}
		fmt.Println("secret store: ", w)
		fmt.Println("sealed file:  ", secretsPath(dir))
	}
	have := func(v bool) string {
		if v {
			return "yes"
		}
		return "no"
	}
	fmt.Println("session:      ", have(c.Session != ""))
	fmt.Println("guest token:  ", have(c.Token != ""))
	fmt.Println("device key:   ", have(c.E2EPriv != ""))
	n := 0
	for _, ep := range c.E2EKeys {
		n += len(ep)
	}
	fmt.Println("channel keys: ", n)
	if leaked := legacySecretsIn(raw); leaked {
		fmt.Println("config.json still holds secrets: run `bch secrets migrate`")
		os.Exit(1)
	}
	fmt.Println("config.json:   no secrets")
}

// legacySecretsIn reports whether raw config.json bytes contain any secret field.
func legacySecretsIn(raw []byte) bool {
	var l legacyConfig
	if json.Unmarshal(raw, &l) != nil {
		return false
	}
	return !l.blob().empty()
}

// legacyConfig reads the secret fields older versions wrote into config.json.
type legacyConfig struct {
	Session string                       `json:"session"`
	Token   string                       `json:"token"`
	E2EPriv string                       `json:"e2e_priv"`
	E2EKeys map[string]map[string]string `json:"e2e_keys"`
}

func (l legacyConfig) blob() secretBlob {
	return secretBlob{Session: l.Session, Token: l.Token, E2EPriv: l.E2EPriv, E2EKeys: l.E2EKeys}
}

// writeFileAtomic writes to a temporary file in the same directory, syncs it and renames
// it over path, so a crash leaves either the old file or the new one, never half of one.
// On Windows os.Rename uses MoveFileEx with MOVEFILE_REPLACE_EXISTING.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	fail := func(err error) error {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Chmod(perm); err != nil && runtime.GOOS != "windows" {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
