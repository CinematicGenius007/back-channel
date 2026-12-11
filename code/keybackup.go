package main

// Optional e2e channel-key backup (off by default — see ENCRYPTION.md and PROTOCOL.md §6.6).
//
// The client generates a 256-bit recovery code (32 random bytes + 3-byte SHA-256 checksum,
// encoded as 56 Crockford base32 characters in 14 groups of 4), derives a 32-byte AES-256
// key with PBKDF2-HMAC-SHA256 (600,000 rounds, salt bound to hub + account id + username),
// and seals the account's UID-bound channel keys with AES-256-GCM (AAD bound to version,
// hub, account id, username and revision). The hub stores only the opaque ciphertext blob
// per account and cannot read it.
//
// This is a stored per-account encrypted backup blob, never a `keyshare` frame. The phrase
// is shown once and never stored on the client or sent to the hub.

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"strconv"
	"strings"
)

const (
	keyBackupVersion = 1

	defaultKeyBackupIter = 600_000

	recoveryEntropyBytes  = 32
	recoveryChecksumBytes = 3
	recoveryTotalBytes    = recoveryEntropyBytes + recoveryChecksumBytes
	recoveryCodeChars     = 56 // 35 bytes * 8 / 5 = 56 Crockford base32 chars (14 groups of 4)

	maxKeyBackupBytes   = 256 << 10 // 256 KiB base64 ciphertext ceiling per account
	minKeyBackupRaw     = 12 + 16   // 12-byte GCM nonce + 16-byte GCM auth tag
	keyBackupRatePerSec = 0.5       // 30 ops/min per account per op
	keyBackupBurst      = 20
)

// Crockford base32 alphabet: 32 characters, omitting I, L, O and U to avoid ambiguity.
const crockfordAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var crockfordEnc = base32.NewEncoding(crockfordAlphabet).WithPadding(base32.NoPadding)

var (
	errBadRecoveryFormat   = errors.New("recovery code must be 56 characters (14 groups of 4)")
	errBadRecoveryChar     = errors.New("recovery code contains an invalid character")
	errBadRecoveryChecksum = errors.New("recovery code checksum failed — check for a typo")
)

// KeyBackup is stored per account on the hub in state.json. The hub never interprets Blob.
type KeyBackup struct {
	Version int    `json:"v"`
	Rev     int64  `json:"rev"`
	Blob    string `json:"blob"`    // base64(12-byte nonce || AES-256-GCM ciphertext)
	Updated int64  `json:"updated"` // unix ms UTC
}

// keyBackupPayload is the plaintext JSON sealed inside KeyBackup.Blob.
type keyBackupPayload struct {
	Version int                          `json:"v"`
	Rev     int64                        `json:"rev"`
	Keys    map[string]map[string]string `json:"keys"` // "chName|uid" -> "epoch" -> base64(32-byte key)
}

// ---- recovery code encoding -------------------------------------------------

func recoveryChecksum(entropy []byte) [recoveryChecksumBytes]byte {
	h := sha256.New()
	h.Write([]byte("bch-keybackup-phrase-v1\x00"))
	h.Write(entropy)
	sum := h.Sum(nil)
	var out [recoveryChecksumBytes]byte
	copy(out[:], sum[:recoveryChecksumBytes])
	return out
}

// formatRecoveryCode formats a 56-character canonical Crockford base32 code as 14 groups of 4.
func formatRecoveryCode(canonical string) string {
	var b strings.Builder
	b.Grow(len(canonical) + len(canonical)/4)
	for i := 0; i < len(canonical); i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		end := i + 4
		if end > len(canonical) {
			end = len(canonical)
		}
		b.WriteString(canonical[i:end])
	}
	return b.String()
}

// genRecoveryPhrase generates a fresh 256-bit recovery code with a 24-bit SHA-256 checksum.
// Returns the grouped display form and the canonical 56-char uppercase string.
func genRecoveryPhrase() (display, canonical string, err error) {
	var raw [recoveryTotalBytes]byte
	if _, err = rand.Read(raw[:recoveryEntropyBytes]); err != nil {
		return "", "", err
	}
	sum := recoveryChecksum(raw[:recoveryEntropyBytes])
	copy(raw[recoveryEntropyBytes:], sum[:])
	canonical = crockfordEnc.EncodeToString(raw[:])
	return formatRecoveryCode(canonical), canonical, nil
}

// parseRecoveryPhrase normalizes and validates a user-entered recovery code.
// It strips whitespace and hyphens, uppercases ASCII letters, maps Crockford look-alikes
// (O->0, I/L->1), checks exact length and alphabet, and verifies the 24-bit checksum.
func parseRecoveryPhrase(input string) (string, error) {
	var clean strings.Builder
	clean.Grow(recoveryCodeChars)
	for i := 0; i < len(input); i++ {
		c := input[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '-':
			continue
		case c >= 'a' && c <= 'z':
			c -= 'a' - 'A'
		}
		switch c {
		case 'O':
			c = '0'
		case 'I', 'L':
			c = '1'
		}
		if strings.IndexByte(crockfordAlphabet, c) < 0 {
			return "", errBadRecoveryChar
		}
		clean.WriteByte(c)
	}
	canonical := clean.String()
	if len(canonical) != recoveryCodeChars {
		return "", errBadRecoveryFormat
	}
	raw, err := crockfordEnc.DecodeString(canonical)
	if err != nil || len(raw) != recoveryTotalBytes {
		return "", errBadRecoveryFormat
	}
	want := recoveryChecksum(raw[:recoveryEntropyBytes])
	if !hmac.Equal(raw[recoveryEntropyBytes:], want[:]) {
		return "", errBadRecoveryChecksum
	}
	return canonical, nil
}

// ---- key derivation and AEAD sealing ----------------------------------------

// keyBackupSalt binds derivation to the account and the hub's pinned signing key.
func keyBackupSalt(hubID, accountID, user string) []byte {
	buf := make([]byte, 0, 32+len(hubID)+len(accountID)+len(user))
	buf = append(buf, "bch-keybackup-salt-v1\x00"...)
	buf = appendLenStr(buf, hubID)
	buf = appendLenStr(buf, accountID)
	buf = appendLenStr(buf, strings.ToLower(strings.TrimSpace(user)))
	sum := sha256.Sum256(buf)
	return sum[:]
}

// deriveKeyBackupKey derives the 32-byte AES-256 backup key from a canonical recovery code
// using PBKDF2-HMAC-SHA256. Must never be called while holding h.mu or on the UI goroutine.
func deriveKeyBackupKey(canonicalPhrase, hubID, accountID, user string) ([]byte, error) {
	if canonicalPhrase == "" || hubID == "" || accountID == "" || strings.TrimSpace(user) == "" {
		return nil, errors.New("missing key backup binding parameters")
	}
	salt := keyBackupSalt(hubID, accountID, user)
	return pbkdf2.Key(sha256.New, canonicalPhrase, salt, defaultKeyBackupIter, 32)
}

// keyBackupAAD binds the ciphertext to its format version, hub, account and revision so
// a hub cannot replay another account's or hub's blob or forge a revision number.
func keyBackupAAD(version int, hubID, accountID, user string, rev int64) []byte {
	buf := make([]byte, 0, 48+len(hubID)+len(accountID)+len(user))
	buf = append(buf, "bch-keybackup-aad-v1\x00"...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(version))
	buf = appendLenStr(buf, hubID)
	buf = appendLenStr(buf, accountID)
	buf = appendLenStr(buf, strings.ToLower(strings.TrimSpace(user)))
	buf = binary.BigEndian.AppendUint64(buf, uint64(rev))
	return buf
}

// validBackupSlot reports whether slot binds a channel name to a non-empty channel UID.
func validBackupSlot(slot string) bool {
	name, uid, ok := strings.Cut(slot, "|")
	return ok && name != "" && uid != "" && !strings.Contains(uid, "|")
}

// validBackupEpoch reports whether epStr is a canonical positive decimal epoch number.
func validBackupEpoch(epStr string) bool {
	n, err := strconv.Atoi(epStr)
	return err == nil && n > 0 && strconv.Itoa(n) == epStr
}

// filterUIDBoundKeys copies only valid UID-bound channel keys ("name|uid" -> epoch -> 32-byte key).
func filterUIDBoundKeys(in map[string]map[string]string) map[string]map[string]string {
	out := map[string]map[string]string{}
	for slot, eps := range in {
		if !validBackupSlot(slot) {
			continue
		}
		for ep, kb64 := range eps {
			if !validBackupEpoch(ep) {
				continue
			}
			k, err := decodeKey(kb64)
			if err != nil || len(k) != 32 {
				continue
			}
			if out[slot] == nil {
				out[slot] = map[string]string{}
			}
			out[slot][ep] = encodeKey(k)
		}
	}
	return out
}

func countKeyMap(m map[string]map[string]string) int {
	n := 0
	for _, eps := range m {
		n += len(eps)
	}
	return n
}

// sealKeyBackup encrypts UID-bound channel keys under the derived 32-byte key.
func sealKeyBackup(key []byte, version int, hubID, accountID, user string, rev int64, keys map[string]map[string]string) (string, error) {
	if len(key) != 32 {
		return "", errors.New("backup key must be 32 bytes")
	}
	if version != keyBackupVersion || rev < 1 {
		return "", errors.New("invalid key backup version or revision")
	}
	p := keyBackupPayload{
		Version: version,
		Rev:     rev,
		Keys:    filterUIDBoundKeys(keys),
	}
	plain, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	if base64.StdEncoding.EncodedLen(len(plain)+minKeyBackupRaw) > maxKeyBackupBytes {
		return "", errors.New("key backup exceeds the 256 KiB blob limit")
	}
	return gcmSeal(key, plain, keyBackupAAD(version, hubID, accountID, user, rev))
}

// openKeyBackup authenticates, decrypts and validates a key backup blob.
func openKeyBackup(key []byte, version int, hubID, accountID, user string, rev int64, blob string) (*keyBackupPayload, error) {
	if len(key) != 32 {
		return nil, errors.New("backup key must be 32 bytes")
	}
	if version != keyBackupVersion || rev < 1 || len(blob) > maxKeyBackupBytes {
		return nil, errors.New("unsupported key backup version or invalid revision")
	}
	plain, err := gcmOpen(key, blob, keyBackupAAD(version, hubID, accountID, user, rev))
	if err != nil {
		return nil, err
	}
	var p keyBackupPayload
	if err := json.Unmarshal(plain, &p); err != nil {
		return nil, fmt.Errorf("malformed backup payload: %w", err)
	}
	if p.Version != version || p.Rev != rev {
		return nil, errors.New("backup payload metadata mismatch")
	}
	clean := map[string]map[string]string{}
	for slot, eps := range p.Keys {
		if !validBackupSlot(slot) {
			return nil, fmt.Errorf("backup contains unbound channel slot %q", slot)
		}
		for ep, kb64 := range eps {
			if !validBackupEpoch(ep) {
				return nil, fmt.Errorf("backup contains invalid epoch %q", ep)
			}
			k, err := decodeKey(kb64)
			if err != nil || len(k) != 32 {
				return nil, fmt.Errorf("backup contains invalid key for %s epoch %s", slot, ep)
			}
			if clean[slot] == nil {
				clean[slot] = map[string]string{}
			}
			clean[slot][ep] = encodeKey(k)
		}
	}
	p.Keys = clean
	return &p, nil
}

// mergeKeyMaps adds local entries to the authenticated backup. Conflicts preserve the
// remote entry, so neither a stale device nor a retry replaces a backed-up key.
func mergeKeyMaps(remote, local map[string]map[string]string) (merged map[string]map[string]string, added int) {
	merged = make(map[string]map[string]string, len(remote))
	for slot, eps := range remote {
		merged[slot] = maps.Clone(eps)
	}
	for slot, eps := range local {
		if merged[slot] == nil {
			merged[slot] = map[string]string{}
		}
		for ep, k := range eps {
			if _, exists := merged[slot][ep]; !exists {
				merged[slot][ep] = k
				added++
			}
		}
	}
	return merged, added
}

// ---- hub handler ------------------------------------------------------------

// handleKeyBackup answers `cmd keybackup` (op=get|set|delete).
func (h *hub) handleKeyBackup(s *session, m Msg) Msg {
	fail := func(code, text string) Msg { return Msg{T: "res", RID: m.RID, Code: code, Text: text} }
	h.mu.Lock()
	defer h.mu.Unlock()
	if !canKeyBackup(s.user) {
		return fail(codeGuest, "guests can't use e2e key backup — ask for an account")
	}
	u := h.st.Users[s.user.ID]
	if u != s.user {
		return fail(codeAuth, "account no longer exists")
	}
	args := m.Args
	op := strings.ToLower(strings.TrimSpace(args["op"]))
	if op != "get" && op != "set" && op != "delete" {
		return fail(codeBadArg, "keybackup: op must be get, set or delete")
	}
	if !h.msgLim.allowRate(fmt.Sprintf("keybackup:%s:%d", op, u.ID), keyBackupRatePerSec, keyBackupBurst, 1) {
		return fail(codeRateLimit, "slow down — key backup rate limited")
	}

	var (
		setVer         int
		setExpectedRev int64
		setBlob        string
	)
	if op == "set" {
		v, err := strconv.Atoi(strings.TrimSpace(args["v"]))
		if err != nil || v != keyBackupVersion {
			return fail(codeBadArg, "keybackup: unsupported format version")
		}
		expRev, err := strconv.ParseInt(strings.TrimSpace(args["expected_rev"]), 10, 64)
		if err != nil || expRev < 0 || expRev >= math.MaxInt64-1 {
			return fail(codeBadArg, "keybackup: invalid expected_rev")
		}
		if m.Text == "" {
			return fail(codeBadArg, "keybackup: blob is empty")
		}
		if len(m.Text) > maxKeyBackupBytes {
			return fail(codeTooLong, fmt.Sprintf("keybackup blob too large (max %s)", humanSize(maxKeyBackupBytes)))
		}
		raw, err := base64.StdEncoding.DecodeString(m.Text)
		if err != nil || len(raw) < minKeyBackupRaw || base64.StdEncoding.EncodeToString(raw) != m.Text {
			return fail(codeBadArg, "keybackup: blob must be valid base64 ciphertext")
		}
		setVer, setExpectedRev, setBlob = v, expRev, m.Text
	}

	acctID := strconv.FormatInt(u.ID, 10)
	switch op {
	case "get":
		resArgs := map[string]string{
			"account_id": acctID,
			"rev":        strconv.FormatInt(u.KeyBackupRev, 10),
		}
		if u.KeyBackup == nil {
			resArgs["exists"] = "false"
			return Msg{T: "res", RID: m.RID, OK: true, Args: resArgs}
		}
		resArgs["exists"] = "true"
		resArgs["v"] = strconv.Itoa(u.KeyBackup.Version)
		resArgs["rev"] = strconv.FormatInt(u.KeyBackup.Rev, 10)
		resArgs["updated"] = strconv.FormatInt(u.KeyBackup.Updated, 10)
		resArgs["size"] = strconv.Itoa(len(u.KeyBackup.Blob))
		return Msg{T: "res", RID: m.RID, OK: true, Text: u.KeyBackup.Blob, Args: resArgs}

	case "set":
		if setExpectedRev != u.KeyBackupRev {
			return Msg{
				T:    "res",
				RID:  m.RID,
				Code: codeConflict,
				Text: "key backup changed on another device — read, merge and try again",
				Args: map[string]string{
					"account_id": acctID,
					"rev":        strconv.FormatInt(u.KeyBackupRev, 10),
					"exists":     strconv.FormatBool(u.KeyBackup != nil),
				},
			}
		}
		var oldLen int64
		if u.KeyBackup != nil {
			oldLen = int64(len(u.KeyBackup.Blob))
		}
		delta := int64(len(setBlob)) - oldLen
		if q := h.quotaFor(u); q > 0 && delta > 0 && h.used[u.ID]+delta > q {
			return fail(codeLimit, "keybackup: storage quota exceeded")
		}
		newRev := u.KeyBackupRev + 1
		now := nowMs()
		prior := u.KeyBackup
		u.KeyBackupRev = newRev
		u.KeyBackup = &KeyBackup{
			Version: setVer,
			Rev:     newRev,
			Blob:    setBlob,
			Updated: now,
		}
		if err := saveState(h.dir, h.st); err != nil {
			u.KeyBackup, u.KeyBackupRev = prior, setExpectedRev
			return fail(codeBusy, "keybackup: could not save backup")
		}
		h.used[u.ID] = max(0, h.used[u.ID]+delta)
		return Msg{
			T:   "res",
			RID: m.RID,
			OK:  true,
			Args: map[string]string{
				"account_id": acctID,
				"v":          strconv.Itoa(setVer),
				"rev":        strconv.FormatInt(newRev, 10),
				"updated":    strconv.FormatInt(now, 10),
				"size":       strconv.Itoa(len(setBlob)),
			},
		}

	case "delete":
		deleted := false
		if u.KeyBackup != nil {
			prior := u.KeyBackup
			u.KeyBackup = nil
			u.KeyBackupRev++ // never reuse a revision number; stops stale devices recreating it
			if err := saveState(h.dir, h.st); err != nil {
				u.KeyBackup = prior
				u.KeyBackupRev--
				return fail(codeBusy, "keybackup: could not delete backup")
			}
			h.used[u.ID] = max(0, h.used[u.ID]-int64(len(prior.Blob)))
			deleted = true
		}
		text := "no e2e key backup was stored on the hub"
		if deleted {
			text = "e2e key backup deleted from the hub"
		}
		return Msg{
			T:    "res",
			RID:  m.RID,
			OK:   true,
			Text: text,
			Args: map[string]string{
				"account_id": acctID,
				"rev":        strconv.FormatInt(u.KeyBackupRev, 10),
				"deleted":    strconv.FormatBool(deleted),
			},
		}
	}
	return fail(codeBadArg, "keybackup: op must be get, set or delete")
}
