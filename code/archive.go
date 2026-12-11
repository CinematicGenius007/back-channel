package main

// The local message archive: every message and file frame this device has seen, kept on
// disk so history survives a restart, can be read with the hub unreachable, searched
// across channels, and exported. PLAN.md §6 is the design; this file is the storage.
//
// Layout, under the client's data directory:
//
//	archive/<hubid>/<channel>/index.json     sidecar, rebuildable by scanning
//	archive/<hubid>/<channel>/<yyyy-mm>.bcha records, one file per UTC month of the message's ts
//	archive/<hubid>/<channel>/deleted.bcha   tombstones (ids removed by /del, /purge)
//
// <hubid> is the first 16 hex digits of the pinned certificate fingerprint, or
// "addr-" + the first 12 hex digits of sha256(host:port) for a hub without TLS.
// <channel> is the channel name lowercased; see archDirName for the escaping.
//
// Each .bcha file is a sequence of records:
//
//	u32 big-endian n | 12-byte nonce | AES-256-GCM ciphertext   (n = 12 + len(ciphertext))
//
// The plaintext is one Msg as JSON. The associated data is the channel name followed by
// the record's byte offset in its file as a u64 big-endian, so a record copied to another
// file or position fails to open. The key is 32 random bytes held in secrets.bin
// (secretBlob.Archive), never in config.json.
//
// Files are only ever appended to, except by a sweep (start-up or a retention change),
// which rewrites a month without tombstoned messages, deletes months past retention, or
// deletes a channel whose retention is "off". A torn record at the end of a file (the
// process died mid-write) is cut off the next time the file is checked.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	archLoad    = 500 // messages loaded per channel at start, and per step when scrolling back
	archMaxHits = 50  // /find all
	archRecMax  = 64 << 20
)

var errArchTampered = errors.New("archive record failed to authenticate (damaged or tampered with)")

// archStore is one hub's archive on this device.
type archStore struct {
	root string // <dir>/archive/<hubid>
	aead cipher.AEAD

	mu    sync.Mutex
	chans map[string]*archChan // by lowercased channel name
}

// archChan is one channel's index.json plus what has been loaded lazily.
type archChan struct {
	Name       string                `json:"name"`
	Kind       string                `json:"kind,omitempty"`
	E2E        bool                  `json:"e2e,omitempty"`
	UID        string                `json:"uid,omitempty"` // ChanInfo.uid of the channel these records belong to
	LastID     int64                 `json:"last_id"`
	Months     map[string]*archMonth `json:"months"`
	FileNonces map[string]string     `json:"file_nonces,omitempty"` // e2e peers: fid → base64 12-byte GCM nonce (no content)

	dir  string
	ids  map[string]map[int64]bool // month → ids in that file (loaded when needed)
	dead map[int64]bool            // tombstoned ids; nil until loaded
}

type archMonth struct {
	Count int   `json:"count"`
	MaxID int64 `json:"max_id"`
	Size  int64 `json:"size"` // file size the index was written for; a mismatch means rescan
}

// archiveHubID names a hub's archive directory.
func archiveHubID(fp, addr string) string {
	var hx strings.Builder
	for _, r := range strings.ToLower(fp) {
		if r >= '0' && r <= '9' || r >= 'a' && r <= 'f' {
			hx.WriteRune(r)
		}
	}
	if hx.Len() >= 16 {
		return hx.String()[:16]
	}
	sum := sha256.Sum256([]byte(strings.ToLower(addr)))
	return "addr-" + hex.EncodeToString(sum[:])[:12]
}

// archDirName turns a channel name into a directory name that is valid on macOS, Linux
// and Windows. Channel names are [a-z0-9_-] and DM names are "@" + two account names
// ([a-z0-9_.-]) joined by "+", so the only problems are Windows' reserved device names
// (con, prn, aux, nul, com1-9, lpt1-9) and a trailing dot (an account name may end in
// one), which Windows strips. Both get a "%" appended; "%" never occurs in a name.
// index.json keeps the real name, so the directory name is never parsed back.
func archDirName(name string) string {
	n := strings.ToLower(name)
	reserved := false
	switch n {
	case "con", "prn", "aux", "nul":
		reserved = true
	default:
		if len(n) == 4 && (strings.HasPrefix(n, "com") || strings.HasPrefix(n, "lpt")) && n[3] >= '0' && n[3] <= '9' {
			reserved = true
		}
	}
	if reserved || strings.HasSuffix(n, ".") || strings.HasSuffix(n, " ") || n == "" {
		n += "%"
	}
	return n
}

func newArchAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("archive key must be 32 bytes, got %d", len(key))
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func openArchStore(root string, key []byte) (*archStore, error) {
	aead, err := newArchAEAD(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	return &archStore{root: root, aead: aead, chans: map[string]*archChan{}}, nil
}

func archAAD(ch string, off int64) []byte {
	aad := make([]byte, len(ch)+8)
	copy(aad, ch)
	binary.BigEndian.PutUint64(aad[len(ch):], uint64(off))
	return aad
}

// sealRecord builds the bytes of one record that will start at offset off.
func (s *archStore) sealRecord(ch string, off int64, plain []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := s.aead.Seal(nil, nonce, plain, archAAD(ch, off))
	rec := make([]byte, 4, 4+len(nonce)+len(ct))
	binary.BigEndian.PutUint32(rec, uint32(len(nonce)+len(ct)))
	rec = append(rec, nonce...)
	return append(rec, ct...), nil
}

// readRecords opens every record in a file. good is the offset just past the last
// complete record (less than the file size when the tail is torn). A record that does
// not authenticate stops the scan with errArchTampered; the records before it are kept.
func (s *archStore) readRecords(ch, path string) (out []Msg, good int64, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	ns := s.aead.NonceSize()
	var off int64
	for int(off)+4 <= len(b) {
		n := int64(binary.BigEndian.Uint32(b[off:]))
		if n < int64(ns+s.aead.Overhead()) || n > archRecMax {
			return out, off, errArchTampered
		}
		if off+4+n > int64(len(b)) {
			break // torn tail
		}
		body := b[off+4 : off+4+n]
		plain, oerr := s.aead.Open(nil, body[:ns], body[ns:], archAAD(ch, off))
		if oerr != nil {
			return out, off, errArchTampered
		}
		var m Msg
		if json.Unmarshal(plain, &m) != nil {
			return out, off, errArchTampered
		}
		out = append(out, m)
		off += 4 + n
	}
	return out, off, nil
}

// appendRecord appends one record to path and returns the new file size.
func (s *archStore) appendRecord(ch, path string, m Msg) (int64, error) {
	plain, err := json.Marshal(m)
	if err != nil {
		return 0, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	rec, err := s.sealRecord(ch, st.Size(), plain)
	if err != nil {
		return 0, err
	}
	if _, err := f.Write(rec); err != nil {
		return 0, err
	}
	return st.Size() + int64(len(rec)), nil
}

func monthOf(ts int64) string {
	if ts <= 0 {
		ts = nowMs()
	}
	return time.UnixMilli(ts).UTC().Format("2006-01")
}

// isMonthFile reports whether a file name is "<yyyy-mm>.bcha" and returns the month.
func isMonthFile(name string) (string, bool) {
	mo, ok := strings.CutSuffix(name, ".bcha")
	if !ok || len(mo) != 7 {
		return "", false
	}
	if _, err := time.Parse("2006-01", mo); err != nil {
		return "", false
	}
	return mo, true
}

// ---- channels and the index --------------------------------------------------------

// channel returns a channel's state, loading and checking index.json the first time.
// create makes the directory when it does not exist; otherwise a missing channel is nil.
func (s *archStore) channel(name string, create bool) (*archChan, error) {
	key := strings.ToLower(name)
	if ac := s.chans[key]; ac != nil {
		return ac, nil
	}
	dir := filepath.Join(s.root, archDirName(name))
	if _, err := os.Stat(dir); err != nil {
		if !create {
			return nil, nil
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	ac := &archChan{Name: key, dir: dir, ids: map[string]map[int64]bool{}}
	if b, err := os.ReadFile(filepath.Join(dir, "index.json")); err == nil {
		json.Unmarshal(b, ac)
	}
	if ac.Name == "" {
		ac.Name = key
	}
	if ac.Months == nil {
		ac.Months = map[string]*archMonth{}
	}
	if err := s.check(ac); err != nil {
		return nil, err
	}
	s.chans[key] = ac
	return ac, nil
}

// check compares the index with the month files on disk and rescans any month whose
// size differs, is missing from the index, or has gone. A torn tail is cut off here.
func (s *archStore) check(ac *archChan) error {
	ents, err := os.ReadDir(ac.dir)
	if err != nil {
		return err
	}
	onDisk := map[string]int64{}
	for _, e := range ents {
		if mo, ok := isMonthFile(e.Name()); ok {
			if info, err := e.Info(); err == nil {
				onDisk[mo] = info.Size()
			}
		}
	}
	changed := false
	for mo := range ac.Months {
		if _, ok := onDisk[mo]; !ok {
			delete(ac.Months, mo)
			changed = true
		}
	}
	for mo, size := range onDisk {
		if im := ac.Months[mo]; im != nil && im.Size == size {
			continue
		}
		if err := s.rescan(ac, mo); err != nil && !errors.Is(err, errArchTampered) {
			return err
		}
		changed = true
	}
	if changed {
		ac.LastID = 0
		for _, im := range ac.Months {
			ac.LastID = max(ac.LastID, im.MaxID)
		}
		s.saveIndex(ac)
	}
	return nil
}

// rescan rebuilds one month's index entry from its file and fills its id set.
func (s *archStore) rescan(ac *archChan, mo string) error {
	path := filepath.Join(ac.dir, mo+".bcha")
	msgs, good, err := s.readRecords(ac.Name, path)
	if err == nil {
		if info, serr := os.Stat(path); serr == nil && info.Size() > good {
			os.Truncate(path, good) // torn tail from an interrupted write
		}
	}
	im := &archMonth{Size: good}
	if err != nil { // keep what opened, but never truncate a file that failed to authenticate
		if info, serr := os.Stat(path); serr == nil {
			im.Size = info.Size()
		}
	}
	ids := map[int64]bool{}
	for _, m := range msgs {
		ids[m.ID] = true
		im.Count++
		im.MaxID = max(im.MaxID, m.ID)
	}
	ac.Months[mo] = im
	ac.ids[mo] = ids
	return err
}

func (s *archStore) saveIndex(ac *archChan) {
	b, err := json.Marshal(ac)
	if err != nil {
		return
	}
	// Not fsynced: index.json is a cache, and a stale one is detected by size and rebuilt.
	tmp := filepath.Join(ac.dir, ".index.json.tmp")
	if os.WriteFile(tmp, b, 0o600) == nil {
		if os.Rename(tmp, filepath.Join(ac.dir, "index.json")) != nil {
			os.Remove(tmp)
		}
	}
}

// identity is the channel identity recorded for name ("" if none).
func (s *archStore) identity(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ac, _ := s.channel(name, false); ac != nil {
		return ac.UID
	}
	return ""
}

// bind records which channel an archive belongs to. An archive recorded for a different
// one is deleted.
func (s *archStore) bind(name, uid string) {
	if uid == "" {
		return
	}
	switch old := s.identity(name); {
	case old == uid:
		return
	case old != "":
		s.remove(name)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ac, _ := s.channel(name, false); ac != nil {
		ac.UID = uid
		s.saveIndex(ac)
	}
}

// monthIDs returns the id set of one month, reading the file the first time.
func (s *archStore) monthIDs(ac *archChan, mo string) map[int64]bool {
	if ids := ac.ids[mo]; ids != nil {
		return ids
	}
	ids := map[int64]bool{}
	if msgs, _, _ := s.readRecords(ac.Name, filepath.Join(ac.dir, mo+".bcha")); msgs != nil {
		for _, m := range msgs {
			ids[m.ID] = true
		}
	}
	ac.ids[mo] = ids
	return ids
}

// deadIDs returns the tombstoned ids, reading deleted.bcha the first time.
func (s *archStore) deadIDs(ac *archChan) map[int64]bool {
	if ac.dead != nil {
		return ac.dead
	}
	ac.dead = map[int64]bool{}
	msgs, _, _ := s.readRecords(ac.Name, filepath.Join(ac.dir, "deleted.bcha"))
	for _, m := range msgs {
		for _, id := range m.IDs {
			ac.dead[id] = true
		}
	}
	return ac.dead
}

// ---- writing -----------------------------------------------------------------------

// add archives one msg or file frame (already decrypted). It returns false when the id
// is already in the archive or was deleted.
func (s *archStore) add(name, kind string, e2e bool, m Msg) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ac, err := s.channel(name, true)
	if err != nil {
		return false, err
	}
	mo := monthOf(m.TS)
	if m.ID <= ac.LastID {
		if s.monthIDs(ac, mo)[m.ID] || s.deadIDs(ac)[m.ID] {
			return false, nil
		}
	}
	size, err := s.appendRecord(ac.Name, filepath.Join(ac.dir, mo+".bcha"), m)
	if err != nil {
		return false, err
	}
	im := ac.Months[mo]
	if im == nil {
		im = &archMonth{}
		ac.Months[mo] = im
	}
	im.Count++
	im.MaxID = max(im.MaxID, m.ID)
	im.Size = size
	if ids := ac.ids[mo]; ids != nil {
		ids[m.ID] = true
	} else if im.Count == 1 { // a new month: its set is just this id; others load when needed
		ac.ids[mo] = map[int64]bool{m.ID: true}
	}
	ac.LastID = max(ac.LastID, m.ID)
	ac.Kind, ac.E2E = kind, e2e
	s.saveIndex(ac)
	return true, nil
}

// tombstone records that ids were deleted; readers drop them from now on and the next
// sweep removes them from the month files.
func (s *archStore) tombstone(name string, ids []int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ac, err := s.channel(name, false)
	if ac == nil || err != nil {
		return err
	}
	// The hub repeats old deletions at every sub; record each once.
	var fresh []int64
	for _, id := range ids {
		if !s.deadIDs(ac)[id] {
			fresh = append(fresh, id)
		}
	}
	if ids = fresh; len(ids) == 0 {
		return nil
	}
	if _, err := s.appendRecord(ac.Name, filepath.Join(ac.dir, "deleted.bcha"), Msg{T: "deleted", IDs: ids}); err != nil {
		return err
	}
	dead := s.deadIDs(ac)
	for _, id := range ids {
		dead[id] = true
	}
	return nil
}

// remove deletes a channel's archive.
func (s *archStore) remove(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.chans, strings.ToLower(name))
	dir := filepath.Join(s.root, archDirName(name))
	if _, err := os.Stat(dir); err != nil {
		return nil
	}
	return os.RemoveAll(dir)
}

// ---- retention ---------------------------------------------------------------------

// keepCutoff turns a retention value into the oldest ts kept (0 = keep everything).
// ok is false for "off". Unknown values mean forever.
func keepCutoff(keep string, now time.Time) (cutoff int64, ok bool) {
	switch keep {
	case "off":
		return 0, false
	case "90d":
		return now.Add(-90 * 24 * time.Hour).UnixMilli(), true
	case "30d":
		return now.Add(-30 * 24 * time.Hour).UnixMilli(), true
	}
	return 0, true
}

func validKeep(keep string) bool {
	switch keep {
	case "forever", "90d", "30d", "off":
		return true
	}
	return false
}

// sweep applies retention to one channel: "off" deletes its archive; 90d/30d delete
// month files that end before the cutoff; tombstoned messages are removed from the
// month files that hold them and deleted.bcha goes away.
func (s *archStore) sweep(name, keep string, now time.Time) error {
	cutoff, on := keepCutoff(keep, now)
	if !on {
		return s.remove(name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ac, err := s.channel(name, false)
	if ac == nil || err != nil {
		return err
	}
	for mo := range ac.Months {
		start, _ := time.Parse("2006-01", mo)
		if cutoff > 0 && start.AddDate(0, 1, 0).UnixMilli() <= cutoff {
			os.Remove(filepath.Join(ac.dir, mo+".bcha"))
			delete(ac.Months, mo)
			delete(ac.ids, mo)
		}
	}
	dead := s.deadIDs(ac)
	if len(dead) > 0 {
		for mo := range ac.Months {
			path := filepath.Join(ac.dir, mo+".bcha")
			msgs, _, rerr := s.readRecords(ac.Name, path)
			if rerr != nil {
				continue // never rewrite a damaged file: it would drop what follows the damage
			}
			var kept []Msg
			for _, m := range msgs {
				if !dead[m.ID] {
					kept = append(kept, m)
				}
			}
			if len(kept) == len(msgs) {
				continue
			}
			if err := s.rewrite(ac.Name, path, kept); err != nil {
				return err
			}
			if err := s.rescan(ac, mo); err != nil {
				return err
			}
		}
		os.Remove(filepath.Join(ac.dir, "deleted.bcha"))
		ac.dead = map[int64]bool{}
	}
	if len(ac.Months) == 0 {
		delete(s.chans, ac.Name)
		return os.RemoveAll(ac.dir)
	}
	s.saveIndex(ac)
	return nil
}

// rewrite replaces a month file with msgs, sealed at their new offsets.
func (s *archStore) rewrite(ch, path string, msgs []Msg) error {
	if len(msgs) == 0 {
		return os.Remove(path)
	}
	var buf bytes.Buffer
	for _, m := range msgs {
		plain, err := json.Marshal(m)
		if err != nil {
			return err
		}
		rec, err := s.sealRecord(ch, int64(buf.Len()), plain)
		if err != nil {
			return err
		}
		buf.Write(rec)
	}
	return writeFileAtomic(path, buf.Bytes(), 0o600)
}

// ---- reading -----------------------------------------------------------------------

type archInfo struct {
	Name, Kind string
	E2E        bool
	Count      int
	LastID     int64
	Months     int
	Bytes      int64
}

// list returns every archived channel of this hub.
func (s *archStore) list() []archInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	ents, _ := os.ReadDir(s.root)
	var out []archInfo
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		var probe struct {
			Name string `json:"name"`
		}
		b, _ := os.ReadFile(filepath.Join(s.root, e.Name(), "index.json"))
		json.Unmarshal(b, &probe)
		name := probe.Name
		if name == "" {
			name = strings.TrimSuffix(e.Name(), "%")
		}
		ac, err := s.channel(name, false)
		if ac == nil || err != nil {
			continue
		}
		ai := archInfo{Name: ac.Name, Kind: ac.Kind, E2E: ac.E2E, LastID: ac.LastID, Months: len(ac.Months)}
		for _, im := range ac.Months {
			ai.Count += im.Count
			ai.Bytes += im.Size
		}
		out = append(out, ai)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// lastID is the newest id archived for a channel (0 if none).
func (s *archStore) lastID(name string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ac, _ := s.channel(name, false); ac != nil {
		return ac.LastID
	}
	return 0
}

// months lists a channel's month files, newest first.
func (ac *archChan) monthsDesc() []string {
	var mos []string
	for mo := range ac.Months {
		mos = append(mos, mo)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(mos)))
	return mos
}

// recent returns up to n messages older than before (0 = no bound) and not older than
// cutoff, oldest first. more says whether older messages may remain. A damaged month
// is skipped and reported in err; the rest is still returned.
func (s *archStore) recent(name string, n int, before, cutoff int64) (out []Msg, more bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ac, cerr := s.channel(name, false)
	if ac == nil || cerr != nil {
		return nil, false, cerr
	}
	dead := s.deadIDs(ac)
	var picked [][]Msg // per month, newest month first
	total := 0
	mos := ac.monthsDesc()
	for i, mo := range mos {
		msgs, _, rerr := s.readRecords(ac.Name, filepath.Join(ac.dir, mo+".bcha"))
		if rerr != nil {
			err = fmt.Errorf("%s/%s.bcha: %w", archDirName(ac.Name), mo, rerr)
		}
		var keep []Msg
		for _, m := range msgs {
			if dead[m.ID] || (before > 0 && m.ID >= before) || (cutoff > 0 && m.TS < cutoff) {
				continue
			}
			keep = append(keep, m)
		}
		sort.Slice(keep, func(a, b int) bool { return keep[a].ID < keep[b].ID })
		if total+len(keep) > n {
			keep = keep[len(keep)-(n-total):]
			more = true
		}
		picked = append(picked, keep)
		total += len(keep)
		if total >= n {
			more = more || i < len(mos)-1
			break
		}
	}
	for i := len(picked) - 1; i >= 0; i-- {
		out = append(out, picked[i]...)
	}
	return out, more, err
}

// all returns every live message of a channel, oldest first (for export and search).
func (s *archStore) all(name string, cutoff int64) ([]Msg, error) {
	out, _, err := s.recent(name, 1<<30, 0, cutoff)
	return out, err
}

// quote looks up one text message without loading its month into scrollback.
func (s *archStore) quote(name string, id, cutoff int64) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ac, err := s.channel(name, false)
	if ac == nil || err != nil || id > ac.LastID || s.deadIDs(ac)[id] {
		return "", false
	}
	for mo, month := range ac.Months {
		if month.MaxID < id || !s.monthIDs(ac, mo)[id] {
			continue
		}
		msgs, _, _ := s.readRecords(ac.Name, filepath.Join(ac.dir, mo+".bcha"))
		for _, m := range msgs {
			if m.ID == id && m.T == "msg" && m.TS >= cutoff {
				return firstQuoteLine(m.Text), true
			}
		}
	}
	return "", false
}

// peerSeqs returns every live archived seq (> 0) for a channel not older than cutoff.
func (s *archStore) peerSeqs(name string, cutoff int64) map[int64]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ac, err := s.channel(name, false)
	if ac == nil || err != nil {
		return nil
	}
	dead := s.deadIDs(ac)
	out := map[int64]bool{}
	for _, mo := range ac.monthsDesc() {
		msgs, _, _ := s.readRecords(ac.Name, filepath.Join(ac.dir, mo+".bcha"))
		for _, m := range msgs {
			if m.Seq <= 0 || dead[m.ID] || (cutoff > 0 && m.TS < cutoff) {
				continue
			}
			out[m.Seq] = true
		}
	}
	return out
}

// peerRange returns live signed messages and file offers of channel name with seq > after and
// (before == 0 || seq < before), skipping dead/expired records, ordered ascending by seq.
func (s *archStore) peerRange(name string, after, before, cutoff int64, deadID, deadSeq map[int64]bool) []Msg {
	s.mu.Lock()
	defer s.mu.Unlock()
	ac, err := s.channel(name, false)
	if ac == nil || err != nil {
		return nil
	}
	dead := s.deadIDs(ac)
	var out []Msg
	mos := ac.monthsDesc()
	for i := len(mos) - 1; i >= 0; i-- {
		msgs, _, _ := s.readRecords(ac.Name, filepath.Join(ac.dir, mos[i]+".bcha"))
		for _, m := range msgs {
			if (m.T != "msg" && m.T != "fileoffer") || m.Seq <= after || (before > 0 && m.Seq >= before) || m.Sig == "" {
				continue
			}
			if dead[m.ID] || deadID[m.ID] || deadSeq[m.Seq] || (cutoff > 0 && m.TS < cutoff) {
				continue
			}
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return out
}

// peerFileOffers returns live archived fileoffers for channel name (newest first, capped at peerMetaCap)
// so a restarted client can rediscover downloaded copies in its inbox directory.
func (s *archStore) peerFileOffers(name string, cutoff int64) []Msg {
	s.mu.Lock()
	defer s.mu.Unlock()
	ac, err := s.channel(name, false)
	if ac == nil || err != nil {
		return nil
	}
	dead := s.deadIDs(ac)
	var out []Msg
	for _, mo := range ac.monthsDesc() {
		msgs, _, _ := s.readRecords(ac.Name, filepath.Join(ac.dir, mo+".bcha"))
		for i := len(msgs) - 1; i >= 0; i-- {
			m := msgs[i]
			if m.T != "fileoffer" || m.FID == "" || dead[m.ID] || (cutoff > 0 && m.TS < cutoff) {
				continue
			}
			out = append(out, m)
			if len(out) >= peerMetaCap {
				return out
			}
		}
	}
	return out
}

func (s *archStore) setFileNonce(name, fid string, nonce []byte) {
	if fid == "" || len(nonce) != 12 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ac, err := s.channel(name, false)
	if ac == nil || err != nil {
		return
	}
	if ac.FileNonces == nil {
		ac.FileNonces = map[string]string{}
	}
	if _, exists := ac.FileNonces[fid]; !exists && len(ac.FileNonces) >= peerMetaCap {
		return
	}
	ac.FileNonces[fid] = encodeKey(nonce)
	s.saveIndex(ac)
}

func (s *archStore) fileNonce(name, fid string) []byte {
	if fid == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ac, err := s.channel(name, false)
	if ac == nil || err != nil || ac.FileNonces == nil {
		return nil
	}
	raw, err := decodeKey(ac.FileNonces[fid])
	if err != nil || len(raw) != 12 {
		return nil
	}
	return raw
}

func (s *archStore) dropFileNonces(name string, fids []string) {
	if len(fids) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ac, err := s.channel(name, false)
	if ac == nil || err != nil || len(ac.FileNonces) == 0 {
		return
	}
	changed := false
	for _, fid := range fids {
		if _, ok := ac.FileNonces[fid]; ok {
			delete(ac.FileNonces, fid)
			changed = true
		}
	}
	if changed {
		s.saveIndex(ac)
	}
}

type archHit struct {
	Ch string
	M  Msg
}

// search finds text (case-insensitive substring of a message or a file name) across
// every channel of this hub, newest first, at most limit hits. cutoff gives each
// channel's retention cutoff; a channel it reports as off is skipped.
func (s *archStore) search(text string, limit int, cutoff func(ch string) (int64, bool)) []archHit {
	q := strings.ToLower(text)
	var hits []archHit
	for _, ci := range s.list() {
		cut, on := cutoff(ci.Name)
		if !on {
			continue
		}
		msgs, _ := s.all(ci.Name, cut)
		for _, m := range msgs {
			body := m.Text
			if isFileMsg(m.T) {
				body = m.Name
			}
			if strings.Contains(strings.ToLower(body), q) {
				hits = append(hits, archHit{Ch: ci.Name, M: m})
			}
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].M.TS != hits[j].M.TS {
			return hits[i].M.TS > hits[j].M.TS
		}
		return hits[i].M.ID > hits[j].M.ID
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	return hits
}

// writeExport writes msgs as Markdown or JSON lines.
func writeExport(w io.Writer, label, format string, msgs []Msg) error {
	if format == "jsonl" {
		enc := json.NewEncoder(w)
		for _, m := range msgs {
			m.WireText = ""
			m.WireName = ""
			if err := enc.Encode(m); err != nil {
				return err
			}
		}
		return nil
	}
	if _, err := fmt.Fprintf(w, "# %s\n\n", label); err != nil {
		return err
	}
	for _, m := range msgs {
		t := time.UnixMilli(m.TS).Format("2006-01-02 15:04")
		body := m.Text
		if isFileMsg(m.T) {
			body = fmt.Sprintf("[file] %s (%s)", m.Name, humanSize(m.Size))
		} else if m.Re != 0 {
			body = fmt.Sprintf("(reply to #%d) %s", m.Re, body)
		}
		body = strings.ReplaceAll(body, "\n", "\n  ")
		if _, err := fmt.Fprintf(w, "- %s **%s**: %s\n", t, m.From, body); err != nil {
			return err
		}
	}
	return nil
}
