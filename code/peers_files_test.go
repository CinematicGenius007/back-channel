package main

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func httpGetRaw(port int, sess, path string) (int, []byte, error) {
	req, err := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d%s", port+1, path), nil)
	if err != nil {
		return 0, nil, err
	}
	if sess != "" {
		req.Header.Set("Authorization", "Bearer "+sess)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, err
}

func httpPutRaw(port int, sess, path string, body []byte) (int, []byte, error) {
	req, err := http.NewRequest("PUT", fmt.Sprintf("http://127.0.0.1:%d%s", port+1, path), bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.ContentLength = int64(len(body))
	if sess != "" {
		req.Header.Set("Authorization", "Bearer "+sess)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, err
}

// 1. Full round trip, hub-zero-disk guarantee, histreq/histdata replay of fileoffer,
// re-serving after receiver becomes holder, and inbox rediscovery after restart.
func TestPeerFilesRoundTripAndZeroDisk(t *testing.T) {
	hubDir := t.TempDir()
	th, _ := startHubInDir(t, hubDir)
	th.h.mu.Lock()
	th.h.st.Settings.Limits.ConnRate = 6000
	th.h.connLim = newLimiter(100, 200)
	th.h.mu.Unlock()

	oRaw, oOK := dialPeers(t, th, "owner", th.pass, "setup")
	mustOK(t, oRaw.cmd("useradd", "", map[string]string{"name": "bob", "pass": "amber-river-19"}))
	mustOK(t, oRaw.cmd("useradd", "", map[string]string{"name": "carol", "pass": "cedar-brook-41"}))
	mustOK(t, oRaw.cmd("create", "", map[string]string{"name": "priv", "store": "peers"}))
	mustOK(t, oRaw.cmd("add", "priv", map[string]string{"user": "bob"}))
	mustOK(t, oRaw.cmd("add", "priv", map[string]string{"user": "carol"}))
	oRaw.conn.Close()

	alice, stopAlice := startLiveUserInDir(t, th, t.TempDir(), "owner", th.pass, "mac")
	bobDir := t.TempDir()
	bob, stopBob := startLiveUserInDir(t, th, bobDir, "bob", "amber-river-19", "linux")
	pump(t, "alice and bob synced", func() bool {
		a, b := alice.c.chanByName("priv"), bob.c.chanByName("priv")
		return a != nil && a.synced && b != nil && b.synced
	}, alice, bob)

	// Make a payload large enough to span multiple 32 KiB pipe chunks (> 128 KiB).
	const marker = "PEER_FILE_NEVER_ON_HUB_DISK_88241"
	const fileName = "NEVER_ON_HUB_NAME_88241.bin"
	payload := append([]byte(marker), make([]byte, 140<<10)...)
	if _, err := rand.Read(payload[len(marker):]); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), fileName)
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	alice.c.switchTo(alice.c.chanByName("priv"))
	bob.c.switchTo(bob.c.chanByName("priv"))
	alice.a.submit("/send " + src)

	var offerID int64
	pump(t, "bob auto-downloads peer file", func() bool {
		ch := bob.c.chanByName("priv")
		for id, f := range ch.files {
			if f.T == "fileoffer" && ch.saved[id] != "" {
				offerID = id
				return true
			}
		}
		return false
	}, alice, bob)

	bobPath := bob.c.chanByName("priv").saved[offerID]
	gotBob, err := os.ReadFile(bobPath)
	if err != nil {
		t.Fatalf("read bob downloaded file: %v", err)
	}
	if !bytes.Equal(gotBob, payload) {
		t.Fatalf("bob got wrong bytes (%d vs %d)", len(gotBob), len(payload))
	}

	// Verify ZERO bytes of file payload and filename touched hub disk, and files/ is empty.
	th.h.mu.Lock()
	th.h.save()
	th.h.compactLog()
	th.h.mu.Unlock()
	if ents, _ := os.ReadDir(filepath.Join(hubDir, "files")); len(ents) != 0 {
		t.Fatalf("hub files/ not empty: %v", ents)
	}
	assertNoMarkerInDir(t, hubDir, marker)
	assertNoMarkerInDir(t, hubDir, fileName)

	// PUT /up to a peers channel is still refused with HTTP 400 and writes nothing to files/.
	stUp, _, err := httpPutRaw(th.port, oOK.Session, "/up?ch=priv&name=nope.txt", []byte("no-upload"))
	if err != nil || stUp != 400 {
		t.Fatalf("PUT /up to peers channel = (%d, %v), want 400", stUp, err)
	}
	if ents, _ := os.ReadDir(filepath.Join(hubDir, "files")); len(ents) != 0 {
		t.Fatalf("hub files/ not empty after refused /up: %v", ents)
	}

	// Alice disconnects; Bob now holds the file and has announced filehave.
	// Carol joins fresh, catches up the signed fileoffer via histreq/histdata, and fetches from Bob!
	stopAlice()
	pump(t, "alice offline", func() bool {
		th.h.mu.Lock()
		defer th.h.mu.Unlock()
		ch := th.h.chanByName("priv")
		return th.h.presence[ch.ID][th.h.userByName("owner").ID] == 0
	}, bob)

	carol, _ := startLiveUserInDir(t, th, t.TempDir(), "carol", "cedar-brook-41", "win")
	pump(t, "carol catches up fileoffer from bob", func() bool {
		ch := carol.c.chanByName("priv")
		return ch != nil && ch.synced && len(ch.files) == 1
	}, bob, carol)

	carol.c.switchTo(carol.c.chanByName("priv"))
	carol.a.submit(fmt.Sprintf("/get %d", offerID))
	pump(t, "carol downloads from bob", func() bool {
		ch := carol.c.chanByName("priv")
		return ch.saved[offerID] != ""
	}, bob, carol)

	gotCarol, err := os.ReadFile(carol.c.chanByName("priv").saved[offerID])
	if err != nil || !bytes.Equal(gotCarol, payload) {
		t.Fatalf("carol download mismatch: err=%v len=%d", err, len(gotCarol))
	}

	// Bob restarts from scratch (only bobDir archive + inbox remain), rediscovers the file
	// in inbox/priv/, announces filehave, and serves a raw HTTP fetch while Carol is also gone.
	stopBob()
	bob2, _ := startLiveUserInDir(t, th, bobDir, "bob", "amber-river-19", "linux")
	fid := bob.c.chanByName("priv").files[offerID].FID
	pump(t, "bob2 rediscovers inbox file and announces filehave", func() bool {
		th.h.mu.Lock()
		defer th.h.mu.Unlock()
		for hs := range th.h.peerHolders[fid] {
			if hs.user.Name == "bob" && !hs.closed {
				return true
			}
		}
		return false
	}, bob2)

	// Confirm zero bytes on hub disk after all transfers.
	if ents, _ := os.ReadDir(filepath.Join(hubDir, "files")); len(ents) != 0 {
		t.Fatalf("hub files/ not empty after peer transfers: %v", ents)
	}
	assertNoMarkerInDir(t, hubDir, marker)
}

// 2. Tampered stream (1 flipped byte with matching Content-Length) and truncated stream
// are both rejected by the hub (final-byte withhold) and by the receiver (no file saved).
func TestPeerFilesTamperedAndTruncatedRejected(t *testing.T) {
	th := startHub(t)
	th.h.mu.Lock()
	th.h.st.Settings.Limits.ConnRate = 200
	th.h.mu.Unlock()

	oRaw, oOK := dialPeers(t, th, "owner", th.pass, "badholder")
	mustOK(t, oRaw.cmd("useradd", "", map[string]string{"name": "bob", "pass": "amber-river-19"}))
	mustOK(t, oRaw.cmd("create", "", map[string]string{"name": "priv", "store": "peers"}))
	mustOK(t, oRaw.cmd("add", "priv", map[string]string{"user": "bob"}))
	oRaw.sub("priv")

	good := bytes.Repeat([]byte("A"), 80<<10) // > 2 chunks of 32 KiB
	goodSha := sha256BytesHex(good)
	oRaw.send(Msg{T: "fileoffer", Ch: "priv", RID: "fo1", Name: "doc.bin", Size: int64(len(good)), Sha: goodSha})
	offer := oRaw.recvT("fileoffer")
	oRaw.recvT("res")

	bob, _ := startLiveUserInDir(t, th, t.TempDir(), "bob", "amber-river-19", "linux")
	pump(t, "bob synced", func() bool {
		ch := bob.c.chanByName("priv")
		return ch != nil && ch.synced
	}, bob)

	// Malicious holder answers filepull with 1 flipped byte in the middle, matching Content-Length.
	tampered := append([]byte(nil), good...)
	tampered[len(tampered)/2] ^= 0xff
	pullErrCh := make(chan int, 1)
	go func() {
		pull := oRaw.recvT("filepull")
		st, _, _ := httpPutRaw(th.port, oOK.Session, "/pf/"+pull.RID, tampered)
		pullErrCh <- st
	}()

	// Bob tries to download via client.download (exact path used by /get and auto-download).
	offer.Ch = "priv"
	if p, err := bob.c.download(offer); err == nil {
		t.Fatalf("tampered stream unexpectedly succeeded and saved %s", p)
	}
	if st := <-pullErrCh; st != 400 {
		t.Fatalf("hub status to tampering holder = %d, want 400", st)
	}
	// Nothing (not even a .part file) may remain in Bob's inbox.
	inbox := filepath.Join(bob.c.dir, "inbox", "priv")
	if ents, _ := os.ReadDir(inbox); len(ents) != 0 {
		t.Fatalf("tampered download left files in inbox: %v", ents)
	}

	// The tampering holder must have been evicted, so a second fetch now reports 503 (no holders).
	st, body, err := httpGetRaw(th.port, oOK.Session, "/f/"+offer.FID)
	if err != nil || st != 503 || !strings.Contains(string(body), "no online device holds this file") {
		t.Fatalf("after evicting bad holder: status=%d body=%q err=%v", st, body, err)
	}

	// Also test a truncated stream: holder declares Content-Length=len(good), writes half, closes TCP.
	oRaw.send(Msg{T: "fileoffer", Ch: "priv", RID: "fo2", Name: "trunc.bin", Size: int64(len(good)), Sha: goodSha})
	offer2 := oRaw.recvT("fileoffer")
	oRaw.recvT("res")
	truncDone := make(chan struct{})
	go func() {
		defer close(truncDone)
		pull := oRaw.recvT("filepull")
		conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", th.port+1))
		if err != nil {
			return
		}
		fmt.Fprintf(conn, "PUT /pf/%s HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
			pull.RID, oOK.Session, len(good))
		conn.Write(good[:len(good)/2])
		conn.Close()
	}()
	offer2.Ch = "priv"
	if p, err := bob.c.download(offer2); err == nil {
		t.Fatalf("truncated stream unexpectedly succeeded and saved %s", p)
	}
	<-truncDone
	if ents, _ := os.ReadDir(inbox); len(ents) != 0 {
		t.Fatalf("truncated download left files in inbox: %v", ents)
	}
}

// 3. Bad holder skipped transparently to a good holder on a single GET:
// tested for filenack, wrong Content-Length, disconnect, and timeout.
func TestPeerFilesBadHolderSkippedToGoodHolder(t *testing.T) {
	origTimeout := peerPullTimeout
	peerPullTimeout = 350 * time.Millisecond
	t.Cleanup(func() { peerPullTimeout = origTimeout })

	th := startHub(t)
	th.h.mu.Lock()
	th.h.st.Settings.Limits.ConnRate = 6000
	th.h.connLim = newLimiter(100, 200)
	th.h.mu.Unlock()

	oRaw, oOK := dialPeers(t, th, "owner", th.pass, "holder-a")
	mustOK(t, oRaw.cmd("useradd", "", map[string]string{"name": "bob", "pass": "amber-river-19"}))
	mustOK(t, oRaw.cmd("useradd", "", map[string]string{"name": "carol", "pass": "cedar-brook-41"}))
	mustOK(t, oRaw.cmd("create", "", map[string]string{"name": "priv", "store": "peers"}))
	mustOK(t, oRaw.cmd("add", "priv", map[string]string{"user": "bob"}))
	mustOK(t, oRaw.cmd("add", "priv", map[string]string{"user": "carol"}))
	oRaw.conn.Close()

	goodRaw, goodOK := dialPeers(t, th, "bob", "amber-river-19", "holder-b")
	goodRaw.sub("priv")

	carolRaw, carolOK := dialPeers(t, th, "carol", "cedar-brook-41", "recv")
	carolRaw.sub("priv")
	_ = carolRaw

	payload := []byte("hello from the good holder!")
	sha := sha256BytesHex(payload)

	runFailover := func(name string, badBehavior func(bad *tc, badSess string, pull Msg)) {
		t.Helper()
		bad, badOK := dialPeers(t, th, "owner", th.pass, "bad-"+name)
		defer bad.conn.Close()
		bad.sub("priv")

		// Offer from goodRaw so goodRaw is holder #1, and bad announces filehave too.
		goodRaw.send(Msg{T: "fileoffer", Ch: "priv", RID: "fo-" + name, Name: name + ".txt", Size: int64(len(payload)), Sha: sha})
		offer := goodRaw.recvT("fileoffer")
		goodRaw.recvT("res")
		bad.recvT("fileoffer")
		bad.send(Msg{T: "filehave", Ch: "priv", FID: offer.FID})
		// Wait for bad to appear in hub's peerHolders.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			th.h.mu.Lock()
			n := len(th.h.peerHolders[offer.FID])
			th.h.mu.Unlock()
			if n >= 2 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}

		// Force rotation so bad (owner, lower user ID) is tried first by resetting peerPullN.
		th.h.mu.Lock()
		th.h.peerPullN = 1 // rot = (1+1) % 2 = 0 -> owner (bad) is index 0, bob (good) is index 1
		th.h.mu.Unlock()

		done := make(chan struct{})
		go func() {
			defer close(done)
			pBad := bad.recvT("filepull")
			badBehavior(bad, badOK.Session, pBad)
			pGood := goodRaw.recvT("filepull")
			st, _, err := httpPutRaw(th.port, goodOK.Session, "/pf/"+pGood.RID, payload)
			if err != nil || st != 200 {
				t.Errorf("%s: good holder PUT failed: status=%d err=%v", name, st, err)
			}
		}()

		st, body, err := httpGetRaw(th.port, carolOK.Session, "/f/"+offer.FID)
		<-done
		if err != nil || st != 200 || !bytes.Equal(body, payload) {
			t.Fatalf("%s: failover GET failed: status=%d body=%q err=%v", name, st, body, err)
		}
	}

	runFailover("filenack", func(bad *tc, _ string, pull Msg) {
		bad.send(Msg{T: "filenack", Ch: "priv", FID: pull.FID, RID: pull.RID})
	})
	runFailover("wrong-size", func(_ *tc, badSess string, pull Msg) {
		st, _, _ := httpPutRaw(th.port, badSess, "/pf/"+pull.RID, []byte("short"))
		if st != 400 {
			t.Errorf("wrong-size status = %d, want 400", st)
		}
	})
	runFailover("disconnect", func(bad *tc, _ string, _ Msg) {
		bad.conn.Close()
	})
	runFailover("timeout", func(_ *tc, _ string, _ Msg) {
		// Deliberately ignore filepull and let hub timeout advance to good holder.
	})
	_ = oOK
}

// 4. No holder online says so plainly; non-members get byte-identical 404 (no oracle).
func TestPeerFilesNoHolderAndNonMemberNoOracle(t *testing.T) {
	th := startHub(t)
	oRaw, oOK := dialPeers(t, th, "owner", th.pass, "mac")
	mustOK(t, oRaw.cmd("useradd", "", map[string]string{"name": "bob", "pass": "amber-river-19"}))
	mustOK(t, oRaw.cmd("useradd", "", map[string]string{"name": "eve", "pass": "silver-frost-27"}))
	mustOK(t, oRaw.cmd("useradd", "", map[string]string{"name": "ro", "pass": "quiet-stone-63"}))
	mustOK(t, oRaw.cmd("create", "", map[string]string{"name": "secret", "store": "peers"}))
	mustOK(t, oRaw.cmd("add", "secret", map[string]string{"user": "bob"}))
	mustOK(t, oRaw.cmd("add", "secret", map[string]string{"user": "ro"}))
	mustOK(t, oRaw.cmd("role", "secret", map[string]string{"user": "ro", "role": "readonly"}))
	oRaw.sub("secret")

	body := []byte("secret-payload")
	oRaw.send(Msg{T: "fileoffer", Ch: "secret", RID: "fo1", Name: "plan.txt", Size: int64(len(body)), Sha: sha256BytesHex(body)})
	offer := oRaw.recvT("fileoffer")
	oRaw.recvT("res")

	bobRaw, bobOK := dialPeers(t, th, "bob", "amber-river-19", "bobpc")
	defer bobRaw.conn.Close()
	eveRaw, eveOK := dialPeers(t, th, "eve", "silver-frost-27", "evepc")
	defer eveRaw.conn.Close()
	roRaw, roOK := dialPeers(t, th, "ro", "quiet-stone-63", "ropc")
	defer roRaw.conn.Close()

	// Readonly member cannot send fileoffer.
	roRaw.send(Msg{T: "fileoffer", Ch: "secret", RID: "ro1", Name: "x.txt", Size: int64(len(body)), Sha: sha256BytesHex(body)})
	if e := roRaw.recvT("err"); e.Code != codeReadonly {
		t.Fatalf("readonly fileoffer: got %+v, want readonly", e)
	}

	// Non-member fileoffer gets byte-identical nochan as unknown channel.
	eveRaw.send(Msg{T: "fileoffer", Ch: "secret", RID: "e1", Name: "x.txt", Size: int64(len(body)), Sha: sha256BytesHex(body)})
	eSecret := eveRaw.recvT("err")
	eveRaw.send(Msg{T: "fileoffer", Ch: "doesnotexist", RID: "e2", Name: "x.txt", Size: int64(len(body)), Sha: sha256BytesHex(body)})
	eMissing := eveRaw.recvT("err")
	if eSecret.Code != codeNoChan || eSecret.Code != eMissing.Code || eSecret.Text != eMissing.Text {
		t.Fatalf("non-member fileoffer oracle: secret=%+v missing=%+v", eSecret, eMissing)
	}

	// Non-member GET /f/<fid> gets byte-identical 404 as unknown fid (while holder is online).
	st1, b1, _ := httpGetRaw(th.port, eveOK.Session, "/f/"+offer.FID)
	st2, b2, _ := httpGetRaw(th.port, eveOK.Session, "/f/0000000000000000")
	if st1 != 404 || st2 != 404 || !bytes.Equal(b1, b2) {
		t.Fatalf("non-member GET oracle (holder online): (%d,%q) vs (%d,%q)", st1, b1, st2, b2)
	}

	// Now disconnect the only holder (owner).
	oRaw.conn.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		th.h.mu.Lock()
		n := len(th.h.peerHolders[offer.FID])
		th.h.mu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Non-member STILL gets the exact same 404 (cannot tell whether a holder is online).
	st3, b3, _ := httpGetRaw(th.port, eveOK.Session, "/f/"+offer.FID)
	if st3 != 404 || !bytes.Equal(b3, b2) {
		t.Fatalf("non-member GET oracle (no holder): (%d,%q) vs (%d,%q)", st3, b3, st2, b2)
	}

	// Member (and readonly member) get HTTP 503 stating plainly that no online device holds it.
	for _, sess := range []string{bobOK.Session, roOK.Session} {
		st, b, err := httpGetRaw(th.port, sess, "/f/"+offer.FID)
		if err != nil || st != 503 || !strings.Contains(string(b), "no online device holds this file") {
			t.Fatalf("no-holder GET: status=%d body=%q err=%v", st, b, err)
		}
	}

	// Live client /get shows the plain no-holder message.
	bobApp, _ := startLiveUserInDir(t, th, t.TempDir(), "bob", "amber-river-19", "bobui")
	pump(t, "bobApp synced", func() bool {
		ch := bobApp.c.chanByName("secret")
		return ch != nil && ch.synced
	}, bobApp)
	offer.Ch = "secret"
	bobApp.c.chanByName("secret").files[offer.ID] = offer
	bobApp.c.switchTo(bobApp.c.chanByName("secret"))
	bobApp.a.submit(fmt.Sprintf("/get %d", offer.ID))
	pump(t, "bobApp sees no-holder notice", func() bool {
		return chanHasLine(bobApp.c.chanByName("secret"), "no online device holds this file")
	}, bobApp)
	_ = oOK
}

// 5. E2E peers channel: ciphertext and encrypted filename only on wire/hub; Bob decrypts,
// announces filehave, Alice disconnects, Carol catches up & downloads from Bob, and
// Bob can still serve after restarting (via archived nonce + inbox plaintext).
func TestPeerFilesE2ERoundTripAndRestart(t *testing.T) {
	hubDir := t.TempDir()
	th, _ := startHubInDir(t, hubDir)
	th.h.mu.Lock()
	th.h.st.Settings.Limits.ConnRate = 6000
	th.h.connLim = newLimiter(100, 200)
	th.h.mu.Unlock()

	oRaw, _ := dialPeers(t, th, "owner", th.pass, "setup")
	mustOK(t, oRaw.cmd("useradd", "", map[string]string{"name": "bob", "pass": "amber-river-19"}))
	mustOK(t, oRaw.cmd("useradd", "", map[string]string{"name": "carol", "pass": "cedar-brook-41"}))
	mustOK(t, oRaw.cmd("useradd", "", map[string]string{"name": "dave", "pass": "copper-leaf-77"}))
	oRaw.conn.Close()

	alice, stopAlice := startLiveUserInDir(t, th, t.TempDir(), "owner", th.pass, "mac")
	bobDir := t.TempDir()
	bob, stopBob := startLiveUserInDir(t, th, bobDir, "bob", "amber-river-19", "linux")
	pump(t, "alice and bob online", func() bool {
		return alice.c.chanByName("general") != nil && bob.c.chanByName("general") != nil
	}, alice, bob)

	// Alice creates e2e=on store=peers channel and adds bob, carol, dave.
	alice.a.submit("/create vault e2e=on store=peers")
	pump(t, "vault created", func() bool {
		ch := alice.c.chanByName("vault")
		return ch != nil && ch.synced && ch.e2e && ch.isPeers()
	}, alice)
	alice.c.switchTo(alice.c.chanByName("vault"))
	alice.a.submit("/add bob")
	alice.a.submit("/add carol")
	alice.a.submit("/add dave")
	pump(t, "bob gets vault key", func() bool {
		ch := bob.c.chanByName("vault")
		if ch == nil || !ch.synced {
			return false
		}
		_, ok := bob.c.chanKey("vault", ch.epoch)
		return ok
	}, alice, bob)

	// Tap the channel with a raw observer (dave) to inspect wire frames!
	wireTap, _ := dialPeers(t, th, "dave", "copper-leaf-77", "tap")
	wireTap.sub("vault")

	const plainContent = "TOP_SECRET_E2E_PEER_FILE_BODY_99182"
	const plainName = "launch-codes-99182.txt"
	src := filepath.Join(t.TempDir(), plainName)
	if err := os.WriteFile(src, []byte(plainContent), 0o600); err != nil {
		t.Fatal(err)
	}

	bob.c.switchTo(bob.c.chanByName("vault"))
	alice.a.submit("/send " + src)

	// Inspect the wire fileoffer: must carry ciphertext filename and epoch > 0, never plaintext name.
	wireOffer := wireTap.recvT("fileoffer")
	if wireOffer.Epoch <= 0 || wireOffer.Sig == "" {
		t.Fatalf("wire e2e fileoffer missing epoch/sig: %+v", wireOffer)
	}
	if strings.Contains(wireOffer.Name, "launch-codes") || wireOffer.Size <= int64(len(plainContent)) {
		t.Fatalf("wire e2e fileoffer leaked plaintext name or unencrypted size: %+v", wireOffer)
	}
	wireTap.conn.Close()

	// Bob auto-downloads, verifies ciphertext SHA-256, decrypts to plaintext filename & body.
	pump(t, "bob downloads and decrypts e2e file", func() bool {
		ch := bob.c.chanByName("vault")
		return ch.saved[wireOffer.ID] != ""
	}, alice, bob)

	bobSaved := bob.c.chanByName("vault").saved[wireOffer.ID]
	if filepath.Base(bobSaved) != plainName {
		t.Fatalf("bob decrypted filename = %q, want %q", filepath.Base(bobSaved), plainName)
	}
	gotBob, err := os.ReadFile(bobSaved)
	if err != nil || string(gotBob) != plainContent {
		t.Fatalf("bob decrypted body = %q (err=%v), want %q", gotBob, err, plainContent)
	}

	// Verify hub disk has neither plaintext body nor plaintext filename nor ciphertext.
	assertNoMarkerInDir(t, hubDir, plainContent)
	assertNoMarkerInDir(t, hubDir, plainName)
	if ents, _ := os.ReadDir(filepath.Join(hubDir, "files")); len(ents) != 0 {
		t.Fatalf("hub files/ not empty: %v", ents)
	}

	// Alice disconnects; Carol joins fresh, gets key + histdata fileoffer from Bob, and downloads!
	stopAlice()
	pump(t, "alice offline", func() bool {
		th.h.mu.Lock()
		defer th.h.mu.Unlock()
		ch := th.h.chanByName("vault")
		return th.h.presence[ch.ID][th.h.userByName("owner").ID] == 0
	}, bob)

	carol, _ := startLiveUserInDir(t, th, t.TempDir(), "carol", "cedar-brook-41", "win")
	pump(t, "carol receives key and replayed e2e fileoffer", func() bool {
		ch := carol.c.chanByName("vault")
		if ch == nil || !ch.synced {
			return false
		}
		_, hasKey := carol.c.chanKey("vault", ch.epoch)
		_, hasOffer := ch.files[wireOffer.ID]
		return hasKey && hasOffer
	}, bob, carol)

	carol.c.switchTo(carol.c.chanByName("vault"))
	carol.a.submit(fmt.Sprintf("/get %d", wireOffer.ID))
	pump(t, "carol downloads and decrypts from bob", func() bool {
		return carol.c.chanByName("vault").saved[wireOffer.ID] != ""
	}, bob, carol)

	gotCarol, err := os.ReadFile(carol.c.chanByName("vault").saved[wireOffer.ID])
	if err != nil || string(gotCarol) != plainContent {
		t.Fatalf("carol decrypted body = %q (err=%v), want %q", gotCarol, err, plainContent)
	}

	// Also verify raw HTTP fetch through the hub carries CIPHERTEXT (never plaintext!).
	// Run the HTTP GET in a goroutine so pump can drive bob/carol's event loops to serve filepull.
	_, daveOK := dialPeers(t, th, "dave", "copper-leaf-77", "rawget")
	type rawRes struct {
		st   int
		body []byte
		err  error
	}
	rawCh := make(chan rawRes, 1)
	go func() {
		st, b, err := httpGetRaw(th.port, daveOK.Session, "/f/"+wireOffer.FID)
		rawCh <- rawRes{st, b, err}
	}()
	var rawGot rawRes
	pump(t, "dave raw GET of e2e peer file", func() bool {
		select {
		case rawGot = <-rawCh:
			return true
		default:
			return false
		}
	}, bob, carol)
	if rawGot.err != nil || rawGot.st != 200 {
		t.Fatalf("raw GET of e2e peer file: status=%d err=%v", rawGot.st, rawGot.err)
	}
	rawBytes := rawGot.body
	if bytes.Contains(rawBytes, []byte(plainContent)) {
		t.Fatal("hub served plaintext of an e2e peer file!")
	}
	if sha256BytesHex(rawBytes) != wireOffer.Sha {
		t.Fatalf("raw ciphertext sha mismatch")
	}

	// Bob restarts and rediscovers the e2e file using archived nonce + inbox plaintext!
	// Stop Carol too so Bob2 is the sole holder.
	carol.c.authWait.Store(true)
	carol.c.mu.Lock()
	if carol.c.conn != nil {
		carol.c.conn.Close()
	}
	carol.c.mu.Unlock()
	stopBob()
	bob2, _ := startLiveUserInDir(t, th, bobDir, "bob", "amber-river-19", "linux")
	pump(t, "bob2 rediscovers e2e file and announces filehave", func() bool {
		th.h.mu.Lock()
		defer th.h.mu.Unlock()
		for hs := range th.h.peerHolders[wireOffer.FID] {
			if hs.user.Name == "bob" && !hs.closed {
				return true
			}
		}
		return false
	}, bob2)
	rawCh2 := make(chan rawRes, 1)
	go func() {
		st, b, err := httpGetRaw(th.port, daveOK.Session, "/f/"+wireOffer.FID)
		rawCh2 <- rawRes{st, b, err}
	}()
	var rawGot2 rawRes
	pump(t, "dave raw GET after bob restart", func() bool {
		select {
		case rawGot2 = <-rawCh2:
			return true
		default:
			return false
		}
	}, bob2)
	if rawGot2.err != nil || rawGot2.st != 200 || !bytes.Equal(rawGot2.body, rawBytes) {
		t.Fatalf("e2e serve after bob restart failed: status=%d err=%v same=%v", rawGot2.st, rawGot2.err, bytes.Equal(rawGot2.body, rawBytes))
	}
}

// 6. Deleted (/del), purged (/purge), and expired (expire) peer files are never served
// by the hub or by clients, and are stripped from histdata replay.
func TestPeerFilesDelPurgeExpireNotServed(t *testing.T) {
	th := startHub(t)
	oRaw, _ := dialPeers(t, th, "owner", th.pass, "setup")
	mustOK(t, oRaw.cmd("useradd", "", map[string]string{"name": "bob", "pass": "amber-river-19"}))
	mustOK(t, oRaw.cmd("create", "", map[string]string{"name": "priv", "store": "peers"}))
	mustOK(t, oRaw.cmd("add", "priv", map[string]string{"user": "bob"}))
	oRaw.conn.Close()

	alice, _ := startLiveUserInDir(t, th, t.TempDir(), "owner", th.pass, "mac")
	bob, _ := startLiveUserInDir(t, th, t.TempDir(), "bob", "amber-river-19", "linux")
	pump(t, "synced", func() bool {
		a, b := alice.c.chanByName("priv"), bob.c.chanByName("priv")
		return a != nil && a.synced && b != nil && b.synced
	}, alice, bob)

	f1 := filepath.Join(t.TempDir(), "one.txt")
	f2 := filepath.Join(t.TempDir(), "two.txt")
	f3 := filepath.Join(t.TempDir(), "three.txt")
	os.WriteFile(f1, []byte("file-one"), 0o600)
	os.WriteFile(f2, []byte("file-two"), 0o600)
	os.WriteFile(f3, []byte("file-three"), 0o600)

	alice.c.switchTo(alice.c.chanByName("priv"))
	alice.a.submit("/send " + f1)
	pump(t, "offer 1 received", func() bool {
		return len(alice.c.chanByName("priv").files) == 1 && len(bob.c.chanByName("priv").files) == 1
	}, alice, bob)
	alice.a.submit("/send " + f2)
	pump(t, "offer 2 received", func() bool {
		return len(alice.c.chanByName("priv").files) == 2 && len(bob.c.chanByName("priv").files) == 2
	}, alice, bob)
	alice.a.submit("/send " + f3)
	pump(t, "three offers received", func() bool {
		return len(alice.c.chanByName("priv").files) == 3 && len(bob.c.chanByName("priv").files) == 3
	}, alice, bob)

	var offers [3]Msg
	for _, m := range alice.c.chanByName("priv").files {
		switch m.Name {
		case "one.txt":
			offers[0] = m
		case "two.txt":
			offers[1] = m
		case "three.txt":
			offers[2] = m
		}
	}

	_, bobOK := dialPeers(t, th, "bob", "amber-river-19", "check")

	// /del offer 1: hub returns 404, and alice drops it from peerLocal.
	alice.a.submit(fmt.Sprintf("/del %d", offers[0].ID))
	pump(t, "offer 1 deleted on alice and bob", func() bool {
		_, aHas := alice.c.chanByName("priv").files[offers[0].ID]
		_, bHas := bob.c.chanByName("priv").files[offers[0].ID]
		return !aHas && !bHas
	}, alice, bob)
	if st, _, _ := httpGetRaw(th.port, bobOK.Session, "/f/"+offers[0].FID); st != 404 {
		t.Fatalf("deleted file GET status = %d, want 404", st)
	}
	if alice.c.getPeerLocal(offers[0].FID) != nil {
		t.Fatal("alice still has deleted file in peerLocal")
	}

	// /purge last 1 removes offer 3.
	alice.a.submit("/purge last 1")
	pump(t, "offer 3 purged", func() bool {
		_, aHas := alice.c.chanByName("priv").files[offers[2].ID]
		_, bHas := bob.c.chanByName("priv").files[offers[2].ID]
		return !aHas && !bHas
	}, alice, bob)
	if st, _, _ := httpGetRaw(th.port, bobOK.Session, "/f/"+offers[2].FID); st != 404 {
		t.Fatalf("purged file GET status = %d, want 404", st)
	}
	if alice.c.getPeerLocal(offers[2].FID) != nil {
		t.Fatal("alice still has purged file in peerLocal")
	}

	// Expire offer 2 by enabling expire=1m and backdating PeerMeta.TS + running expireMessages.
	alice.a.submit("/settings expire=1m")
	pump(t, "expire enabled", func() bool { return alice.c.chanByName("priv").expire == 60 }, alice, bob)
	th.h.mu.Lock()
	ch := th.h.chanByName("priv")
	for i := range ch.PeerMeta {
		ch.PeerMeta[i].TS = nowMs() - 120*1000
	}
	th.h.expireMessages()
	th.h.mu.Unlock()
	pump(t, "offer 2 expired", func() bool {
		_, aHas := alice.c.chanByName("priv").files[offers[1].ID]
		return !aHas
	}, alice, bob)
	if st, _, _ := httpGetRaw(th.port, bobOK.Session, "/f/"+offers[1].FID); st != 404 {
		t.Fatalf("expired file GET status = %d, want 404", st)
	}
	if alice.c.getPeerLocal(offers[1].FID) != nil {
		t.Fatal("alice still has expired file in peerLocal")
	}

	// A new member catching up via histreq/histdata must NOT see any of the 3 removed offers.
	oAdd, _ := dialPeers(t, th, "owner", th.pass, "adder")
	mustOK(t, oAdd.cmd("useradd", "", map[string]string{"name": "carol", "pass": "cedar-brook-41"}))
	mustOK(t, oAdd.cmd("add", "priv", map[string]string{"user": "carol"}))
	oAdd.conn.Close()
	carol, _ := startLiveUserInDir(t, th, t.TempDir(), "carol", "cedar-brook-41", "win")
	pump(t, "carol synced after deletions", func() bool {
		ch := carol.c.chanByName("priv")
		return ch != nil && ch.synced && !ch.peerReqActive
	}, alice, bob, carol)
	if n := len(carol.c.chanByName("priv").files); n != 0 {
		t.Fatalf("carol caught up %d deleted/purged/expired fileoffers, want 0", n)
	}
}

// 7. Hostile hub filepull cannot make a client read any file outside what the user sent
// or downloaded for that channel.
func TestPeerFilesHostileHubPullCannotReadArbitraryPath(t *testing.T) {
	th := startHub(t)
	oRaw, _ := dialPeers(t, th, "owner", th.pass, "setup")
	mustOK(t, oRaw.cmd("create", "", map[string]string{"name": "priv", "store": "peers"}))
	oRaw.conn.Close()

	alice, _ := startLiveUserInDir(t, th, t.TempDir(), "owner", th.pass, "mac")
	pump(t, "alice synced", func() bool {
		ch := alice.c.chanByName("priv")
		return ch != nil && ch.synced
	}, alice)

	// Create a sensitive file outside inbox that the user never sent.
	secretFile := filepath.Join(t.TempDir(), "private.key")
	os.WriteFile(secretFile, []byte("PRIVATE_KEY_DO_NOT_LEAK"), 0o600)

	// Inject synthetic hostile filepull frames directly into alice's event loop, with
	// a real pending pull registered on the hub so we can observe the immediate filenack!
	th.h.mu.Lock()
	var aliceSess *session
	for s := range th.h.sessions {
		if s.user.Name == "owner" && s.device == "mac" {
			aliceSess = s
			break
		}
	}
	ch := th.h.chanByName("priv")
	hostileFIDs := []string{
		secretFile,
		"../../etc/passwd",
		"nonexistentfid00",
	}
	var pulls []*peerFilePull
	for i, fid := range hostileFIDs {
		tid := fmt.Sprintf("hostile-%d", i)
		p := &peerFilePull{
			tid: tid, fid: fid, cid: ch.ID, chName: ch.Name,
			size: 23, sha: sha256BytesHex([]byte("PRIVATE_KEY_DO_NOT_LEAK")),
			asked:   aliceSess,
			eventCh: make(chan peerPullEvent, 2),
			doneCh:  make(chan error, 1),
		}
		th.h.peerPulls[tid] = p
		pulls = append(pulls, p)
		aliceSess.push(Msg{T: "filepull", Ch: "priv", FID: fid, RID: tid, Size: 23, Sha: p.sha})
	}
	th.h.mu.Unlock()

	for i, p := range pulls {
		pump(t, fmt.Sprintf("hostile pull %d nacked", i), func() bool {
			select {
			case ev := <-p.eventCh:
				if ev != pullFailed {
					t.Errorf("hostile pull %d got event %d, want pullFailed (filenack)", i, ev)
				}
				return true
			default:
				return false
			}
		}, alice)
	}
}

// 8. Limits (max_file_mb, upload_rate never hangs, max_uploads concurrent stream cap),
// old client compatibility (no peers cap), and classic + app TUI compatibility.
func TestPeerFilesLimitsOldClientAndTUIs(t *testing.T) {
	th := startHub(t)
	oRaw, oOK := dialPeers(t, th, "owner", th.pass, "mac")
	mustOK(t, oRaw.cmd("useradd", "", map[string]string{"name": "bob", "pass": "amber-river-19"}))
	mustOK(t, oRaw.cmd("create", "", map[string]string{"name": "priv", "store": "peers"}))
	mustOK(t, oRaw.cmd("add", "priv", map[string]string{"user": "bob"}))
	mustOK(t, oRaw.cmd("settings", "priv", map[string]string{"max_file_mb": "1"}))
	oRaw.sub("priv")

	// Oversized fileoffer is rejected immediately with codeLimit.
	oRaw.send(Msg{T: "fileoffer", Ch: "priv", RID: "big", Name: "huge.bin", Size: 2 << 20, Sha: emptySHA256})
	if e := oRaw.recvT("err"); e.RID != "big" || e.Code != codeLimit {
		t.Fatalf("oversized fileoffer: got %+v, want limit", e)
	}

	// Rate limit returns codeRateLimit immediately (never hangs).
	th.h.mu.Lock()
	th.h.st.Settings.Limits.UploadRate = 60 // 1/s, burst 5
	th.h.mu.Unlock()
	gotRateLim := false
	for i := range 10 {
		rid := fmt.Sprintf("rl-%d", i)
		oRaw.send(Msg{T: "fileoffer", Ch: "priv", RID: rid, Name: "tiny.txt", Size: 0, Sha: emptySHA256})
		for {
			m := oRaw.recv()
			if m.RID == rid {
				if m.T == "err" && m.Code == codeRateLimit {
					gotRateLim = true
				}
				break
			}
		}
		if gotRateLim {
			break
		}
	}
	if !gotRateLim {
		t.Fatal("expected upload_rate limit error on rapid fileoffers")
	}

	// Old client (no peers cap) does not break when fileoffer is broadcast; still receives live msg.
	old := th.dial(t)
	old.send(Msg{T: "hello", V: 2, Device: "old-v2", Auth: &Auth{User: "bob", Pass: "amber-river-19"}})
	old.recvT("ok")
	old.sub("priv")
	th.h.mu.Lock()
	th.h.st.Settings.Limits.UploadRate = 600
	th.h.upLim = newLimiter(10, 20)
	th.h.mu.Unlock()
	oRaw.send(Msg{T: "fileoffer", Ch: "priv", RID: "ok1", Name: "empty.txt", Size: 0, Sha: emptySHA256})
	oRaw.recvT("fileoffer")
	oRaw.recvT("res")
	oRaw.send(Msg{T: "msg", Ch: "priv", Text: "after-offer"})
	if m := old.recvT("msg"); m.Text != "after-offer" {
		t.Fatalf("old client broken after fileoffer: got %+v", m)
	}

	// Concurrent stream limit (MaxUploads=1) returns 429 on second concurrent fetch.
	th.h.mu.Lock()
	th.h.st.Settings.Limits.MaxUploads = 1
	th.h.peerStreamsUser[th.h.userByName("owner").ID] = 1
	th.h.mu.Unlock()
	oRaw.send(Msg{T: "fileoffer", Ch: "priv", RID: "ok2", Name: "empty2.txt", Size: 0, Sha: emptySHA256})
	fo2 := oRaw.recvT("fileoffer")
	oRaw.recvT("res")
	st429, _, _ := httpGetRaw(th.port, oOK.Session, "/f/"+fo2.FID)
	th.h.mu.Lock()
	delete(th.h.peerStreamsUser, th.h.userByName("owner").ID)
	th.h.mu.Unlock()
	if st429 != 429 {
		t.Fatalf("concurrent stream limit status = %d, want 429", st429)
	}

	// Both TUIs render fileoffer lines cleanly.
	r := newRig(t, 110, 32)
	gen := r.c.chanByName("general")
	r.c.switchTo(gen)
	gen.store = storePeers
	r.c.renderMsg(gen, Msg{
		T: "fileoffer", Ch: gen.name, ID: 777, Seq: 1, TS: nowMs(),
		From: "ann", Name: "deck.pdf", Size: 4096, FID: "abcd1234abcd1234", Sha: emptySHA256, Hist: true,
	})
	if !strings.Contains(strings.Join(r.screenText(), "\n"), "deck.pdf") {
		t.Fatal("app TUI did not render peer fileoffer")
	}
	var classicPrinted []string
	r.c.ui = &fakeClassicUI{onPrint: func(s string) { classicPrinted = append(classicPrinted, s) }}
	r.c.renderMsg(gen, Msg{
		T: "fileoffer", Ch: gen.name, ID: 778, Seq: 2, TS: nowMs(),
		From: "ann", Name: "notes.txt", Size: 128, FID: "1234abcd1234abcd", Sha: emptySHA256, Hist: true,
	})
	if !strings.Contains(strings.Join(classicPrinted, "\n"), "notes.txt") {
		t.Fatal("classic TUI did not render peer fileoffer")
	}
}

// A holder that is only busy stays a holder; one that declines is dropped.
func TestPeerFileBusyHolderKept(t *testing.T) {
	th := startHub(t)
	o, _ := dialPeers(t, th, "owner", th.pass, "o1")
	mustOK(t, o.cmd("create", "", map[string]string{"name": "bz", "store": "peers"}))
	o.sub("bz")
	o.send(Msg{T: "fileoffer", Ch: "bz", RID: "f1", Name: "a.txt", Size: 0, Sha: emptySHA256})
	res := o.recvT("res")
	holders := func() int {
		th.h.mu.Lock()
		defer th.h.mu.Unlock()
		return len(th.h.peerHolders[res.FID])
	}
	if holders() != 1 {
		t.Fatalf("holders = %d after offer, want 1", holders())
	}
	for _, tc := range []struct {
		code string
		want int
	}{{codeBusy, 1}, {"", 0}} {
		th.h.mu.Lock()
		var s *session
		for hs := range th.h.peerHolders[res.FID] {
			s = hs
		}
		pull := &peerFilePull{tid: "t-" + tc.code, fid: res.FID, asked: s, eventCh: make(chan peerPullEvent, 2)}
		th.h.peerPulls[pull.tid] = pull
		th.h.mu.Unlock()
		th.h.handleFileNack(s, Msg{RID: pull.tid, Code: tc.code})
		if got := holders(); got != tc.want {
			t.Fatalf("filenack code %q left %d holders, want %d", tc.code, got, tc.want)
		}
	}
}
