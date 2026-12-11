package main

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"testing"
)

// Test vectors for other implementations of e2e.go (client/bch-core). They are made
// once with fixed keys and random nonces:
//
//	go test -run TestE2EVectors -update-vectors .
//
// and every normal run checks that this code still opens them, so a change to the
// format fails here before it breaks another client.

var updateVectors = flag.Bool("update-vectors", false, "rewrite testdata/e2e-vectors.json")

const vectorsPath = "testdata/e2e-vectors.json"

type e2eVectors struct {
	Note string `json:"note"`
	// device identities: X25519 private and public keys, base64 without padding (as in hello.pub)
	APriv         string `json:"a_priv"`
	APub          string `json:"a_pub"`
	BPriv         string `json:"b_priv"`
	BPub          string `json:"b_pub"`
	AFingerprint  string `json:"a_fingerprint"` // keyFingerprint(APub)
	Channel       string `json:"channel"`
	Epoch         int    `json:"epoch"`
	AADHex        string `json:"aad_hex"`         // aad(channel, epoch)
	SharedHex     string `json:"shared_hex"`      // X25519(APriv, BPub)
	WrapKeyHex    string `json:"wrap_key_hex"`    // deriveWrapKey(shared, channel)
	ChannelKeyHex string `json:"channel_key_hex"` // the channel's AES-256 key
	Wrapped       string `json:"wrapped"`         // wrapChannelKey(APriv, BPub, …): B unwraps with BPriv and APub
	Text          string `json:"text"`
	TextSealed    string `json:"text_sealed"` // encryptText: base64 (standard, padded) of nonce‖ciphertext‖tag
	FileB64       string `json:"file_b64"`
	FileSealedB64 string `json:"file_sealed_b64"` // encryptFile: raw nonce‖ciphertext‖tag, shown here in base64
}

func TestE2EVectors(t *testing.T) {
	if *updateVectors {
		writeVectors(t)
	}
	b, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var v e2eVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	aPriv, err := parsePriv(v.APriv)
	if err != nil {
		t.Fatal(err)
	}
	bPriv, err := parsePriv(v.BPriv)
	if err != nil {
		t.Fatal(err)
	}
	if pubFromPriv(aPriv) != v.APub || pubFromPriv(bPriv) != v.BPub {
		t.Fatal("public keys")
	}
	if keyFingerprint(v.APub) != v.AFingerprint {
		t.Fatal("fingerprint")
	}
	if hex.EncodeToString(aad(v.Channel, v.Epoch)) != v.AADHex {
		t.Fatal("aad")
	}
	bPub, _ := parsePub(v.BPub)
	shared, _ := aPriv.ECDH(bPub)
	if hex.EncodeToString(shared) != v.SharedHex || hex.EncodeToString(deriveWrapKey(shared, v.Channel)) != v.WrapKeyHex {
		t.Fatal("shared secret or wrap key")
	}
	key, err := unwrapChannelKey(bPriv, v.APub, v.Channel, v.Epoch, v.Wrapped)
	if err != nil || hex.EncodeToString(key) != v.ChannelKeyHex {
		t.Fatalf("unwrap: %v", err)
	}
	if txt, err := decryptText(key, v.Channel, v.Epoch, v.TextSealed); err != nil || txt != v.Text {
		t.Fatalf("text: %q %v", txt, err)
	}
	if _, err := decryptText(key, v.Channel, v.Epoch+1, v.TextSealed); err == nil {
		t.Fatal("text opened under another epoch")
	}
	sealed, _ := base64.StdEncoding.DecodeString(v.FileSealedB64)
	want, _ := base64.StdEncoding.DecodeString(v.FileB64)
	if got, err := decryptFile(key, v.Channel, v.Epoch, sealed); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("file: %v", err)
	}
}

func writeVectors(t *testing.T) {
	seed := func(c byte) *ecdh.PrivateKey {
		k, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{c}, 32))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	a, b := seed(0x11), seed(0x22)
	v := e2eVectors{
		Note:  "made by code/e2e_vectors_test.go; see ENCRYPTION.md for the format",
		APriv: encodeKey(a.Bytes()), APub: pubFromPriv(a),
		BPriv: encodeKey(b.Bytes()), BPub: pubFromPriv(b),
		Channel: "incident-room", Epoch: 3,
		Text: "the hub cannot read this · ünïcode ✓",
	}
	v.AFingerprint = keyFingerprint(v.APub)
	v.AADHex = hex.EncodeToString(aad(v.Channel, v.Epoch))
	shared, _ := a.ECDH(b.PublicKey())
	v.SharedHex = hex.EncodeToString(shared)
	v.WrapKeyHex = hex.EncodeToString(deriveWrapKey(shared, v.Channel))
	key := bytes.Repeat([]byte{0x5a}, 32)
	v.ChannelKeyHex = hex.EncodeToString(key)
	var err error
	if v.Wrapped, err = wrapChannelKey(a, v.BPub, v.Channel, v.Epoch, key); err != nil {
		t.Fatal(err)
	}
	if v.TextSealed, err = encryptText(key, v.Channel, v.Epoch, v.Text); err != nil {
		t.Fatal(err)
	}
	file := []byte("file bytes\x00\x01\x02 and more")
	v.FileB64 = base64.StdEncoding.EncodeToString(file)
	sealed, err := encryptFile(key, v.Channel, v.Epoch, file)
	if err != nil {
		t.Fatal(err)
	}
	v.FileSealedB64 = base64.StdEncoding.EncodeToString(sealed)
	out, _ := json.MarshalIndent(v, "", "  ")
	if err := os.WriteFile(vectorsPath, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
