package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"testing"
)

// Test vectors for hub-signed peer-storage message headers (peers.go, PROTOCOL.md).
// Regenerate only if the wire signing format changes:
//
//	go test -run TestPeersSigVectors -update-peers-vectors .

var updatePeersVectors = flag.Bool("update-peers-vectors", false, "rewrite testdata/peers-sig-vectors.json")

const peersVectorsPath = "testdata/peers-sig-vectors.json"

type peersSigCase struct {
	Name          string `json:"name"`
	UID           string `json:"uid"`
	Seq           int64  `json:"seq"`
	ID            int64  `json:"id"`
	TS            int64  `json:"ts"`
	Kind          string `json:"kind"`
	From          string `json:"from"`
	Bot           bool   `json:"bot"`
	Epoch         int    `json:"epoch"`
	Text          string `json:"text,omitempty"`
	Re            int64  `json:"re,omitempty"`
	BodySha256Hex string `json:"body_sha256_hex,omitempty"`
	FID           string `json:"fid,omitempty"`
	FileName      string `json:"file_name,omitempty"`
	Size          int64  `json:"size,omitempty"`
	Sha256        string `json:"sha256,omitempty"`
	PayloadHex    string `json:"payload_hex"`
	Sig           string `json:"sig"`
	SigHex        string `json:"sig_hex"`
}

type peersSigVectors struct {
	Note      string         `json:"note"`
	SeedHex   string         `json:"seed_hex"`
	HubPub    string         `json:"hub_pub"`
	HubPubHex string         `json:"hub_pub_hex"`
	DomainHex string         `json:"domain_hex"`
	Cases     []peersSigCase `json:"cases"`
}

func TestPeersSigVectors(t *testing.T) {
	if *updatePeersVectors {
		writePeersVectors(t)
	}
	b, err := os.ReadFile(peersVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var v peersSigVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	seed, err := hex.DecodeString(v.SeedHex)
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("bad seed: %v", err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	if encodeEdPub(pub) != v.HubPub || hex.EncodeToString(pub) != v.HubPubHex {
		t.Fatalf("hub_pub mismatch: got %s (%x)", encodeEdPub(pub), pub)
	}
	if hex.EncodeToString([]byte(msgSigDomain)) != v.DomainHex {
		t.Fatalf("domain mismatch: got %x want %s", []byte(msgSigDomain), v.DomainHex)
	}
	parsedPub, err := parseEdPub(v.HubPub)
	if err != nil || !bytes.Equal(parsedPub, pub) {
		t.Fatalf("parseEdPub: %v", err)
	}
	for _, tc := range v.Cases {
		m := Msg{
			T: tc.Kind, Seq: tc.Seq, ID: tc.ID, TS: tc.TS, From: tc.From, Bot: tc.Bot, Epoch: tc.Epoch,
			Text: tc.Text, FID: tc.FID, Name: tc.FileName, Size: tc.Size, Sha: tc.Sha256, Re: tc.Re,
		}
		if tc.Kind == "msg" {
			sum := sha256.Sum256([]byte(tc.Text))
			if hex.EncodeToString(sum[:]) != tc.BodySha256Hex {
				t.Fatalf("%s: body sha256 mismatch", tc.Name)
			}
		}
		payload := msgSigPayload(tc.UID, m)
		if hex.EncodeToString(payload) != tc.PayloadHex {
			t.Fatalf("%s: payload mismatch:\n got  %x\n want %s", tc.Name, payload, tc.PayloadHex)
		}
		sig := signMsg(priv, tc.UID, m)
		if sig != tc.Sig {
			t.Fatalf("%s: sig mismatch: got %s want %s", tc.Name, sig, tc.Sig)
		}
		m.Sig = sig
		if !verifyMsgSig(pub, tc.UID, m) {
			t.Fatalf("%s: valid sig rejected", tc.Name)
		}
		if m.Re != 0 {
			stripped := m
			stripped.Re = 0
			if verifyMsgSig(pub, tc.UID, stripped) {
				t.Fatalf("%s: signature verified with reply target removed", tc.Name)
			}
		}
		// Altering any bound field must break verification.
		tamper := []struct {
			what string
			uid  string
			mut  func(*Msg)
		}{
			{"uid", tc.UID + "x", func(*Msg) {}},
			{"seq", tc.UID, func(x *Msg) { x.Seq++ }},
			{"id", tc.UID, func(x *Msg) { x.ID++ }},
			{"ts", tc.UID, func(x *Msg) { x.TS++ }},
			{"kind", tc.UID, func(x *Msg) { x.T = "file" }},
			{"from", tc.UID, func(x *Msg) { x.From += "x" }},
			{"bot", tc.UID, func(x *Msg) { x.Bot = !x.Bot }},
			{"epoch", tc.UID, func(x *Msg) { x.Epoch++ }},
			{"re", tc.UID, func(x *Msg) { x.Re++ }},
		}
		if tc.Kind == "fileoffer" {
			tamper = append(tamper,
				struct {
					what string
					uid  string
					mut  func(*Msg)
				}{"fid", tc.UID, func(x *Msg) { x.FID += "0" }},
				struct {
					what string
					uid  string
					mut  func(*Msg)
				}{"name", tc.UID, func(x *Msg) { x.Name += "x" }},
				struct {
					what string
					uid  string
					mut  func(*Msg)
				}{"size", tc.UID, func(x *Msg) { x.Size++ }},
				struct {
					what string
					uid  string
					mut  func(*Msg)
				}{"sha256", tc.UID, func(x *Msg) {
					if x.Sha[0] == '0' {
						x.Sha = "1" + x.Sha[1:]
					} else {
						x.Sha = "0" + x.Sha[1:]
					}
				}},
			)
		} else {
			tamper = append(tamper, struct {
				what string
				uid  string
				mut  func(*Msg)
			}{"text", tc.UID, func(x *Msg) { x.Text += "!" }})
		}
		for _, tm := range tamper {
			bad := m
			tm.mut(&bad)
			if verifyMsgSig(pub, tm.uid, bad) {
				t.Fatalf("%s: tampered %s unexpectedly verified", tc.Name, tm.what)
			}
		}
	}
}

func writePeersVectors(t *testing.T) {
	seed := bytes.Repeat([]byte{0x33}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	makeCase := func(name, uid string, m Msg) peersSigCase {
		payload := msgSigPayload(uid, m)
		rawSig := ed25519.Sign(priv, payload)
		tc := peersSigCase{
			Name:       name,
			UID:        uid,
			Seq:        m.Seq,
			ID:         m.ID,
			TS:         m.TS,
			Kind:       m.T,
			From:       m.From,
			Bot:        m.Bot,
			Epoch:      m.Epoch,
			Re:         m.Re,
			PayloadHex: hex.EncodeToString(payload),
			Sig:        signMsg(priv, uid, m),
			SigHex:     hex.EncodeToString(rawSig),
		}
		if m.T == "fileoffer" {
			tc.FID = m.FID
			tc.FileName = m.Name
			tc.Size = m.Size
			tc.Sha256 = m.Sha
		} else {
			sum := sha256.Sum256([]byte(m.Text))
			tc.Text = m.Text
			tc.BodySha256Hex = hex.EncodeToString(sum[:])
		}
		return tc
	}

	v := peersSigVectors{
		Note:      "made by code/peers_vectors_test.go; see PROTOCOL.md for the byte-for-byte format",
		SeedHex:   hex.EncodeToString(seed),
		HubPub:    encodeEdPub(pub),
		HubPubHex: hex.EncodeToString(pub),
		DomainHex: hex.EncodeToString([]byte(msgSigDomain)),
		Cases: []peersSigCase{
			makeCase("plain-utf8", "2.1700000000000", Msg{
				T: "msg", Seq: 7, ID: 42, TS: 1700000001234,
				From: "ann", Bot: false, Epoch: 0,
				Text: "peer-stored message · ünïcode ✓",
			}),
			makeCase("e2e-bot", "9.1700000005000", Msg{
				T: "msg", Seq: 1, ID: 99, TS: 1700000099999,
				From: "ci-bot", Bot: true, Epoch: 3,
				Text: "V0mUv8E502U17LP2q8ra5gqwP+3DanOztrwA0gBr0jKZYCd8Q4DLdxOKJ68Ed5WOM8Llzq8rZ/p08IqQIHbAcrbb+ZJT",
			}),
			makeCase("fileoffer-plain", "2.1700000000000", Msg{
				T: "fileoffer", Seq: 8, ID: 43, TS: 1700000002345,
				From: "ann", Bot: false, Epoch: 0,
				FID: "a3b1acb38b0c3398", Name: "report.pdf", Size: 65536,
				Sha: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
			}),
			makeCase("fileoffer-e2e-bot", "9.1700000005000", Msg{
				T: "fileoffer", Seq: 2, ID: 100, TS: 1700000100123,
				From: "ci-bot", Bot: true, Epoch: 3,
				FID: "deadbeef01020304", Name: "c2VhbGVkLW5hbWVfMTIz", Size: 4124,
				Sha: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			}),
			makeCase("reply", "2.1700000000000", Msg{
				T: "msg", Seq: 9, ID: 44, TS: 1700000003456,
				From: "bob", Text: "I got it.", Re: 42,
			}),
		},
	}
	out, _ := json.MarshalIndent(v, "", "  ")
	if err := os.WriteFile(peersVectorsPath, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
