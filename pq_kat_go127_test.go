//go:build go1.27

package authfi

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestRFC10073CompositeKnownAnswer(t *testing.T) {
	var k struct{ M, Ctx, PK, SK, S, SWithContext string }
	readVector(t, "kat-rfc10073-mldsa44-ed25519.json", &k)
	dec := func(s string) []byte {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pk, ok := newPQPublicKey(algComposite, dec(k.PK))
	if !ok {
		t.Fatal("RFC 10073 public key refused")
	}
	m, s := dec(k.M), dec(k.S)
	if !verifyPQ(algComposite, pk, m, s) {
		t.Fatal("RFC 10073 signature must verify")
	}
	if verifyPQ(algComposite, pk, append([]byte("x"), m...), s) {
		t.Fatal("other message must fail")
	}
	if verifyPQ(algComposite, pk, m, dec(k.SWithContext)) {
		t.Fatal("a signature under a non-empty context must fail, JWS uses an empty one")
	}
	for _, i := range []int{0, 1000, mldsa44SignatureSize - 1, mldsa44SignatureSize, len(s) - 1} {
		bad := append([]byte(nil), s...)
		bad[i] ^= 1
		if verifyPQ(algComposite, pk, m, bad) {
			t.Fatalf("flip at byte %d accepted: both halves must verify", i)
		}
	}
	if verifyPQ(algMLDSA44, pk, m, s) {
		t.Fatal("a composite key is not an ML-DSA-44 key")
	}
	sk := dec(k.SK)
	edPub := ed25519.NewKeyFromSeed(sk[32:]).Public().(ed25519.PublicKey)
	if !bytes.Equal(edPub, pk.raw[mldsa44PublicKeySize:]) {
		t.Fatal("seed must derive the RFC Ed25519 half")
	}
	mk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), sk[:32])
	if err != nil || !bytes.Equal(mk.PublicKey().Bytes(), pk.raw[:mldsa44PublicKeySize]) {
		t.Fatal("seed must derive the RFC ML-DSA half")
	}
}

func TestKernelGeneratedKnownAnswers(t *testing.T) {
	var k map[string]map[string]string
	readVector(t, "kat-kernel-generated.json", &k)
	h := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pure := k["mldsa44"]
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), h(pure["seed"]))
	if err != nil || !bytes.Equal(sk.PublicKey().Bytes(), h(pure["public_key"])) {
		t.Fatal("ML-DSA-44 seed must derive the kernel's public key")
	}
	pk, _ := newPQPublicKey(algMLDSA44, h(pure["public_key"]))
	if !verifyPQ(algMLDSA44, pk, h(pure["message"]), h(pure["signature"])) {
		t.Fatal("kernel ML-DSA-44 signature must verify")
	}
	if verifyPQ(algMLDSA44, pk, h(pure["message"]), h(pure["ctx_signature"])) {
		t.Fatal("a signature under a non-empty context must fail")
	}
	if !mldsa44Verify(pk, h(pure["message"]), h(pure["ctx"]), h(pure["ctx_signature"])) {
		t.Fatal("kernel context signature must verify under its context")
	}
	comp := k["composite"]
	seed := h(comp["seed"])
	ck, _ := newPQPublicKey(algComposite, h(comp["public_key"]))
	msk, _ := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed[:32])
	want := append(msk.PublicKey().Bytes(), ed25519.NewKeyFromSeed(seed[32:]).Public().(ed25519.PublicKey)...)
	if !bytes.Equal(want, h(comp["public_key"])) {
		t.Fatal("composite seed must derive the kernel's public key")
	}
	if !verifyPQ(algComposite, ck, h(comp["message"]), h(comp["signature"])) {
		t.Fatal("kernel composite signature must verify")
	}
}

func TestACVPKeyGenSeedsDerivePublicKeys(t *testing.T) {
	var doc struct {
		Vectors []struct{ Alg, Seed, PK string }
	}
	readVector(t, "kat-acvp-mldsa-keygen.json", &doc)
	n := 0
	for _, v := range doc.Vectors {
		if v.Alg != "ML-DSA-44" {
			continue
		}
		seed, _ := hex.DecodeString(v.Seed)
		sk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
		if err != nil || !strings.EqualFold(hex.EncodeToString(sk.PublicKey().Bytes()), v.PK) {
			t.Fatalf("ACVP seed %s did not derive its public key", v.Seed)
		}
		n++
	}
	if n == 0 {
		t.Fatal("no ML-DSA-44 ACVP vectors")
	}
}

func TestWycheproofMLDSA44Verify(t *testing.T) {
	var doc struct {
		Groups []struct {
			PublicKey string
			Tests     []struct {
				TcId                           int
				Comment, Result, Msg, Ctx, Sig string
			}
		}
	}
	raw := readVector(t, "kat-wycheproof-mldsa44-verify.json", nil)
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, g := range doc.Groups {
		pubRaw, _ := hex.DecodeString(g.PublicKey)
		pk, ok := newPQPublicKey(algMLDSA44, pubRaw)
		for _, tc := range g.Tests {
			msg, _ := hex.DecodeString(tc.Msg)
			ctx, _ := hex.DecodeString(tc.Ctx)
			sig, _ := hex.DecodeString(tc.Sig)
			got := ok && mldsa44Verify(pk, msg, ctx, sig)
			if got != (tc.Result == "valid") {
				t.Errorf("tcId %d (%s): got %v, want %s", tc.TcId, tc.Comment, got, tc.Result)
			}
			n++
		}
	}
	if n == 0 {
		t.Fatal("no Wycheproof cases")
	}
}
