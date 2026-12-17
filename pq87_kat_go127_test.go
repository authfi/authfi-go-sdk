//go:build go1.27

package authfi

import (
	"bytes"
	"crypto/mldsa"
	"encoding/hex"
	"testing"
)

// The kernel's ML-DSA-87 known answer: the seed derives the public key, the signature verifies over
// the message with the empty context, and nothing weaker passes.
func TestMLDSA87KernelKnownAnswer(t *testing.T) {
	var k map[string]string
	readVector(t, "kat-kernel-generated-87.json", &k)
	h := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), h(k["seed"]))
	if err != nil || !bytes.Equal(sk.PublicKey().Bytes(), h(k["public_key"])) {
		t.Fatal("the seed must derive the kernel's ML-DSA-87 public key")
	}
	pk, ok := newPQPublicKey(algMLDSA87, h(k["public_key"]))
	if !ok {
		t.Fatal("the kernel's ML-DSA-87 key was refused")
	}
	msg, sig := h(k["message"]), h(k["signature"])
	if len(sig) != mldsa87SignatureSize || !verifyPQ(algMLDSA87, pk, msg, sig) {
		t.Fatal("the kernel's ML-DSA-87 signature must verify")
	}
	if verifyPQ(algMLDSA87, pk, append(msg, 'x'), sig) {
		t.Fatal("a signature of another message verified")
	}
	if verifyPQ(algMLDSA87, pk, msg, sig[:len(sig)-1]) || verifyPQ(algMLDSA87, pk, msg, append(append([]byte{}, sig...), 0)) {
		t.Fatal("a wrong-length signature verified")
	}
	if verifyPQ(algMLDSA44, pk, msg, sig) || verifyPQ(algComposite, pk, msg, sig) {
		t.Fatal("an ML-DSA-87 key verified under another algorithm")
	}
}
