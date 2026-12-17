//go:build !go1.27

package authfi

// pqSupported is false before Go 1.27, whose crypto/mldsa is the only ML-DSA this SDK uses: a
// token signed with ML-DSA-44 or the composite is refused, never verified half-way.
const pqSupported = false

func newPQPublicKey(string, []byte) (pqPublicKey, bool) { return pqPublicKey{}, false }

func mldsa44Verify(pqPublicKey, []byte, []byte, []byte) bool { return false }

func mldsa87Verify(pqPublicKey, []byte, []byte) bool { return false }
