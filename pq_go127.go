//go:build go1.27

package authfi

import "crypto/mldsa"

// pqSupported says whether this build can verify ML-DSA-44 and composite tokens.
const pqSupported = true

// newPQPublicKey parses an encoded key of alg and refuses a wrong length.
func newPQPublicKey(alg string, raw []byte) (pqPublicKey, bool) {
	want, params, mlPart := mldsa44PublicKeySize, mldsa.MLDSA44(), mldsa44PublicKeySize
	switch alg {
	case algComposite:
		want = compositePublicSize
	case algMLDSA87:
		want, params, mlPart = mldsa87PublicKeySize, mldsa.MLDSA87(), mldsa87PublicKeySize
	}
	if len(raw) != want {
		return pqPublicKey{}, false
	}
	pk, err := mldsa.NewPublicKey(params, raw[:mlPart])
	if err != nil {
		return pqPublicKey{}, false
	}
	return pqPublicKey{alg: alg, raw: raw, ml: pk}, true
}

// mldsa44Verify checks an ML-DSA-44 signature of msg under ctx with the key's ML-DSA half.
func mldsa44Verify(pk pqPublicKey, msg, ctx, sig []byte) bool {
	k, ok := pk.ml.(*mldsa.PublicKey)
	return ok && mldsa.Verify(k, msg, sig, &mldsa.Options{Context: string(ctx)}) == nil
}

// mldsa87Verify checks a pure ML-DSA-87 signature of msg under the empty context.
func mldsa87Verify(pk pqPublicKey, msg, sig []byte) bool {
	k, ok := pk.ml.(*mldsa.PublicKey)
	return ok && mldsa.Verify(k, msg, sig, &mldsa.Options{}) == nil
}
