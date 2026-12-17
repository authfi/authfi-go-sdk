package authfi

import (
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
)

const (
	algMLDSA44   = "ML-DSA-44"
	algComposite = "ML-DSA-44-Ed25519"
	algMLDSA87   = "ML-DSA-87" // accepted only when Config.AcceptMLDSA87AgentTokens is set

	pqJWKSPath = "/.well-known/jwks-pq.json"

	mldsa44PublicKeySize = 1312
	mldsa44SignatureSize = 2420
	mldsa87PublicKeySize = 2592
	mldsa87SignatureSize = 4627
	compositePublicSize  = mldsa44PublicKeySize + ed25519.PublicKeySize
	compositeSigSize     = mldsa44SignatureSize + ed25519.SignatureSize

	compositeLabel  = "COMPSIG-MLDSA44-Ed25519-SHA512"
	compositePrefix = "CompositeAlgorithmSignatures2025"
)

// isPQAlg reports whether alg is verified with a key of the issuer's PQ key set.
func isPQAlg(alg string) bool { return alg == algMLDSA44 || alg == algComposite || alg == algMLDSA87 }

// pqPublicKey is a key of the PQ key set: alg names its type, raw is the encoded public key (the
// composite is the ML-DSA-44 key then the Ed25519 key) and ml is what the build parses it into.
type pqPublicKey struct {
	alg string
	raw []byte
	ml  any
}

// pqJWK is the AKP key form (RFC 9964) of the PQ key set. A key that carries priv is refused.
type pqJWK struct {
	Kty  string `json:"kty"`
	Alg  string `json:"alg"`
	Kid  string `json:"kid"`
	Use  string `json:"use"`
	Pub  string `json:"pub"`
	Priv string `json:"priv"`
}

// parsePQKeySet reads the issuer's PQ key set. Only AKP keys of an allowed algorithm and the exact
// key length are kept; anything else is skipped and never fatal to the others.
func parsePQKeySet(body []byte) (map[string]verifyKey, error) { return parsePQKeys(body, false) }

// parsePQKeys is parsePQKeySet with the ML-DSA-87 keys kept only when accept87 is set: off, such a
// key is skipped like any key of an algorithm this verifier does not accept.
func parsePQKeys(body []byte, accept87 bool) (map[string]verifyKey, error) {
	var doc struct {
		Keys []pqJWK `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, refuse(CodeKeySetUnavailable, "the issuer's PQ key set is not a JWKS document")
	}
	out := make(map[string]verifyKey, len(doc.Keys))
	for i, k := range doc.Keys {
		if i >= jwksMaxKeys {
			break
		}
		if k.Kid == "" || k.Kty != "AKP" || !isPQAlg(k.Alg) || (k.Alg == algMLDSA87 && !accept87) || k.Priv != "" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(k.Pub)
		if err != nil {
			continue
		}
		if pk, ok := newPQPublicKey(k.Alg, raw); ok {
			out[k.Kid] = verifyKey{pub: pk, algs: []string{k.Alg}}
		}
	}
	return out, nil
}

// verifyPQ checks a JWS signature with an ML-DSA-44, ML-DSA-87 or composite key. The empty context is the one
// RFC 9964 requires for JWS. A composite signature is valid only when both halves verify.
func verifyPQ(alg string, pub any, signed, sig []byte) bool {
	pk, ok := pub.(pqPublicKey)
	if !ok || pk.alg != alg {
		return false
	}
	switch alg {
	case algMLDSA44:
		return len(sig) == mldsa44SignatureSize && mldsa44Verify(pk, signed, nil, sig)
	case algMLDSA87:
		return len(sig) == mldsa87SignatureSize && mldsa87Verify(pk, signed, sig)
	case algComposite:
		if len(sig) != compositeSigSize || len(pk.raw) != compositePublicSize {
			return false
		}
		m := compositeMessage(signed)
		okPQ := mldsa44Verify(pk, m, []byte(compositeLabel), sig[:mldsa44SignatureSize])
		okEd := ed25519.Verify(ed25519.PublicKey(pk.raw[mldsa44PublicKeySize:]), m, sig[mldsa44SignatureSize:])
		return okPQ && okEd
	}
	return false
}

// compositeMessage is M' = Prefix || Label || len(ctx) || ctx || SHA-512(M) with an empty ctx (RFC 10073 section 4).
func compositeMessage(msg []byte) []byte {
	h := sha512.Sum512(msg)
	out := make([]byte, 0, len(compositePrefix)+len(compositeLabel)+1+len(h))
	out = append(out, compositePrefix...)
	out = append(out, compositeLabel...)
	out = append(out, 0)
	return append(out, h[:]...)
}

// classicalAlgs are what an API accepts when it names no algorithm.
var classicalAlgs = []string{"RS256", "PS256", "ES256", "EdDSA"}

// algorithmSet turns the configured algorithms into the set a token's alg must be in. Nil means the
// classical default. An empty list, an algorithm this SDK does not verify, or a PQ algorithm in a
// build without Go 1.27 is a configuration error, so a typo can never widen what is accepted.
func algorithmSet(names []string, accept87 bool) (map[string]bool, error) {
	if names == nil {
		names = classicalAlgs
	} else if len(names) == 0 {
		return nil, refuse(CodeNotConfigured, "Algorithms is empty: omit it for the default, or name the algorithms of your API")
	}
	set := make(map[string]bool, len(names))
	for _, n := range names {
		switch n {
		case "RS256", "PS256", "ES256", "EdDSA":
		case algMLDSA44, algComposite:
			if !pqSupported {
				return nil, refuse(CodeNotConfigured, "Algorithms names %s, which needs Go 1.27 or later", n)
			}
		default:
			return nil, refuse(CodeNotConfigured, "Algorithms names %q, which this SDK does not verify", n)
		}
		set[n] = true
	}
	if accept87 {
		if !pqSupported {
			return nil, refuse(CodeNotConfigured, "AcceptMLDSA87AgentTokens needs Go 1.27 or later")
		}
		set[algMLDSA87] = true
	}
	return set, nil
}
