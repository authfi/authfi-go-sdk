package authfi

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// ML-DSA-87 agent-token verification, behind Config.AcceptMLDSA87AgentTokens. The vectors are the
// ones shared with the kernel (tokens-87.json, jwks-pq-87.json).

type tokens87 struct {
	Tokens []vectorToken `json:"tokens"`
}

func readTokens87(t testing.TB) []vectorToken {
	t.Helper()
	var doc tokens87
	readVector(t, "tokens-87.json", &doc)
	if len(doc.Tokens) < 22 {
		t.Fatalf("only %d ML-DSA-87 vector tokens", len(doc.Tokens))
	}
	return doc.Tokens
}

// client87 verifies with the given pin and the opt-in as asked; the PQ key set is the 87 set.
func client87(t testing.TB, accept bool, pin []string, missing ...string) *Client {
	t.Helper()
	m := map[string]bool{}
	for _, p := range missing {
		m[p] = true
	}
	tr := vectorTransport{classical: readVector(t, "jwks-classical.json", nil), pq: readVector(t, "jwks-pq-87.json", nil), missing: m}
	return New(Config{Issuer: vectorIssuer, Audience: []string{"vectors-api"}, Algorithms: pin,
		AcceptMLDSA87AgentTokens: accept, HTTPClient: &http.Client{Transport: tr}})
}

var codes87 = map[string]string{
	"mldsa87_tampered_payload":              CodeSignatureInvalid,
	"mldsa87_tampered_signature":            CodeSignatureInvalid,
	"mldsa87_truncated_signature":           CodeSignatureInvalid,
	"mldsa87_extended_signature":            CodeSignatureInvalid,
	"mldsa87_wrong_key":                     CodeSignatureInvalid,
	"mldsa87_kid_not_in_pq_jwks":            CodeUnknownKey,
	"mldsa87_alg_names_mldsa44_key":         CodeAlgKeyMismatch,
	"mldsa87_header_with_mldsa44_signature": CodeSignatureInvalid,
	"mldsa87_only_in_classical_jwks":        CodeKeySetUnavailable,
	"mldsa44_not_on_the_allow_list":         CodeAlgNotAllowed,
	"mldsa87_no_kid":                        CodeKeyIDRequired,
	"alg_mldsa87_lowercase":                 CodeAlgNotAllowed,
	"alg_mldsa87_ed25519_not_a_thing":       CodeAlgNotAllowed,
	"alg_mldsa87_trailing_space":            CodeAlgNotAllowed,
	"alg_none_signed_with_87":               CodeAlgNotAllowed,
	"alg_hs256_signed_with_87":              CodeAlgNotAllowed,
	"mldsa87_unknown_crit":                  CodeCritNotSupported,
	"mldsa87_expired":                       CodeExpired,
}

func TestMLDSA87SharedVectors(t *testing.T) {
	for _, v := range readTokens87(t) {
		t.Run(v.Name, func(t *testing.T) {
			var missing []string
			if v.Jwks == "classical" {
				missing = []string{pqJWKSPath}
			}
			c := client87(t, true, []string{"ES256"}, missing...)
			claims, err := c.VerifyToken(v.Token)
			if !pqSupported {
				if vectorCode(err) != CodeNotConfigured {
					t.Fatalf("a build without Go 1.27 must refuse the opt-in as a configuration error, got %v", err)
				}
				return
			}
			if v.Valid {
				if err != nil || claims == nil || claims.Subject != "user-1" {
					t.Fatalf("valid vector refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("invalid vector accepted")
			}
			if want, ok := codes87[v.Name]; ok && vectorCode(err) != want {
				t.Fatalf("code %q, want %q (%v)", vectorCode(err), want, err)
			}
		})
	}
}

// Off is today's behaviour: no ML-DSA-87 token passes, whatever else is pinned, and the key is not read.
func TestMLDSA87IsOffByDefault(t *testing.T) {
	pins := [][]string{nil, {"ES256"}}
	if pqSupported {
		pins = append(pins, vectorPin) // before Go 1.27 naming a PQ algorithm is a configuration error
	}
	for _, pin := range pins {
		c := client87(t, false, pin)
		for _, v := range readTokens87(t) {
			if !strings.HasPrefix(v.Name, "mldsa87_valid") {
				continue
			}
			_, err := c.VerifyToken(v.Token)
			if vectorCode(err) != CodeAlgNotAllowed {
				t.Fatalf("pin %v: ML-DSA-87 token got %v, want %s", pin, err, CodeAlgNotAllowed)
			}
		}
	}
	body := readVector(t, "jwks-pq-87.json", nil)
	off, err := parsePQKeySet(body)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := off["pq-87"]; ok {
		t.Fatal("an ML-DSA-87 key was parsed with the option off")
	}
	if pqSupported {
		on, _ := parsePQKeys(body, true)
		if _, ok := on["pq-87"]; !ok {
			t.Fatal("the ML-DSA-87 key was not parsed with the option on")
		}
	}
}

// The option widens the pin by ML-DSA-87 only: the pinned algorithms still pass and others do not.
func TestMLDSA87OptInDoesNotChangeTheRest(t *testing.T) {
	if !pqSupported {
		t.Skip("needs Go 1.27")
	}
	var doc tokens87
	readVector(t, "tokens.json", &doc)
	for _, v := range doc.Tokens {
		if v.Name != "mldsa44_valid" && v.Name != "composite_valid" {
			continue
		}
		pq := readVector(t, "jwks-pq.json", nil)
		classical := readVector(t, "jwks-classical.json", nil)
		// pinned: still verifies with the option on
		if _, err := vectorClientAccept87(t, vectorPin, classical, pq).VerifyToken(v.Token); err != nil {
			t.Fatalf("%s refused with the option on: %v", v.Name, err)
		}
		// not pinned: the option does not add it
		_, err := vectorClientAccept87(t, []string{"ES256"}, classical, pq).VerifyToken(v.Token)
		if vectorCode(err) != CodeAlgNotAllowed {
			t.Fatalf("%s unpinned got %v, want %s", v.Name, err, CodeAlgNotAllowed)
		}
	}
}

func vectorClientAccept87(t testing.TB, pin []string, classical, pq []byte) *Client {
	t.Helper()
	return New(Config{Issuer: vectorIssuer, Audience: []string{"vectors-api"}, Algorithms: pin, AcceptMLDSA87AgentTokens: true,
		HTTPClient: &http.Client{Transport: vectorTransport{classical: classical, pq: pq, missing: map[string]bool{}}}})
}

// An ML-DSA-44 or composite header never verifies under the ML-DSA-87 key, and the reverse.
func TestMLDSA87KeyNeverVerifiesAnotherAlgorithm(t *testing.T) {
	if !pqSupported {
		t.Skip("needs Go 1.27")
	}
	var doc tokens87
	readVector(t, "tokens.json", &doc)
	c := client87(t, true, []string{"ES256", algMLDSA44, algComposite})
	for _, v := range doc.Tokens {
		if v.Name != "mldsa44_valid" && v.Name != "composite_valid" {
			continue
		}
		// the same token, its header pointed at the ML-DSA-87 key
		_, err := c.VerifyToken(rekid(t, v.Token, "pq-87"))
		if vectorCode(err) != CodeAlgKeyMismatch {
			t.Fatalf("%s under the 87 key got %v, want %s", v.Name, err, CodeAlgKeyMismatch)
		}
	}
	// an ML-DSA-87 token pointed at the ML-DSA-44 key
	for _, v := range readTokens87(t) {
		if v.Name == "mldsa87_valid" {
			if _, err := c.VerifyToken(rekid(t, v.Token, "pq-44")); vectorCode(err) != CodeAlgKeyMismatch {
				t.Fatalf("87 token under the 44 key got %v, want %s", err, CodeAlgKeyMismatch)
			}
		}
	}
}

// rekid returns the token with the kid of its header replaced; the signature is left as it was.
func rekid(t testing.TB, token, kid string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var h map[string]any
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	h["kid"] = kid
	raw, _ = json.Marshal(h)
	parts[0] = base64.RawURLEncoding.EncodeToString(raw)
	return strings.Join(parts, ".")
}

// A classical key published under the kid of the ML-DSA-87 key never stands in for it.
func TestMLDSA87ClassicalKeyUnderTheSameKidIsNoKey(t *testing.T) {
	if !pqSupported {
		t.Skip("needs Go 1.27")
	}
	var classical struct {
		Keys []map[string]any `json:"keys"`
	}
	readVector(t, "jwks-classical.json", &classical)
	classical.Keys[0]["kid"] = "pq-87"
	classicalBody, _ := json.Marshal(classical)
	var pq struct {
		Keys []map[string]any `json:"keys"`
	}
	readVector(t, "jwks-pq-87.json", &pq)
	pq.Keys = pq.Keys[1:] // the ML-DSA-44 key only: no key under pq-87 in the PQ set
	pqBody, _ := json.Marshal(pq)
	c := vectorClientAccept87(t, []string{"ES256"}, classicalBody, pqBody)
	for _, v := range readTokens87(t) {
		if v.Name == "mldsa87_valid" {
			if _, err := c.VerifyToken(v.Token); vectorCode(err) != CodeUnknownKey {
				t.Fatalf("got %v, want %s", err, CodeUnknownKey)
			}
		}
	}
}

// The key set keeps an ML-DSA-87 key only in AKP form, of exactly 2592 bytes, without priv.
func TestParsePQKeysML87KeepsOnlyUsableKeys(t *testing.T) {
	if !pqSupported {
		t.Skip("needs Go 1.27")
	}
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	readVector(t, "jwks-pq-87.json", &set)
	good := set.Keys[0]
	pub := good["pub"].(string)
	raw, _ := base64.RawURLEncoding.DecodeString(pub)
	enc := base64.RawURLEncoding.EncodeToString
	mut := func(k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range good {
			m[a] = b
		}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	cases := map[string]map[string]any{
		"one byte short": mut("pub", enc(raw[:len(raw)-1])),
		"one byte long":  mut("pub", enc(append(append([]byte{}, raw...), 0))),
		"44 sized key":   mut("pub", enc(raw[:1312])),
		"private part":   mut("priv", "AAAA"),
		"wrong kty":      mut("kty", "OKP"),
		"no kid":         mut("kid", nil),
		"enc use":        mut("use", "enc"),
		"alg 65":         mut("alg", "ML-DSA-65"),
	}
	for name, k := range cases {
		body, _ := json.Marshal(map[string]any{"keys": []any{k}})
		if keys, err := parsePQKeys(body, true); err != nil || len(keys) != 0 {
			t.Errorf("%s: kept %d keys (%v)", name, len(keys), err)
		}
	}
	body, _ := json.Marshal(map[string]any{"keys": []any{good}})
	if keys, _ := parsePQKeys(body, true); len(keys) != 1 {
		t.Fatalf("good key: kept %d", len(keys))
	}
}

// The signature is exactly 4627 bytes (6170 base64url characters) and nothing else is padded or cut to it.
func TestMLDSA87SignatureSize(t *testing.T) {
	for _, v := range readTokens87(t) {
		if v.Name != "mldsa87_valid" {
			continue
		}
		sig := strings.Split(v.Token, ".")[2]
		if len(sig) != 6170 {
			t.Fatalf("signature is %d characters, want 6170", len(sig))
		}
		if mldsa87SignatureSize != 4627 || mldsa87PublicKeySize != 2592 {
			t.Fatal("sizes drifted from FIPS 204 ML-DSA-87")
		}
	}
}
