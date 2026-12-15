package authfi

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

// These tests run the vectors shared by every AuthFI SDK (testdata/pq, exported from kernel pqsig).

const vectorIssuer = "https://vectors.authfi.test"

type vectorToken struct {
	Name  string `json:"name"`
	Token string `json:"token"`
	Valid bool   `json:"valid"`
	Jwks  string `json:"jwks"`
}

func readVector(t testing.TB, name string, into any) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/pq/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if into != nil {
		if err := json.Unmarshal(raw, into); err != nil {
			t.Fatal(err)
		}
	}
	return raw
}

// vectorTransport answers the issuer's two key sets from the vector files; a path in missing answers 404.
type vectorTransport struct {
	classical, pq []byte
	missing       map[string]bool
}

func (v vectorTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	body, status := []byte(nil), http.StatusNotFound
	switch {
	case r.URL.Path == jwksPath && !v.missing[jwksPath]:
		body, status = v.classical, http.StatusOK
	case r.URL.Path == pqJWKSPath && !v.missing[pqJWKSPath]:
		body, status = v.pq, http.StatusOK
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(string(body))), Header: http.Header{}, Request: r}, nil
}

func vectorClient(t testing.TB, classical, pq []byte, missing ...string) *Client {
	t.Helper()
	return vectorClientPinned(t, vectorPin, classical, pq, missing...)
}

// vectorPin is the pin tokens.json is checked with.
var vectorPin = []string{"ES256", algMLDSA44, algComposite}

func vectorClientPinned(t testing.TB, pin []string, classical, pq []byte, missing ...string) *Client {
	t.Helper()
	m := map[string]bool{}
	for _, p := range missing {
		m[p] = true
	}
	return New(Config{Issuer: vectorIssuer, Audience: []string{"vectors-api"}, Algorithms: pin,
		HTTPClient: &http.Client{Transport: vectorTransport{classical: classical, pq: pq, missing: m}}})
}

func vectorCode(err error) string {
	if e, ok := err.(*Error); ok {
		return e.Code
	}
	return ""
}

// vectorCodes names the refusal a vector must produce where the rule is specific; every other
// invalid vector must simply be refused.
var vectorCodes = map[string]string{
	"mldsa44_tampered_payload":                CodeSignatureInvalid,
	"mldsa44_tampered_signature":              CodeSignatureInvalid,
	"mldsa44_truncated_signature":             CodeSignatureInvalid,
	"mldsa44_expired":                         CodeExpired,
	"mldsa44_wrong_key":                       CodeSignatureInvalid,
	"mldsa44_kid_not_in_pq_jwks":              CodeUnknownKey,
	"mldsa44_alg_names_composite_key":         CodeAlgKeyMismatch,
	"mldsa44_only_in_classical_jwks":          CodeKeySetUnavailable,
	"composite_tampered_payload":              CodeSignatureInvalid,
	"composite_bad_mldsa_half":                CodeSignatureInvalid,
	"composite_bad_ed25519_half":              CodeSignatureInvalid,
	"composite_mldsa_half_only":               CodeSignatureInvalid,
	"composite_ed25519_half_only":             CodeSignatureInvalid,
	"composite_halves_swapped":                CodeSignatureInvalid,
	"composite_expired":                       CodeExpired,
	"composite_unknown_kid":                   CodeUnknownKey,
	"composite_against_classical_only_key":    CodeUnknownKey,
	"composite_pq_jwks_unavailable":           CodeKeySetUnavailable,
	"composite_alg_names_mldsa_key":           CodeAlgKeyMismatch,
	"composite_header_with_pure_signature":    CodeSignatureInvalid,
	"mldsa44_header_with_composite_signature": CodeSignatureInvalid,
	"alg_none":                        CodeAlgNotAllowed,
	"alg_mldsa65_not_allowed":         CodeAlgNotAllowed,
	"alg_hs256":                       CodeAlgNotAllowed,
	"alg_lowercase":                   CodeAlgNotAllowed,
	"alg_composite_es256_not_allowed": CodeAlgNotAllowed,
	"composite_unknown_crit":          CodeCritNotSupported,
}

func TestSharedTokenVectors(t *testing.T) {
	var doc struct {
		Tokens []vectorToken `json:"tokens"`
	}
	readVector(t, "tokens.json", &doc)
	classical, pq := readVector(t, "jwks-classical.json", nil), readVector(t, "jwks-pq.json", nil)
	if len(doc.Tokens) < 30 {
		t.Fatalf("expected the full vector set, got %d tokens", len(doc.Tokens))
	}
	for _, v := range doc.Tokens {
		t.Run(v.Name, func(t *testing.T) {
			var missing []string
			if v.Jwks == "classical" {
				missing = []string{pqJWKSPath}
			}
			c := vectorClient(t, classical, pq, missing...)
			claims, err := c.VerifyToken(v.Token)
			if !pqSupported {
				if vectorCode(err) != CodeNotConfigured {
					t.Fatalf("a build without Go 1.27 must refuse a PQ pin as a configuration error, got %v", err)
				}
				return
			}
			if v.Valid {
				if err != nil || claims == nil || claims.Subject != "user-1" || claims.TenantID != "tenant-vectors-1" {
					t.Fatalf("valid vector refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("invalid vector accepted")
			}
			if want, ok := vectorCodes[v.Name]; ok && vectorCode(err) != want {
				t.Fatalf("code %q, want %q (%v)", vectorCode(err), want, err)
			}
		})
	}
}

type pinCase struct {
	Name   string   `json:"name"`
	Token  string   `json:"token"`
	Pin    []string `json:"pin"`
	Valid  bool     `json:"valid"`
	Reject string   `json:"reject"`
}

func pinningVectors(t testing.TB) (cases []pinCase, invalid []pinCase, classical []byte) {
	t.Helper()
	var doc struct {
		Extra       []json.RawMessage `json:"extra_classical_keys"`
		Cases       []pinCase         `json:"cases"`
		InvalidPins []pinCase         `json:"invalid_pins"`
	}
	readVector(t, "pinning.json", &doc)
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	readVector(t, "jwks-classical.json", &set)
	merged, _ := json.Marshal(map[string]any{"keys": append(set.Keys, doc.Extra...)})
	return doc.Cases, doc.InvalidPins, merged
}

// The app pins the algorithm: a token of any other one is refused whatever its signature, so an RS256
// token cannot downgrade an app pinned to composite.
func TestPinnedAlgorithmsAndDowngrade(t *testing.T) {
	cases, _, classical := pinningVectors(t)
	pq := readVector(t, "jwks-pq.json", nil)
	if len(cases) < 13 {
		t.Fatalf("expected the full pinning set, got %d", len(cases))
	}
	for _, v := range cases {
		t.Run(v.Name, func(t *testing.T) {
			pinsPQ := false
			for _, a := range v.Pin {
				pinsPQ = pinsPQ || isPQAlg(a)
			}
			c := vectorClientPinned(t, v.Pin, classical, pq)
			claims, err := c.VerifyToken(v.Token)
			if pinsPQ && !pqSupported {
				if vectorCode(err) != CodeNotConfigured {
					t.Fatalf("got %v", err)
				}
				return
			}
			if v.Valid {
				if err != nil || claims == nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if vectorCode(err) != CodeAlgNotAllowed {
				t.Fatalf("code %q, want %q (%v)", vectorCode(err), CodeAlgNotAllowed, err)
			}
		})
	}
}

func TestInvalidPinsAreConfigurationErrors(t *testing.T) {
	_, invalid, classical := pinningVectors(t)
	if len(invalid) != 3 {
		t.Fatalf("want 3 invalid pins, got %d", len(invalid))
	}
	for _, v := range invalid {
		c := vectorClientPinned(t, v.Pin, classical, nil)
		if err := c.Validate(); vectorCode(err) != CodeNotConfigured {
			t.Errorf("%s: pin %v gave %v", v.Name, v.Pin, err)
		}
		if _, err := c.VerifyToken("a.b.c"); vectorCode(err) != CodeNotConfigured {
			t.Errorf("%s: verification must fail closed, got %v", v.Name, err)
		}
	}
}

// A valid composite or ML-DSA token is refused when the issuer publishes its PQ keys in the classical key set:
// PQ keys are read from the PQ key set only, so a classical key set cannot supply or shadow one.
func TestPQKeysInTheClassicalSetAreIgnored(t *testing.T) {
	var doc struct {
		Tokens []vectorToken `json:"tokens"`
	}
	readVector(t, "tokens.json", &doc)
	pq := readVector(t, "jwks-pq.json", nil)
	for _, v := range doc.Tokens {
		if v.Name != "composite_valid" && v.Name != "mldsa44_valid" {
			continue
		}
		c := vectorClient(t, pq, pq, pqJWKSPath) // PQ keys served only from the classical URL
		if _, err := c.VerifyToken(v.Token); err == nil {
			t.Fatalf("%s accepted from the classical key set", v.Name)
		}
	}
}

func TestParsePQKeySetKeepsOnlyUsableKeys(t *testing.T) {
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	readVector(t, "jwks-pq.json", &set)
	good := set.Keys
	mut := func(i int, k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range good[i] {
			m[a] = b
		}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	short := good[0]["pub"].(string)[:100]
	cases := map[string]map[string]any{
		"private part present": mut(0, "priv", "AAAA"),
		"wrong kty":            mut(0, "kty", "OKP"),
		"alg ML-DSA-65":        mut(0, "alg", "ML-DSA-65"),
		"key too short":        mut(0, "pub", short),
		"composite key as 44":  mut(1, "alg", "ML-DSA-44"),
		"no kid":               mut(0, "kid", nil),
		"enc use":              mut(0, "use", "enc"),
		"bad base64":           mut(0, "pub", "!!!"),
	}
	for name, k := range cases {
		body, _ := json.Marshal(map[string]any{"keys": []any{k}})
		keys, err := parsePQKeySet(body)
		if err != nil || len(keys) != 0 {
			t.Errorf("%s: kept %d keys (%v)", name, len(keys), err)
		}
	}
	body, _ := json.Marshal(map[string]any{"keys": good})
	if keys, err := parsePQKeySet(body); err != nil || len(keys) != 2 && pqSupported {
		t.Fatalf("good set: %d keys, %v", len(keys), err)
	}
}
