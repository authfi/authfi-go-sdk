package agent

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// hsmSigner stands for a key in a device: it signs and shows its public half, and holds nothing
// the SDK can export. ECDSA answers ASN.1 DER, as a TPM or a PKCS#11 token does.
type hsmSigner struct {
	inner *ecdsa.PrivateKey
	calls int
}

func newHSMSigner(t *testing.T) *hsmSigner {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &hsmSigner{inner: k}
}

func (h *hsmSigner) Public() crypto.PublicKey { return h.inner.Public() }

func (h *hsmSigner) Sign(r io.Reader, digest []byte, o crypto.SignerOpts) ([]byte, error) {
	h.calls++
	if o.HashFunc() != crypto.SHA256 || len(digest) != sha256.Size {
		return nil, errors.New("hsm: ES256 signs a SHA-256 digest")
	}
	return h.inner.Sign(r, digest, o)
}

func TestNewKeyFromASignerSignsES256AsRawRS(t *testing.T) {
	s := newHSMSigner(t)
	k, err := NewKey(s, "")
	if err != nil {
		t.Fatal(err)
	}
	if k.Alg() != ES256 || k.KID() != k.Thumbprint() {
		t.Fatalf("alg %s kid %s", k.Alg(), k.KID())
	}
	for i := 0; i < 50; i++ { // DER lengths vary with leading zeros: raw r||s is always 64 bytes
		data := []byte("signing input " + string(rune('a'+i%26)))
		sig, err := k.sign(data)
		if err != nil {
			t.Fatal(err)
		}
		if len(sig) != 64 {
			t.Fatalf("signature is %d bytes, want raw r||s of 64", len(sig))
		}
		if !verifyRaw(k.PublicJWK(), ES256, data, sig) {
			t.Fatal("raw r||s does not verify as ES256")
		}
	}
	if s.calls != 50 {
		t.Fatalf("the signer was called %d times, want 50", s.calls)
	}
}

func TestNewKeyRefusesWhatTheAlgorithmsDoNotCover(t *testing.T) {
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := NewKey(p384, ""); err == nil {
		t.Fatal("a P-384 key is not ES256")
	}
	if _, err := NewKey(nil, ""); err == nil {
		t.Fatal("a nil signer must be refused")
	}
}

func TestSoftwareES256StillSignsRawRS(t *testing.T) {
	k := keyFor(t, ES256)
	sig, err := k.sign([]byte("x"))
	if err != nil || len(sig) != 64 || !verifyRaw(k.PublicJWK(), ES256, []byte("x"), sig) {
		t.Fatalf("software ES256: %v len %d", err, len(sig))
	}
}

func TestWriteFileRefusesAKeyThatCannotBeExported(t *testing.T) {
	k, err := NewKey(newHSMSigner(t), "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "k.pem")
	err = k.WriteFile(path)
	if err == nil || !strings.Contains(err.Error(), "cannot be exported") {
		t.Fatalf("want a clear refusal, got %v", err)
	}
	if _, serr := os.Stat(path); serr == nil {
		t.Fatal("a file was created for a key that cannot be exported")
	}
}

func TestWriteFileStillWritesASoftwareKey(t *testing.T) {
	k := keyFor(t, ES256)
	path := filepath.Join(t.TempDir(), "k.pem")
	if err := k.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	back, err := LoadKey(path, "")
	if err != nil || back.Thumbprint() != k.Thumbprint() {
		t.Fatalf("round trip: %v", err)
	}
}

func TestWithInstanceKeyMakesThatKeyTheInstanceAndDPoPKey(t *testing.T) {
	p := newInstPlatform(t)
	dev := newHSMSigner(t)
	key, err := NewKey(dev, "")
	if err != nil {
		t.Fatal(err)
	}
	p.kind, p.deviceJWK, p.deviceAlg = kindDevice, key.PublicJWK(), ES256
	ev, _ := DeviceEvidence(key)
	a := p.instanceWith(ev, WithInstanceKey(key))
	mustToken(t, a)

	sent := p.attests[0]["instance_key"].(map[string]any)
	if sent["x"] != key.PublicJWK()["x"] || sent["y"] != key.PublicJWK()["y"] {
		t.Fatalf("the instance announced another key than the one given: %v", sent)
	}
	if dk, _ := a.dpopKey(); dk != key {
		t.Fatal("the DPoP key is not the given key")
	}
	if dev.calls == 0 {
		t.Fatal("the proofs were not signed by the given signer")
	}
}

func TestWithInstanceKeyNilIsRefused(t *testing.T) {
	p := newInstPlatform(t)
	ev := KubernetesEvidence(t.TempDir() + "/missing")
	_, err := NewInstance(p.issuer(), testInstAgent, ev, Configuration{Version: 1, Digest: testCfgDigest}, WithInstanceKey(nil))
	if err == nil {
		t.Fatal("a nil instance key must be refused")
	}
}

func TestEnvEvidenceSourceBuildsTheTPMInstance(t *testing.T) {
	p := newInstPlatform(t)
	key, _ := NewKey(newHSMSigner(t), "")
	ev, _ := DeviceEvidence(key)
	var got string
	RegisterEnvEvidence(EnvTPMState, func(v string) (Evidence, *Key, error) { got = v; return ev, key, nil })
	t.Cleanup(func() { unregisterEnvEvidence(EnvTPMState) })

	env := map[string]string{"AUTHFI_ISSUER": p.issuer(), "AUTHFI_AGENT_ID": testInstAgent, EnvTPMState: "/var/lib/authfi/tpm",
		"AUTHFI_CONFIG_VERSION": "3", "AUTHFI_CONFIG_DIGEST": testCfgDigest}
	a, err := newInstanceFromLookup(envOf(env), func(string) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	if got != "/var/lib/authfi/tpm" || a.inst.key != key || a.inst.evidence.Kind() != "device" {
		t.Fatalf("source value %q, key %v", got, a.inst.key)
	}
}

func TestEnvTPMStateWithoutTheTPMModuleSaysWhatToImport(t *testing.T) {
	env := map[string]string{"AUTHFI_ISSUER": "https://a.example", "AUTHFI_AGENT_ID": testInstAgent, EnvTPMState: "/x",
		"AUTHFI_CONFIG_VERSION": "3", "AUTHFI_CONFIG_DIGEST": testCfgDigest}
	_, err := newInstanceFromLookup(envOf(env), func(string) bool { return false })
	if err == nil || !strings.Contains(err.Error(), "authfi-go-sdk/tpm") {
		t.Fatalf("want the import named, got %v", err)
	}
}

func TestEnvEvidenceBuilderReturningNothingIsRefused(t *testing.T) {
	RegisterEnvEvidence(EnvTPMState, func(string) (Evidence, *Key, error) { return nil, nil, nil })
	t.Cleanup(func() { unregisterEnvEvidence(EnvTPMState) })
	env := map[string]string{"AUTHFI_ISSUER": "https://a.example", "AUTHFI_AGENT_ID": testInstAgent, EnvTPMState: "/x",
		"AUTHFI_CONFIG_VERSION": "3", "AUTHFI_CONFIG_DIGEST": testCfgDigest}
	if _, err := newInstanceFromLookup(envOf(env), func(string) bool { return false }); err == nil || !strings.Contains(err.Error(), "returned no evidence") {
		t.Fatalf("a builder that returns no evidence or key must be refused: %v", err)
	}
}

func TestEnvTPMStateAndDeviceKeyFileTogetherAreRefused(t *testing.T) {
	key, _ := NewKey(newHSMSigner(t), "")
	ev, _ := DeviceEvidence(key)
	RegisterEnvEvidence(EnvTPMState, func(string) (Evidence, *Key, error) { return ev, key, nil })
	t.Cleanup(func() { unregisterEnvEvidence(EnvTPMState) })
	env := map[string]string{"AUTHFI_ISSUER": "https://a.example", "AUTHFI_AGENT_ID": testInstAgent, EnvTPMState: "/x",
		"AUTHFI_DEVICE_KEY_FILE": "/k", "AUTHFI_CONFIG_VERSION": "3", "AUTHFI_CONFIG_DIGEST": testCfgDigest}
	if _, err := newInstanceFromLookup(envOf(env), func(string) bool { return false }); err == nil {
		t.Fatal("two device evidences must be refused")
	}
}
