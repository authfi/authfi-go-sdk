// Package fake is a TPM and a platform for tests of the tpm module. The TPM keeps the properties
// enrolment relies on: a key blob loads only on the TPM that made it, a key cannot be exported,
// and a credential opens only for the TPM that holds both the EK and the AK. The platform serves
// the three enrolment doors of the wire contract.
package fake

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"

	"github.com/authfi/authfi-go-sdk/tpm"
)

// TPM is a fake device. Make one with NewTPM.
type TPM struct {
	ek      *rsa.PrivateKey
	storage cipher.AEAD
	// TamperQualifying changes the qualifying data the key is certified with, as a client that
	// reuses an old certification would.
	TamperQualifying func([]byte) []byte
	// Closed counts Close calls.
	Closed int
	// Cert and IssuerURLs are the EK certificate the TPM reports, and where its issuer is.
	Cert       []byte
	IssuerURLs []string
	// Quotes counts quotes made.
	Quotes int
}

// NewTPM makes a TPM with its own endorsement key and storage key.
func NewTPM() *TPM {
	ek, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	b, _ := aes.NewCipher(k)
	g, _ := cipher.NewGCM(b)
	return &TPM{ek: ek, storage: g}
}

// EKPublic is the PKIX DER of the endorsement key.
func (t *TPM) EKPublic() []byte {
	der, _ := x509.MarshalPKIXPublicKey(&t.ek.PublicKey)
	return der
}

// EK implements tpm.Device.
func (t *TPM) EK() (tpm.EK, error) {
	return tpm.EK{Public: t.EKPublic(), Cert: t.Cert, IssuerURLs: t.IssuerURLs}, nil
}

// Close implements tpm.Device.
func (t *TPM) Close() error { t.Closed++; return nil }

func (t *TPM) seal(plain []byte) []byte {
	nonce := make([]byte, t.storage.NonceSize())
	_, _ = rand.Read(nonce)
	return t.storage.Seal(nonce, nonce, plain, nil)
}

func (t *TPM) unseal(blob []byte) ([]byte, error) {
	n := t.storage.NonceSize()
	if len(blob) <= n {
		return nil, errors.New("fake: bad blob")
	}
	return t.storage.Open(nil, blob[:n], blob[n:], nil)
}

// NewAK implements tpm.Device.
func (t *TPM) NewAK() (tpm.AK, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &ak{t: t, key: k}, nil
}

// LoadAK implements tpm.Device.
func (t *TPM) LoadAK(blob []byte) (tpm.AK, error) {
	der, err := t.unseal(blob)
	if err != nil {
		return nil, errors.New("fake: not this TPM's blob")
	}
	k, err := x509.ParseECPrivateKey(der)
	if err != nil {
		return nil, err
	}
	return &ak{t: t, key: k}, nil
}

// NewKey implements tpm.Device.
func (t *TPM) NewKey(a tpm.AK, qualifying []byte) (tpm.Key, error) {
	ka, ok := a.(*ak)
	if !ok || ka.t != t {
		return nil, errors.New("fake: the AK is not in this TPM")
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	if t.TamperQualifying != nil {
		qualifying = t.TamperQualifying(qualifying)
	}
	pub, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	att := append(append([]byte("certify\n"), qualifying...), sha256Sum(pub)...)
	h := sha256.Sum256(att)
	sig, err := ecdsa.SignASN1(rand.Reader, ka.key, h[:])
	if err != nil {
		return nil, err
	}
	return &key{t: t, priv: k, params: tpm.Params{Public: pub, CreateAttestation: att, CreateSignature: sig}}, nil
}

// LoadKey implements tpm.Device.
func (t *TPM) LoadKey(blob []byte) (tpm.Key, error) {
	der, err := t.unseal(blob)
	if err != nil {
		return nil, errors.New("fake: not this TPM's blob")
	}
	k, err := x509.ParseECPrivateKey(der)
	if err != nil {
		return nil, err
	}
	pub, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return &key{t: t, priv: k, params: tpm.Params{Public: pub}}, nil
}

func sha256Sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

type ak struct {
	t   *TPM
	key *ecdsa.PrivateKey
}

func (a *ak) Params() tpm.Params {
	pub, _ := x509.MarshalPKIXPublicKey(&a.key.PublicKey)
	return tpm.Params{Public: pub, CreateData: []byte("create-data"), CreateAttestation: []byte("create-attestation"), CreateSignature: []byte("create-signature")}
}

func (a *ak) ActivateCredential(credential, encryptedSecret []byte) ([]byte, error) {
	label := sha256Sum(a.Params().Public)
	secret, err := rsa.DecryptOAEP(sha256.New(), nil, a.t.ek, credential, label)
	if err != nil {
		return nil, errors.New("fake: the credential is not for this EK and AK")
	}
	if string(encryptedSecret) != "wrapped" {
		return nil, errors.New("fake: bad encrypted secret")
	}
	return secret, nil
}

// PCRValue is the value the fake holds in a PCR.
func PCRValue(i int) []byte { return sha256Sum([]byte(fmt.Sprintf("pcr-%d", i))) }

func (a *ak) Quote(nonce []byte, indices []int) (tpm.QuoteResult, error) {
	a.t.Quotes++
	att := append([]byte("quote\n"), nonce...)
	out := tpm.QuoteResult{}
	for _, i := range indices {
		att = append(att, fmt.Sprintf("\n%d", i)...)
		out.PCRs = append(out.PCRs, tpm.PCRValue{Index: i, Alg: "sha256", Digest: PCRValue(i)})
	}
	h := sha256.Sum256(att)
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, h[:])
	if err != nil {
		return out, err
	}
	out.Quote, out.Signature = att, sig
	return out, nil
}

func (a *ak) Marshal() ([]byte, error) {
	der, _ := x509.MarshalECPrivateKey(a.key)
	return a.t.seal(der), nil
}

func (a *ak) Close() error { return nil }

type key struct {
	t      *TPM
	priv   *ecdsa.PrivateKey
	params tpm.Params
}

func (k *key) Params() tpm.Params { return k.params }
func (k *key) Marshal() ([]byte, error) {
	der, _ := x509.MarshalECPrivateKey(k.priv)
	return k.t.seal(der), nil
}
func (k *key) Close() error          { return nil }
func (k *key) Signer() crypto.Signer { return signer{k.priv} }

// signer hides the private key behind crypto.Signer: ECDSA answers ASN.1 DER.
type signer struct{ k *ecdsa.PrivateKey }

func (s signer) Public() crypto.PublicKey { return s.k.Public() }
func (s signer) Sign(r io.Reader, digest []byte, o crypto.SignerOpts) ([]byte, error) {
	return s.k.Sign(r, digest, o)
}
