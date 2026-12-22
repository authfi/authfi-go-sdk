package tpm

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"runtime"

	"github.com/google/go-attestation/attest"
)

// ErrNoTPM is returned when the platform has no TPM this module can use.
var ErrNoTPM = errors.New("tpm: no TPM on this platform")

// Open opens the machine's TPM 2.0: /dev/tpmrm0 on Linux, falling back to /dev/tpm0, and TBS on
// Windows. Other platforms return ErrNoTPM.
func Open() (Device, error) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		return nil, ErrNoTPM
	}
	t, err := attest.OpenTPM(nil)
	if err != nil {
		return nil, fmt.Errorf("%w: it could not be opened (is it present and are you allowed to use it?): %v", ErrNoTPM, err)
	}
	return &attestDevice{t: t}, nil
}

// OpenChannel opens a TPM 2.0 behind a command channel, such as a simulator.
func OpenChannel(ch attest.CommandChannelTPM20) (Device, error) {
	t, err := attest.OpenTPM(&attest.OpenConfig{CommandChannel: ch})
	if err != nil {
		return nil, fmt.Errorf("tpm: the command channel could not be opened: %w", err)
	}
	return &attestDevice{t: t}, nil
}

type attestDevice struct{ t *attest.TPM }

func (d *attestDevice) Close() error { return d.t.Close() }

func (d *attestDevice) chosenEK() (attest.EK, error) {
	eks, err := d.t.EKs()
	if err != nil {
		return attest.EK{}, fmt.Errorf("tpm: the endorsement key could not be read: %w", err)
	}
	if len(eks) == 0 {
		return attest.EK{}, errors.New("tpm: the TPM reports no endorsement key")
	}
	for _, ek := range eks {
		if ek.Certificate != nil {
			return ek, nil
		}
	}
	return eks[0], nil
}

func (d *attestDevice) EK() (EK, error) {
	ek, err := d.chosenEK()
	if err != nil {
		return EK{}, err
	}
	pub, err := x509.MarshalPKIXPublicKey(ek.Public)
	if err != nil {
		return EK{}, errors.New("tpm: the endorsement key could not be encoded")
	}
	out := EK{Public: pub}
	if ek.Certificate != nil {
		out.Cert = ek.Certificate.Raw
		out.IssuerURLs = ek.Certificate.IssuingCertificateURL
	}
	return out, nil
}

func (d *attestDevice) NewAK() (AK, error) {
	ak, err := d.t.NewAK(&attest.AKConfig{})
	if err != nil {
		return nil, fmt.Errorf("tpm: the attestation key could not be made: %w", err)
	}
	return &attestAK{d: d, ak: ak}, nil
}

func (d *attestDevice) LoadAK(blob []byte) (AK, error) {
	ak, err := d.t.LoadAK(blob)
	if err != nil {
		return nil, errors.New("tpm: the attestation key could not be loaded: it belongs to another TPM or the state is damaged")
	}
	return &attestAK{d: d, ak: ak}, nil
}

func (d *attestDevice) NewKey(ak AK, qualifying []byte) (Key, error) {
	a, ok := ak.(*attestAK)
	if !ok {
		return nil, errors.New("tpm: the attestation key is not from this device")
	}
	k, err := d.t.NewKey(a.ak, &attest.KeyConfig{Algorithm: attest.ECDSA, Size: 256, QualifyingData: qualifying})
	if err != nil {
		return nil, fmt.Errorf("tpm: the workload key could not be made: %w", err)
	}
	return newAttestKey(k)
}

func (d *attestDevice) LoadKey(blob []byte) (Key, error) {
	k, err := d.t.LoadKey(blob)
	if err != nil {
		return nil, errors.New("tpm: the key could not be loaded: it belongs to another TPM or the state is damaged")
	}
	return newAttestKey(k)
}

type attestAK struct {
	d  *attestDevice
	ak *attest.AK
}

func (a *attestAK) Params() Params {
	p := a.ak.AttestationParameters()
	return Params{Public: p.Public, CreateData: p.CreateData, CreateAttestation: p.CreateAttestation, CreateSignature: p.CreateSignature}
}

func (a *attestAK) ActivateCredential(credential, encryptedSecret []byte) ([]byte, error) {
	ek, err := a.d.chosenEK()
	if err != nil {
		return nil, err
	}
	secret, err := a.ak.ActivateCredentialWithEK(a.d.t, attest.EncryptedCredential{Credential: credential, Secret: encryptedSecret}, ek)
	if err != nil {
		return nil, errors.New("tpm: the TPM did not activate the credential")
	}
	return secret, nil
}

func (a *attestAK) Quote(nonce []byte, indices []int) (QuoteResult, error) {
	q, err := a.ak.QuotePCRs(a.d.t, nonce, attest.HashSHA256, indices)
	if err != nil {
		return QuoteResult{}, errors.New("tpm: the TPM could not quote the PCRs")
	}
	pcrs, err := a.d.t.PCRs(attest.HashSHA256)
	if err != nil {
		return QuoteResult{}, errors.New("tpm: the PCRs could not be read")
	}
	out := QuoteResult{Quote: q.Quote, Signature: q.Signature}
	for _, p := range pcrs {
		for _, i := range indices {
			if p.Index == i {
				out.PCRs = append(out.PCRs, PCRValue{Index: p.Index, Alg: "sha256", Digest: p.Digest})
			}
		}
	}
	return out, nil
}

func (a *attestAK) Marshal() ([]byte, error) {
	b, err := a.ak.Marshal()
	if err != nil {
		return nil, errors.New("tpm: the attestation key could not be saved")
	}
	return b, nil
}

func (a *attestAK) Close() error { return a.ak.Close(a.d.t) }

type attestKey struct {
	k      *attest.Key
	signer crypto.Signer
}

func newAttestKey(k *attest.Key) (*attestKey, error) {
	priv, err := k.Private(k.Public())
	if err != nil {
		return nil, errors.New("tpm: the key cannot sign")
	}
	s, ok := priv.(crypto.Signer)
	if !ok {
		return nil, errors.New("tpm: the key cannot sign")
	}
	return &attestKey{k: k, signer: s}, nil
}

func (k *attestKey) Params() Params {
	p := k.k.CertificationParameters()
	return Params{Public: p.Public, CreateData: p.CreateData, CreateAttestation: p.CreateAttestation, CreateSignature: p.CreateSignature}
}

func (k *attestKey) Signer() crypto.Signer { return k.signer }

func (k *attestKey) Marshal() ([]byte, error) {
	b, err := k.k.Marshal()
	if err != nil {
		return nil, errors.New("tpm: the key could not be saved")
	}
	return b, nil
}

func (k *attestKey) Close() error { return k.k.Close() }
