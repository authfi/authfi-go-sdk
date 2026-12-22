package tpm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"

	"github.com/authfi/authfi-go-sdk/agent"
)

// softwareProof is the ES256 signature, raw r||s in base64url, a software key makes over the
// enrolment challenge to show it holds the key.
func softwareProof(key *ecdsa.PrivateKey, challengeID, nonce string) (string, error) {
	h := sha256.Sum256(SoftwareMessage(challengeID, nonce))
	r, s, err := ecdsa.Sign(rand.Reader, key, h[:])
	if err != nil {
		return "", errors.New("tpm: the software key could not sign")
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return rawURL.EncodeToString(out), nil
}

func newSoftwareKey() (*agent.Key, *ecdsa.PrivateKey, error) {
	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, errors.New("tpm: no randomness for the software key")
	}
	k, err := agent.NewKey(pk, "")
	if err != nil {
		return nil, nil, err
	}
	return k, pk, nil
}

func (m *Machine) loadSoftware() error {
	k, err := agent.LoadKey(softwareKeyPath(m.dir), "")
	if err != nil {
		return err
	}
	return m.adoptKey(k)
}
