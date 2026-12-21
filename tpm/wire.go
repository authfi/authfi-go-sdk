package tpm

import (
	"crypto/sha256"
	"encoding/base64"
)

// The wire forms of the enrolment doors (design Appendix A). Binary fields are standard base64.

type wireParams struct {
	Public            []byte `json:"public"`
	CreateData        []byte `json:"create_data"`
	CreateAttestation []byte `json:"create_attestation"`
	CreateSignature   []byte `json:"create_signature"`
}

func toWire(p Params) wireParams {
	return wireParams{p.Public, p.CreateData, p.CreateAttestation, p.CreateSignature}
}

type beginTPM struct {
	EKPublic []byte     `json:"ek_public"`
	EKCert   []byte     `json:"ek_cert,omitempty"`
	EKChain  [][]byte   `json:"ek_chain,omitempty"`
	AK       wireParams `json:"ak"`
}

type beginRequest struct {
	Token       string            `json:"token"`
	Hostname    string            `json:"hostname"`
	OS          string            `json:"os"`
	TPM         *beginTPM         `json:"tpm,omitempty"`
	SoftwareKey map[string]string `json:"software_key,omitempty"`
}

type beginReply struct {
	ChallengeID     string `json:"challenge_id"`
	Nonce           string `json:"nonce"`
	Credential      []byte `json:"credential"`
	EncryptedSecret []byte `json:"encrypted_secret"`
	ExpiresIn       int    `json:"expires_in"`
	QuoteRequired   bool   `json:"quote_required"`
	PCRIndices      []int  `json:"pcr_indices"`
}

type wirePCR struct {
	Index  int    `json:"index"`
	Alg    string `json:"alg"`
	Digest []byte `json:"digest"`
}

type wireQuote struct {
	Quote     []byte    `json:"quote"`
	Signature []byte    `json:"signature"`
	PCRs      []wirePCR `json:"pcrs"`
}

type finishRequest struct {
	ChallengeID   string      `json:"challenge_id"`
	Secret        []byte      `json:"secret,omitempty"`
	Key           *wireParams `json:"key,omitempty"`
	Quote         *wireQuote  `json:"quote,omitempty"`
	SoftwareProof string      `json:"software_proof,omitempty"`
}

type finishReply struct {
	MachineID    string `json:"machine_id"`
	State        string `json:"state"`
	Custody      string `json:"custody"`
	EKTrust      string `json:"ek_trust"`
	EKSHA256     string `json:"ek_sha256"`
	AKSHA256     string `json:"ak_sha256"`
	KeyJKT       string `json:"key_jkt"`
	StatusSecret string `json:"status_secret"`
}

type statusRequest struct {
	MachineID    string `json:"machine_id"`
	StatusSecret string `json:"status_secret"`
}

type statusReply struct {
	State          string `json:"state"`
	Custody        string `json:"custody"`
	DecisionReason string `json:"decision_reason"`
}

const (
	qualifyingPrefix = "authfi-tpm-enrol/1\n"
	softwarePrefix   = "authfi-machine-enrol/1\n"
)

// Qualifying is the data the AK certification of the workload key carries:
// SHA-256 of "authfi-tpm-enrol/1\n" + challenge_id + "\n" + nonce, the nonce as the b64url text
// the platform sent.
func Qualifying(challengeID, nonce string) []byte {
	sum := sha256.Sum256([]byte(qualifyingPrefix + challengeID + "\n" + nonce))
	return sum[:]
}

// SoftwareMessage is the bytes a software key signs to enrol.
func SoftwareMessage(challengeID, nonce string) []byte {
	return []byte(softwarePrefix + challengeID + "\n" + nonce)
}

var rawURL = base64.RawURLEncoding
