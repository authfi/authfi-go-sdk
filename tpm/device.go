package tpm

import "crypto"

// Device is the part of a TPM that enrolment uses. The real one is Open; tests use a fake.
type Device interface {
	// EK is the endorsement key the TPM holds, with its certificate when it has one.
	EK() (EK, error)
	// NewAK makes a restricted signing attestation key.
	NewAK() (AK, error)
	// LoadAK loads an attestation key from the blob Marshal returned; another TPM refuses it.
	LoadAK(blob []byte) (AK, error)
	// NewKey makes a non-exportable ECDSA P-256 key certified by ak, with qualifying data in the
	// certification.
	NewKey(ak AK, qualifying []byte) (Key, error)
	// LoadKey loads a key from the blob Marshal returned; another TPM refuses it.
	LoadKey(blob []byte) (Key, error)
	// Close releases the TPM.
	Close() error
}

// EK is a TPM's endorsement key: the PKIX DER public key and, when the TPM has them, the DER
// certificate and the intermediate certificates that lead to its issuer.
type EK struct {
	Public []byte
	Cert   []byte
	Chain  [][]byte
	// IssuerURLs are the CA Issuers addresses of the certificate, where its issuer can be fetched.
	IssuerURLs []string
}

// Params is what a TPM states about a key it made: the TPMT_PUBLIC and the creation data,
// attestation and signature that prove the key was made in the TPM.
type Params struct {
	Public            []byte
	CreateData        []byte
	CreateAttestation []byte
	CreateSignature   []byte
}

// AK is an attestation key in the TPM.
type AK interface {
	// Params states the key.
	Params() Params
	// Quote signs the nonce and the SHA-256 values of the PCRs at indices, as a TPM2_Quote does.
	Quote(nonce []byte, indices []int) (QuoteResult, error)
	// ActivateCredential recovers the secret a server sealed to this AK and the TPM's EK.
	ActivateCredential(credential, encryptedSecret []byte) ([]byte, error)
	// Marshal is the blob LoadAK takes. It is useless on another TPM.
	Marshal() ([]byte, error)
	// Close unloads the key.
	Close() error
}

// Key is a workload key in the TPM.
type Key interface {
	// Params states the key and its certification by the AK.
	Params() Params
	// Signer signs inside the TPM. ECDSA signatures are ASN.1 DER.
	Signer() crypto.Signer
	// Marshal is the blob LoadKey takes. It is useless on another TPM.
	Marshal() ([]byte, error)
	// Close unloads the key.
	Close() error
}

// QuoteResult is a TPM quote: the TPMS_ATTEST and its signature by the AK, with the PCR values
// it covers.
type QuoteResult struct {
	Quote     []byte
	Signature []byte
	PCRs      []PCRValue
}

// PCRValue is one PCR in a bank.
type PCRValue struct {
	Index  int
	Alg    string
	Digest []byte
}
