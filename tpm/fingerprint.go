package tpm

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Fingerprints are what the approver compares with the console: the SHA-256 of the PKIX DER EK
// public key, of the AK's TPMT_PUBLIC bytes, and the RFC 7638 thumbprint of the machine key.
type Fingerprints struct {
	EK  string
	AK  string
	Key string
}

// Fingerprint is the lower-case hex SHA-256 of b.
func Fingerprint(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Group writes a fingerprint in groups of four characters, the way the console shows it.
func Group(fp string) string {
	var b strings.Builder
	for i := 0; i < len(fp); i += 4 {
		if i > 0 {
			b.WriteByte(' ')
		}
		end := i + 4
		if end > len(fp) {
			end = len(fp)
		}
		b.WriteString(fp[i:end])
	}
	return b.String()
}
