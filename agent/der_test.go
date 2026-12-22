package agent

import (
	"bytes"
	"crypto/elliptic"
	"encoding/asn1"
	"math/big"
	"testing"
)

func derSeq(t *testing.T, vals ...any) []byte {
	t.Helper()
	b, err := asn1.Marshal(vals)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDERToRawES256EveryEdge(t *testing.T) {
	n := elliptic.P256().Params().N
	one, big256 := big.NewInt(1), new(big.Int).Lsh(big.NewInt(1), 256)
	nm1 := new(big.Int).Sub(n, one)
	valid := derSeq(t, one, nm1)
	cases := []struct {
		name string
		der  []byte
		ok   bool
	}{
		{"r=1 s=n-1", valid, true},
		{"short r and s", derSeq(t, big.NewInt(255), big.NewInt(256)), true},
		{"high bit set needs a leading zero", derSeq(t, new(big.Int).Lsh(one, 255), new(big.Int).Lsh(one, 255)), true},
		{"zero r", derSeq(t, big.NewInt(0), one), false},
		{"zero s", derSeq(t, one, big.NewInt(0)), false},
		{"negative r", derSeq(t, big.NewInt(-5), one), false},
		{"negative s", derSeq(t, one, big.NewInt(-5)), false},
		{"r = n", derSeq(t, n, one), false},
		{"s = n", derSeq(t, one, n), false},
		{"r above n", derSeq(t, new(big.Int).Add(n, one), one), false},
		{"257 bit s", derSeq(t, one, big256), false},
		{"three elements", derSeq(t, one, one, one), false},
		{"one element", derSeq(t, one), false},
		{"trailing data", append(append([]byte{}, valid...), 0), false},
		{"trailing data inside the sequence", []byte{0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00}, false},
		{"non minimal integer", []byte{0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01}, false},
		{"raw 64 bytes", bytes.Repeat([]byte{1}, 64), false},
		{"empty", nil, false},
		{"primitive sequence tag", []byte{0x10, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}, false},
		{"not a sequence", []byte{0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}, false},
		{"integers not integers", []byte{0x30, 0x06, 0x04, 0x01, 0x01, 0x04, 0x01, 0x01}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := derToRawES256(c.der)
			if (err == nil) != c.ok {
				t.Fatalf("ok=%v err=%v", c.ok, err)
			}
			if c.ok && len(got) != 64 {
				t.Fatalf("%d bytes", len(got))
			}
		})
	}
	raw, _ := derToRawES256(valid)
	if new(big.Int).SetBytes(raw[:32]).Cmp(one) != 0 || new(big.Int).SetBytes(raw[32:]).Cmp(nm1) != 0 {
		t.Fatal("r||s do not round trip")
	}
}
