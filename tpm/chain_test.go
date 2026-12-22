package tpm_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/authfi/authfi-go-sdk/tpm"
	"github.com/authfi/authfi-go-sdk/tpm/internal/fake"
)

type pkiCert struct {
	der []byte
	key *ecdsa.PrivateKey
	crt *x509.Certificate
}

// issue makes a certificate for name signed by parent (self-signed when nil), naming issuerURL as
// where its issuer is.
func issue(t *testing.T, name string, parent *pkiCert, issuerURL string) *pkiCert {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	if issuerURL != "" {
		tmpl.IssuingCertificateURL = []string{issuerURL}
	}
	signer, issuer := key, tmpl
	if parent != nil {
		signer, issuer = parent.key, parent.crt
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	crt, _ := x509.ParseCertificate(der)
	return &pkiCert{der: der, key: key, crt: crt}
}

func beginChain(t *testing.T, p *fake.Platform) [][]byte {
	t.Helper()
	var req struct {
		TPM struct {
			EKChain [][]byte `json:"ek_chain"`
		} `json:"tpm"`
	}
	if err := json.Unmarshal(p.Bodies["begin"][0], &req); err != nil {
		t.Fatal(err)
	}
	return req.TPM.EKChain
}

func enrolWithEK(t *testing.T, dev *fake.TPM, mod func(*tpm.EnrolConfig)) (*fake.Platform, []string, error) {
	t.Helper()
	p := fake.NewPlatform(t, tok)
	cfg := enrolCfg(p, dev, t.TempDir())
	cfg.NoWait = true
	var warnings []string
	cfg.OnWarning = func(s string) { warnings = append(warnings, s) }
	if mod != nil {
		mod(&cfg)
	}
	m, err := tpm.Enrol(context.Background(), cfg)
	if err == nil {
		m.Close()
	}
	return p, warnings, err
}

func TestTheEKCertificatesIntermediatesAreFetchedAndSent(t *testing.T) {
	var hits int32
	var inter, root *pkiCert
	mux := http.NewServeMux()
	mux.HandleFunc("/inter.cer", func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&hits, 1); w.Write(inter.der) })
	mux.HandleFunc("/root.cer", func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&hits, 1); w.Write(root.der) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	root = issue(t, "root", nil, "")
	inter = issue(t, "inter", root, srv.URL+"/root.cer")
	leaf := issue(t, "ek", inter, srv.URL+"/inter.cer")
	dev := fake.NewTPM()
	dev.Cert, dev.IssuerURLs = leaf.der, leaf.crt.IssuingCertificateURL

	p, warns, err := enrolWithEK(t, dev, nil)
	if err != nil {
		t.Fatal(err)
	}
	chain := beginChain(t, p)
	if len(chain) != 1 || string(chain[0]) != string(inter.der) || hits != 2 || len(warns) != 0 {
		t.Fatalf("chain %d hits %d warnings %v: the intermediate is sent and the self-signed root is not", len(chain), hits, warns)
	}
}

func TestNoChainFetchAndGivenIntermediates(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&hits, 1) }))
	defer srv.Close()
	root := issue(t, "root", nil, "")
	inter := issue(t, "inter", root, "")
	dev := fake.NewTPM()
	dev.Cert, dev.IssuerURLs = []byte("leaf"), []string{srv.URL + "/x"}

	file := filepath.Join(t.TempDir(), "chain.pem")
	pemBytes := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: inter.der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.der})...)
	_ = os.WriteFile(file, pemBytes, 0o600)
	p, _, err := enrolWithEK(t, dev, func(c *tpm.EnrolConfig) {
		c.NoChainFetch, c.EKChainFile, c.EKChain = true, file, [][]byte{inter.der}
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := beginChain(t, p); len(got) != 3 || hits != 0 {
		t.Fatalf("chain %d, %d fetches: given intermediates are sent and nothing is fetched when disabled", len(got), hits)
	}
}

func TestAFileThatIsNotACertificateIsRefused(t *testing.T) {
	file := filepath.Join(t.TempDir(), "bad")
	_ = os.WriteFile(file, []byte("not a certificate"), 0o600)
	if _, _, err := enrolWithEK(t, fake.NewTPM(), func(c *tpm.EnrolConfig) { c.EKChainFile = file }); err == nil {
		t.Fatal("refused")
	}
	if _, _, err := enrolWithEK(t, fake.NewTPM(), func(c *tpm.EnrolConfig) { c.EKChainFile = filepath.Join(t.TempDir(), "missing") }); err == nil {
		t.Fatal("refused")
	}
}

// fetchCase enrols with a leaf whose issuer address is url and returns what was sent and warned.
func fetchCase(t *testing.T, url string, mod func(*tpm.EnrolConfig)) ([][]byte, []string) {
	t.Helper()
	dev := fake.NewTPM()
	dev.Cert, dev.IssuerURLs = []byte("leaf"), []string{url}
	p, warns, err := enrolWithEK(t, dev, mod)
	if err != nil {
		t.Fatalf("a chain that cannot be fetched must not stop enrolment: %v", err)
	}
	return beginChain(t, p), warns
}

func TestAnOversizeIssuerCertificateIsNotSent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(make([]byte, 64<<10+1)) }))
	defer srv.Close()
	chain, warns := fetchCase(t, srv.URL+"/big.cer?token=SECRETQ", nil)
	if len(chain) != 0 || len(warns) != 1 || !strings.Contains(warns[0], "larger than") {
		t.Fatalf("%d %v", len(chain), warns)
	}
	if strings.Contains(strings.Join(warns, " "), "SECRETQ") || strings.Contains(warns[0], "?") {
		t.Fatalf("a query string reached a warning: %v", warns)
	}
}

func TestARedirectToAnotherHostIsNotFollowed(t *testing.T) {
	var other int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&other, 1) }))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/inner?k=SECRETQ", http.StatusFound)
	}))
	defer srv.Close()
	chain, warns := fetchCase(t, srv.URL+"/a.cer", nil)
	if len(chain) != 0 || other != 0 || len(warns) != 1 || strings.Contains(warns[0], "SECRETQ") {
		t.Fatalf("%d other=%d %v", len(chain), other, warns)
	}
}

func TestARedirectWithinTheHostIsFollowed(t *testing.T) {
	root := issue(t, "root", nil, "")
	inter := issue(t, "inter", root, "")
	mux := http.NewServeMux()
	mux.HandleFunc("/old", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/new", http.StatusFound) })
	mux.HandleFunc("/new", func(w http.ResponseWriter, r *http.Request) { w.Write(inter.der) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	if chain, _ := fetchCase(t, srv.URL+"/old", nil); len(chain) != 1 {
		t.Fatalf("%d", len(chain))
	}
}

func TestASlowIssuerTimesOut(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	start := time.Now()
	chain, warns := fetchCase(t, srv.URL+"/slow.cer", func(c *tpm.EnrolConfig) { c.ChainFetchTimeout = 150 * time.Millisecond })
	if len(chain) != 0 || len(warns) != 1 || !strings.Contains(warns[0], "timed out") || time.Since(start) > 3*time.Second {
		t.Fatalf("%d %v %v", len(chain), warns, time.Since(start))
	}
}

func TestOnlyHTTPAndHTTPSIssuerAddressesAreFetched(t *testing.T) {
	for _, u := range []string{"file:///etc/passwd", "ftp://example.com/x", "ldap://example.com/cn=x", "http://user:pw@example.com/x"} {
		chain, warns := fetchCase(t, u, nil)
		if len(chain) != 0 || len(warns) != 1 {
			t.Fatalf("%s: %d %v", u, len(chain), warns)
		}
	}
}

func TestAtMostFourCertificatesAreCollectedAndALoopEnds(t *testing.T) {
	var certs [6]*pkiCert
	var srv *httptest.Server
	mux := http.NewServeMux()
	srv = httptest.NewServer(mux)
	defer srv.Close()
	root := issue(t, "root", nil, "")
	parent := root
	for i := 5; i >= 0; i-- {
		next := ""
		if i > 0 {
			next = srv.URL + "/c" + string(rune('0'+i-1))
		}
		certs[i] = issue(t, "i"+string(rune('0'+i)), parent, next)
		parent = certs[i]
	}
	for i := range certs {
		i := i
		mux.HandleFunc("/c"+string(rune('0'+i)), func(w http.ResponseWriter, r *http.Request) { w.Write(certs[i].der) })
	}
	chain, _ := fetchCase(t, srv.URL+"/c5", nil)
	if len(chain) != 4 {
		t.Fatalf("%d certificates collected, the bound is 4", len(chain))
	}

	var loopDER []byte
	lsrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(loopDER) }))
	defer lsrv.Close()
	self := lsrv.URL + "/me"
	loopDER = issue(t, "loop", issue(t, "root2", nil, ""), self).der
	if chain, _ := fetchCase(t, self, nil); len(chain) != 1 {
		t.Fatalf("a certificate that names itself is taken once, got %d", len(chain))
	}
}
