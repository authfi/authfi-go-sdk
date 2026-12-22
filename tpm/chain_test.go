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

var proxyHits int32

func TestMain(m *testing.M) {
	restore := tpm.AllowLoopbackForTests(true) // the fakes below listen on 127.0.0.1
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&proxyHits, 1) }))
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"} {
		os.Setenv(k, proxy.URL)
	}
	code := m.Run()
	proxy.Close()
	restore()
	os.Exit(code)
}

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

// --- where an issuer may be fetched from ---

func TestAddressPolicy(t *testing.T) {
	always := []string{"168.63.129.16", "100.100.100.200", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::1", "64:ff9b:1:ffff::1", "2002:a9fe:a9fe::1", "2001:0:4136:e378::1", "192.0.0.192", "127.0.0.1", "::1", "169.254.169.254", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "fe80::1", "fd00:ec2::254", "::ffff:127.0.0.1", "0.1.2.3"}
	private := []string{"10.0.0.1", "192.168.1.1", "172.16.0.1", "172.31.255.255", "fd12::1", "100.64.0.1"}
	public := []string{"8.8.8.8", "2001:4860:4860::8888", "172.32.0.1"}
	restore := tpm.AllowLoopbackForTests(false)
	defer restore()
	for _, ip := range always {
		if !tpm.BlockedChainAddr(ip, false) || !tpm.BlockedChainAddr(ip, true) {
			t.Errorf("%s is never fetched", ip)
		}
	}
	for _, ip := range private {
		if !tpm.BlockedChainAddr(ip, false) || tpm.BlockedChainAddr(ip, true) {
			t.Errorf("%s is fetched only with AllowPrivateAIA", ip)
		}
	}
	for _, ip := range public {
		if tpm.BlockedChainAddr(ip, false) {
			t.Errorf("%s is public", ip)
		}
	}
}

func TestLoopbackIsNeverDialledEvenByName(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&hits, 1) }))
	defer srv.Close()
	restore := tpm.AllowLoopbackForTests(false)
	defer restore()
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	for _, host := range []string{"127.0.0.1", "localhost", "[::1]"} {
		chain, warns := fetchCase(t, "http://"+host+":"+port+"/x", func(c *tpm.EnrolConfig) { c.AllowPrivateAIA = true })
		if len(chain) != 0 || hits != 0 || len(warns) != 1 {
			t.Fatalf("%s: chain %d hits %d warnings %v: the connection must be refused at dial time", host, len(chain), hits, warns)
		}
	}
}

func TestRedirectCountIsBounded(t *testing.T) {
	root := issue(t, "root", nil, "")
	inter := issue(t, "inter", root, "")
	mux := http.NewServeMux()
	for i := 0; i < 5; i++ {
		i := i
		mux.HandleFunc("/r"+string(rune('0'+i)), func(w http.ResponseWriter, r *http.Request) {
			if i == 4 {
				w.Write(inter.der)
				return
			}
			http.Redirect(w, r, "/r"+string(rune('0'+i+1)), http.StatusFound)
		})
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()
	if chain, _ := fetchCase(t, srv.URL+"/r1", nil); len(chain) != 1 { // r1 -> r2 -> r3 -> r4: three redirects
		t.Fatalf("three redirects are followed, got %d certificates", len(chain))
	}
	if chain, warns := fetchCase(t, srv.URL+"/r0", nil); len(chain) != 0 || len(warns) != 1 { // four redirects
		t.Fatalf("a fourth redirect is refused: %d %v", len(chain), warns)
	}
}

func TestAtMostEightAddressesAreTried(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&hits, 1); http.NotFound(w, r) }))
	defer srv.Close()
	dev := fake.NewTPM()
	dev.Cert = []byte("leaf")
	for i := 0; i < 20; i++ {
		dev.IssuerURLs = append(dev.IssuerURLs, srv.URL+"/n"+string(rune('a'+i)))
	}
	if _, _, err := enrolWithEK(t, dev, nil); err != nil {
		t.Fatal(err)
	}
	if hits != 8 {
		t.Fatalf("%d addresses were tried, the bound is 8", hits)
	}
}

func TestTheWholeChainFetchHasOneDeadline(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	dev := fake.NewTPM()
	dev.Cert = []byte("leaf")
	for i := 0; i < 8; i++ {
		dev.IssuerURLs = append(dev.IssuerURLs, srv.URL+"/s"+string(rune('a'+i)))
	}
	start := time.Now()
	if _, _, err := enrolWithEK(t, dev, func(c *tpm.EnrolConfig) { c.ChainFetchTimeout, c.ChainFetchTotal = 5*time.Second, 400*time.Millisecond }); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("the chain fetch took %v with a 400 ms deadline", time.Since(start))
	}
}

func TestNonHTTPAddressesAreNamedAsSuch(t *testing.T) {
	for _, u := range []string{"ftp://example.com/x", "file:///etc/passwd"} {
		_, warns := fetchCase(t, u, nil)
		if len(warns) != 1 || !strings.Contains(warns[0], "not an http or https address") {
			t.Fatalf("%s: %v", u, warns)
		}
	}
}

func TestAllowPrivateAIAIsWiredThroughTheConfig(t *testing.T) {
	root := issue(t, "root", nil, "")
	inter := issue(t, "inter", root, "")
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&hits, 1); w.Write(inter.der) }))
	defer srv.Close()
	restoreLoop := tpm.AllowLoopbackForTests(false)
	defer restoreLoop()
	restore := tpm.ViewChainAddrAs(func(string) string { return "10.1.2.3" }) // the issuer is on a private address
	defer restore()
	chain, warns := fetchCase(t, srv.URL+"/i.cer", nil)
	if len(chain) != 0 || hits != 0 || len(warns) != 1 {
		t.Fatalf("a private address is refused by default: %d %d %v", len(chain), hits, warns)
	}
	chain, warns = fetchCase(t, srv.URL+"/i.cer", func(c *tpm.EnrolConfig) { c.AllowPrivateAIA = true })
	if len(chain) != 1 || hits != 1 || len(warns) != 0 {
		t.Fatalf("AllowPrivateAIA fetches it: %d %d %v", len(chain), hits, warns)
	}
	restore2 := tpm.ViewChainAddrAs(func(string) string { return "169.254.169.254" })
	defer restore2()
	if chain, _ := fetchCase(t, srv.URL+"/i.cer", func(c *tpm.EnrolConfig) { c.AllowPrivateAIA = true }); len(chain) != 0 || hits != 1 {
		t.Fatal("the metadata address is never fetched, even with AllowPrivateAIA")
	}
}

func TestTheChainFetcherIgnoresTheProxyEnvironment(t *testing.T) {
	before := atomic.LoadInt32(&proxyHits)
	// .invalid never resolves: a direct fetch fails, a fetch through the proxy would reach it
	_, warns := fetchCase(t, "http://issuer.invalid:8080/x.cer", nil)
	if len(warns) != 1 || atomic.LoadInt32(&proxyHits) != before {
		t.Fatalf("the fetch went through a proxy: %v hits %d", warns, atomic.LoadInt32(&proxyHits)-before)
	}
}
