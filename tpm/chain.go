package tpm

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"syscall"
	"time"
)

const (
	maxChainURLs     = 8
	defaultChainAll  = 20 * time.Second
	maxChainCerts    = 4
	maxChainCertSize = 64 << 10
	maxChainRedirect = 3
	defaultChainWait = 5 * time.Second
)

// chainFetcher follows the CA Issuers URLs of an EK certificate to collect its intermediates. It
// is bounded and best effort: a certificate that cannot be fetched is skipped with a warning, and
// the platform decides whether what was sent chains to a root it trusts.
type chainFetcher struct {
	timeout      time.Duration
	allowPrivate bool
	warn         func(string)
}

// testAllowLoopback lets tests serve issuers from 127.0.0.1; nothing else sets it.
var testAllowLoopback bool

// alwaysBlocked are addresses that reach a cloud's metadata or wire service, or embed another
// address (NAT64, 6to4, Teredo) so that a blocked one could be reached through them.
var alwaysBlocked = []netip.Prefix{
	netip.MustParsePrefix("169.254.169.254/32"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("192.0.0.192/32"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2001::/32"),
}

func inAny(ip netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// testViewAddr lets a test present the address a connection really goes to as another one.
var testViewAddr func(netip.Addr) netip.Addr

// blockedAddr reports whether a resolved address may not be dialled for an issuer certificate:
// loopback, link-local (the cloud metadata address included), unspecified and multicast always;
// private ranges unless allowPrivate.
func blockedAddr(ip netip.Addr, allowPrivate bool) bool {
	ip = ip.Unmap()
	switch {
	case ip.IsLoopback():
		return !testAllowLoopback
	case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast(), ip.IsInterfaceLocalMulticast(), ip.IsMulticast(), ip.IsUnspecified():
		return true
	case ip.Is4() && ip.As4()[0] == 0:
		return true
	case inAny(ip, alwaysBlocked):
		return true
	case ip.IsPrivate(), netip.MustParsePrefix("100.64.0.0/10").Contains(ip):
		return !allowPrivate
	}
	return false
}

// dialControl checks the address a connection is really being made to, after name resolution and
// for every hop of a redirect.
func (f chainFetcher) dialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errors.New("address not allowed")
	}
	ip, err := netip.ParseAddr(host)
	if err == nil && testViewAddr != nil {
		ip = testViewAddr(ip)
	}
	if err != nil || blockedAddr(ip, f.allowPrivate) {
		return errors.New("address not allowed")
	}
	return nil
}

func (f chainFetcher) note(format string, args ...any) {
	if f.warn != nil {
		f.warn(fmt.Sprintf(format, args...))
	}
}

// collect returns the DER intermediates that follow urls, never more than maxChainCerts in all
// counting those already held. Self-signed certificates are left out: the platform has its own roots.
func (f chainFetcher) collect(ctx context.Context, urls []string, have [][]byte) [][]byte {
	chain := append([][]byte(nil), have...)
	seen := map[string]bool{}
	for _, c := range chain {
		seen[string(c)] = true
	}
	tried := 0
	for len(chain) < maxChainCerts && len(urls) > 0 && tried < maxChainURLs && ctx.Err() == nil {
		der, err := f.fetch(ctx, urls[0])
		urls = urls[1:]
		tried++
		if err != nil {
			f.note("tpm: an EK issuer certificate was not fetched (%v)", err)
			continue
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			f.note("tpm: an EK issuer certificate was not understood")
			continue
		}
		if seen[string(der)] || bytes.Equal(cert.RawIssuer, cert.RawSubject) {
			continue
		}
		seen[string(der)] = true
		chain = append(chain, der)
		urls = cert.IssuingCertificateURL
	}
	return chain
}

// fetch gets one certificate: http or https only, redirects only within the same host, at most
// maxChainCertSize bytes, within the timeout. A PEM answer is read as its first certificate.
func (f chainFetcher) fetch(ctx context.Context, raw string) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, errors.New("not an http or https address")
	}
	wait := f.timeout
	if wait <= 0 {
		wait = defaultChainWait
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	dialer := &net.Dialer{Timeout: wait, Control: f.dialControl}
	client := &http.Client{Transport: &http.Transport{DialContext: dialer.DialContext, DisableKeepAlives: true, Proxy: nil},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxChainRedirect {
				return errors.New("too many redirects")
			}
			if req.URL.Host != via[0].URL.Host || (req.URL.Scheme != "http" && req.URL.Scheme != "https") {
				return errors.New("redirect to another host")
			}
			return nil
		}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("bad address")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %s", redact(u), reasonOf(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: answered %d", redact(u), resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxChainCertSize+1))
	if err != nil {
		return nil, fmt.Errorf("%s: could not be read", redact(u))
	}
	if len(body) > maxChainCertSize {
		return nil, fmt.Errorf("%s: larger than %d bytes", redact(u), maxChainCertSize)
	}
	if block, _ := pem.Decode(body); block != nil && block.Type == "CERTIFICATE" {
		return block.Bytes, nil
	}
	return body, nil
}

// redact is the address without query, fragment or credentials, the only form that is reported.
func redact(u *url.URL) string {
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}

// reasonOf names a failure without the URL the net package would put in it.
func reasonOf(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	}
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err.Error()
	}
	return "failed"
}

// certsFromFile reads intermediates a person supplied: a PEM file with any number of
// certificates, or one DER certificate.
func certsFromFile(path string) ([][]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("tpm: the intermediate certificates file cannot be read")
	}
	var out [][]byte
	for rest := b; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			out = append(out, block.Bytes)
		}
	}
	if len(out) == 0 {
		out = [][]byte{b}
	}
	for _, der := range out {
		if _, err := x509.ParseCertificate(der); err != nil {
			return nil, errors.New("tpm: the intermediate certificates file holds something that is not a certificate")
		}
	}
	return out, nil
}
