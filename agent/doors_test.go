package agent

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/oauth2"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func answer(status int, header http.Header, body string) *http.Response {
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}
}

func TestGatewayErrorGivesTheReason(t *testing.T) {
	for _, c := range []struct {
		name       string
		resp       *http.Response
		body       string
		code, want string
	}{
		{"flat body", answer(403, nil, ""), `{"code":"EMDT005","message":"this model is outside the task"}`, "EMDT005", "outside the task"},
		{"nested body", answer(403, nil, ""), `{"error":{"type":"insufficient_scope","message":"no grant"}}`, "insufficient_scope", "no grant"},
		{"challenge", answer(401, http.Header{"Www-Authenticate": {`Bearer error="invalid_token", error_description="revoked"`}}, ""), ``, "invalid_token", "revoked"},
	} {
		e := gatewayError(c.resp, []byte(c.body))
		if e.Code != c.code || !strings.Contains(e.Reason, c.want) || !strings.Contains(e.Error(), c.want) {
			t.Errorf("%s: got %q %q", c.name, e.Code, e.Reason)
		}
	}
}

func TestDoorTransportSendsEachDoorItsOwn(t *testing.T) {
	var used string
	mark := func(name string, status int) http.RoundTripper {
		return roundTrip(func(*http.Request) (*http.Response, error) {
			used = name
			return answer(status, nil, `{"message":"no"}`), nil
		})
	}
	d := &doorTransport{mcp: mark("mcp", 200), llm: mark("llm", 403), mcpPath: "/gateway/mcp", llmPath: "/gateway/llm"}
	get := func(path string) error {
		req, _ := http.NewRequest(http.MethodPost, "https://acme.authfi.io"+path, nil)
		resp, err := d.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	if err := get("/gateway/mcp"); err != nil || used != "mcp" {
		t.Fatalf("mcp: %v %s", err, used)
	}
	var ge *GatewayError
	if err := get("/gateway/llm/v1/messages"); !errors.As(err, &ge) || used != "llm" || ge.Status != 403 || ge.Reason != "no" {
		t.Fatalf("llm: %v %s", err, used)
	}
}

func TestGatewayAddresses(t *testing.T) {
	a, err := NewInstance("https://acme.authfi.io", "agt_1", KubernetesEvidence(""), ObserveConfiguration())
	if err != nil {
		t.Fatal(err)
	}
	g := a.Gateway()
	if g != a.Gateway() {
		t.Fatal("one Gateway per agent")
	}
	for got, want := range map[string]string{
		g.MCPURL(): "https://acme.authfi.io/gateway/mcp", g.LLMURL(): "https://acme.authfi.io/gateway/llm",
		g.ModelBaseURL("openai"): "https://acme.authfi.io/gateway/llm/v1", g.ModelBaseURL("anthropic"): "https://acme.authfi.io/gateway/llm",
	} {
		if got != want {
			t.Errorf("got %s want %s", got, want)
		}
	}
	for _, door := range []string{g.MCPURL(), g.LLMURL()} {
		sib := a.forResource(door)
		if sib.resource != door || sib.inst != a.inst || sib.sem != a.sem {
			t.Fatal("each door asks for its own resource as the same instance")
		}
	}
}

func TestDoorTransportRefusesEveryOtherAddress(t *testing.T) {
	sent := 0
	count := roundTrip(func(*http.Request) (*http.Response, error) { sent++; return answer(200, nil, ""), nil })
	d := &doorTransport{mcp: count, llm: count, mcpPath: "/gateway/mcp", llmPath: "/gateway/llm"}
	for _, p := range []string{"/gateway/mcpx", "/gateway/llmx", "/apis/x", "/oauth/token", "/gateway", "/gateway/mcp/../llm",
		"/gateway/mcp//x", "/gateway/mcp%2f..%2fx", "/gateway/mcp/%2e%2e/x"} {
		req, err := http.NewRequest(http.MethodGet, "https://acme.authfi.io"+p, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.RoundTrip(req); !errors.Is(err, ErrDestinationNotAllowed) {
			t.Errorf("%s: %v", p, err)
		}
	}
	if sent != 0 {
		t.Fatalf("%d requests were sent", sent)
	}
}

// An instance through Gateway().Client(): each door gets its own token, sent as DPoP with a proof
// that names the address and the token, and a server nonce is echoed.
func TestAnInstanceThroughTheGatewayClient(t *testing.T) {
	p := newInstPlatform(t)
	type seen struct{ auth, proof string }
	var got []seen
	platform := p.srv.Config.Handler
	p.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/gateway/") {
			platform.ServeHTTP(w, r)
			return
		}
		got = append(got, seen{r.Header.Get("Authorization"), r.Header.Get(headerDPoP)})
		if _, claims, err := jwtParts(r.Header.Get(headerDPoP)); err != nil || claims["nonce"] != "gw-1" {
			w.Header().Set(headerDPoPNonce, "gw-1")
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	a := p.instanceWith(KubernetesEvidence(writeToken(t, p, "a")))
	client, err := a.Gateway().Client()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Post(a.Gateway().MCPURL(), "application/json", strings.NewReader("{}"))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%v %v", resp, err)
	}
	_ = resp.Body.Close()
	last := got[len(got)-1]
	token := strings.TrimPrefix(last.auth, "DPoP ")
	_, claims, err := jwtParts(last.proof)
	if err != nil || token == last.auth {
		t.Fatalf("not sent as DPoP: %v", err)
	}
	sum := sha256.Sum256([]byte(token))
	if claims["ath"] != base64.RawURLEncoding.EncodeToString(sum[:]) || claims["htu"] != a.Gateway().MCPURL() || claims["htm"] != "POST" {
		t.Fatalf("proof claims: %v", claims)
	}
	if r := p.tokenReqs[len(p.tokenReqs)-1].form.Get("resource"); r != a.Gateway().MCPURL() {
		t.Fatalf("resource %q", r)
	}
}

// A wrapper that keeps the token keeps its key; one that rebuilds the token loses it, and the
// bound token is not sent.
func TestABoundTokenNeverLeavesWithoutItsProof(t *testing.T) {
	p := newInstPlatform(t)
	a := p.instanceWith(KubernetesEvidence(writeToken(t, p, "a")))
	sent := []string{}
	base := roundTrip(func(r *http.Request) (*http.Response, error) {
		sent = append(sent, r.Header.Get("Authorization"))
		return answer(200, nil, ""), nil
	})
	send := func(src oauth2.TokenSource) error {
		rt, err := Transport(src, base, "https://api.example.com")
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest(http.MethodGet, "https://api.example.com/x", nil)
		_, err = rt.RoundTrip(req)
		return err
	}
	if err := send(oauth2.ReuseTokenSource(nil, a.TokenSource())); err != nil || !strings.HasPrefix(sent[0], "DPoP ") {
		t.Fatalf("%v %v", err, sent)
	}
	tok, err := a.TokenSource().Token()
	if err != nil {
		t.Fatal(err)
	}
	rebuilt := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: tok.AccessToken, TokenType: tok.TokenType, Expiry: tok.Expiry})
	if err := send(rebuilt); !errors.Is(err, errBoundWithoutKey) || len(sent) != 1 {
		t.Fatalf("%v %v", err, sent)
	}
}

func TestARequestStoppedInFrontSaysSo(t *testing.T) {
	page := answer(403, http.Header{"Content-Type": {"text/html; charset=UTF-8"}, "Cf-Ray": {"abc-BOM"}}, "")
	e := gatewayError(page, []byte("<!doctype html>"))
	if e.Code != "request_blocked" || !strings.Contains(e.Error(), "stopped in front of AuthFi") || !strings.Contains(e.Error(), "abc-BOM") {
		t.Fatalf("%v", e)
	}
	if said := stoppedInFront(403, http.Header{"Content-Type": {"application/json"}, "Cf-Ray": {"abc"}}); said != "" {
		t.Fatalf("our own answer: %q", said)
	}
}

// A page AuthFi passes on, a model provider's own refusal, is not one that was stopped in front.
func TestAPassedOnPageIsNotStoppedInFront(t *testing.T) {
	h := http.Header{"Content-Type": {"TEXT/HTML"}, "Cf-Ray": {"abc-BOM"}}
	if said := stoppedInFront(403, h); !strings.HasSuffix(said, "reference abc-BOM") {
		t.Fatalf("%q", said)
	}
	h.Set("X-Request-Id", "r1")
	if said := stoppedInFront(403, h); said != "" {
		t.Fatalf("our own answer: %q", said)
	}
	odd := http.Header{"Content-Type": {"text/html"}, "Cf-Ray": {"a b<c>"}}
	if said := stoppedInFront(403, odd); said != stoppedWords {
		t.Fatalf("%q", said)
	}
	err := withAnswerID(tokenFailure(403, []byte("<html>")), reply{status: 403, line: stoppedWords + "; reference abc", requestID: "Cf-Ray abc"})
	if strings.Count(err.Error(), "abc") != 1 {
		t.Fatalf("the reference is said twice: %v", err)
	}
}
