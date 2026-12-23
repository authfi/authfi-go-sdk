package agent

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/authfi/authfi-go-sdk"
)

func TestRequestMandateRefusesWhatCannotBeAsked(t *testing.T) {
	bound, err := NewInstance("https://acme.authfi.io", "agt_1", KubernetesEvidence(""), ObserveConfiguration())
	if err != nil {
		t.Fatal(err)
	}
	key, err := GenerateKey(EdDSA, "k")
	if err != nil {
		t.Fatal(err)
	}
	unbound, err := New("https://acme.authfi.io", "agt_1", key)
	if err != nil {
		t.Fatal(err)
	}
	token := authfi.NewSecret("person")
	for name, ask := range map[string]func() (*Mandate, error){
		"no template": func() (*Mandate, error) { return bound.RequestMandate(context.Background(), " ", token, nil) },
		"no person":   func() (*Mandate, error) { return bound.RequestMandate(context.Background(), "t", authfi.Secret{}, nil) },
		"no instance": func() (*Mandate, error) { return unbound.RequestMandate(context.Background(), "t", token, nil) },
	} {
		if m, err := ask(); err == nil || m != nil {
			t.Errorf("%s: asked anyway", name)
		}
	}
}

func TestMandateTokenSaysWhyItHasNone(t *testing.T) {
	a := &Agent{now: time.Now}
	pending := &Mandate{ID: "mdt_1", agent: a}
	if _, err := pending.Token(context.Background()); err == nil || !pending.Pending() {
		t.Fatal("a pending mandate has no token")
	}
	over := &Mandate{ID: "mdt_2", agent: a, token: Token{secret: authfi.NewSecret("t"), Expiry: time.Now().Add(-time.Second)}}
	_, err := over.Token(context.Background())
	if te, ok := err.(*TokenError); !ok || te.Code != CodeExpiredToken {
		t.Fatalf("got %v", err)
	}
}

// mandateScript answers the exchange and the polls of a mandate on the instance platform; the
// instance's own token requests are answered by the platform.
func mandateScript(p *instPlatform, start string, polls ...string) {
	p.script(func() {
		p.extraToken = func(w http.ResponseWriter, r *http.Request) bool {
			var next string
			switch r.PostForm.Get("grant_type") {
			case grantTokenExchange:
				next = start
			case grantCIBA:
				next, polls = polls[0], polls[1:]
			default:
				return false
			}
			switch next {
			case "given", "bearer":
				kind := "DPoP"
				if next == "bearer" {
					kind = "Bearer"
				}
				writeJSONTest(w, 200, map[string]any{"access_token": "mt_1", "token_type": kind, "expires_in": 600,
					"authorization_details": []map[string]any{{"type": mandateDetailType, "mandate_id": "mdt_1"}}})
			case "pending":
				body := map[string]any{"error": CodeAuthorizationPending}
				if r.PostForm.Get("grant_type") == grantTokenExchange {
					body["auth_req_id"], body["authfi_mandate_id"], body["interval"] = "req_1", "mdt_1", 1
				}
				writeJSONTest(w, 400, body)
			default:
				writeJSONTest(w, 400, map[string]any{"error": next})
			}
			return true
		}
	})
}

func TestMandateGivenAtOnce(t *testing.T) {
	p := newInstPlatform(t)
	a := p.instanceWith(KubernetesEvidence(writeToken(t, p, "a")))
	mandateScript(p, "given")
	m, err := a.RequestMandate(context.Background(), "support.refund", authfi.NewSecret("person"), map[string]any{"order": "1"})
	if err != nil || m.Pending() || m.ID != "mdt_1" {
		t.Fatalf("%v %v", m, err)
	}
	var form = p.tokenReqs[len(p.tokenReqs)-1].form
	header := p.tokenReqs[len(p.tokenReqs)-1].header
	if form.Get("grant_type") != grantTokenExchange || form.Get("subject_token") != "person" ||
		form.Get("actor_token_type") != accessTokenType || form.Get("actor_token") == "" || header.Get(headerDPoP) == "" ||
		form.Get("resource") != a.Gateway().MCPURL() || form.Get("client_id") != "" ||
		!strings.Contains(form.Get("authorization_details"), `"template":"support.refund"`) {
		t.Fatalf("sent %v", form)
	}
}

func TestPendingMandate(t *testing.T) {
	for name, c := range map[string]struct {
		polls []string
		code  string
	}{
		"approved":  {[]string{"pending", CodeSlowDown, "given"}, ""},
		"refused":   {[]string{"access_denied"}, "access_denied"},
		"not bound": {[]string{"bearer"}, "invalid_response"},
	} {
		p := newInstPlatform(t)
		a := p.instanceWith(KubernetesEvidence(writeToken(t, p, "a")))
		mandateScript(p, "pending", c.polls...)
		m, err := a.RequestMandate(context.Background(), "t", authfi.NewSecret("person"), nil)
		if err != nil || !m.Pending() {
			t.Fatalf("%s: %v %v", name, m, err)
		}
		m, err = a.AwaitMandate(context.Background(), m)
		var te *TokenError
		switch {
		case c.code == "" && (err != nil || m.Pending()):
			t.Errorf("%s: %v", name, err)
		case c.code != "" && (!errors.As(err, &te) || te.Code != c.code || m != nil):
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A refusal from in front of the service says what it was and how to find it, and repeats nothing sent.
func TestAnAnswerWithNoOAuthErrorExplainsItself(t *testing.T) {
	err := withAnswerID(tokenFailure(403, []byte("x")), reply{status: 403, line: "error code: 1020", requestID: "Cf-Ray abc"})
	for _, want := range []string{"http_403", "error code: 1020", "Cf-Ray abc"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q does not say %q", err.Error(), want)
		}
	}
}

func TestAnAnswerLineNeverRepeatsWhatWasSent(t *testing.T) {
	const secret = "sk+client/secret=0123456789"
	form := url.Values{"client_secret": {secret}}.Encode()
	req, err := http.NewRequest(http.MethodPost, "https://acme.authfi.io/oauth/token", strings.NewReader(form))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer tok_abcdefgh")
	for _, echoed := range []string{secret, url.QueryEscape(secret), form, strings.Repeat("x", 190) + secret, "tok_abcdefgh"} {
		line := answerLine(403, []byte("blocked: "+echoed), req)
		for _, leak := range []string{"0123456789", "sk+client", "sk%2Bclient", "tok_abcdefgh"} {
			if strings.Contains(line, leak) {
				t.Errorf("%q repeats %q", line, leak)
			}
		}
	}
	for body, want := range map[string]string{`{"detail":"rt_1"}`: "a JSON answer", "a\x1b[31mred": "a [31mred"} {
		if got := answerLine(403, []byte(body), req); got != want {
			t.Errorf("%q: got %q", body, got)
		}
	}
	if got := answerLine(201, []byte(`{"refresh_token":"rt_1234567890"}`), req); got != "" {
		t.Errorf("a success is printed: %q", got)
	}
}
