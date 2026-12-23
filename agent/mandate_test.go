package agent

import (
	"context"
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
		"no key":      func() (*Mandate, error) { return unbound.RequestMandate(context.Background(), "t", token, nil) },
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
