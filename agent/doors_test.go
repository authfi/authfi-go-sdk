package agent

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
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
	d := &doorTransport{mcp: mark("mcp", 200), llm: mark("llm", 403), llmPath: "/gateway/llm"}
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
	if g.mcp.resource != g.MCPURL() || g.llm.resource != g.LLMURL() || g.mcp.inst != a.inst || g.llm.sem != a.sem {
		t.Fatal("each door asks for its own resource as the same instance")
	}
}
