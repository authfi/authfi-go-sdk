package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/authfi/authfi-go-sdk"
)

const (
	mcpPath = "/gateway/mcp"
	llmPath = "/gateway/llm"
)

// Gateway is the project's two gateway doors for one agent: the MCP gateway for tools
// (<issuer>/gateway/mcp) and the AI gateway for model calls (<issuer>/gateway/llm). A token is for
// one door, so the Gateway holds one for each and sends a request only the token of the door it
// goes to. Get one with Agent.Gateway.
type Gateway struct {
	mcp, llm *Agent
}

// Gateway returns the project's gateway doors with this agent's own tokens, bound to the agent's key
// when its tokens are bound.
func (a *Agent) Gateway() *Gateway {
	a.doorsOnce.Do(func() {
		a.doors = &Gateway{mcp: a.forResource(a.issuer + mcpPath), llm: a.forResource(a.issuer + llmPath)}
	})
	return a.doors
}

// forResource is the same agent asking for tokens for resource: the same identity, keys and
// instance, and a token cache of its own. The two share the mint lock, so an instance attests once
// at a time.
func (a *Agent) forResource(resource string) *Agent {
	return &Agent{
		issuer: a.issuer, id: a.id, key: a.key, http: a.http, resource: resource, log: a.log,
		dpop: a.dpop, inst: a.inst, imageDigest: a.imageDigest, apiOrigin: a.apiOrigin,
		now: a.now, sleep: a.sleep, sem: a.sem, discSem: make(chan struct{}, 1),
		refusal: refusalState{base: a.refusal.base, cap: a.refusal.cap, quietAfter: a.refusal.quietAfter},
	}
}

// MCPURL is the MCP gateway endpoint, <issuer>/gateway/mcp: give it to an MCP client.
func (g *Gateway) MCPURL() string { return g.mcp.issuer + mcpPath }

// LLMURL is the AI gateway, <issuer>/gateway/llm.
func (g *Gateway) LLMURL() string { return g.llm.issuer + llmPath }

// ModelBaseURL is the base URL to give a model provider's SDK: <issuer>/gateway/llm for "anthropic"
// (those SDKs add /v1/messages), <issuer>/gateway/llm/v1 for "openai" and compatible clients.
func (g *Gateway) ModelBaseURL(api string) string {
	if api == "anthropic" {
		return g.LLMURL()
	}
	return g.LLMURL() + "/v1"
}

// Client returns an http.Client for both doors: give it to the MCP Go SDK and to a model provider's
// SDK. It is Transport over http.DefaultTransport.
func (g *Gateway) Client() (*http.Client, error) {
	rt, err := g.Transport(nil)
	if err != nil {
		return nil, err
	}
	return &http.Client{Transport: rt}, nil
}

// Transport returns an http.RoundTripper for the gateways. Each request carries the token of its
// door, proved with the agent's key when the token is bound, and goes to the project's origin only.
// A request the gateway refuses with HTTP 401 or 403 fails with a *GatewayError that gives the
// reason. A refused tool call is a tool result, read with ReadResult.
func (g *Gateway) Transport(base http.RoundTripper) (http.RoundTripper, error) {
	origin := issuerOrigin(g.mcp.issuer)
	mcp, err := Transport(g.mcp.TokenSource(), base, origin)
	if err != nil {
		return nil, err
	}
	llm, err := Transport(g.llm.TokenSource(), base, origin)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(g.LLMURL())
	if err != nil {
		return nil, errors.New("agent: the issuer is not a URL")
	}
	return &doorTransport{mcp: mcp, llm: llm, llmPath: u.Path}, nil
}

type doorTransport struct {
	mcp, llm http.RoundTripper
	llmPath  string
}

func (d *doorTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt := d.mcp
	if p := req.URL.Path; p == d.llmPath || strings.HasPrefix(p, d.llmPath+"/") {
		rt = d.llm
	}
	resp, err := rt.RoundTrip(req)
	if err != nil || (resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden) {
		return resp, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	return nil, gatewayError(resp, bytes.TrimSpace(body))
}

// GatewayError is the gateway's refusal of a request. Its Code and Reason are what the gateway
// answered, scrubbed of anything token-shaped.
type GatewayError struct {
	Status int
	Code   string
	Reason string
}

func (e *GatewayError) Error() string {
	msg := fmt.Sprintf("agent: the gateway refused the request (HTTP %d", e.Status)
	if e.Code != "" {
		msg += ", " + e.Code
	}
	msg += ")"
	if e.Reason != "" {
		msg += ": " + e.Reason
	}
	return msg
}

// gatewayError reads the reason from the JSON body ({"error": "...", "code": "...", "message": "..."}
// or {"error": {...}}) and else from the WWW-Authenticate challenge.
func gatewayError(resp *http.Response, body []byte) *GatewayError {
	e := &GatewayError{Status: resp.StatusCode}
	var top map[string]any
	if json.Unmarshal(body, &top) == nil {
		if inner, ok := top["error"].(map[string]any); ok {
			top = inner
		}
		str := func(names ...string) string {
			for _, n := range names {
				if v, ok := top[n].(string); ok && v != "" {
					return authfi.Scrub(v)
				}
			}
			return ""
		}
		e.Code, e.Reason = str("code", "type", "error"), str("message", "error_description")
	}
	challenge := resp.Header.Get("WWW-Authenticate")
	if e.Reason == "" {
		e.Reason = authfi.Scrub(challengeParam(challenge, "error_description"))
	}
	if e.Code == "" {
		e.Code = authfi.Scrub(challengeParam(challenge, "error"))
	}
	return e
}

func challengeParam(challenge, name string) string {
	_, rest, ok := strings.Cut(challenge, name+`="`)
	if !ok {
		return ""
	}
	v, _, _ := strings.Cut(rest, `"`)
	return v
}
