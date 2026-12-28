package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"golang.org/x/oauth2"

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
	issuer   string
	mcp, llm oauth2.TokenSource
}

// Gateway returns the project's gateway doors with this agent's own tokens, bound to the agent's key
// when its tokens are bound.
func (a *Agent) Gateway() *Gateway {
	a.doorsOnce.Do(func() {
		a.mcpDoor = a.forResource(a.issuer + mcpPath)
		a.doors = &Gateway{issuer: a.issuer,
			mcp: a.mcpDoor.TokenSource(), llm: a.forResource(a.issuer + llmPath).TokenSource()}
	})
	return a.doors
}

// forResource is the same agent asking for tokens for resource: the same identity, keys and
// instance, and a token cache of its own. The two share the mint lock, so an instance attests once
// at a time.
func (a *Agent) forResource(resource string) *Agent {
	door := &Agent{
		issuer: a.issuer, id: a.id, key: a.key, http: a.http, resource: resource, log: a.log,
		dpop: a.dpop, inst: a.inst, imageDigest: a.imageDigest, apiOrigin: a.apiOrigin,
		now: a.now, sleep: a.sleep, sem: a.sem, discSem: make(chan struct{}, 1),
		refusal: &refusalState{base: a.refusal.base, cap: a.refusal.cap, quietAfter: a.refusal.quietAfter},
	}
	door.refusal = sharedWaits.share(door.signIn(), door.refusal)
	return door
}

// MCPURL is the MCP gateway endpoint, <issuer>/gateway/mcp: give it to an MCP client.
func (g *Gateway) MCPURL() string { return g.issuer + mcpPath }

// LLMURL is the AI gateway, <issuer>/gateway/llm.
func (g *Gateway) LLMURL() string { return g.issuer + llmPath }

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
// door, proved with the agent's key when the token is bound, and goes to that door only: a request
// for any other address fails with ErrDestinationNotAllowed and is not sent.
// A request the gateway refuses with HTTP 401 or 403 fails with a *GatewayError that gives the
// reason. A refused tool call is a tool result, read with ReadResult.
func (g *Gateway) Transport(base http.RoundTripper) (http.RoundTripper, error) {
	origin := issuerOrigin(g.issuer)
	mcp, err := Transport(g.mcp, base, origin)
	if err != nil {
		return nil, err
	}
	llm, err := Transport(g.llm, base, origin)
	if err != nil {
		return nil, err
	}
	m, merr := url.Parse(g.MCPURL())
	l, lerr := url.Parse(g.LLMURL())
	if merr != nil || lerr != nil {
		return nil, errors.New("agent: the issuer is not a URL")
	}
	return &doorTransport{mcp: mcp, llm: llm, mcpPath: m.Path, llmPath: l.Path}, nil
}

type doorTransport struct {
	mcp, llm         http.RoundTripper
	mcpPath, llmPath string
}

// atDoor reports whether p is the door's path or below it. A path that a server could read as
// another one (dot segments, an empty segment, an encoded character) is at no door.
func atDoor(u *url.URL, door string) bool {
	p := u.Path
	if u.RawPath != "" || strings.Contains(u.EscapedPath(), "%") || strings.Contains(p, "\\") || path.Clean(p) != strings.TrimSuffix(p, "/") {
		return false
	}
	return p == door || strings.HasPrefix(p, door+"/")
}

func (d *doorTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var rt http.RoundTripper
	switch {
	case atDoor(req.URL, d.mcpPath):
		rt = d.mcp
	case atDoor(req.URL, d.llmPath):
		rt = d.llm
	default:
		closeBody(req)
		return nil, ErrDestinationNotAllowed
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
	if said := stoppedInFront(resp.StatusCode, resp.Header); said != "" {
		e.Code, e.Reason = "request_blocked", said
		return e
	}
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
	challenge := strings.Join(resp.Header.Values("WWW-Authenticate"), ", ")
	if e.Reason == "" {
		e.Reason = authfi.Scrub(challengeParam(challenge, "error_description"))
	}
	if e.Code == "" {
		e.Code = authfi.Scrub(challengeParam(challenge, "error"))
	}
	return e
}

var challengeParams = regexp.MustCompile(`(?:^|[\s,])(error|error_description)="([^"]*)"`)

// challengeParam is the first value of the parameter name in the challenges.
func challengeParam(challenge, name string) string {
	for _, m := range challengeParams.FindAllStringSubmatch(challenge, -1) {
		if m[1] == name {
			return m[2]
		}
	}
	return ""
}
