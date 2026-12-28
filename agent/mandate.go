package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/authfi/authfi-go-sdk"
)

const mandateDetailType = "authfi_mandate"

// Mandate is a person's authority for one piece of work, bounded by a task template of the project's:
// its tools, models, budgets and end. The gateway holds every call made with it to those bounds. The
// platform and the console also call it a task. It prints redacted.
type Mandate struct {
	// ID is the mandate's id.
	ID string
	// ApprovalURL is where the person approves a pending mandate, when the platform sends one.
	ApprovalURL string

	agent     *Agent
	token     Token
	authReqID authfi.Secret // set while the person has not decided
	interval  time.Duration
}

// Pending reports whether the person has not yet decided: wait with AwaitMandate.
func (m *Mandate) Pending() bool { return m.token.secret.IsEmpty() }

// String names the mandate and nothing secret.
func (m *Mandate) String() string { return "agent.Mandate(" + m.ID + ")" }

// Token returns the mandate's token. A mandate is not renewed: once it has run out, Token returns
// expired_token.
func (m *Mandate) Token(context.Context) (Token, error) {
	if m.Pending() {
		return Token{}, &TokenError{Code: CodeAuthorizationPending, Description: "the person has not decided: use AwaitMandate"}
	}
	if !m.token.valid(m.agent.now(), 0) {
		return Token{}, &TokenError{Code: CodeExpiredToken, Description: "the mandate has run out"}
	}
	return m.token, nil
}

// TokenSource is the mandate's token as an oauth2.TokenSource; Transport proves it with the agent's key.
func (m *Mandate) TokenSource() oauth2.TokenSource {
	return tokenSource{get: m.Token, key: m.agent.boundKey}
}

// Gateway is the gateway doors with the mandate's token on both: every call is held to the mandate.
func (m *Mandate) Gateway() *Gateway {
	return &Gateway{issuer: m.agent.issuer, mcp: m.TokenSource(), llm: m.TokenSource()}
}

// RequestMandate asks for a mandate from the project's template, for the person whose access token is
// subject. The agent's own token is the actor, so the agent must be signed in as an instance. params fill the template; nil is none. A template that needs the person's approval answers
// a Pending mandate. The request creates state at the platform, so it is sent once.
func (a *Agent) RequestMandate(ctx context.Context, template string, subject authfi.Secret, params map[string]any) (*Mandate, error) {
	if strings.TrimSpace(template) == "" {
		return nil, errors.New("agent: the template is required: it is the task template's key")
	}
	if subject.IsEmpty() {
		return nil, errors.New("agent: the person's token is required")
	}
	if a.inst == nil {
		return nil, errors.New("agent: a mandate is asked for by an agent signed in as an instance: use NewInstance or NewInstanceFromEnv")
	}
	if params == nil {
		params = map[string]any{}
	}
	details, err := json.Marshal([]map[string]any{{"type": mandateDetailType, "template": strings.TrimSpace(template), "params": params}})
	if err != nil {
		return nil, errors.New("agent: params must be JSON")
	}
	ep, err := a.endpoints(ctx)
	if err != nil {
		return nil, &TokenError{Code: "discovery_failed", Description: authfi.Scrub(err.Error()), Err: err}
	}
	a.Gateway()
	own, err := a.mcpDoor.Token(ctx)
	if err != nil {
		return nil, err
	}
	key, err := a.dpopKey()
	if err != nil {
		return nil, err
	}
	form := url.Values{
		"grant_type":            {grantTokenExchange},
		"subject_token":         {subject.Reveal()},
		"subject_token_type":    {accessTokenType},
		"actor_token":           {own.Reveal()},
		"actor_token_type":      {accessTokenType},
		"authorization_details": {string(details)},
		"resource":              {a.issuer + mcpPath},
	}
	secrets := []string{subject.Reveal(), own.Reveal()}
	r, err := a.postProved(ctx, ep.token, form, key)
	if err != nil {
		return nil, &TokenError{Code: "unreachable", Description: authfi.Scrub(err.Error(), secrets...), Err: err}
	}
	var held struct {
		Error       string  `json:"error"`
		AuthReqID   string  `json:"auth_req_id"`
		MandateID   string  `json:"authfi_mandate_id"`
		Interval    float64 `json:"interval"`
		ApprovalURL string  `json:"approval_url"`
	}
	_ = json.Unmarshal(r.body, &held)
	if held.Error == CodeAuthorizationPending && held.AuthReqID != "" && held.MandateID != "" {
		interval := defaultInterval
		if held.Interval >= 1 && held.Interval <= 300 {
			interval = time.Duration(held.Interval * float64(time.Second))
		}
		return &Mandate{ID: held.MandateID, ApprovalURL: held.ApprovalURL, agent: a,
			authReqID: authfi.NewSecret(held.AuthReqID), interval: interval}, nil
	}
	return a.heldMandate(r, held.MandateID, secrets...)
}

// heldMandate reads a token answer that carries a mandate.
func (a *Agent) heldMandate(r reply, id string, secrets ...string) (*Mandate, error) {
	tok, err := parseToken(r.status, r.body, a.now(), secrets...)
	if err != nil {
		err = withAnswerID(err, r)
		a.logRefusal("mandate", err)
		return nil, err
	}
	var body struct {
		TokenType string `json:"token_type"`
		Details   []struct {
			Type      string `json:"type"`
			MandateID string `json:"mandate_id"`
		} `json:"authorization_details"`
	}
	_ = json.Unmarshal(r.body, &body)
	if !strings.EqualFold(body.TokenType, headerDPoP) {
		return nil, &TokenError{Code: "invalid_response", Description: "the token endpoint answered a mandate that no key holds", Status: r.status}
	}
	for _, d := range body.Details {
		if d.Type == mandateDetailType && d.MandateID != "" {
			id = d.MandateID
		}
	}
	return &Mandate{ID: id, agent: a, token: tok}, nil
}

// AwaitMandate waits for the person to decide on a pending mandate and returns it. A refusal and a
// request that ran out return a *TokenError; a cancelled ctx returns ctx.Err() and the request stays
// open. A mandate that is not pending is returned as it is.
func (a *Agent) AwaitMandate(ctx context.Context, m *Mandate) (*Mandate, error) {
	if m == nil || m.agent != a {
		return nil, errors.New("agent: a Mandate from this agent's RequestMandate is required")
	}
	if !m.Pending() {
		return m, nil
	}
	ep, err := a.endpoints(ctx)
	if err != nil {
		return nil, &TokenError{Code: "discovery_failed", Description: authfi.Scrub(err.Error()), Err: err}
	}
	wait := m.interval
	for {
		if err := a.sleep(ctx, wait); err != nil {
			return nil, err
		}
		if a.inst != nil {
			if err := a.holdAttestation(ctx); err != nil {
				return nil, err
			}
		}
		fields := url.Values{"grant_type": {grantCIBA}, "auth_req_id": {m.authReqID.Reveal()}, "resource": {a.issuer + mcpPath}}
		r, assertion, err := a.postToken(ctx, ep.token, fields)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, &TokenError{Code: "unreachable", Description: authfi.Scrub(err.Error(), assertion.Reveal(), m.authReqID.Reveal()), Err: err}
		}
		if r.status == http.StatusOK {
			return a.heldMandate(r, m.ID, assertion.Reveal(), m.authReqID.Reveal())
		}
		te := tokenFailure(r.status, r.body, assertion.Reveal(), m.authReqID.Reveal())
		switch {
		case te.Code == CodeSlowDown || r.status == http.StatusTooManyRequests:
			wait += slowDownStep
		case te.Code == CodeAuthorizationPending:
		default:
			a.logRefusal("mandate_poll", te)
			return nil, withAnswerID(te, r)
		}
	}
}

// holdAttestation makes sure the instance holds a current attestation, under the token lock.
func (a *Agent) holdAttestation(ctx context.Context) error {
	if err := acquire(ctx, a.sem); err != nil {
		return err
	}
	defer func() { <-a.sem }()
	if a.inst.held(a.now(), renewSkew) != nil {
		return nil
	}
	try, held := a.refusal.begin(a.now())
	if held != nil {
		return held
	}
	defer try.end()
	if _, err := a.attested(ctx); err != nil {
		a.recordFailure(ctx, try, err)
		return err
	}
	a.recordSuccess(try)
	return nil
}

// postProved posts a form with a DPoP proof of key, and once more with the nonce when asked for one.
func (a *Agent) postProved(ctx context.Context, endpoint string, form url.Values, key *Key) (reply, error) {
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return reply{}, errors.New("bad URL")
		}
		proof, err := key.dpopProof(http.MethodPost, proofURL(req.URL), "", a.getNonce(), a.now())
		if err != nil {
			return reply{}, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set(headerDPoP, proof)
		r, err := a.do(req)
		if err != nil || r.nonce == "" {
			return r, err
		}
		a.setNonce(r.nonce)
		if attempt > 0 || tokenFailure(r.status, r.body).Code != "use_dpop_nonce" {
			return r, nil
		}
	}
}
