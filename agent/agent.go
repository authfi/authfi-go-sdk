package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	authfi "github.com/authfi/authfi-go-sdk"
	"golang.org/x/oauth2"
)

const (
	assertionType      = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	grantClientCreds   = "client_credentials"
	grantCIBA          = "urn:openid:params:grant-type:ciba"
	grantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	accessTokenType    = "urn:ietf:params:oauth:token-type:access_token"

	renewSkew       = 60 * time.Second
	endpointsTTL    = time.Hour
	maxReply        = 1 << 20
	defaultInterval = 5 * time.Second
	slowDownStep    = 5 * time.Second
	mintAttempts    = 3
)

// Agent is one agent of one project: its key, and the tokens the platform mints for it. It is safe
// for concurrent use; concurrent callers share one mint. It prints redacted.
type Agent struct {
	issuer   string
	id       string
	key      *Key
	http     *http.Client
	resource string
	log      *slog.Logger
	dpop     *Key // WithDPoP: the key token requests are proved with, and tokens are bound to

	inst        *instance // set by NewInstance: the agent signs in by attestation and holds no key
	imageDigest string    // WithImageDigest, for an instance
	apiOrigin   string    // WithAPIOrigin, for an instance

	nonceMu    sync.Mutex
	tokenNonce string // the latest DPoP nonce the token endpoint sent

	now   func() time.Time
	sleep func(context.Context, time.Duration) error

	doorsOnce sync.Once
	doors     *Gateway // made on the first call to Gateway
	mcpDoor   *Agent   // this agent asking for MCP door tokens, made with doors

	sem      chan struct{} // guards the cached token: a one-slot lock that a context can leave
	cached   Token
	renewAt  time.Time
	refusal  *refusalState // after a 401, 403 or 429, Token answers from here until the next attempt is due
	discSem  chan struct{}
	disc     discovered
	discTime time.Time
}

// configRetry is how long a failed read of the agent configuration is left alone before it is tried again.
const configRetry = time.Minute

type discovered struct {
	token       string
	backchannel string
	approval    string
	// configErr is why the agent configuration could not be read (not why it is absent). While it
	// is set the result is not cached, and what depends on the configuration reports it.
	configErr error
}

// statusError is an HTTP status that was not 200.
type statusError struct{ code int }

func (e statusError) Error() string { return fmt.Sprintf("HTTP %d", e.code) }

// Option configures New.
type Option func(*Agent)

// WithHTTPClient sets the client used for every request. Default: a client with a 30 s timeout.
func WithHTTPClient(c *http.Client) Option {
	return func(a *Agent) {
		if c != nil {
			a.http = c
		}
	}
}

// WithResource sets what the agent's own token is for (RFC 8707): the client id of the API it
// calls. Without it the token is for the AuthFI gateway.
func WithResource(resource string) Option { return func(a *Agent) { a.resource = resource } }

// WithLogger receives one line per mint and per refusal. No token, assertion or key is logged.
func WithLogger(l *slog.Logger) Option { return func(a *Agent) { a.log = l } }

// New makes the agent agentID of the project at issuer. issuer is the project's own issuer, for
// example https://acme.authfi.io: there is no platform default, because an agent signs for the
// issuer it is given. Nothing is fetched until the first call.
func New(issuer, agentID string, key *Key, opts ...Option) (*Agent, error) {
	if key == nil {
		return nil, errors.New("agent: the key is required")
	}
	a, err := newAgent(issuer, agentID, opts...)
	if err != nil {
		return nil, err
	}
	a.key = key
	a.refusal = sharedWaits.share(a.signIn(), a.refusal)
	return a, nil
}

// newAgent is what a key-file agent and an instance share: the checks of the issuer and the id,
// the HTTP client that never follows a redirect, and the options.
func newAgent(issuer, agentID string, opts ...Option) (*Agent, error) {
	issuer = strings.TrimRight(strings.TrimSpace(issuer), "/")
	if err := checkOrigin(issuer); err != nil {
		return nil, fmt.Errorf("agent: issuer: %w", err)
	}
	if strings.TrimSpace(agentID) == "" {
		return nil, errors.New("agent: the agent id is required")
	}
	a := &Agent{
		issuer: issuer, id: agentID,
		http:    &http.Client{Timeout: 30 * time.Second},
		now:     time.Now,
		sleep:   sleepCtx,
		sem:     make(chan struct{}, 1),
		discSem: make(chan struct{}, 1),
		refusal: &refusalState{},
	}
	for _, o := range opts {
		o(a)
	}
	// Whatever client is given, this copy never follows a redirect: an assertion, a handle or a
	// subject token in a request body must not be resent, and not to another host.
	c := *a.http
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	a.http = &c
	return a, nil
}

// ID is the agent id.
func (a *Agent) ID() string { return a.id }

// Issuer is the project issuer.
func (a *Agent) Issuer() string { return a.issuer }

func checkOrigin(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("must be an absolute URL without credentials, query or fragment")
	}
	if u.Scheme == "https" {
		return nil
	}
	if h := u.Hostname(); u.Scheme == "http" && (h == "localhost" || h == "127.0.0.1" || h == "::1") {
		return nil
	}
	return errors.New("must use https")
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func acquire(ctx context.Context, sem chan struct{}) error {
	select {
	case sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// --- discovery ---

// endpoints returns the endpoints the project publishes. They must sit on the issuer's own host:
// an assertion is a credential, and a discovery document must not be able to redirect it.
func (a *Agent) endpoints(ctx context.Context) (discovered, error) {
	if err := acquire(ctx, a.discSem); err != nil {
		return discovered{}, err
	}
	defer func() { <-a.discSem }()
	if a.disc.token != "" && a.now().Sub(a.discTime) < endpointsTTL &&
		(a.disc.configErr == nil || a.now().Sub(a.discTime) < configRetry) {
		return a.disc, nil
	}
	var as struct {
		Issuer      string `json:"issuer"`
		Token       string `json:"token_endpoint"`
		Backchannel string `json:"backchannel_authentication_endpoint"`
	}
	if err := a.getJSON(ctx, a.issuer+"/.well-known/oauth-authorization-server", "", &as); err != nil {
		return discovered{}, fmt.Errorf("agent: discovery: %w", err)
	}
	if strings.TrimRight(as.Issuer, "/") != a.issuer {
		return discovered{}, errors.New("agent: discovery: the metadata names another issuer")
	}
	d := discovered{backchannel: as.Backchannel}
	var err error
	if d.token, err = a.sameHost(as.Token, "token_endpoint"); err != nil {
		return discovered{}, err
	}
	var ac struct {
		Backchannel string `json:"backchannel_authentication_endpoint"`
		Endpoints   struct {
			Approval string `json:"approval"`
		} `json:"endpoints"`
	}
	// The agent configuration is optional: a project without it has no approvals for agents.
	switch err := a.getJSON(ctx, a.issuer+"/.well-known/agent-configuration", "", &ac); {
	case err == nil:
		if d.backchannel == "" {
			d.backchannel = ac.Backchannel
		}
		d.approval = ac.Endpoints.Approval
	case isStatus(err, http.StatusNotFound):
	default:
		d.configErr = err
	}
	if d.backchannel != "" {
		if d.backchannel, err = a.sameHost(d.backchannel, "backchannel_authentication_endpoint"); err != nil {
			return discovered{}, err
		}
	}
	if d.approval != "" {
		if d.approval, err = a.sameHost(d.approval, "approval endpoint"); err != nil {
			return discovered{}, err
		}
	}
	a.disc, a.discTime = d, a.now()
	return d, nil
}

func isStatus(err error, code int) bool {
	var se statusError
	return errors.As(err, &se) && se.code == code
}

func (a *Agent) sameHost(raw, what string) (string, error) {
	u, err := url.Parse(raw)
	base, _ := url.Parse(a.issuer)
	if raw == "" || err != nil || u.Scheme != base.Scheme || u.Host != base.Host || u.User != nil || u.Fragment != "" {
		return "", fmt.Errorf("agent: discovery: %s is missing or not on the issuer's host", what)
	}
	return raw, nil
}

// --- HTTP ---

type reply struct {
	status     int
	body       []byte
	nonce      string        // the DPoP-Nonce header, when the endpoint sent one
	retryAfter time.Duration // the Retry-After header, zero when none
	requestID  string        // X-Request-Id and Cf-Ray of the answer, when sent
	line       string        // answerLine of an error answer
}

// answerID is how an answer is found in the logs: the platform's request id and the edge's ray.
func answerID(h http.Header) string {
	ids := []string{}
	for _, name := range []string{"X-Request-Id", "Cf-Ray"} {
		if v := h.Get(name); v != "" {
			ids = append(ids, name+" "+v)
		}
	}
	return authfi.Scrub(strings.Join(ids, ", "))
}

func (a *Agent) do(req *http.Request) (reply, error) {
	req.Header.Set("Accept", "application/json")
	resp, err := a.http.Do(req)
	if err != nil {
		return reply{}, scrubbedNetError(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil || len(body) > maxReply {
		return reply{}, errors.New("the reply could not be read")
	}
	return reply{status: resp.StatusCode, body: body, nonce: resp.Header.Get(headerDPoPNonce),
		retryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()), requestID: answerID(resp.Header),
		line: orElse(stoppedInFront(resp.StatusCode, resp.Header), answerLine(resp.StatusCode, body, req))}, nil
}

// scrubbedNetError keeps the failure and drops the URL, which may carry a query a caller built.
func scrubbedNetError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}

func (a *Agent) getJSON(ctx context.Context, rawURL, bearer string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return errors.New("bad URL")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	r, err := a.do(req)
	if err != nil {
		return err
	}
	if r.status != http.StatusOK {
		return statusError{r.status}
	}
	if err := json.Unmarshal(r.body, into); err != nil {
		return errors.New("the reply is not JSON")
	}
	return nil
}

func (a *Agent) postForm(ctx context.Context, endpoint string, form url.Values) (reply, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return reply{}, errors.New("bad URL")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return a.do(req)
}

// authForm is a form with the agent's client authentication in it: a fresh assertion for audience.
func (a *Agent) authForm(audience string, fields url.Values) (url.Values, authfi.Secret, error) {
	if a.inst != nil {
		return nil, authfi.Secret{}, errInstanceNoAssertion
	}
	as, err := clientAssertion(a.key, a.id, audience, a.now())
	if err != nil {
		return nil, authfi.Secret{}, err
	}
	form := url.Values{"client_id": {a.id}, "client_assertion_type": {assertionType}, "client_assertion": {as.Reveal()}}
	for k, v := range fields {
		form[k] = v
	}
	return form, as, nil
}

func (a *Agent) logRefusal(what string, err error) {
	var te *TokenError
	if a.log != nil && errors.As(err, &te) {
		a.log.Warn("agent: refused", "agent", a.id, "request", what, "code", te.Code, "status", te.Status)
	}
}

// --- the agent's own token ---

// Token returns the agent's own token, minting a new one when none is cached or it is within a
// minute of expiry. Each mint signs a fresh assertion. A refusal is a *TokenError and is not
// retried; a network failure is retried twice.
func (a *Agent) Token(ctx context.Context) (Token, error) {
	if err := acquire(ctx, a.sem); err != nil {
		return Token{}, err
	}
	defer func() { <-a.sem }()
	if !a.cached.secret.IsEmpty() && a.now().Before(a.renewAt) {
		return a.cached, nil
	}
	// A platform that refused this agent is not asked again until the backoff allows: a caller that
	// asks for a token on every request would otherwise attest, and be refused, on every request.
	try, held := a.refusal.begin(a.now())
	if held != nil {
		if tok, ok := a.stillValid(held); ok {
			return tok, nil
		}
		return Token{}, held
	}
	defer try.end()
	tok, err := a.mint(ctx)
	if err != nil {
		if held, ok := a.stillValid(err); ok {
			return held, nil
		}
		if !a.recordFailure(ctx, try, err) {
			a.logRefusal("client_credentials", err)
		}
		return Token{}, err
	}
	a.recordSuccess(try)
	skew := renewSkew
	if life := tok.Expiry.Sub(a.now()); life/2 < skew {
		skew = life / 2
	}
	a.cached, a.renewAt = tok, tok.Expiry.Add(-skew)
	if a.log != nil {
		a.log.Info("agent: token minted", "agent", a.id, "expires", tok.Expiry.UTC().Format(time.RFC3339))
	}
	return tok, nil
}

// recordFailure gives the sign-in the wait that err calls for, and reports whether err is a refusal.
func (a *Agent) recordFailure(ctx context.Context, try attempt, err error) bool {
	var te *TokenError
	if !errors.As(err, &te) {
		return false
	}
	switch {
	case isRefusal(te):
		wait, first, quiet := try.refused(te, a.now())
		if a.log != nil && (first || quiet) {
			a.log.Warn("agent: refused; backing off", "agent", a.id, "status", te.Status, "code", te.Code,
				"next_attempt_in", wait.String(), "quiet", quiet)
		}
		return true
	case te.Status == http.StatusServiceUnavailable && te.RetryAfter > 0:
		try.unavailable(te, a.now())
	case (te.Code == codeEvidenceNotRotated || te.Code == codeEvidenceUnavailable) && ctx.Err() == nil:
		try.noEvidence(a.now())
	}
	return false
}

func (a *Agent) recordSuccess(try attempt) {
	if n := try.accepted(); n > 0 && a.log != nil {
		a.log.Info("agent: accepted again", "agent", a.id, "after_refusals", n)
	}
}

// graceRetry is how long a still-valid token is used after the platform could not be reached for a
// renewal, before the next call tries again.
const graceRetry = 10 * time.Second

// stillValid answers a failed renewal with the cached token when the platform merely could not be
// reached (no connection, or a 5xx) or the evidence for a new attestation cannot be remade yet (a
// Kubernetes token not yet rotated) and the token has not expired. A refusal (invalid_client, a
// refused attestation, a revoked agent) is never softened: the caller learns of it at once, and while it
// stands, evidence that cannot be remade does not bring the token back.
func (a *Agent) stillValid(err error) (Token, bool) {
	var te *TokenError
	if a.cached.secret.IsEmpty() || !a.now().Before(a.cached.Expiry) || !errors.As(err, &te) {
		return Token{}, false
	}
	if te.Code == codeEvidenceNotRotated {
		if a.refusal.stands() {
			return Token{}, false
		}
	} else if te.Code != "unreachable" && te.Status < 500 {
		return Token{}, false
	}
	grace := graceRetry
	if te.RetryAfter > grace {
		grace = te.RetryAfter
	}
	a.renewAt = a.now().Add(grace)
	if a.renewAt.After(a.cached.Expiry) {
		a.renewAt = a.cached.Expiry
	}
	if a.log != nil {
		a.log.Warn("agent: renewal failed, using the token until it expires", "agent", a.id,
			"code", te.Code, "status", te.Status, "expires", a.cached.Expiry.UTC().Format(time.RFC3339))
	}
	return a.cached, true
}

func (a *Agent) mint(ctx context.Context) (Token, error) {
	ep, err := a.endpoints(ctx)
	if err != nil {
		return Token{}, &TokenError{Code: "discovery_failed", Description: authfi.Scrub(err.Error()), Err: err}
	}
	if a.inst != nil {
		// The attestation is asked for once, outside the retry loop: its evidence works once, so a
		// failed attest is the caller's to retry, with new evidence.
		if _, err := a.attested(ctx); err != nil {
			return Token{}, err
		}
	}
	var last error
	for attempt := 0; attempt < mintAttempts; attempt++ {
		if attempt > 0 {
			if err := a.sleep(ctx, time.Duration(attempt)*200*time.Millisecond); err != nil {
				return Token{}, err
			}
		}
		fields := url.Values{"grant_type": {grantClientCreds}}
		if a.resource != "" {
			fields.Set("resource", a.resource)
		}
		r, assertion, err := a.postToken(ctx, ep.token, fields)
		if err != nil {
			if ctx.Err() != nil {
				return Token{}, ctx.Err()
			}
			last = &TokenError{Code: "unreachable", Description: authfi.Scrub(err.Error(), assertion.Reveal()), Err: err}
			continue
		}
		// A gateway error is tried again at once, unless the answer says when to come back.
		if (r.status == 502 || r.status == 503 || r.status == 504) && r.retryAfter == 0 {
			last = tokenFailure(r.status, r.body, assertion.Reveal())
			continue
		}
		tok, err := parseToken(r.status, r.body, a.now(), assertion.Reveal())
		err = withAnswerID(err, r)
		var te *TokenError
		if errors.As(err, &te) {
			te.RetryAfter = r.retryAfter
		}
		return tok, err
	}
	return Token{}, last
}

// postToken sends a token request with a fresh assertion. With WithDPoP it carries a proof of the
// DPoP key, and when the endpoint answers that it wants a nonce it is sent once more with it.
func (a *Agent) postToken(ctx context.Context, endpoint string, fields url.Values) (reply, authfi.Secret, error) {
	r, assertion, err := a.postTokenOnce(ctx, endpoint, fields)
	if err == nil && a.dpopBound() && r.nonce != "" {
		a.setNonce(r.nonce)
		if r.status == http.StatusBadRequest || r.status == http.StatusUnauthorized {
			return a.postTokenOnce(ctx, endpoint, fields)
		}
	}
	return r, assertion, err
}

func (a *Agent) postTokenOnce(ctx context.Context, endpoint string, fields url.Values) (reply, authfi.Secret, error) {
	if a.inst != nil {
		r, err := a.postInstanceToken(ctx, endpoint, fields)
		return r, authfi.Secret{}, err
	}
	form, assertion, err := a.authForm(endpoint, fields)
	if err != nil {
		return reply{}, authfi.Secret{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return reply{}, assertion, errors.New("bad URL")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if a.dpop != nil {
		proof, err := a.dpop.dpopProof(http.MethodPost, proofURL(req.URL), "", a.getNonce(), a.now())
		if err != nil {
			return reply{}, assertion, err
		}
		req.Header.Set(headerDPoP, proof)
	}
	r, err := a.do(req)
	return r, assertion, err
}

func (a *Agent) getNonce() string {
	a.nonceMu.Lock()
	defer a.nonceMu.Unlock()
	return a.tokenNonce
}

func (a *Agent) setNonce(n string) {
	a.nonceMu.Lock()
	a.tokenNonce = n
	a.nonceMu.Unlock()
}

// TokenSource is the agent's own token as an oauth2.TokenSource, for libraries that take one. It
// mints on demand with a 30 s deadline per call.
func (a *Agent) TokenSource() oauth2.TokenSource { return tokenSource{get: a.Token, key: a.boundKey} }

// boundKeyExtra is where a token from this package carries the key it is bound to, so that
// Transport can prove it whatever wraps the token source.
const boundKeyExtra = "authfi_bound_key"

type tokenSource struct {
	get func(context.Context) (Token, error)
	key func() (*Key, error) // the key the tokens are bound to; nil for unbound tokens
}

// boundKey is the key this agent's tokens are bound to, or nil when they are not bound.
func (a *Agent) boundKey() (*Key, error) {
	if !a.dpopBound() {
		return nil, nil
	}
	return a.dpopKey()
}

func (s tokenSource) Token() (*oauth2.Token, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	t, err := s.get(ctx)
	if err != nil {
		return nil, err
	}
	out := &oauth2.Token{AccessToken: t.Reveal(), TokenType: "Bearer", Expiry: t.Expiry}
	if s.key == nil {
		return out, nil
	}
	key, err := s.key()
	if err != nil {
		return nil, err
	}
	if key == nil {
		return out, nil
	}
	out.TokenType = headerDPoP
	return out.WithExtra(map[string]any{boundKeyExtra: key}), nil
}

func (a *Agent) String() string {
	if a.inst != nil {
		return fmt.Sprintf("agent.Agent(issuer=%s, id=%s, instance=%s)", a.issuer, a.id, a.inst.evidence.Kind())
	}
	return fmt.Sprintf("agent.Agent(issuer=%s, id=%s, key=%s)", a.issuer, a.id, a.key)
}
func (a *Agent) GoString() string           { return a.String() }
func (a *Agent) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, a.String()) }
func (a *Agent) LogValue() slog.Value       { return slog.StringValue(a.String()) }
func (a *Agent) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]string{"issuer": a.issuer, "id": a.id})
}
