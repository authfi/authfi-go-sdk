package agent

import (
	"math/rand"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Defaults of the refusal backoff, see WithRefusalBackoff.
const (
	defaultRefusalBase       = 5 * time.Second
	defaultRefusalCap        = 15 * time.Minute
	defaultRefusalQuietAfter = 20
)

// WithRefusalBackoff sets how the agent behaves after the platform refuses it (HTTP 401, 403 or 429,
// or a 400 that names the client refused, from the token endpoint, the attestation challenge or the
// attest route). Token returns the same refusal, saying it is held, without a request until the next attempt is due: the wait starts at base, doubles with
// jitter up to cap, and after quietAfter refusals in a row it stays at cap, so a retrying caller
// asks once per cap while an operator fixes the cause. The first success clears it. A zero value
// takes its default: 5 seconds, 15 minutes and 20 refusals. A 503 with Retry-After is held for that
// long, up to cap.
//
// The wait belongs to the sign-in: every Agent of this process with the same issuer, agent id, key or
// evidence, configuration and resource shares it, with the settings of the first one made.
func WithRefusalBackoff(base, cap time.Duration, quietAfter int) Option {
	return func(a *Agent) {
		a.refusal.base, a.refusal.cap, a.refusal.quietAfter = base, cap, quietAfter
	}
}

// maxSharedWaits bounds the sign-ins whose wait a process keeps; the oldest goes first.
const maxSharedWaits = 1024

// sharedWaits are the waits of this process, by sign-in.
var sharedWaits = waitTable{byKey: map[string]*refusalState{}}

type waitTable struct {
	mu    sync.Mutex
	byKey map[string]*refusalState
	order []string // the oldest first
}

// share returns the state kept for key, keeping mine when there is none.
func (t *waitTable) share(key string, mine *refusalState) *refusalState {
	t.mu.Lock()
	defer t.mu.Unlock()
	if kept, ok := t.byKey[key]; ok {
		return kept
	}
	if len(t.order) >= maxSharedWaits {
		delete(t.byKey, t.order[0])
		t.order = append(t.order[:0], t.order[1:]...)
	}
	t.byKey[key], t.order = mine, append(t.order, key)
	return mine
}

// signIn names what this agent signs in as. It holds no secret: a key is named by its thumbprint.
func (a *Agent) signIn() string {
	parts := []string{a.issuer, a.id, a.resource, a.apiOrigin, a.imageDigest}
	if a.key != nil {
		parts = append(parts, "key", a.key.Thumbprint())
	}
	if a.dpop != nil {
		parts = append(parts, "dpop", a.dpop.Thumbprint())
	}
	if a.inst != nil {
		parts = append(parts, a.inst.evidence.Kind(), evidenceSource(a.inst.evidence),
			strconv.Itoa(a.inst.cfg.Version), a.inst.cfg.Digest, strconv.FormatBool(a.inst.cfg.observe))
	}
	return strings.Join(parts, "\x00")
}

// evidenceSource is where the evidence comes from: the token file, or the device key.
func evidenceSource(ev Evidence) string {
	switch e := ev.(type) {
	case *kubernetesEvidence:
		return e.path
	case deviceEvidence:
		return e.key.Thumbprint()
	}
	return ""
}

// refusalState is the memory of being refused, shared by the agents of one sign-in.
type refusalState struct {
	base, cap  time.Duration
	quietAfter int

	mu     sync.Mutex
	asking bool // an agent is making the attempt that was due; the others answer from memory
	round  int  // moves with every wait given, so attempts that were under way together count once

	consecutive int
	until       time.Time
	err         *TokenError
	rnd         func() float64
}

const needsAPerson = "a person has to act: the agent may be stopped, or its configuration not approved"

// final reports a refusal that stays until a person acts.
func final(e *TokenError) bool {
	switch e.Status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return true
	case http.StatusBadRequest:
		switch e.Code {
		case "invalid_client", "unauthorized_client", "access_denied", "config_not_approved":
			return true
		}
	}
	return false
}

func isRefusal(e *TokenError) bool {
	return e.Status == http.StatusTooManyRequests || final(e)
}

// attempt is one request for a token that the state admitted.
type attempt struct {
	state  *refusalState
	round  int
	chosen bool // this attempt asks for every agent of the sign-in
}

// begin admits an attempt, or returns the refusal to answer with: the next attempt is not due, or
// another agent is making it. An admitted attempt must be ended.
func (r *refusalState) begin(now time.Time) (attempt, *TokenError) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err == nil {
		return attempt{state: r, round: r.round}, nil
	}
	if r.asking || now.Before(r.until) {
		return attempt{}, r.held(now)
	}
	r.asking = true
	return attempt{state: r, round: r.round, chosen: true}, nil
}

// end lets another agent make the next attempt.
func (at attempt) end() {
	if at.chosen {
		at.state.mu.Lock()
		at.state.asking = false
		at.state.mu.Unlock()
	}
}

// refused records the refusal of this attempt. first and quiet say whether it is the first in a row
// and whether it moved the sign-in into the quiet state.
func (at attempt) refused(err *TokenError, now time.Time) (wait time.Duration, first, quiet bool) {
	r := at.state
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.round != at.round {
		return r.until.Sub(now), false, false
	}
	wait, quiet = r.refused(err, now)
	return wait, r.consecutive == 1, quiet
}

// unavailable records an answer that says when to come back, unless a wait was given meanwhile.
func (at attempt) unavailable(err *TokenError, now time.Time) {
	at.state.mu.Lock()
	defer at.state.mu.Unlock()
	if at.state.round == at.round {
		at.state.unavailable(err, now)
	}
}

// noEvidence makes the next attempt after a refusal wait the first wait: this one asked for a challenge and then
// had no evidence to answer it with. It starts no wait when nothing was refused.
func (at attempt) noEvidence(now time.Time) {
	r := at.state
	r.mu.Lock()
	defer r.mu.Unlock()
	if !at.chosen || r.round != at.round {
		return
	}
	wait := r.base
	if wait <= 0 {
		wait = defaultRefusalBase
	}
	r.until = now.Add(wait)
	r.round++
}

// accepted forgets the refusals and reports how many there were.
func (at attempt) accepted() int {
	at.state.mu.Lock()
	defer at.state.mu.Unlock()
	return at.state.cleared()
}

// held is the refusal to answer with from memory. The caller holds the lock, as for the methods below.
func (r *refusalState) held(now time.Time) *TokenError {
	h := *r.err
	said := "[held refusal: no request was sent; the next attempt is allowed in " +
		strconv.FormatInt(max(int64((r.until.Sub(now)+time.Second-1)/time.Second), 1), 10) + "s"
	if final(&h) {
		said += "; " + needsAPerson
	}
	h.Description = strings.TrimSpace(h.Description + " " + said + "]")
	return &h
}

// refused records a refusal and returns how long the next attempt is held back, and whether this one
// moved the agent into the quiet state (the caller logs only on a change).
func (r *refusalState) refused(err *TokenError, now time.Time) (wait time.Duration, quiet bool) {
	base, capd, quietAfter := r.base, r.cap, r.quietAfter
	if base <= 0 {
		base = defaultRefusalBase
	}
	if capd <= 0 {
		capd = defaultRefusalCap
	}
	if capd < base {
		capd = base
	}
	if quietAfter <= 0 {
		quietAfter = defaultRefusalQuietAfter
	}
	r.consecutive++
	r.round++
	window := base
	for i := 1; i < r.consecutive && window < capd; i++ {
		window *= 2
	}
	if window > capd {
		window = capd
	}
	wait = window
	if r.consecutive < quietAfter {
		rnd := r.rnd
		if rnd == nil {
			rnd = rand.Float64
		}
		half := window / 2
		wait = half + time.Duration(rnd()*float64(window-half))
	} else {
		wait = capd
	}
	if err.RetryAfter > wait {
		wait = err.RetryAfter
	}
	if wait > capd {
		wait = capd
	}
	r.err, r.until = err, now.Add(wait)
	return wait, r.consecutive == quietAfter
}

// unavailable holds an answer that says when to come back, for that long and no longer than the cap.
// It is not a refusal, so it does not lengthen the wait after one.
func (r *refusalState) unavailable(err *TokenError, now time.Time) {
	capd := r.cap
	if capd <= 0 {
		capd = defaultRefusalCap
	}
	wait := err.RetryAfter
	if wait > capd {
		wait = capd
	}
	r.err, r.until = err, now.Add(wait)
	r.round++
}

// stands reports whether the failure held in memory is a refusal.
func (r *refusalState) stands() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err != nil && isRefusal(r.err)
}

// cleared forgets the refusals after a success and reports how many there were.
func (r *refusalState) cleared() int {
	n := r.consecutive
	r.consecutive, r.err, r.until = 0, nil, time.Time{}
	return n
}

// parseRetryAfter reads a Retry-After header: whole seconds, or an HTTP date. Anything else is zero.
func parseRetryAfter(h string, now time.Time) time.Duration {
	if h == "" {
		return 0
	}
	if n, err := strconv.Atoi(h); err == nil {
		if n < 0 {
			return 0
		}
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(h); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}
