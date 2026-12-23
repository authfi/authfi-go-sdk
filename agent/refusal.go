package agent

import (
	"math/rand"
	"net/http"
	"strconv"
	"strings"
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
func WithRefusalBackoff(base, cap time.Duration, quietAfter int) Option {
	return func(a *Agent) {
		a.refusal.base, a.refusal.cap, a.refusal.quietAfter = base, cap, quietAfter
	}
}

// refusalState is the agent's memory of being refused. It is guarded by the same lock as the token.
type refusalState struct {
	base, cap  time.Duration
	quietAfter int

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

// held returns the refusal to answer with while the next attempt is not due, or nil when one may be made.
func (r *refusalState) held(now time.Time) *TokenError {
	if r.err == nil || !now.Before(r.until) {
		return nil
	}
	h := *r.err
	said := "[held refusal: no request was sent; the next attempt is allowed in " +
		strconv.FormatInt(int64((r.until.Sub(now)+time.Second-1)/time.Second), 10) + "s"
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
