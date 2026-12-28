package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// freshEvidence writes a new service-account token where the instance reads it: the evidence of an attest works once.
func freshEvidence(t *testing.T, p *instPlatform, a *Agent, n string) {
	t.Helper()
	rewriteToken(t, p, a.inst.evidence.(*kubernetesEvidence).path, n)
}

// tokenOnce asks for a token and returns the refusal, nil on success.
func tokenOnce(a *Agent) *TokenError {
	_, err := a.Token(context.Background())
	var te *TokenError
	if errors.As(err, &te) {
		return te
	}
	return nil
}

func topOfJitter(a *Agent) { a.refusal.rnd = func() float64 { return 1 } }

// An instance whose attest is refused used to attest again on every Token call: two requests (challenge and attest), each a refusal row
// on the tape. Now the refusal is answered from memory until the backoff allows the next attempt.
func TestARefusedAttestIsNotSentAgainInsideTheBackoff(t *testing.T) {
	for _, status := range []int{401, 403, 429} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			p := newInstPlatform(t)
			p.attestStatus = status
			a := p.instanceWith(KubernetesEvidence(writeToken(t, p, "a")))
			topOfJitter(a)
			first := tokenOnce(a)
			if first == nil || first.Status != status {
				t.Fatalf("first: %+v", first)
			}
			sent := p.count("POST " + attestPath)
			for i := 0; i < 20; i++ { // 20 calls in 4 s, inside the 5 s first wait
				p.advance(200 * time.Millisecond)
				freshEvidence(t, p, a, fmt.Sprint("held", i))
				if te := tokenOnce(a); te == nil || te.Status != status {
					t.Fatalf("held call %d: %+v", i, te)
				}
			}
			if got := p.count("POST " + attestPath); got != sent {
				t.Fatalf("attests %d -> %d inside the backoff", sent, got)
			}
			p.advance(2 * time.Second) // past the 5 s
			freshEvidence(t, p, a, "after")
			tokenOnce(a)
			if got := p.count("POST " + attestPath); got != sent+1 {
				t.Fatalf("attests %d, want one more after the wait", got)
			}
		})
	}
}

// A caller that asks for a token every second for a day sends a bounded number of attests: climbing to the cap, then once per cap.
func TestADayOfRefusedCallsMakesAboutAHundredAttests(t *testing.T) {
	p := newInstPlatform(t)
	p.attestStatus = 403
	a := p.instanceWith(KubernetesEvidence(writeToken(t, p, "a")))
	topOfJitter(a)
	for i := 0; i < 24*3600; i += 30 {
		p.advance(30 * time.Second)
		freshEvidence(t, p, a, fmt.Sprint("d", i))
		tokenOnce(a)
	}
	n := p.count("POST " + attestPath)
	if n < 20 || n > 130 {
		t.Fatalf("%d attests in a day of calls every 30 s", n)
	}
	if a.refusal.consecutive != n {
		t.Fatalf("consecutive %d, attests %d", a.refusal.consecutive, n)
	}
}

// The wait doubles, is capped, and the quiet state asks once per cap interval.
func TestTheWaitDoublesIsCappedAndGoesQuiet(t *testing.T) {
	r := &refusalState{rnd: func() float64 { return 1 }}
	now := time.Unix(1000, 0)
	want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second,
		320 * time.Second, 640 * time.Second, 15 * time.Minute, 15 * time.Minute}
	for i, w := range want {
		if got, _ := r.refused(&TokenError{Status: 401}, now); got != w {
			t.Fatalf("refusal %d waits %v, want %v", i+1, got, w)
		}
	}
	for i := len(want); i < 19; i++ {
		r.refused(&TokenError{Status: 401}, now)
	}
	_, quiet := r.refused(&TokenError{Status: 401}, now) // the 20th
	if !quiet {
		t.Fatal("not quiet at the 20th refusal")
	}
	low := &refusalState{rnd: func() float64 { return 0 }}
	for i := 0; i < 25; i++ {
		got, _ := low.refused(&TokenError{Status: 401}, now)
		if i >= 19 && got != 15*time.Minute {
			t.Fatalf("quiet wait %v, want the cap even at the lowest jitter", got)
		}
		if i == 8 && got != 450*time.Second { // the window is clamped to the cap before it is jittered
			t.Fatalf("lowest jitter at the cap is %v, want half the cap", got)
		}
		if i == 0 && got != 2500*time.Millisecond {
			t.Fatalf("lowest jitter of the first wait is %v, want half of 5 s", got)
		}
	}
}

// Retry-After on the refusal wins when it is longer, up to the cap.
func TestRetryAfterIsHonouredUpToTheCap(t *testing.T) {
	p := newInstPlatform(t)
	p.attestStatus, p.retryAfter = 429, "120"
	a := p.instanceWith(KubernetesEvidence(writeToken(t, p, "a")))
	topOfJitter(a)
	te := tokenOnce(a)
	if te == nil || te.RetryAfter != 120*time.Second {
		t.Fatalf("%+v", te)
	}
	sent := p.count("POST " + attestPath)
	p.advance(100 * time.Second)
	freshEvidence(t, p, a, "b")
	tokenOnce(a)
	if p.count("POST "+attestPath) != sent {
		t.Fatal("asked again inside Retry-After")
	}
	p.advance(30 * time.Second)
	freshEvidence(t, p, a, "c")
	tokenOnce(a)
	if p.count("POST "+attestPath) != sent+1 {
		t.Fatal("did not ask after Retry-After passed")
	}
	r := &refusalState{rnd: func() float64 { return 1 }}
	if got, _ := r.refused(&TokenError{Status: 429, RetryAfter: 48 * time.Hour}, time.Unix(0, 0)); got != 15*time.Minute {
		t.Fatalf("a day of Retry-After waits %v", got)
	}
}

// The first success clears the memory: the next refusal starts at the base again.
func TestASuccessClearsTheRefusalMemory(t *testing.T) {
	p := newInstPlatform(t)
	p.attestStatus = 401
	a := p.instanceWith(KubernetesEvidence(writeToken(t, p, "a")))
	topOfJitter(a)
	for i := 0; i < 4; i++ {
		freshEvidence(t, p, a, fmt.Sprint("r", i))
		tokenOnce(a)
		p.advance(20 * time.Minute)
	}
	if a.refusal.consecutive != 4 {
		t.Fatalf("consecutive %d", a.refusal.consecutive)
	}
	p.script(func() { p.attestStatus = 0 })
	freshEvidence(t, p, a, "ok")
	if te := tokenOnce(a); te != nil {
		t.Fatalf("the platform admitted the node and the SDK still refused: %+v", te)
	}
	if a.refusal.consecutive != 0 || a.refusal.err != nil {
		t.Fatalf("not cleared: %+v", a.refusal)
	}
}

// A 503 is the platform failing, not refusing: nothing is remembered and the next call asks again.
func TestAServerErrorIsNotRemembered(t *testing.T) {
	p := newInstPlatform(t)
	p.attestStatus = 503
	a := p.instanceWith(KubernetesEvidence(writeToken(t, p, "a")))
	tokenOnce(a)
	freshEvidence(t, p, a, "second")
	tokenOnce(a)
	if got := p.count("POST " + attestPath); got != 2 {
		t.Fatalf("attests %d, want 2: a 503 is retried by the caller", got)
	}
	if a.refusal.consecutive != 0 {
		t.Fatal("a 503 counted as a refusal")
	}
}

// A key-file agent refused at the token endpoint is held the same way.
func TestARefusedTokenRequestIsNotSentAgainInsideTheBackoff(t *testing.T) {
	k := keyFor(t, EdDSA)
	p := newPlatform(t, k)
	a := p.agent(keyFor(t, ES256)) // a key the platform does not know: 401 invalid_client
	topOfJitter(a)
	if te := tokenOnce(a); te == nil || te.Status != 401 {
		t.Fatalf("%+v", te)
	}
	for i := 0; i < 10; i++ {
		p.advance(300 * time.Millisecond)
		tokenOnce(a)
	}
	if n := len(p.tokenForms(grantClientCreds)); n != 1 {
		t.Fatalf("%d token requests inside the backoff", n)
	}
	p.advance(10 * time.Second)
	tokenOnce(a)
	if n := len(p.tokenForms(grantClientCreds)); n != 2 {
		t.Fatalf("%d token requests after the wait", n)
	}
}

// answerToken makes the token endpoint answer status and code, with retryAfter when it is set.
func answerToken(p *platform, status int, code, retryAfter string) {
	p.tokenAnswer = func(w http.ResponseWriter) {
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		writeJSONTest(w, status, map[string]string{"error": code})
	}
}

func TestA400ThatRefusesTheClientIsHeldAndSaysAPersonHasToAct(t *testing.T) {
	for _, code := range []string{"invalid_client", "unauthorized_client", "access_denied"} {
		t.Run(code, func(t *testing.T) {
			k := keyFor(t, EdDSA)
			p := newPlatform(t, k)
			answerToken(p, 400, code, "")
			a := p.agent(k)
			topOfJitter(a)
			tokenOnce(a)
			for i := 0; i < 10; i++ {
				p.advance(300 * time.Millisecond)
				te := tokenOnce(a)
				if te == nil || te.Code != code || !strings.Contains(te.Description, "a person has to act") {
					t.Fatalf("held: %+v", te)
				}
			}
			if n := len(p.tokenForms(grantClientCreds)); n != 1 {
				t.Fatalf("%d token requests inside the backoff", n)
			}
		})
	}
}

func TestA503WithRetryAfterIsNotAskedAgainBeforeIt(t *testing.T) {
	k := keyFor(t, EdDSA)
	p := newPlatform(t, k)
	answerToken(p, 503, "temporarily_unavailable", "120")
	a := p.agent(k)
	tokenOnce(a)
	p.advance(119 * time.Second)
	tokenOnce(a)
	if n := len(p.tokenForms(grantClientCreds)); n != 1 {
		t.Fatalf("%d token requests inside Retry-After", n)
	}
	p.advance(2 * time.Second)
	tokenOnce(a)
	if n := len(p.tokenForms(grantClientCreds)); n != 2 {
		t.Fatalf("%d token requests after Retry-After", n)
	}
}

// An Agent made again for the same sign-in takes up the wait: nothing is sent before it ends, and the next one is longer.
func TestAnAgentMadeAgainKeepsTheWait(t *testing.T) {
	k := keyFor(t, EdDSA)
	p := newPlatform(t, k)
	answerToken(p, 401, "invalid_client", "")
	for i := 0; i < 50; i++ {
		a := p.agent(k)
		topOfJitter(a)
		if te := tokenOnce(a); te == nil || te.Status != 401 {
			t.Fatalf("agent %d: %+v", i+1, te)
		}
	}
	if n := len(p.tokenForms(grantClientCreds)); n != 1 {
		t.Fatalf("%d token requests from 50 agents inside one wait, want 1", n)
	}
	p.advance(6 * time.Second)
	tokenOnce(p.agent(k))
	p.advance(6 * time.Second) // the second wait is 10 s
	tokenOnce(p.agent(k))
	if n := len(p.tokenForms(grantClientCreds)); n != 2 {
		t.Fatalf("%d token requests, want 2: the second wait is longer than the first", n)
	}
}

// The gateway doors of an agent made again keep their waits too.
func TestAGatewayMadeAgainKeepsTheWait(t *testing.T) {
	k := keyFor(t, EdDSA)
	p := newPlatform(t, k)
	answerToken(p, 401, "invalid_client", "")
	for i := 0; i < 5; i++ {
		if _, err := p.agent(k).Gateway().mcp.Token(); err == nil {
			t.Fatal("a refused agent got a token")
		}
	}
	if n := len(p.tokenForms(grantClientCreds)); n != 1 {
		t.Fatalf("%d token requests from 5 gateways inside one wait, want 1", n)
	}
}

// Another agent, key, resource or configuration is another sign-in and has no part in the wait.
func TestAnotherSignInDoesNotShareTheWait(t *testing.T) {
	k, ev := keyFor(t, EdDSA), KubernetesEvidence("/one")
	of := func(a *Agent, err error) *refusalState {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return a.refusal
	}
	const issuer = "http://localhost:1"
	cfg := Configuration{Version: 3, Digest: testCfgDigest}
	if of(NewInstance(issuer, "agt_1", ev, cfg)) != of(NewInstance(issuer, "agt_1", KubernetesEvidence("/one"), cfg)) {
		t.Fatal("the same sign-in has two waits")
	}
	seen := map[*refusalState]string{}
	for name, r := range map[string]*refusalState{
		"a key":                 of(New(issuer, "agt_1", k)),
		"another agent":         of(New(issuer, "agt_2", k)),
		"another key":           of(New(issuer, "agt_1", keyFor(t, ES256))),
		"another resource":      of(New(issuer, "agt_1", k, WithResource("https://api.example.com"))),
		"another issuer":        of(New("http://localhost:2", "agt_1", k)),
		"an instance":           of(NewInstance(issuer, "agt_1", ev, cfg)),
		"another configuration": of(NewInstance(issuer, "agt_1", ev, Configuration{Version: 4, Digest: testCfgDigest})),
		"another token file":    of(NewInstance(issuer, "agt_1", KubernetesEvidence("/two"), cfg)),
	} {
		if other, ok := seen[r]; ok {
			t.Errorf("%s and %s share one wait", name, other)
		}
		seen[r] = name
	}
}

// When the wait ends one agent asks and the others answer from memory; attempts under way together count as one refusal.
func TestOneAttemptIsMadeForAllWhenTheWaitEnds(t *testing.T) {
	r := &refusalState{rnd: func() float64 { return 1 }}
	now, no := time.Unix(1000, 0), &TokenError{Status: 401}
	one, _ := r.begin(now)
	two, held := r.begin(now)
	if held != nil {
		t.Fatal("an attempt was held before any refusal")
	}
	one.refused(no, now)
	if wait, first, _ := two.refused(no, now); r.consecutive != 1 || first || wait != 5*time.Second {
		t.Fatalf("two attempts under way together: %d refusals, wait %v", r.consecutive, wait)
	}
	one.end()
	two.end()

	now = now.Add(5 * time.Second)
	asks, held := r.begin(now)
	if held != nil {
		t.Fatalf("the attempt that is due was held: %v", held)
	}
	if _, held := r.begin(now); held == nil {
		t.Fatal("a second agent asked while the first was asking")
	}
	asks.end()
	again, held := r.begin(now)
	if held != nil {
		t.Fatal("no agent could ask after an attempt that ended without an answer")
	}
	again.accepted()
	again.end()
	if _, held := r.begin(now); held != nil || r.consecutive != 0 {
		t.Fatalf("held after a success: %v", held)
	}
}

// A 503 that another Agent was given does not hide a token that is still valid; a refusal does.
func TestASharedWaitDoesNotHideATokenThatIsStillValid(t *testing.T) {
	for _, c := range []struct {
		status int
		code   string
		served bool
	}{{503, "temporarily_unavailable", true}, {401, "invalid_client", false}} {
		t.Run(fmt.Sprint(c.status), func(t *testing.T) {
			k := keyFor(t, EdDSA)
			p := newPlatform(t, k)
			has, other := p.agent(k), p.agent(k)
			tok, err := has.Token(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			p.advance(tok.Expiry.Sub(p.clock()) - 30*time.Second)
			answerToken(p, c.status, c.code, "120")
			if te := tokenOnce(other); te == nil || te.Status != c.status {
				t.Fatalf("the other agent: %+v", te)
			}
			if te := tokenOnce(has); (te == nil) != c.served {
				t.Fatalf("the agent with a valid token: %+v, want served %v", te, c.served)
			}
			if n := len(p.tokenForms(grantClientCreds)); n != 2 {
				t.Fatalf("%d token requests, want 2: none inside the wait", n)
			}
			p.advance(31 * time.Second)
			if te := tokenOnce(has); te == nil || te.Status != c.status {
				t.Fatalf("after the token expired: %+v", te)
			}
		})
	}
}

// A service-account token that is not rotated yet does not hide a token that is still valid, unless the sign-in was refused.
func TestEvidenceNotRotatedYetHidesAValidTokenOnlyAfterARefusal(t *testing.T) {
	for _, c := range []struct {
		status int
		served bool
	}{{503, true}, {401, false}} {
		t.Run(fmt.Sprint(c.status), func(t *testing.T) {
			p := newInstPlatform(t)
			p.attestTTL = p.tokenTTL
			a := p.instanceWith(KubernetesEvidence(writeToken(t, p, "a")))
			tok, err := a.Token(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			p.advance(tok.Expiry.Sub(p.clock()) - 30*time.Second)
			p.script(func() { p.attestStatus = c.status })
			freshEvidence(t, p, a, "b")
			if te := tokenOnce(a); (te == nil) != c.served {
				t.Fatalf("after the %d: %+v, want served %v", c.status, te, c.served)
			}
			p.advance(12 * time.Second) // the wait is over and the file still holds the token that attempt used
			te := tokenOnce(a)
			if c.served && te != nil {
				t.Fatalf("the valid token was not served: %+v", te)
			}
			if !c.served && (te == nil || te.Code != codeEvidenceNotRotated) {
				t.Fatalf("after a refusal: %+v, want %s", te, codeEvidenceNotRotated)
			}
			if n := p.count("POST " + attestPath); n != 2 {
				t.Fatalf("%d attests, want 2", n)
			}
			p.advance(20 * time.Second)
			if tokenOnce(a) == nil {
				t.Fatal("a token was served after it expired")
			}
		})
	}
}

// An attestation made while waiting for a person takes part in the wait: a refusal lengthens it and a success clears it.
func TestAnAttestationForAPollSharesTheWait(t *testing.T) {
	p := newInstPlatform(t)
	p.attestStatus = 401
	path := writeToken(t, p, "a")
	polls, other := p.instanceWith(KubernetesEvidence(path)), p.instanceWith(KubernetesEvidence(path))
	topOfJitter(polls)
	hold := func(a *Agent, n string) error {
		freshEvidence(t, p, a, n)
		return a.holdAttestation(context.Background())
	}
	if hold(polls, "b") == nil || hold(polls, "c") == nil {
		t.Fatal("a refused instance holds an attestation")
	}
	if n := p.count("POST " + attestPath); n != 1 {
		t.Fatalf("%d attests inside the wait, want 1", n)
	}
	p.advance(5 * time.Second)
	if hold(polls, "d") == nil {
		t.Fatal("a refused instance holds an attestation")
	}
	p.advance(9 * time.Second)
	freshEvidence(t, p, other, "e")
	if tokenOnce(other) == nil || p.count("POST "+attestPath) != 2 {
		t.Fatal("the refusal at the poll did not lengthen the wait")
	}
	p.advance(2 * time.Second)
	p.script(func() { p.attestStatus = 0 })
	if err := hold(polls, "f"); err != nil {
		t.Fatal(err)
	}
	if err := hold(polls, "g"); err != nil || p.count("POST "+attestPath) != 3 {
		t.Fatalf("a held attestation was not used: %v", err)
	}
	if polls.refusal.consecutive != 0 || polls.refusal.err != nil {
		t.Fatal("the success at the poll did not clear the wait")
	}
	freshEvidence(t, p, other, "h")
	if te := tokenOnce(other); te != nil {
		t.Fatalf("the other instance is still held: %+v", te)
	}
}

// After a refusal, an attempt that asks for a challenge and finds no new evidence makes the next one wait 5 seconds.
func TestAnAttemptWithNoNewEvidenceWaitsAfterARefusal(t *testing.T) {
	p := newInstPlatform(t)
	p.attestStatus = 401
	a := p.instanceWith(KubernetesEvidence(writeToken(t, p, "a")))
	topOfJitter(a)
	tokenOnce(a)
	p.advance(6 * time.Second)
	before := p.count("POST " + challengePath)
	for i := 0; i < 10; i++ {
		tokenOnce(a)
	}
	if n := p.count("POST "+challengePath) - before; n != 1 {
		t.Fatalf("%d challenges, want 1", n)
	}
	p.advance(6 * time.Second)
	freshEvidence(t, p, a, "b")
	tokenOnce(a)
	if a.refusal.consecutive != 2 {
		t.Fatalf("consecutive %d, want 2: no evidence is not a refusal", a.refusal.consecutive)
	}
}

// A caller that gives up starts no wait: the next one asks at once.
func TestACancelledAttemptHoldsNobody(t *testing.T) {
	k := keyFor(t, EdDSA)
	p := newPlatform(t, k)
	answerToken(p, 401, "invalid_client", "")
	a := p.agent(k)
	topOfJitter(a)
	tokenOnce(a)
	p.advance(6 * time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	p.tokenAnswer = func(w http.ResponseWriter) { cancel(); w.WriteHeader(http.StatusNoContent) }
	if _, err := a.Token(ctx); err == nil {
		t.Fatal("a cancelled call got a token")
	}
	p.tokenAnswer = nil
	if te := tokenOnce(p.agent(k)); te != nil {
		t.Fatalf("held after a cancelled attempt: %+v", te)
	}
}

// The waits a process keeps are bounded, and the oldest makes room.
func TestTheSharedWaitsAreBounded(t *testing.T) {
	table := waitTable{byKey: map[string]*refusalState{}}
	first := &refusalState{}
	table.share("0", first)
	for i := 1; i <= maxSharedWaits; i++ {
		table.share(fmt.Sprint(i), &refusalState{})
	}
	if len(table.byKey) != maxSharedWaits || len(table.order) != maxSharedWaits {
		t.Fatalf("%d waits kept, want %d", len(table.byKey), maxSharedWaits)
	}
	if table.share("0", &refusalState{}) == first {
		t.Fatal("the oldest wait was not the one that made room")
	}
}
