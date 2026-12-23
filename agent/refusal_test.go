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
