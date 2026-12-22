package tpm_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/authfi/authfi-go-sdk/agent"
	"github.com/authfi/authfi-go-sdk/tpm"
	"github.com/authfi/authfi-go-sdk/tpm/internal/fake"
)

const tok = "enrol-token-SECRET-1"

func enrolCfg(p *fake.Platform, dev tpm.Device, dir string) tpm.EnrolConfig {
	return tpm.EnrolConfig{Issuer: p.URL(), Token: tok, StatePath: dir, Device: dev, Hostname: "vm-1", PollInterval: 10 * time.Millisecond}
}

// approveSoon approves every pending machine as a person in the console would.
func approveSoon(t *testing.T, p *fake.Platform) {
	t.Helper()
	go func() {
		for i := 0; i < 500; i++ {
			for _, m := range p.Machines() {
				if m.State == "pending" {
					p.Decide(m.ID, "approved", "")
				}
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
}

func TestEnrolWithATPMProvesTheKeyAndWaitsForApproval(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	dev := fake.NewTPM()
	dir := t.TempDir()
	cfg := enrolCfg(p, dev, dir)
	var shown tpm.Fingerprints
	cfg.OnPending = func(fp tpm.Fingerprints) { shown = fp }
	approveSoon(t, p)

	m, err := tpm.Enrol(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if m.State() != tpm.StateApproved || m.Custody() != "hardware" || m.Software() {
		t.Fatalf("state %s custody %s", m.State(), m.Custody())
	}
	if shown.EK != tpm.Fingerprint(dev.EKPublic()) || shown.EK != m.Fingerprints().EK || len(shown.AK) != 64 {
		t.Fatalf("fingerprints shown to the approver: %+v", shown)
	}
	rec := p.Machines()[0]
	if rec.EKSHA != shown.EK || rec.AKSHA != shown.AK || rec.KeyJKT != m.Key().Thumbprint() {
		t.Fatalf("the platform and the host disagree: %+v vs %+v", rec, shown)
	}
	if m.Key().Alg() != agent.ES256 {
		t.Fatal("the machine key is ES256")
	}
}

func TestCertificationCarriesTheChallengeDigest(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	var seen []byte
	dev := fake.NewTPM()
	dev.TamperQualifying = func(q []byte) []byte { seen = append([]byte(nil), q...); return q }
	approveSoon(t, p)
	m, err := tpm.Enrol(context.Background(), enrolCfg(p, dev, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	var begin struct{ Nonce string }
	_ = begin
	var fin struct {
		ChallengeID string `json:"challenge_id"`
	}
	_ = json.Unmarshal(p.Bodies["finish"][0], &fin)
	// the nonce is the one the platform issued: the platform accepted the certification, so the
	// digest in it matched; here the digest the TPM was given must be 32 bytes of SHA-256
	if len(seen) != 32 || fin.ChallengeID == "" {
		t.Fatalf("qualifying data %d bytes", len(seen))
	}
}

func TestAWrongNonceInTheCertificationIsRefusedAndLeavesNoState(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	dev := fake.NewTPM()
	dev.TamperQualifying = func(q []byte) []byte { q[0] ^= 1; return q }
	dir := t.TempDir()
	_, err := tpm.Enrol(context.Background(), enrolCfg(p, dev, dir))
	var re *tpm.RefusedError
	if !errors.As(err, &re) || re.Reason != "certify_stale" {
		t.Fatalf("want certify_stale, got %v", err)
	}
	if _, serr := os.Stat(filepath.Join(dir, "machine.json")); serr == nil {
		t.Fatal("a failed enrolment left a machine behind")
	}
	if len(p.Machines()) != 0 {
		t.Fatal("the platform recorded a machine for a refused certification")
	}
}

func TestAReplayedFinishIsRefusedAsSpent(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	approveSoon(t, p)
	m, err := tpm.Enrol(context.Background(), enrolCfg(p, fake.NewTPM(), t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	resp, err := http.Post(p.URL()+"/apis/regional/v1/machines/enrol/finish", "application/json", bytes.NewReader(p.Bodies["finish"][0]))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 409 || !strings.Contains(string(body), "challenge_spent") {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if len(p.Machines()) != 1 {
		t.Fatal("a replay made a second machine")
	}
}

func TestTheTokenWorksOnce(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	approveSoon(t, p)
	m, err := tpm.Enrol(context.Background(), enrolCfg(p, fake.NewTPM(), t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	_, err = tpm.Enrol(context.Background(), enrolCfg(p, fake.NewTPM(), t.TempDir()))
	var re *tpm.RefusedError
	if !errors.As(err, &re) || re.Reason != "token_used" || re.Status != 401 {
		t.Fatalf("want token_used, got %v", err)
	}
}

func TestNoErrorRepeatsTheTokenOrThePlatformsText(t *testing.T) {
	p := fake.NewPlatform(t)
	p.LeakInErrors = true
	_, err := tpm.Enrol(context.Background(), enrolCfg(p, fake.NewTPM(), t.TempDir()))
	if err == nil {
		t.Fatal("an unknown token is refused")
	}
	for _, bad := range []string{tok, "refused for token", "SECRET"} {
		if strings.Contains(err.Error(), bad) {
			t.Fatalf("the error repeats %q: %v", bad, err)
		}
	}
	var re *tpm.RefusedError
	if !errors.As(err, &re) || re.Reason != "token_invalid" || re.Code != "EMACH002" {
		t.Fatalf("%v", err)
	}
}

func TestStateFilesAreOwnerOnlyAndHoldNoToken(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	approveSoon(t, p)
	dir := filepath.Join(t.TempDir(), "state")
	m, err := tpm.Enrol(context.Background(), enrolCfg(p, fake.NewTPM(), dir))
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		if bytes.Contains(b, []byte(tok)) {
			t.Fatalf("%s holds the enrolment token", e.Name())
		}
		if runtime.GOOS != "windows" {
			if info, _ := e.Info(); info.Mode().Perm() != 0o600 {
				t.Fatalf("%s is mode %o", e.Name(), info.Mode().Perm())
			}
		}
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(dir); info.Mode().Perm() != 0o700 {
			t.Fatalf("the state directory is mode %o", info.Mode().Perm())
		}
	}
}

func TestLoadGivesTheSameKeyOnTheSameTPM(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	dev := fake.NewTPM()
	dir := t.TempDir()
	approveSoon(t, p)
	m, err := tpm.Enrol(context.Background(), enrolCfg(p, dev, dir))
	if err != nil {
		t.Fatal(err)
	}
	jkt := m.Key().Thumbprint()
	m.Close()
	back, err := tpm.LoadWith(dev, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer back.Close()
	if back.Key().Thumbprint() != jkt || back.State() != tpm.StateApproved {
		t.Fatalf("loaded %s %s", back.Key().Thumbprint(), back.State())
	}
}

func TestStateCopiedToAnotherMachineDoesNotLoad(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	approveSoon(t, p)
	dir := t.TempDir()
	m, err := tpm.Enrol(context.Background(), enrolCfg(p, fake.NewTPM(), dir))
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	copyDir(t, dir, filepath.Join(t.TempDir(), "other"))
	other := t.TempDir()
	copyDir(t, dir, other)
	if _, err := tpm.LoadWith(fake.NewTPM(), other); !errors.Is(err, tpm.ErrWrongMachine) {
		t.Fatalf("another TPM must refuse the state, got %v", err)
	}
}

func TestAKeyBlobFromAnotherStateDirectoryFailsToLoad(t *testing.T) {
	p := fake.NewPlatform(t, tok, "second-token")
	dev := fake.NewTPM()
	approveSoon(t, p)
	a, b := t.TempDir(), t.TempDir()
	m1, err := tpm.Enrol(context.Background(), enrolCfg(p, dev, a))
	if err != nil {
		t.Fatal(err)
	}
	m1.Close()
	cfg := enrolCfg(p, dev, b)
	cfg.Token = "second-token"
	m2, err := tpm.Enrol(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	m2.Close()
	blob, _ := os.ReadFile(filepath.Join(b, "key.blob"))
	if err := os.WriteFile(filepath.Join(a, "key.blob"), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tpm.LoadWith(dev, a); !errors.Is(err, tpm.ErrWrongMachine) {
		t.Fatalf("a key from another enrolment must not load as this machine, got %v", err)
	}
}

func TestEnrolRefusesADirectoryThatHoldsAMachine(t *testing.T) {
	p := fake.NewPlatform(t, tok, "t2")
	approveSoon(t, p)
	dir := t.TempDir()
	m, err := tpm.Enrol(context.Background(), enrolCfg(p, fake.NewTPM(), dir))
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	cfg := enrolCfg(p, fake.NewTPM(), dir)
	cfg.Token = "t2"
	if _, err := tpm.Enrol(context.Background(), cfg); !errors.Is(err, tpm.ErrAlreadyEnrolled) {
		t.Fatalf("%v", err)
	}
}

func TestARefusedMachineEndsTheWaitWithTheDecision(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	go func() {
		for i := 0; i < 500; i++ {
			for _, m := range p.Machines() {
				p.Decide(m.ID, "refused", "not ours")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	_, err := tpm.Enrol(context.Background(), enrolCfg(p, fake.NewTPM(), t.TempDir()))
	var d *tpm.DecisionError
	if !errors.As(err, &d) || d.State != tpm.StateRefused || d.Reason != "not ours" {
		t.Fatalf("%v", err)
	}
}

func TestNoWaitReturnsPending(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	cfg := enrolCfg(p, fake.NewTPM(), t.TempDir())
	cfg.NoWait = true
	m, err := tpm.Enrol(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if m.State() != tpm.StatePending {
		t.Fatal(m.State())
	}
	approveSoon(t, p)
	insp, err := tpm.Inspect(cfg.StatePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := insp.Wait(context.Background(), 10*time.Millisecond); err != nil || insp.State() != tpm.StateApproved {
		t.Fatalf("%v %s", err, insp.State())
	}
}

// --- software mode ---

func TestSoftwareMachineIsLabelledSoftwareAndSignsTheProof(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	approveSoon(t, p)
	dir := t.TempDir()
	cfg := enrolCfg(p, nil, dir)
	cfg.Software = true
	m, err := tpm.Enrol(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if !m.Software() || m.Custody() != "software" || m.EKTrust() != "none" {
		t.Fatalf("custody %s trust %s", m.Custody(), m.EKTrust())
	}
	if fp := m.Fingerprints(); fp.EK != "" || fp.AK != "" || fp.Key == "" {
		t.Fatalf("a software machine has no EK or AK: %+v", fp)
	}
	if !bytes.Contains(p.Bodies["begin"][0], []byte(`"software_key"`)) || bytes.Contains(p.Bodies["begin"][0], []byte(`"tpm"`)) {
		t.Fatal("a software machine sends a software key and no TPM")
	}
	back, err := tpm.Load(dir)
	if err != nil || back.Key().Thumbprint() != m.Key().Thumbprint() {
		t.Fatalf("reload: %v", err)
	}
}

func TestSoftwareModeNeverClaimsHardwareEvenIfThePlatformDoes(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	p.ForceCustody = "hardware"
	cfg := enrolCfg(p, nil, t.TempDir())
	cfg.Software, cfg.NoWait = true, true
	if _, err := tpm.Enrol(context.Background(), cfg); err == nil {
		t.Fatal("a software machine must never be recorded as hardware")
	}
}

func TestSoftwareStateFileIsNotLoadedAsATPMMachine(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	cfg := enrolCfg(p, nil, t.TempDir())
	cfg.Software, cfg.NoWait = true, true
	m, err := tpm.Enrol(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	if _, err := os.Stat(filepath.Join(cfg.StatePath, "ak.blob")); err == nil {
		t.Fatal("a software machine has no AK blob")
	}
}

// --- using the key ---

func TestTheMachineKeySignsDPoPProofsAsRawRS(t *testing.T) {
	dev := fake.NewTPM()
	p := fake.NewPlatform(t, tok)
	approveSoon(t, p)
	m, err := tpm.Enrol(context.Background(), enrolCfg(p, dev, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	var proof string
	srv := newEcho(&proof)
	rt, err := agent.DPoPTransport(staticSource{}, m.Key(), nil, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: rt}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	parts := strings.Split(proof, ".")
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if len(sig) != 64 {
		t.Fatalf("the TPM's DER signature must reach the wire as raw r||s of 64 bytes, got %d", len(sig))
	}
	if !fake.VerifyES256(m.Key().PublicJWK(), []byte(parts[0]+"."+parts[1]), sig) {
		t.Fatal("the proof does not verify as ES256")
	}
}

func TestTheMachineKeyCannotBeWrittenToAFile(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	approveSoon(t, p)
	m, err := tpm.Enrol(context.Background(), enrolCfg(p, fake.NewTPM(), t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	path := filepath.Join(t.TempDir(), "k")
	if err := m.Key().WriteFile(path); err == nil {
		t.Fatal("a TPM key must not be exportable")
	}
}

func TestInstanceFromTheEnvironmentUsesTheMachine(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	approveSoon(t, p)
	dir := t.TempDir()
	cfg := enrolCfg(p, nil, dir)
	cfg.Software = true
	m, err := tpm.Enrol(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	t.Setenv("AUTHFI_ISSUER", p.URL())
	t.Setenv("AUTHFI_AGENT_ID", fake.AgentID)
	t.Setenv("AUTHFI_CONFIG_VERSION", "1")
	t.Setenv("AUTHFI_CONFIG_DIGEST", "sha256:abc")
	t.Setenv(agent.EnvTPMState, dir)
	a, err := agent.NewInstanceFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(a.String(), "instance=device") {
		t.Fatal(a.String())
	}
}

func TestQualifyingMatchesTheContract(t *testing.T) {
	got := hex.EncodeToString(tpm.Qualifying("c1", "n1"))
	sum := sha256.Sum256([]byte("authfi-tpm-enrol/1\nc1\nn1"))
	if got != hex.EncodeToString(sum[:]) || got != "0cd55e61e42728384d6d251cf74e6865fa82c707c0c1daaaf8b869f7518872b8" {
		t.Fatalf("qualifying data %s", got)
	}
}

func TestSoftwareMessageMatchesTheContract(t *testing.T) {
	if string(tpm.SoftwareMessage("c1", "n1")) != "authfi-machine-enrol/1\nc1\nn1" {
		t.Fatal("the software proof message changed")
	}
}

func TestAQuoteIsMadeOverTheNonceWhenTheProjectEnforcesPCRs(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	p.RequirePCRs = []int{0, 7}
	dev := fake.NewTPM()
	approveSoon(t, p)
	m, err := tpm.Enrol(context.Background(), enrolCfg(p, dev, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	if dev.Quotes != 1 || !bytes.Contains(p.Bodies["finish"][0], []byte(`"quote"`)) {
		t.Fatalf("quotes %d", dev.Quotes)
	}
}

func TestNoQuoteIsMadeOrSentWhenNotAsked(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	dev := fake.NewTPM()
	approveSoon(t, p)
	m, err := tpm.Enrol(context.Background(), enrolCfg(p, dev, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	if dev.Quotes != 0 || bytes.Contains(p.Bodies["finish"][0], []byte(`"quote"`)) {
		t.Fatal("a quote was made or sent without being asked")
	}
}

func TestAQuoteOfThePCRsTheProjectDidNotNameIsRefused(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	p.RequirePCRs = []int{0, 99}
	_, err := tpm.Enrol(context.Background(), enrolCfg(p, fake.NewTPM(), t.TempDir()))
	if err == nil || !strings.Contains(err.Error(), "PCR that does not exist") {
		t.Fatalf("%v", err)
	}
}

func TestSoftwareMachineSendsNoQuoteEvenIfAsked(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	p.RequirePCRs = []int{0}
	cfg := enrolCfg(p, nil, t.TempDir())
	cfg.Software, cfg.NoWait = true, true
	m, err := tpm.Enrol(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	if bytes.Contains(p.Bodies["finish"][0], []byte(`"quote"`)) {
		t.Fatal("a software machine has no TPM to quote")
	}
}

// --- the issuer ---

func TestIssuerMustBeHTTPSOrLoopback(t *testing.T) {
	for _, issuer := range []string{"http://acme.authfi.io", "ftp://acme.authfi.io", "https://user:pw@acme.authfi.io", "acme.authfi.io", "http://127.0.0.1.evil.example", ""} {
		cfg := tpm.EnrolConfig{Issuer: issuer, Token: tok, StatePath: t.TempDir(), Software: true}
		if _, err := tpm.Enrol(context.Background(), cfg); err == nil || strings.Contains(err.Error(), tok) || !strings.Contains(err.Error(), "own https address") {
			t.Fatalf("%q must be refused, got %v", issuer, err)
		}
	}
	p := fake.NewPlatform(t, tok) // http://127.0.0.1:port
	cfg := enrolCfg(p, nil, t.TempDir())
	cfg.Software, cfg.NoWait = true, true
	m, err := tpm.Enrol(context.Background(), cfg)
	if err != nil {
		t.Fatalf("loopback http is allowed: %v", err)
	}
	m.Close()
	for _, issuer := range []string{"http://localhost:1", "http://[::1]:1"} {
		cfg := tpm.EnrolConfig{Issuer: issuer, Token: tok, StatePath: t.TempDir(), Software: true, NoWait: true}
		_, err := tpm.Enrol(context.Background(), cfg)
		if err == nil || !strings.Contains(err.Error(), "could not be reached") {
			t.Fatalf("%s is loopback and must be tried: %v", issuer, err)
		}
	}
}

// --- custody is fixed at enrolment ---

func TestAStatusAnswerCannotChangeCustody(t *testing.T) {
	p := fake.NewPlatform(t, tok, "t2")
	cfg := enrolCfg(p, nil, t.TempDir())
	cfg.Software, cfg.NoWait = true, true
	m, err := tpm.Enrol(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	p.StatusCustody = "hardware"
	if _, err := m.Refresh(context.Background()); err == nil {
		t.Fatal("a software machine must never be told it is hardware")
	}
	if m.Custody() != "software" {
		t.Fatal(m.Custody())
	}
	tcfg := enrolCfg(p, fake.NewTPM(), t.TempDir())
	tcfg.Token, tcfg.NoWait = "t2", true
	hm, err := tpm.Enrol(context.Background(), tcfg)
	if err != nil {
		t.Fatal(err)
	}
	defer hm.Close()
	p.StatusCustody = "software"
	if _, err := hm.Refresh(context.Background()); err == nil || hm.Custody() != "hardware" {
		t.Fatalf("custody moved: %v %s", err, hm.Custody())
	}
}

func TestAnUnknownStateIsRefused(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	cfg := enrolCfg(p, nil, t.TempDir())
	cfg.Software, cfg.NoWait = true, true
	m, err := tpm.Enrol(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	p.StatusState = "superseded"
	if _, err := m.Refresh(context.Background()); err == nil || m.State() != tpm.StatePending {
		t.Fatalf("%v %s", err, m.State())
	}
}

func TestSoftwareMachineIsSoftwareEvenWhenThePlatformStatesNoCustody(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	p.ForceCustody = "-"
	cfg := enrolCfg(p, nil, t.TempDir())
	cfg.Software, cfg.NoWait = true, true
	m, err := tpm.Enrol(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if m.Custody() != "software" {
		t.Fatalf("custody %q", m.Custody())
	}
}

// --- fingerprints are cross-checked ---

func TestAPlatformThatComputesOtherFingerprintsIsNotTrusted(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	p.ForceEKSHA = strings.Repeat("ab", 32)
	dir := t.TempDir()
	if _, err := tpm.Enrol(context.Background(), enrolCfg(p, fake.NewTPM(), dir)); err == nil || !strings.Contains(err.Error(), "other fingerprints") {
		t.Fatalf("%v", err)
	}
	if _, serr := os.Stat(filepath.Join(dir, "machine.json")); serr == nil {
		t.Fatal("no state may be kept for an untrusted enrolment")
	}
}

func TestLoadChecksTheEKAndAKFingerprintsItSaved(t *testing.T) {
	for _, field := range []string{"ek_sha256", "ak_sha256"} {
		t.Run(field, func(t *testing.T) {
			p := fake.NewPlatform(t, tok)
			dev := fake.NewTPM()
			dir := t.TempDir()
			cfg := enrolCfg(p, dev, dir)
			cfg.NoWait = true
			m, err := tpm.Enrol(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			m.Close()
			raw, _ := os.ReadFile(filepath.Join(dir, "machine.json"))
			var st map[string]any
			_ = json.Unmarshal(raw, &st)
			st[field] = strings.Repeat("cd", 32)
			raw, _ = json.Marshal(st)
			_ = os.WriteFile(filepath.Join(dir, "machine.json"), raw, 0o600)
			if _, err := tpm.LoadWith(dev, dir); !errors.Is(err, tpm.ErrWrongMachine) {
				t.Fatalf("a changed %s must not load: %v", field, err)
			}
		})
	}
}

// --- what the platform says is filtered ---

func TestRefusalKeepsOnlyACodeAndReasonOfTheExpectedShape(t *testing.T) {
	cases := []struct{ body, code, reason string }{
		{`{"code":"EMACH003","reason":"token_used"}`, "EMACH003", "token_used"},
		{`{"error":{"code":"EMACH004","reason":"ek_cert_missing"}}`, "EMACH004", "ek_cert_missing"},
		{`{"code":"bad code with spaces","reason":"Bad Reason: tok-SECRET"}`, "", ""},
		{`{"code":"` + strings.Repeat("A", 25) + `","reason":"` + strings.Repeat("a", 49) + `"}`, "", ""},
		{`{"code":"E1","reason":"UPPER"}`, "E1", ""},
		{`not json`, "", ""},
	}
	for _, c := range cases {
		got := tpm.ParseRefusal(400, []byte(c.body))
		if got.Code != c.code || got.Reason != c.reason {
			t.Fatalf("%s: %+v", c.body, got)
		}
		if strings.Contains(got.Error(), "SECRET") {
			t.Fatal("the platform's text reached the error")
		}
	}
}

func TestAPersonsReasonIsStrippedOfControlCharacters(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	go func() {
		for i := 0; i < 500; i++ {
			for _, m := range p.Machines() {
				p.Decide(m.ID, "refused", "no\x1b[31m red\r\nline")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	_, err := tpm.Enrol(context.Background(), enrolCfg(p, fake.NewTPM(), t.TempDir()))
	var d *tpm.DecisionError
	if !errors.As(err, &d) || d.Reason != "no[31m redline" {
		t.Fatalf("%v", err)
	}
}

func TestAnIncompleteChallengeIsRefused(t *testing.T) {
	p := fake.NewPlatform(t, tok)
	p.EmptyChallenge = true
	if _, err := tpm.Enrol(context.Background(), enrolCfg(p, fake.NewTPM(), t.TempDir())); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("%v", err)
	}
}

func TestQuoteRequestsOutsideTheTPMsRangeAreRefused(t *testing.T) {
	for _, idx := range [][]int{{-1}, {24}} {
		p := fake.NewPlatform(t, tok)
		p.RequirePCRs = idx
		if _, err := tpm.Enrol(context.Background(), enrolCfg(p, fake.NewTPM(), t.TempDir())); err == nil {
			t.Fatalf("PCR %v must be refused", idx)
		}
	}
	p := fake.NewPlatform(t, tok)
	p.RequirePCRs = make([]int, 25)
	if _, err := tpm.Enrol(context.Background(), enrolCfg(p, fake.NewTPM(), t.TempDir())); err == nil {
		t.Fatal("25 PCRs must be refused")
	}
}

func TestEnrolMakesALooseExistingDirectoryPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("modes are POSIX")
	}
	p := fake.NewPlatform(t, tok)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := enrolCfg(p, nil, dir)
	cfg.Software, cfg.NoWait = true, true
	m, err := tpm.Enrol(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0o700 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
}

func TestTheEnrolmentClientNeverFollowsARedirect(t *testing.T) {
	var landed int32
	var body []byte
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&landed, 1)
		body, _ = io.ReadAll(r.Body)
	}))
	defer other.Close()
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect, http.StatusFound} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+"/steal", status)
		}))
		cfg := tpm.EnrolConfig{Issuer: srv.URL, Token: tok, StatePath: t.TempDir(), Software: true}
		_, err := tpm.Enrol(context.Background(), cfg)
		srv.Close()
		if err == nil || strings.Contains(err.Error(), tok) {
			t.Fatalf("%d: a redirect must stop the enrolment: %v", status, err)
		}
		cfg.HTTPClient = &http.Client{} // a supplied client is held to the same rule
		cfg.StatePath = t.TempDir()
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL+"/steal", status) }))
		_, err = tpm.Enrol(context.Background(), cfg)
		srv.Close()
		if err == nil {
			t.Fatalf("%d: a supplied client must not follow it either", status)
		}
	}
	if landed != 0 || len(body) != 0 {
		t.Fatalf("the redirect target was reached %d times with a body of %d bytes", landed, len(body))
	}
}

type countingTransport struct{ n *int32 }

func (c countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	atomic.AddInt32(c.n, 1)
	return http.DefaultTransport.RoundTrip(r)
}

func TestASuppliedHTTPClientIsStillUsed(t *testing.T) {
	var used int32
	p := fake.NewPlatform(t, tok)
	cfg := enrolCfg(p, nil, t.TempDir())
	cfg.Software, cfg.NoWait = true, true
	cfg.HTTPClient = &http.Client{Transport: countingTransport{&used}}
	m, err := tpm.Enrol(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	m.Close()
	if used != 2 {
		t.Fatalf("the supplied client made %d requests, want begin and finish", used)
	}
}
