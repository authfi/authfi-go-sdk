package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/authfi/authfi-go-sdk/tpm"
	"github.com/authfi/authfi-go-sdk/tpm/internal/fake"
)

const secretToken = "tok-SECRET-VALUE"

func runCLI(t *testing.T, dev tpm.Device, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	e := env{get: func(k string) string {
		if k == "AUTHFI_ENROL_TOKEN" {
			return secretToken
		}
		return ""
	}, open: func() (tpm.Device, error) { return dev, nil }, stdout: &out, stderr: &errb}
	code := run(context.Background(), args, e)
	return code, out.String(), errb.String()
}

func approveSoon(p *fake.Platform) {
	go func() {
		for i := 0; i < 600; i++ {
			for _, m := range p.Machines() {
				if m.State == "pending" {
					p.Decide(m.ID, "approved", "")
				}
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
}

func TestEnrolStatusFingerprintsAndAttestWithATPM(t *testing.T) {
	p := fake.NewPlatform(t, secretToken)
	dev := fake.NewTPM()
	dir := filepath.Join(t.TempDir(), "tpm")
	approveSoon(p)

	code, out, errs := runCLI(t, dev, "enrol", "--issuer", p.URL(), "--state", dir, "--poll", "10ms")
	if code != 0 {
		t.Fatalf("enrol: %d %s", code, errs)
	}
	for _, want := range []string{"EK   ", "AK   ", tpm.Group(tpm.Fingerprint(dev.EKPublic()))[:19], "approved (custody hardware)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("enrol output lacks %q:\n%s", want, out)
		}
	}

	code, out, errs = runCLI(t, dev, "status", "--state", dir)
	if code != 0 || !strings.Contains(out, "approved") {
		t.Fatalf("status: %d %s %s", code, out, errs)
	}
	code, out, _ = runCLI(t, dev, "fingerprints", "--state", dir)
	if code != 0 || !strings.Contains(out, tpm.Group(tpm.Fingerprint(dev.EKPublic()))) {
		t.Fatalf("fingerprints: %d %s", code, out)
	}

	m, _ := tpm.LoadWith(dev, dir)
	doors := p.AgentDoors(m.Fingerprints().Key)
	m.Close()
	code, out, errs = runCLI(t, dev, "attest-and-call", "--issuer", p.URL(), "--agent-id", fake.AgentID, "--state", dir,
		"--url", p.URL()+fake.Resource, "--config-version", "1", "--config-digest", "sha256:abc")
	if code != 0 {
		t.Fatalf("attest-and-call: %d %s %s", code, out, errs)
	}
	if !strings.HasPrefix(out, "200 OK") || !strings.Contains(out, "custody: hardware") || !strings.Contains(out, "cnf.jkt: "+doors.InstanceKeyJKT) {
		t.Fatalf("output:\n%s", out)
	}
	if insp, err := tpm.Inspect(dir, nil); err != nil || doors.InstanceKeyJKT != insp.Fingerprints().Key {
		t.Fatal("the token is not bound to the TPM key")
	}
	for _, token := range doors.Tokens {
		if strings.Contains(out+errs, token) || strings.Contains(out+errs, strings.Split(token, ".")[2]) {
			t.Fatal("the access token was printed")
		}
	}
}

func TestSoftwareMachineAttestsAsSoftware(t *testing.T) {
	p := fake.NewPlatform(t, secretToken)
	dir := filepath.Join(t.TempDir(), "sw")
	approveSoon(p)
	if code, _, errs := runCLI(t, nil, "enrol", "--software", "--issuer", p.URL(), "--state", dir, "--poll", "10ms"); code != 0 {
		t.Fatal(errs)
	}
	m, _ := tpm.Load(dir)
	p.AgentDoors(m.Fingerprints().Key)
	m.Close()
	code, out, errs := runCLI(t, nil, "attest-and-call", "--issuer", p.URL(), "--agent-id", fake.AgentID, "--state", dir,
		"--url", p.URL()+fake.Resource, "--config-version", "1", "--config-digest", "sha256:abc")
	if code != 0 || !strings.Contains(out, "custody: software") || strings.Contains(out, "hardware") {
		t.Fatalf("%d %s %s", code, out, errs)
	}
}

func TestTheEnrolmentTokenIsNeverPrinted(t *testing.T) {
	p := fake.NewPlatform(t)
	p.LeakInErrors = true
	dir := filepath.Join(t.TempDir(), "x")
	code, out, errs := runCLI(t, fake.NewTPM(), "enrol", "--issuer", p.URL(), "--state", dir)
	if code == 0 {
		t.Fatal("an unknown token is refused")
	}
	if strings.Contains(out+errs, secretToken) || strings.Contains(out+errs, "SECRET") {
		t.Fatalf("the token was printed: %s %s", out, errs)
	}
}

func TestTokenFileAndMissingToken(t *testing.T) {
	p := fake.NewPlatform(t, "from-file")
	f := filepath.Join(t.TempDir(), "t")
	_ = os.WriteFile(f, []byte("from-file\n"), 0o600)
	dir := filepath.Join(t.TempDir(), "s")
	approveSoon(p)
	if code, _, errs := runCLI(t, nil, "enrol", "--software", "--issuer", p.URL(), "--state", dir, "--token-file", f, "--poll", "10ms"); code != 0 {
		t.Fatal(errs)
	}
	var out, errb bytes.Buffer
	e := env{get: func(string) string { return "" }, stdout: &out, stderr: &errb}
	if run(context.Background(), []string{"enrol", "--software", "--issuer", p.URL()}, e) == 0 {
		t.Fatal("no token is refused")
	}
}

func TestUsage(t *testing.T) {
	if code, _, errs := runCLI(t, nil); code != 2 || !strings.Contains(errs, "usage") {
		t.Fatal(code, errs)
	}
	if code, _, _ := runCLI(t, nil, "bogus"); code != 2 {
		t.Fatal(code)
	}
}

func TestTestReplayPrintsOnlyTheRefusals(t *testing.T) {
	p := fake.NewPlatform(t, secretToken)
	dev := fake.NewTPM()
	dir := filepath.Join(t.TempDir(), "tpm")
	approveSoon(p)
	code, out, errs := runCLI(t, dev, "enrol", "--issuer", p.URL(), "--state", dir, "--poll", "10ms", "--test-replay")
	if code != 0 || !strings.Contains(out, "replay of finish: refused EMACH011 challenge_spent") {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	if len(p.Machines()) != 1 {
		t.Fatal("the replay made a machine")
	}
	m, _ := tpm.LoadWith(dev, dir)
	p.AgentDoors(m.Fingerprints().Key)
	m.Close()
	code, out, errs = runCLI(t, dev, "attest-and-call", "--issuer", p.URL(), "--agent-id", fake.AgentID, "--state", dir,
		"--url", p.URL()+fake.Resource, "--config-version", "1", "--config-digest", "sha256:abc", "--test-replay")
	if code != 0 || !strings.Contains(out, "replay of attest: refused EAGT002 proof_replayed") || !strings.Contains(out, "200 OK") {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	if strings.Contains(out+errs, secretToken) {
		t.Fatal("token printed")
	}
}

func TestWithoutTestReplayNothingIsResent(t *testing.T) {
	p := fake.NewPlatform(t, secretToken)
	approveSoon(p)
	dir := filepath.Join(t.TempDir(), "tpm")
	runCLI(t, fake.NewTPM(), "enrol", "--issuer", p.URL(), "--state", dir, "--poll", "10ms")
	if len(p.Bodies["finish"]) != 1 {
		t.Fatalf("finish was sent %d times", len(p.Bodies["finish"]))
	}
}
