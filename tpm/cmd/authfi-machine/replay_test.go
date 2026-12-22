//go:build tpmreplay

package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/authfi/authfi-go-sdk/tpm"
	"github.com/authfi/authfi-go-sdk/tpm/internal/fake"
)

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
