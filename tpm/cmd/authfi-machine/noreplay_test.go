//go:build !tpmreplay

package main

import (
	"strings"
	"testing"
)

func TestANormalBuildHasNoReplayFlag(t *testing.T) {
	for _, cmd := range []string{"enrol", "attest-and-call"} {
		code, _, errs := runCLI(t, nil, cmd, "--test-replay")
		if code == 0 || !strings.Contains(errs, "flag provided but not defined") {
			t.Fatalf("%s: %d %s", cmd, code, errs)
		}
	}
}
