package agent

import (
	"errors"
	"fmt"
	"sync"
)

// EnvTPMState is the variable that names the directory of a machine enrolled with the tpm module.
// Setting it makes NewInstanceFromEnv sign in with that machine's TPM key.
const EnvTPMState = "AUTHFI_TPM_STATE"

// EnvEvidenceBuilder makes the evidence and the instance key an environment variable selects, from
// that variable's value. The module that owns the variable registers it, so this package depends
// on none of them.
type EnvEvidenceBuilder func(value string) (Evidence, *Key, error)

var envEvidence = struct {
	mu sync.Mutex
	by map[string]EnvEvidenceBuilder
}{by: map[string]EnvEvidenceBuilder{}}

// RegisterEnvEvidence makes NewInstanceFromEnv build its evidence and instance key with build when
// variable is set. The tpm module registers EnvTPMState when it is imported. Registering a variable
// twice replaces the first.
func RegisterEnvEvidence(variable string, build EnvEvidenceBuilder) {
	envEvidence.mu.Lock()
	defer envEvidence.mu.Unlock()
	envEvidence.by[variable] = build
}

func unregisterEnvEvidence(variable string) {
	envEvidence.mu.Lock()
	defer envEvidence.mu.Unlock()
	delete(envEvidence.by, variable)
}

func lookupEnvEvidence(variable string) (EnvEvidenceBuilder, bool) {
	envEvidence.mu.Lock()
	defer envEvidence.mu.Unlock()
	b, ok := envEvidence.by[variable]
	return b, ok
}

// envTPMEvidence is the evidence and key for AUTHFI_TPM_STATE, or nil when it is not set.
func envTPMEvidence(env func(string) string) (Evidence, *Key, error) {
	state := env(EnvTPMState)
	if state == "" {
		return nil, nil, nil
	}
	if env("AUTHFI_DEVICE_KEY_FILE") != "" {
		return nil, nil, fmt.Errorf("agent: %s and AUTHFI_DEVICE_KEY_FILE both name a device: set one", EnvTPMState)
	}
	build, ok := lookupEnvEvidence(EnvTPMState)
	if !ok {
		return nil, nil, fmt.Errorf("agent: %s is set but the TPM support is not linked in: import "+
			"_ \"github.com/authfi/authfi-go-sdk/tpm\" in the program", EnvTPMState)
	}
	ev, key, err := build(state)
	if err != nil {
		return nil, nil, fmt.Errorf("agent: cannot use the machine in %s: %w", EnvTPMState, err)
	}
	if ev == nil || key == nil {
		return nil, nil, errors.New("agent: the TPM support returned no evidence or key")
	}
	return ev, key, nil
}
