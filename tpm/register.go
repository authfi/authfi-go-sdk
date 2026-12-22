package tpm

import "github.com/authfi/authfi-go-sdk/agent"

// init makes agent.NewInstanceFromEnv use a machine enrolled with this module when
// AUTHFI_TPM_STATE names its state directory.
func init() {
	agent.RegisterEnvEvidence(agent.EnvTPMState, func(statePath string) (agent.Evidence, *agent.Key, error) {
		m, err := Load(statePath)
		if err != nil {
			return nil, nil, err
		}
		ev, err := Evidence(m)
		if err != nil {
			_ = m.Close()
			return nil, nil, err
		}
		return ev, m.Key(), nil
	})
}
