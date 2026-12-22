package tpm

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"github.com/authfi/authfi-go-sdk/agent"
)

// Machine states the platform reports.
const (
	StatePending  = "pending"
	StateApproved = "approved"
	StateRefused  = "refused"
	StateRevoked  = "revoked"
)

const defaultHTTPTimeout = 30 * time.Second

// Machine is an enrolled machine: its identity on the platform and the key that proves it.
type Machine struct {
	dir  string
	http *http.Client

	mu sync.Mutex
	st stateFile

	dev  Device
	ak   AK
	tkey Key
	key  *agent.Key
}

// ID is the machine id the console shows.
func (m *Machine) ID() string { m.mu.Lock(); defer m.mu.Unlock(); return m.st.MachineID }

// State is pending, approved, refused or revoked as last learned from the platform.
func (m *Machine) State() string { m.mu.Lock(); defer m.mu.Unlock(); return m.st.State }

// Custody is hardware for a TPM machine and software for a machine without one.
func (m *Machine) Custody() string { m.mu.Lock(); defer m.mu.Unlock(); return m.st.Custody }

// EKTrust is how the platform trusted the endorsement key: vendor_root, project_root, pinned, or
// none for a software machine.
func (m *Machine) EKTrust() string { m.mu.Lock(); defer m.mu.Unlock(); return m.st.EKTrust }

// Software reports whether the machine has no TPM and signs with a key in a file.
func (m *Machine) Software() bool { m.mu.Lock(); defer m.mu.Unlock(); return m.st.Mode == modeSoftware }

// StatePath is the directory holding the machine's blobs.
func (m *Machine) StatePath() string { return m.dir }

// Fingerprints are the identifiers the approver compares with the console. A software machine has
// no EK or AK.
func (m *Machine) Fingerprints() Fingerprints {
	m.mu.Lock()
	defer m.mu.Unlock()
	return Fingerprints{EK: m.st.EKSHA256, AK: m.st.AKSHA256, Key: m.st.KeyJKT}
}

// Key is the machine key as an agent key: ES256, with the TPM as its signer on a TPM machine, so
// the DPoP proofs and the device signature are made inside the TPM. It cannot be written to a file.
func (m *Machine) Key() *agent.Key { return m.key }

// Evidence is the machine's device evidence for agent.NewInstance.
func Evidence(m *Machine) (agent.Evidence, error) {
	if m == nil || m.key == nil {
		return nil, errors.New("tpm: the machine is not loaded")
	}
	return agent.DeviceEvidence(m.key)
}

// Close releases the TPM. The machine's Key cannot sign afterwards.
func (m *Machine) Close() error {
	var first error
	for _, c := range []interface{ Close() error }{m.tkey, m.ak, m.dev} {
		if c == nil {
			continue
		}
		if err := c.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Refresh asks the platform for the machine's state and keeps it.
func (m *Machine) Refresh(ctx context.Context) (string, error) {
	secret, err := readFile(m.dir, statusSecretName)
	if err != nil {
		return "", errors.New("tpm: this machine has no status secret on this host: its state can be read in the console")
	}
	c, err := newClient(m.st.Issuer, m.http)
	if err != nil {
		return "", err
	}
	var r statusReply
	if err := c.post(ctx, "status", http.StatusOK, statusRequest{MachineID: m.ID(), StatusSecret: string(secret)}, &r); err != nil {
		return "", err
	}
	switch r.State {
	case StatePending, StateApproved, StateRefused, StateRevoked:
	default:
		return "", errors.New("tpm: the platform answered a state this module does not know")
	}
	m.mu.Lock()
	if r.Custody != "" && r.Custody != m.st.Custody {
		m.mu.Unlock()
		return "", errors.New("tpm: the platform answered a custody that differs from the one this machine was enrolled with: it is not trusted")
	}
	m.st.State = r.State
	st := m.st
	m.mu.Unlock()
	if err := saveState(m.dir, st); err != nil {
		return "", err
	}
	if r.State == StateRefused || r.State == StateRevoked {
		return r.State, &DecisionError{State: r.State, Reason: sanitizeReason(r.DecisionReason)}
	}
	return r.State, nil
}

// Wait polls the platform every interval until the machine is approved, refused or revoked, or ctx
// ends. Refused and revoked are a *DecisionError.
func (m *Machine) Wait(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	for {
		state, err := m.Refresh(ctx)
		var unreachable *unreachableError
		switch {
		case err == nil && state == StateApproved:
			return nil
		case err != nil && !errors.As(err, &unreachable):
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("tpm: still %s when the wait ended: %w", m.State(), ctx.Err())
		case <-time.After(interval):
		}
	}
}

// DecisionError is a person's decision against the machine.
type DecisionError struct {
	State  string
	Reason string
}

func (e *DecisionError) Error() string {
	if e.Reason == "" {
		return "tpm: the machine was " + e.State
	}
	return "tpm: the machine was " + e.State + ": " + e.Reason
}

// sanitizeReason keeps a person's reason printable and short: it is shown on a terminal.
func sanitizeReason(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		out = append(out, r)
		if len(out) == 200 {
			break
		}
	}
	return string(out)
}

// Load loads the machine saved in statePath, opening the TPM for a TPM machine.
func Load(statePath string) (*Machine, error) { return LoadWith(nil, statePath) }

// LoadWith is Load on a TPM the caller opened. A nil device opens the machine's TPM when the
// machine needs one. The machine takes ownership of the device.
func LoadWith(dev Device, statePath string) (*Machine, error) {
	if statePath == "" {
		statePath = DefaultStatePath()
	}
	st, err := loadState(statePath)
	if err != nil {
		return nil, err
	}
	m := &Machine{dir: statePath, st: st, http: nil}
	if st.Mode == modeSoftware {
		if dev != nil {
			_ = dev.Close()
		}
		if err := m.loadSoftware(); err != nil {
			return nil, err
		}
		return m, nil
	}
	if dev == nil {
		if dev, err = Open(); err != nil {
			return nil, err
		}
	}
	m.dev = dev
	if err := m.loadTPM(); err != nil {
		_ = m.Close()
		return nil, err
	}
	return m, nil
}

func (m *Machine) loadTPM() error {
	ek, err := m.dev.EK()
	if err != nil {
		return err
	}
	if Fingerprint(ek.Public) != m.st.EKSHA256 {
		return ErrWrongMachine
	}
	akBlob, err := readFile(m.dir, akBlobName)
	if err != nil {
		return err
	}
	if m.ak, err = m.dev.LoadAK(akBlob); err != nil {
		return fmt.Errorf("%w: %v", ErrWrongMachine, err)
	}
	if Fingerprint(m.ak.Params().Public) != m.st.AKSHA256 {
		return ErrWrongMachine
	}
	keyBlob, err := readFile(m.dir, keyBlobName)
	if err != nil {
		return err
	}
	if m.tkey, err = m.dev.LoadKey(keyBlob); err != nil {
		return fmt.Errorf("%w: %v", ErrWrongMachine, err)
	}
	return m.adoptSigner(m.tkey.Signer())
}

// adoptKey takes k as the machine key after checking it is the key the platform holds.
func (m *Machine) adoptKey(k *agent.Key) error {
	if k.Alg() != agent.ES256 {
		return errors.New("tpm: the machine key is not ES256")
	}
	if k.Thumbprint() != m.st.KeyJKT {
		return ErrWrongMachine
	}
	m.key = k
	return nil
}

func (m *Machine) adoptSigner(s crypto.Signer) error {
	k, err := agent.NewKey(s, "")
	if err != nil {
		return fmt.Errorf("tpm: the machine key is not usable: %w", err)
	}
	return m.adoptKey(k)
}

func softwareKeyPath(dir string) string { return filepath.Join(dir, softwareKeyName) }

// Inspect reads the machine saved in statePath without opening the TPM: it can show the
// fingerprints and ask the platform for the state, but its Key is not loaded.
func Inspect(statePath string, hc *http.Client) (*Machine, error) {
	if statePath == "" {
		statePath = DefaultStatePath()
	}
	st, err := loadState(statePath)
	if err != nil {
		return nil, err
	}
	return &Machine{dir: statePath, st: st, http: hc}, nil
}
