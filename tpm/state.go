package tpm

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

const (
	stateFileName    = "machine.json"
	akBlobName       = "ak.blob"
	keyBlobName      = "key.blob"
	softwareKeyName  = "software.key"
	statusSecretName = "status.secret"
	stateVersion     = 1

	modeTPM      = "tpm"
	modeSoftware = "software"
)

// ErrAlreadyEnrolled is returned by Enrol when the state directory already holds a machine.
var ErrAlreadyEnrolled = errors.New("tpm: this directory already holds an enrolled machine: use another state path, or remove it first")

// ErrNotEnrolled is returned by Load when the state directory holds no machine.
var ErrNotEnrolled = errors.New("tpm: no enrolled machine in this state directory")

// ErrWrongMachine is returned by Load when the state does not belong to this TPM.
var ErrWrongMachine = errors.New("tpm: this state belongs to another machine: its keys cannot be used here")

// DefaultStatePath is where a machine's blobs are kept: /var/lib/authfi/tpm on Linux and
// %ProgramData%\AuthFI\tpm on Windows.
func DefaultStatePath() string {
	switch runtime.GOOS {
	case "windows":
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "AuthFI", "tpm")
	case "linux":
		return "/var/lib/authfi/tpm"
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".", ".authfi", "tpm")
	}
	return filepath.Join(home, ".authfi", "tpm")
}

// stateFile is machine.json: the facts about the machine, none of them secret.
type stateFile struct {
	Version   int    `json:"version"`
	Mode      string `json:"mode"`
	Issuer    string `json:"issuer"`
	MachineID string `json:"machine_id"`
	State     string `json:"state"`
	Custody   string `json:"custody"`
	EKTrust   string `json:"ek_trust"`
	EKSHA256  string `json:"ek_sha256,omitempty"`
	AKSHA256  string `json:"ak_sha256,omitempty"`
	KeyJKT    string `json:"key_jkt"`
	Hostname  string `json:"hostname,omitempty"`
}

func prepareDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("tpm: the state directory could not be made: %w", errors.Unwrap(err))
	}
	return restrictDir(dir)
}

func hasState(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, stateFileName))
	return err == nil
}

// writeFile writes name under dir with mode 0600, through a temporary file so a crash leaves the
// old content or the new, never half.
func writeFile(dir, name string, data []byte) error {
	tmp, err := os.CreateTemp(dir, name+".*")
	if err != nil {
		return fmt.Errorf("tpm: cannot write %s: %w", name, errors.Unwrap(err))
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		_ = tmp.Close()
		return fmt.Errorf("tpm: cannot write %s", name)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("tpm: cannot write %s", name)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("tpm: cannot write %s", name)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return fmt.Errorf("tpm: cannot write %s", name)
	}
	return nil
}

func readFile(dir, name string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil, fmt.Errorf("tpm: cannot read %s: %w", name, errors.Unwrap(err))
	}
	return b, nil
}

func saveState(dir string, s stateFile) error {
	s.Version = stateVersion
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return errors.New("tpm: the state could not be encoded")
	}
	return writeFile(dir, stateFileName, b)
}

func loadState(dir string) (stateFile, error) {
	b, err := os.ReadFile(filepath.Join(dir, stateFileName))
	if errors.Is(err, os.ErrNotExist) {
		return stateFile{}, ErrNotEnrolled
	}
	if err != nil {
		return stateFile{}, fmt.Errorf("tpm: cannot read the state: %w", errors.Unwrap(err))
	}
	var s stateFile
	if json.Unmarshal(b, &s) != nil || s.Version != stateVersion || (s.Mode != modeTPM && s.Mode != modeSoftware) {
		return stateFile{}, errors.New("tpm: the state file is not understood")
	}
	return s, nil
}

// cleanState removes what a failed enrolment left, only the files this module makes.
func cleanState(dir string) {
	for _, name := range []string{stateFileName, akBlobName, keyBlobName, softwareKeyName, statusSecretName} {
		_ = os.Remove(filepath.Join(dir, name))
	}
}
