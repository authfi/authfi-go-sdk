//go:build windows

package tpm

import (
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
)

// icacls is the system copy of the tool, not whatever PATH finds first.
func icacls() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", "icacls.exe")
}

// restrictDir limits the state directory to SYSTEM, Administrators and the current account.
func restrictDir(dir string) error {
	cur, err := user.Current()
	if err != nil {
		return errors.New("tpm: the current account is unknown: the state directory cannot be restricted")
	}
	args := []string{dir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*" + cur.Uid + ":(OI)(CI)F"}
	if err := exec.Command(icacls(), args...).Run(); err != nil {
		return errors.New("tpm: the state directory could not be restricted to SYSTEM, Administrators and this account")
	}
	return nil
}
