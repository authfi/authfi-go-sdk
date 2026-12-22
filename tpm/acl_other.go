//go:build !windows

package tpm

import "os"

// restrictDir makes the state directory private to its owner.
func restrictDir(dir string) error {
	if err := os.Chmod(dir, 0o700); err != nil {
		return os.ErrPermission
	}
	return nil
}
