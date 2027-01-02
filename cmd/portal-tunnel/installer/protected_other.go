//go:build !windows

package installer

import "errors"

// windowsCLI is the CLI in Program Files, which exists only on Windows.
func windowsCLI() (string, error) {
	return "", errors.ErrUnsupported
}

// ProtectedCLI keeps executable outside Windows.
func ProtectedCLI(executable string) (string, error) {
	return executable, nil
}
