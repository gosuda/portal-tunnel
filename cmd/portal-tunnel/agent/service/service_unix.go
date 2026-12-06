//go:build linux || darwin

package service

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/gosuda/portal-tunnel/v2/types"
)

// rootExecutable returns the path that a root service runs for executable,
// with symbolic links resolved. Root must own the file and every directory
// above it, and no group or other user may write to them. Otherwise another
// user can replace the file and run as root at the next service start.
func rootExecutable(executable string) (string, error) {
	path, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return "", err
	}
	for p := path; ; p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if err != nil {
			return "", err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
			return "", fmt.Errorf("a root service runs only a portal binary that no other user can change, "+
				"but %s is not owned by root or is writable by its group or other users. "+
				"Install portal as root, which puts it in /usr/local/bin: "+
				"curl -fsSL %s/latest/download/install.sh | sudo bash", p, types.OfficialReleaseBaseURL)
		}
		if p == filepath.Dir(p) {
			return path, nil
		}
	}
}
