//go:build linux || darwin

package service

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRootExecutableRefusesPathsOtherUsersCanChange(t *testing.T) {
	t.Parallel()

	userFile := filepath.Join(t.TempDir(), "portal")
	if err := os.WriteFile(userFile, []byte("binary"), 0o755); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	for name, path := range map[string]string{
		"file in a user directory":        userFile,
		"root path that others can write": "/tmp",
	} {
		if got, err := rootExecutable(path); err == nil {
			t.Errorf("rootExecutable(%s %q) = %q, want error", name, path, got)
		}
	}
}

func TestRootExecutableRegistersTheLinkTarget(t *testing.T) {
	t.Parallel()

	want, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Fatalf("EvalSymlinks(/bin/sh) error = %v", err)
	}
	link := filepath.Join(t.TempDir(), "portal")
	if err := os.Symlink("/bin/sh", link); err != nil {
		t.Fatalf("Symlink() error = %v", err)
	}

	got, err := rootExecutable(link)
	if err != nil {
		t.Fatalf("rootExecutable(link to /bin/sh) error = %v", err)
	}
	if got != want {
		t.Fatalf("rootExecutable(link to /bin/sh) = %q, want %q, so that the user cannot change the link", got, want)
	}
}
