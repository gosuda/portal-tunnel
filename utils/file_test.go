package utils

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteFileAtomicAndEnsurePrivateFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.json")
	if err := EnsurePrivateFile(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("EnsurePrivateFile(missing) = %v, want os.ErrNotExist", err)
	}
	if err := EnsurePrivateFile(dir); err == nil {
		t.Fatal("EnsurePrivateFile(directory) succeeded, want error")
	}

	secretPath := filepath.Join(dir, "secret.json")
	if err := WriteFileAtomic(secretPath, []byte("v1"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic(v1): %v", err)
	}
	if err := WriteFileAtomic(secretPath, []byte("v2"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic(v2): %v", err)
	}
	got, err := os.ReadFile(secretPath)
	if err != nil || !bytes.Equal(got, []byte("v2")) {
		t.Fatalf("ReadFile(secret) = %q, %v; want %q", got, err, "v2")
	}
	if err := EnsurePrivateFile(secretPath); err != nil {
		t.Fatalf("EnsurePrivateFile(secret): %v", err)
	}

	if runtime.GOOS != "windows" {
		openPath := filepath.Join(dir, "open.key")
		if err := os.WriteFile(openPath, []byte("key"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := EnsurePrivateFile(openPath); err != nil {
			t.Fatalf("EnsurePrivateFile(open): %v", err)
		}
		info, err := os.Stat(openPath)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("EnsurePrivateFile mode = %o, want 0600", perm)
		}
	}
}
