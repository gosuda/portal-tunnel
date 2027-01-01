//go:build linux || darwin

package agent

import (
	"bytes"
	"path/filepath"
	"syscall"
	"testing"
)

// A file size limit stands in for a full disk.
func TestFailedOverwriteKeepsConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	writeConfigFixture(t, path, "")
	saveConfigFixture(t, path, 0o600, Config{Tunnels: []TunnelConfig{testTunnel("web")}})
	before := readConfigFixture(t, path)
	staged := &stagedConfig{path: path, data: bytes.Repeat([]byte("#"), 2*len(before)), mode: 0o600}

	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatal(err)
	}
	full := limit
	full.Cur = uint64(len(before)) + 1
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &full); err != nil {
		t.Fatal(err)
	}
	err := staged.commit()
	if restoreErr := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); restoreErr != nil {
		t.Fatal(restoreErr)
	}
	if err == nil {
		t.Fatal("commit reported success on a full disk")
	}
	if after := readConfigFixture(t, path); !bytes.Equal(after, before) {
		t.Fatalf("config after the failed write:\n%s\nwant:\n%s", after, before)
	}
}
