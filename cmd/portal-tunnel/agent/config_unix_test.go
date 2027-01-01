//go:build linux || darwin

package agent

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// A file size limit stands in for a full disk. It holds for a whole process, so
// the test runs itself again and only the child gets the limit.
func TestFailedOverwriteKeepsConfig(t *testing.T) {
	const child = "PORTAL_TEST_FULL_DISK"
	if os.Getenv(child) == "" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), child+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte("--- PASS: "+t.Name())) {
			t.Fatalf("child: %v\n%s", err, out)
		}
		return
	}

	path := filepath.Join(t.TempDir(), "config.toml")
	writeConfigFixture(t, path, "")
	saveConfigFixture(t, path, 0o600, Config{Tunnels: []TunnelConfig{testTunnel("web")}})
	before := readConfigFixture(t, path)
	staged := &stagedConfig{path: path, old: before, data: bytes.Repeat([]byte("#"), 2*len(before)), mode: 0o600}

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
	// The child still writes its coverage data on exit.
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatal(err)
	}
	if err == nil {
		t.Fatal("commit reported success on a full disk")
	}
	if after := readConfigFixture(t, path); !bytes.Equal(after, before) {
		t.Fatalf("config after the failed write:\n%s\nwant:\n%s", after, before)
	}
}
