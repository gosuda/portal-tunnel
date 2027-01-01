//go:build linux || darwin

package agent

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

// A save that replaces the file must not hand it to the user of the agent.
func TestAgentUpdateKeepsConfigGroup(t *testing.T) {
	m, path := testManager(t, testTunnel("web"))
	group := func() uint32 {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info.Sys().(*syscall.Stat_t).Gid
	}
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	original := group()
	if !slices.ContainsFunc(groups, func(id int) bool { return uint32(id) != original && os.Chown(path, -1, id) == nil }) {
		t.Skip("this user has no second group")
	}
	want := group()
	if err := m.UpdateTunnel("web", AgentTunnelUpdateRequest{MaxActiveRelays: new(2)}); err != nil {
		t.Fatal(err)
	}
	if got := group(); got != want {
		t.Fatalf("group after the update = %d, want %d", got, want)
	}
}

func TestUpdateRefusesSwitchedConfigSymlink(t *testing.T) {
	m, first := testManager(t, testTunnel("web"))
	second := filepath.Join(t.TempDir(), "second.toml")
	writeConfigFixture(t, second, string(readConfigFixture(t, first))+"# second\n")
	link := filepath.Join(t.TempDir(), "config.toml")
	if err := os.Symlink(first, link); err != nil {
		t.Fatal(err)
	}
	m.cfg.sourcePath = link
	done := make(chan struct{})
	m.tunnels["web"].done = done
	m.tunnels["web"].cancel = func() {
		if err := errors.Join(os.Remove(link), os.Symlink(second, link)); err != nil {
			t.Error(err)
		}
		close(done)
	}
	if err := m.DeleteTunnel("web"); err == nil {
		t.Fatal("update reported success for a file that is no longer the config")
	}
	if tunnels := loadConfigFixture(t, first).Tunnels; len(tunnels) != 1 {
		t.Fatalf("refused update changed the earlier config: %+v", tunnels)
	}
}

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
	staged := &stagedConfig{source: path, path: path, old: before, data: bytes.Repeat([]byte("#"), 2*len(before)), mode: 0o600}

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
