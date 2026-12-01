package installer

import (
	"os"
	"path/filepath"
	"testing"
)

// Portal Desktop runs the CLI with administrator rights, so on Windows it
// takes only the CLI in Program Files, never one that a program of the user
// could put beside the desktop, on PATH, or in the user profile.
func TestCLIIsOnlyTheOneInProgramFiles(t *testing.T) {
	dir := t.TempDir()
	planted := filepath.Join(dir, "portal.exe")
	if err := os.WriteFile(planted, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("USERPROFILE", dir)
	protected, err := windowsCLI()
	if err != nil {
		t.Fatal(err)
	}
	_, statErr := os.Stat(protected)
	got, ok := CLI(filepath.Join(dir, "portal-desktop.exe"))
	if ok != (statErr == nil) || (ok && got != protected) {
		t.Fatalf("CLI = %q, %v; want only %s", got, ok, protected)
	}
}

// The agent service and portal update refuse a CLI that a program of the
// user can replace.
func TestProtectedCLIRefusesACLIOutsideProgramFiles(t *testing.T) {
	planted := filepath.Join(t.TempDir(), "portal.exe")
	if err := os.WriteFile(planted, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if cli, err := ProtectedCLI(planted); err == nil {
		t.Fatalf("ProtectedCLI took %s as %s", planted, cli)
	}
}
