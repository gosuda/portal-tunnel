package service

import (
	"path/filepath"
	"testing"
)

func TestDefaultDataDirIgnoresUserEnvironment(t *testing.T) {
	want := DefaultDataDir()
	t.Setenv("ProgramData", t.TempDir())
	t.Setenv("ALLUSERSPROFILE", t.TempDir())
	t.Setenv("SystemDrive", `Z:`)
	if got := DefaultDataDir(); got != want {
		t.Fatalf("DefaultDataDir() = %q after the environment changed, want %q", got, want)
	}
	if got := DefaultConfigPath(); filepath.Dir(got) != want {
		t.Fatalf("DefaultConfigPath() = %q, want a file in %q", got, want)
	}
}
