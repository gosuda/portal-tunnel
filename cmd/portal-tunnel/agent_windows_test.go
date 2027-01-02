package main

import (
	"path/filepath"
	"testing"
)

// The agent service runs as LocalSystem, so portal agent run does not
// register a CLI that a program of the user can replace, such as this test
// binary in the temporary directory.
func TestAgentServiceRefusesACLIOutsideProgramFiles(t *testing.T) {
	if _, executable, err := resolveStartAgentServicePaths(filepath.Join(t.TempDir(), "config.toml")); err == nil {
		t.Fatalf("the agent service would run %s", executable)
	}
}
