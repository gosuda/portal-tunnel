//go:build darwin || linux

package e2e_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/agent"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

// The file can change between the desktop's final check and the CLI's
// own read. Exercise the real CLI with only recording service managers
// on its PATH. No service is installed.
func TestAgentStopChecksTheConfirmedTarget(t *testing.T) {
	portal := buildPortalTunnelBinary(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	for _, name := range []string{"launchctl", "systemctl"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\necho \"$*\" >> \"$HOME/calls\"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeConfig := func(service, stateDir, control string) {
		t.Helper()
		text := fmt.Sprintf("[agent]\nservice_name = %q\nstate_dir = %q\ncontrol_addr = %q\n", service, stateDir, control)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const listen = "127.0.0.1:0"
	writeConfig("selected", ".", listen)
	cfg, err := agent.LoadExistingConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	command := func(args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, portal, append([]string{"agent"}, args...)...)
		cmd.Env = []string{"HOME=" + dir, "PATH=" + dir}
		return cmd
	}
	run := command("run", "--foreground", "--config", path)
	run.Stdin = strings.NewReader("") // A pipe keeps the dashboard closed.
	if err := run.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = run.Wait()
	}()
	var status agent.AgentStatusResponse
	for {
		status, err = agent.Status(ctx, dir)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("agent unavailable: %v", err)
		case <-time.After(25 * time.Millisecond):
		}
	}
	target := cfg.StopTarget(status.ControlAddr)
	// Reopening a dialog after editing the file must not associate the
	// still-running agent with a different service either.
	other := cfg
	other.Agent.ServiceName = "another"
	stop := func(target string) error {
		return command("stop", "--config", path, "--if-target", target).Run()
	}
	calls := filepath.Join(dir, "calls")
	refuse := func(target string) {
		t.Helper()
		if err := stop(target); err == nil {
			t.Fatal("an unconfirmed stop succeeded")
		}
		if _, err := os.Stat(calls); !os.IsNotExist(err) {
			t.Fatal("the service manager received an unconfirmed stop")
		}
		if _, err := agent.Status(ctx, dir); err != nil {
			t.Fatal("an unconfirmed stop shut down the original agent")
		}
	}
	writeConfig("another", ".", listen)
	refuse(target)
	refuse(other.StopTarget(status.ControlAddr))
	writeConfig("selected", "other-state", listen)
	refuse(target)
	writeConfig("selected", ".", "127.0.0.1:1")
	refuse(target)
	writeConfig("selected", ".", listen)
	refuse(cfg.StopTarget("127.0.0.1:1"))
	refuse("")

	// Even after reconfirmation, a legacy endpoint cannot prove which
	// service started this agent. Status must still work in both cases.
	endpoint := filepath.Join(dir, "agent-endpoint.json")
	var fields map[string]string
	if err := utils.ReadJSONFile(endpoint, &fields); err != nil {
		t.Fatal(err)
	}
	startup := fields["stop_target"]
	delete(fields, "stop_target")
	if err := utils.WriteJSONFile(endpoint, fields, 0o600); err != nil {
		t.Fatal(err)
	}
	writeConfig("another", ".", listen)
	refuse(other.StopTarget(status.ControlAddr))
	writeConfig("selected", ".", listen)
	refuse(target)
	fields["stop_target"] = startup
	if err := utils.WriteJSONFile(endpoint, fields, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := stop(target); err != nil {
		t.Fatalf("confirmed stop: %v", err)
	}
	data, err := os.ReadFile(calls)
	if err != nil || !strings.Contains(string(data), "disable") || !strings.Contains(string(data), "selected") {
		t.Fatalf("expected the selected service to be disabled: %q, %v", data, err)
	}
}
