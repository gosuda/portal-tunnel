package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ironpark/ggui"
	"github.com/ironpark/ggui/platform"
	uitheme "github.com/ironpark/ggui/ui/theme"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/agent"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

func TestDesktopRequiresTheConnectedAgentsConfigToStop(t *testing.T) {
	t.Parallel()
	dir := startAgent(t)
	path := filepath.Join(dir, "config.toml")
	cli := filepath.Join(dir, "portal")
	for _, tc := range []struct{ config, cli, reported string }{
		{path, "", path},
		{"", cli, path},
		{path, cli, ""},
		{path, cli, filepath.Join(dir, "other.toml")},
	} {
		m := newModel(dir, tc.config, tc.cli)
		p := newProbe(t, m)
		answer(p, m, agent.AgentStatusResponse{ConfigPath: tc.reported}, nil)
		if tc.reported != "" && !hasText(p, "Agent config: "+tc.reported) {
			t.Fatal("the window did not show the connected agent's config")
		}
		if _, ok := p.Find("Stop agent"); ok {
			t.Fatalf("offered to stop an agent without its CLI and config: %+v", tc)
		}
	}

	// A poll can switch the agent while the confirmation is open.
	m := newModel(dir, path, cli)
	p := newProbe(t, m)
	answer(p, m, waitForAgent(t, p, dir), nil)
	openStopDialog(t, p, m)
	answer(p, m, agent.AgentStatusResponse{ConfigPath: path, ControlAddr: "127.0.0.1:5000"}, nil)
	p.Tap("Stop and disable")
	if p.Read(m.Busy) || !strings.Contains(p.Read(m.Problem), "changed") {
		t.Fatal("a stale confirmation was accepted for another agent")
	}
}

func openStopDialog(t *testing.T, p *ggui.Probe, m *model) {
	t.Helper()
	p.Tap("Stop agent")
	waitFor(t, p, "the service check", func() bool { return !p.Read(m.Busy) })
	p.Advance(time.Second)
	if _, ok := p.Find("Stop and disable"); !ok {
		t.Fatalf("no stop confirmation: %s", p.Read(m.Problem))
	}
}

// The test CLI only touches this test's state directory. Moving the
// endpoint simulates an outage without invoking an OS service manager.
func fakeCLI(t *testing.T, dir, script string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake CLI is a shell script")
	}
	path := filepath.Join(dir, "fake portal")
	const checkArgs = `#!/bin/sh
set -eu
cd "${0%/*}"
echo "$2" >> calls
case "$2" in
stop) [ "$#" = 6 ] && [ "$5" = --if-target ] && [ -n "$6" ] || exit 1 ;;
run) [ "$#" = 4 ] ;;
*) exit 1 ;;
esac
[ "$1" = agent ]
[ "$3" = --config ]
[ "$4" = "${0%/*}/config.toml" ]
`
	if err := os.WriteFile(path, []byte(checkArgs+script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDesktopStopAndRestart(t *testing.T) {
	dir := startAgent(t)
	cli := fakeCLI(t, dir, `case "$2" in
stop) mv agent-endpoint.json offline ;;
run) mv offline agent-endpoint.json ;;
*) exit 1 ;;
esac`)
	if err := platform.SetOpenAtLogin(appID, false); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.toml")
	m := newModel(dir, path, cli)
	light, _, err := portalThemes()
	if err != nil {
		t.Fatal(err)
	}
	p := ggui.NewProbe(uitheme.With(light, window(m)), ggui.Sz(minWidth, minHeight))
	t.Cleanup(p.Close)
	go m.poll(p.Port())
	waitFor(t, p, "the agent", func() bool { return p.Read(m.Connection) == connected })

	openStopDialog(t, p, m)
	for _, label := range []string{"Cancel", "Stop and disable"} {
		button, ok := p.Find(label)
		if r := button.Rect; !ok || r.Size.W == 0 || r.Origin.X+r.Size.W > minWidth || r.Origin.Y+r.Size.H > minHeight {
			t.Fatalf("%s outside the confirmation dialog at %v", label, r)
		}
	}
	p.Tap("Cancel")
	p.Advance(time.Second)
	calls := filepath.Join(dir, "calls")
	if _, err := os.Stat(calls); !os.IsNotExist(err) || p.Read(m.Busy) {
		t.Fatal("the CLI ran before confirmation")
	}

	openStopDialog(t, p, m)
	p.Tap("Stop and disable")
	waitFor(t, p, "stop", func() bool { return !p.Read(m.Busy) })
	p.Advance(time.Second)
	answer(p, m, agent.AgentStatusResponse{}, agent.ErrNotRunning)
	if p.Read(m.Connection) != stopped || len(p.Notifications()) != 0 || p.Read(m.Problem) != "" {
		t.Fatalf("intentional stop: connection %v, notices %v, problem %q", p.Read(m.Connection), notificationIDs(p), p.Read(m.Problem))
	}
	if _, ok := p.Find("Stop agent"); ok {
		t.Fatal("Stop is still offered while the agent is down")
	}
	p.Tap("Set up and start")
	p.Advance(time.Second)
	p.Tap("Install and start")
	waitFor(t, p, "restart", func() bool { return p.Read(m.Connection) == connected })
	if got, err := os.ReadFile(calls); err != nil || string(got) != "stop\nrun\n" {
		t.Fatalf("unexpected CLI calls: %q, %v", got, err)
	}
	// The setup sheet turns on Open at login by default.
	if on, err := platform.OpenAtLogin(appID); err != nil || !on || !p.Read(m.OpenAtLogin) {
		t.Fatalf("the setup did not open Portal Desktop at login: %v, %v", on, err)
	}

	// Turned off in the next setup, the switch removes the login item.
	openStopDialog(t, p, m)
	p.Tap("Stop and disable")
	waitFor(t, p, "stop", func() bool { return !p.Read(m.Busy) })
	p.Advance(time.Second)
	answer(p, m, agent.AgentStatusResponse{}, agent.ErrNotRunning)
	p.Tap("Set up and start")
	p.Advance(time.Second)
	p.Set(m.SetupOpenAtLogin, false)
	p.Tap("Install and start")
	waitFor(t, p, "restart", func() bool { return p.Read(m.Connection) == connected })
	if on, err := platform.OpenAtLogin(appID); err != nil || on || p.Read(m.OpenAtLogin) {
		t.Fatalf("with the switch off, the setup kept Portal Desktop opening at login: %v, %v", on, err)
	}
	answer(p, m, agent.AgentStatusResponse{}, agent.ErrNotRunning)
	if !slices.Contains(notificationIDs(p), "agent") {
		t.Fatal("a later, unexpected outage was suppressed")
	}
}

func waitForAgent(t *testing.T, p *ggui.Probe, dir string) agent.AgentStatusResponse {
	t.Helper()
	var status agent.AgentStatusResponse
	waitFor(t, p, "the agent", func() bool {
		var err error
		status, err = agent.Status(t.Context(), dir)
		return err == nil
	})
	return status
}

func changeServiceName(t *testing.T, path string) {
	t.Helper()
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(original, []byte("service_name = 'other-service'\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDesktopRejectsAChangedServiceAtConfirmation(t *testing.T) {
	dir := startAgent(t)
	path := filepath.Join(dir, "config.toml")
	cli := fakeCLI(t, dir, "exit 0")
	m := newModel(dir, path, cli)
	p := newProbe(t, m)
	answer(p, m, waitForAgent(t, p, dir), nil)
	openStopDialog(t, p, m)
	named := false
	for _, n := range p.Semantics().All() {
		if strings.Contains(n.Name, agent.DefaultServiceName) {
			named = true
		}
	}
	if !named {
		t.Fatal("the confirmation did not name the service")
	}
	changeServiceName(t, path)
	p.Tap("Stop and disable")
	waitFor(t, p, "the identity check", func() bool { return !p.Read(m.Busy) })
	if _, err := os.Stat(filepath.Join(dir, "calls")); !os.IsNotExist(err) {
		t.Fatal("the CLI ran for a service the user did not confirm")
	}
	if p.Read(m.Connection) != connected || !strings.Contains(p.Read(m.Problem), "changed") {
		t.Fatal("a stale confirmation did not ask the user to check the new service")
	}
}

func TestDesktopRefusesStopWithoutStartupSettings(t *testing.T) {
	dir := startAgent(t)
	path := filepath.Join(dir, "config.toml")
	m := newModel(dir, path, fakeCLI(t, dir, "exit 0"))
	p := ggui.NewProbe(window(m), ggui.Sz(minWidth, minHeight))
	t.Cleanup(p.Close)
	answer(p, m, waitForAgent(t, p, dir), nil)

	// Older agents publish the address and token but no startup settings.
	endpoint := filepath.Join(dir, "agent-endpoint.json")
	var fields map[string]string
	if err := utils.ReadJSONFile(endpoint, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "stop_target")
	if err := utils.WriteJSONFile(endpoint, fields, 0o600); err != nil {
		t.Fatal(err)
	}
	for attempt := range 2 {
		openStopDialog(t, p, m)
		if attempt == 0 {
			// The second dialog will now name the edited service.
			changeServiceName(t, path)
		}
		p.Tap("Stop and disable")
		waitFor(t, p, "the startup check", func() bool { return !p.Read(m.Busy) })
		p.Advance(time.Second)
		if _, err := os.Stat(filepath.Join(dir, "calls")); !os.IsNotExist(err) {
			t.Fatal("the desktop handed an unverifiable service to the CLI")
		}
		msg := p.Read(m.Problem)
		notice, ok := p.FindText(msg)
		if !strings.Contains(msg, "Restart the agent") || !ok || notice.Rect.Size.H == 0 ||
			p.Read(m.Connection) != connected || len(p.Notifications()) != 0 {
			t.Fatal("missing restart guidance or unexpected disconnection")
		}
	}
}

func TestDesktopDoesNotRetryStopWithoutTheTargetCheck(t *testing.T) {
	dir := startAgent(t)
	path := filepath.Join(dir, "config.toml")
	cli := fakeCLI(t, dir, `[ "${#6}" = 64 ]
case "$6" in *[!a-f0-9]*) exit 1 ;; esac
echo 'flag provided but not defined: -if-target' >&2
echo 'token=private' >&2
exit 1`)
	m := newModel(dir, path, cli)
	p := newProbe(t, m)
	answer(p, m, waitForAgent(t, p, dir), nil)
	openStopDialog(t, p, m)
	p.Tap("Stop and disable")
	waitFor(t, p, "the older CLI", func() bool { return !p.Read(m.Busy) })
	if calls, err := os.ReadFile(filepath.Join(dir, "calls")); err != nil || string(calls) != "stop\n" {
		t.Fatal("an older CLI must never be retried without the guard")
	}
	if msg := p.Read(m.Problem); !strings.Contains(msg, "Update the CLI") || strings.Contains(msg, "private") ||
		p.Read(m.Connection) != connected || len(p.Notifications()) != 0 {
		t.Fatal("the window did not explain an incompatible CLI safely")
	}
}

func TestDesktopStopFailureAndChangedConfig(t *testing.T) {
	dir := startAgent(t)
	cli := fakeCLI(t, dir, `echo 'error=private' >&2
exit 1`)
	path := filepath.Join(dir, "config.toml")
	m := newModel(dir, path, cli)
	p := newProbe(t, m)
	// Drive the polls here so the deliberate stale outage below survives
	// until the user confirms startup.
	answer(p, m, waitForAgent(t, p, dir), nil)
	openStopDialog(t, p, m)
	p.Tap("Stop and disable")
	waitFor(t, p, "stop failure", func() bool { return !p.Read(m.Busy) })
	p.Advance(time.Second)
	if msg := p.Read(m.Problem); !strings.Contains(msg, "Could not stop") || strings.Contains(msg, "private") {
		t.Fatal("missing stop error or exposed CLI output")
	}
	if _, ok := p.Find("Stop agent"); !ok {
		t.Fatal("stop failure left the agent unavailable")
	}
	// A stale outage must not install another service when this agent
	// already answers again at confirmation time.
	answer(p, m, agent.AgentStatusResponse{}, agent.ErrNotRunning)
	p.Tap("Set up and start")
	p.Advance(time.Second)
	p.Tap("Install and start")
	waitFor(t, p, "reconnected agent", func() bool { return !p.Read(m.Busy) })
	p.Advance(time.Second)
	if p.Read(m.Connection) != connected || p.Read(m.SettingUp) {
		t.Fatal("a running agent was not reused")
	}
	// The CLI can finish successfully while the service comes back.
	// Check the agent's answer before reporting a successful stop.
	m.cli = fakeCLI(t, dir, "exit 0")
	openStopDialog(t, p, m)
	p.Tap("Stop and disable")
	waitFor(t, p, "a service that restarted", func() bool { return !p.Read(m.Busy) })
	p.Advance(time.Second)
	if p.Read(m.Connection) != connected || !strings.Contains(p.Read(m.Problem), "still running") {
		t.Fatal("a running service was reported as stopped")
	}
	openStopDialog(t, p, m)
	if err := os.WriteFile(path, []byte("[agent]\nstate_dir = 'another-agent'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.Tap("Stop and disable")
	waitFor(t, p, "config check", func() bool { return !p.Read(m.Busy) })
	if calls, err := os.ReadFile(filepath.Join(dir, "calls")); err != nil || string(calls) != "stop\nstop\n" {
		t.Fatalf("a changed config reached the CLI: %q, %v", calls, err)
	}
	answer(p, m, agent.AgentStatusResponse{}, agent.ErrNotRunning)
	if !slices.Contains(notificationIDs(p), "agent") {
		t.Fatal("stop failure silenced a later outage")
	}
}

func TestAgentCLIHonorsDeadlinesAndServiceWarnings(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(path, []byte("[agent]\nstate_dir = '.'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := newModel(dir, path, fakeCLI(t, dir, "exec sleep 30"))
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := m.runCLI(ctx, "stop", "confirmed"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected a timeout, got %v", err)
	}
	m.cli = fakeCLI(t, dir, "echo 'Warning: agent stopped, but service manager cleanup failed: private' >&2")
	if err := m.runCLI(t.Context(), "stop", "confirmed"); !errors.Is(err, errServiceCleanup) || strings.Contains(err.Error(), "private") {
		t.Fatal("the cleanup warning was lost or exposed CLI output")
	}
}
