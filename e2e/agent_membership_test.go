package e2e_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/agent"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
)

// writeAgentConfig writes a config with one tunnel, whose ID is web, for an
// agent that keeps its state in dir, and returns its path.
func writeAgentConfig(t *testing.T, dir string, config tunnel.Config) string {
	t.Helper()
	path := filepath.Join(dir, "config.toml")
	cfg := agent.Config{
		Agent:   agent.AgentConfig{StateDir: dir, ControlAddr: "127.0.0.1:0"},
		Tunnels: []agent.TunnelConfig{{ID: "web", Config: config}},
	}
	data, err := toml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// startAgentWithConfig runs an agent with one tunnel, whose ID is web.
func startAgentWithConfig(t *testing.T, ctx context.Context, cancel context.CancelFunc, config tunnel.Config) string {
	t.Helper()
	dir := t.TempDir()
	loaded, err := agent.LoadExistingConfig(writeAgentConfig(t, dir, config))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- agent.Run(ctx, loaded) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("stop agent: %v", err)
			}
		case <-time.After(15 * time.Second):
			t.Error("agent did not stop")
		}
	})
	return dir
}

func findAgentPublicURL(status agent.AgentStatusResponse, relayURL string) (string, bool) {
	for _, tunnel := range status.Tunnels {
		if tunnel.ID != "web" {
			continue
		}
		for _, relay := range tunnel.Relays {
			if relay.RelayURL == relayURL && relay.PublicURL != "" {
				return relay.PublicURL, true
			}
		}
	}
	return "", false
}

func waitAgentRelay(t *testing.T, ctx context.Context, dir, relayURL string) string {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		status, err := agent.Status(ctx, dir)
		if err != nil {
			<-time.After(100 * time.Millisecond)
			continue
		}
		if publicURL, ok := findAgentPublicURL(status, relayURL); ok {
			return publicURL
		}
		<-time.After(100 * time.Millisecond)
	}
	t.Fatalf("agent relay %s never became available", relayURL)
	return ""
}
func assertSavedAgentTunnel(t *testing.T, path, relayURL, description string, maxRelays int) {
	t.Helper()
	saved, err := agent.LoadExistingConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.Tunnels) != 1 {
		t.Fatalf("saved tunnels = %d, want 1", len(saved.Tunnels))
	}
	web := saved.Tunnels[0]
	if len(web.RelayURLs) != 1 || web.RelayURLs[0] != relayURL || web.Description != description || web.MaxActiveRelays != maxRelays {
		t.Fatalf("saved settings do not retain the configured relay and updates: relays=%v description=%q max=%d", web.RelayURLs, web.Description, web.MaxActiveRelays)
	}
}

func addAgentTunnel(t *testing.T, ctx context.Context, dir, targetAddr, relayURL string) {
	t.Helper()
	discovery := false
	if err := agent.AddTunnel(ctx, dir, agent.AgentTunnelRequest{
		ID: "other", TargetAddr: targetAddr,
		RelayURLs: []string{relayURL}, Discovery: &discovery,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAgentSettingsPreserveRuntimeRelayMembership(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	relayA := startMembershipRelay(t, ctx)
	relayB := startMembershipRelay(t, ctx)
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, marker)
	}))
	t.Cleanup(service.Close)

	dir := startAgentWithConfig(t, ctx, cancel, tunnel.Config{
		Name: "web", TargetAddr: service.Listener.Addr().String(),
		RelayURLs: []string{relayA.relayURL}, Discovery: new(false),
	})
	publicA := waitAgentRelay(t, ctx, dir, relayA.relayURL)
	waitServesMarker(t, "agent initial relay", relayA, publicA, 15*time.Second)
	if err := agent.ConnectRelay(ctx, dir, "web", relayB.relayURL); err != nil {
		t.Fatal(err)
	}
	publicB := waitAgentRelay(t, ctx, dir, relayB.relayURL)
	waitServesMarker(t, "agent added relay", relayB, publicB, 15*time.Second)
	if err := agent.DisconnectRelay(ctx, dir, "web", relayA.relayURL); err != nil {
		t.Fatal(err)
	}

	addAgentTunnel(t, ctx, dir, service.Listener.Addr().String(), relayA.relayURL)
	waitServesMarker(t, "agent relay after adding another tunnel", relayB, publicB, 15*time.Second)
	description := "updated metadata"
	maxRelays := 2
	if err := agent.UpdateTunnel(ctx, dir, "web", agent.AgentTunnelUpdateRequest{
		Metadata: &agent.AgentMetadataRequest{Description: &description}, MaxActiveRelays: &maxRelays,
	}); err != nil {
		t.Fatal(err)
	}
	if err := agent.DeleteTunnel(ctx, dir, "other"); err != nil {
		t.Fatal(err)
	}
	waitServesMarker(t, "agent relay after saved changes", relayB, publicB, 15*time.Second)
	if _, served := tenantGet(relayA.sniAddr, relayA.certPath, publicA); served {
		t.Fatal("saved changes reconnected the removed relay")
	}
	assertSavedAgentTunnel(t, filepath.Join(dir, "config.toml"), relayA.relayURL, description, maxRelays)
}

func TestPortalAgentServiceCLI(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the portal binary")
	}
	portalBin := buildPortalTunnelBinary(t)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	relay := startMembershipRelay(t, ctx)
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, marker)
	}))
	t.Cleanup(service.Close)

	dir := t.TempDir()
	configPath := writeAgentConfig(t, dir, tunnel.Config{
		Name:       "agent-cli",
		TargetAddr: service.Listener.Addr().String(),
		RelayURLs:  []string{relay.relayURL},
		Discovery:  new(false),
	})

	cmd := exec.CommandContext(ctx, portalBin, "agent", "run", "--service", "--config", configPath)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start portal agent run --service: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-done:
		default:
		}
	})

	publicURL := waitAgentRelay(t, ctx, dir, relay.relayURL)
	waitServesMarker(t, "portal agent CLI tunnel", relay, publicURL, 15*time.Second)

	stopCmd := exec.CommandContext(ctx, portalBin, "agent", "stop", "--config", configPath)
	if out, err := stopCmd.CombinedOutput(); err != nil {
		t.Fatalf("portal agent stop failed: %v\n%s", err, out)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("portal agent run exited with error after stop: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("portal agent run did not exit after portal agent stop")
	}
}
