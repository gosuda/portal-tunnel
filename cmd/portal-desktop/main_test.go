package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ironpark/ggui"
	"github.com/ironpark/ggui/platform"
	uitheme "github.com/ironpark/ggui/ui/theme"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/agent"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
)

const probeWidth = 920

// TestMain keeps the login items of the user who runs the tests as they are.
// Setting up the agent and the Open at login switch write one under HOME.
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "portal-desktop-home")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for key, value := range map[string]string{"HOME": home, "XDG_CONFIG_HOME": filepath.Join(home, ".config")} {
		if err := os.Setenv(key, value); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	code := m.Run()
	_ = os.RemoveAll(home)
	os.Exit(code)
}

func newProbe(t *testing.T, m *model) *ggui.Probe {
	t.Helper()
	p := ggui.NewProbe(window(m), ggui.Sz(probeWidth, 1400))
	t.Cleanup(p.Close)
	return p
}

// window is what the app shows for m.
func window(m *model) ggui.Widget {
	return ggui.Component(func(b ggui.Build) ggui.Widget { return build(b, m) })
}

// answer hands m an answer of the agent, as a poll does.
func answer(p *ggui.Probe, m *model, status agent.AgentStatusResponse, err error) {
	p.Do(func(u ggui.UI) { m.apply(u, status, err) })
}

func sampleStatus() agent.AgentStatusResponse {
	return agent.AgentStatusResponse{Tunnels: []agent.AgentTunnelStatus{
		{
			ID: "web", Name: "web", State: "running", TargetAddr: "127.0.0.1:3000", Discovery: true, MaxActiveRelays: 3,
			Relays: []agent.AgentRelayStatus{
				{RelayURL: "https://relay-one.example.com", PublicURL: "https://web-0x12.relay-one.example.com/", AliasURL: "https://web.relay-one.example.com/", State: sdk.RelayReady},
				{RelayURL: "https://relay-two.example.com", State: sdk.RelayConnecting, Approval: sdk.RelayApprovalPending},
			},
		},
		{
			ID: "game", Name: "game", State: "running", TargetAddr: "127.0.0.1:25565",
			Relays: []agent.AgentRelayStatus{{RelayURL: "https://relay-one.example.com", PublicURL: "https://game.relay-one.example.com/", TCPAddr: "relay-one.example.com:40001", State: sdk.RelayReady}},
		},
	}}
}

func hasText(p *ggui.Probe, text string) bool {
	_, ok := p.Semantics().Find(ggui.RoleText, text)
	return ok
}

func TestDesktopAddFormOffersAdvancedSwitches(t *testing.T) {
	t.Parallel()
	m := newModel(t.TempDir(), "", "")
	p := ggui.NewProbe(window(m), ggui.Sz(probeWidth, 2000))
	t.Cleanup(p.Close)
	answer(p, m, sampleStatus(), nil)

	p.Tap("Expose a service")
	p.Advance(time.Second)
	p.Tap("Advanced")
	p.Advance(time.Second)
	for _, label := range []string{
		"Use the relay overlay",
		"Only through the overlay",
		"Share the name with other replicas",
		"Inspect requests",
		"Keep request bodies, which can include passwords and tokens",
		"Direct Connect",
		"Direct Connect through relays only",
	} {
		if _, ok := p.Find(label); !ok {
			t.Fatalf("%q is missing", label)
		}
	}
	if !hasText(p, "These choices apply only when the tunnel is added. Changing one later requires deleting and re-adding the tunnel.") {
		t.Fatal("the advanced form does not disclose its update limit")
	}

	draft := p.Read(m.Draft)
	draft.Publish = publishFolder
	p.Set(m.Draft, draft)
	p.Advance(time.Second)
	if _, ok := p.Find("Folder"); !ok {
		t.Fatal("the folder field is missing")
	}
	draft.Publish = publishRoutes
	p.Set(m.Draft, draft)
	p.Advance(time.Second)
	for _, label := range []string{"Routes", "Payment wallet", "Payment network", "Payment asset", "Payment endpoints", "Use a testnet payment network"} {
		if _, ok := p.Find(label); !ok {
			t.Fatalf("%q is missing", label)
		}
	}
}

func TestDesktopSignInFormOffersEveryProviderSetting(t *testing.T) {
	t.Parallel()
	m := newModel(t.TempDir(), "", "")
	p := ggui.NewProbe(window(m), ggui.Sz(probeWidth, 2000))
	t.Cleanup(p.Close)
	answer(p, m, sampleStatus(), nil)
	p.Tap("Sign-in for web")
	p.Advance(time.Second)
	for _, label := range []string{"Provider", "Allowed visitors", "Send identity headers to the service"} {
		if _, ok := p.Find(label); !ok {
			t.Fatalf("%q is missing", label)
		}
	}
	for provider, labels := range map[string][]string{
		appauth.ProviderOIDC:       {"Issuer URL", "Client ID", "Client secret", "Clear the stored client secret"},
		appauth.ProviderSAML:       {"Metadata URL", "Metadata file", "Entity ID", "Subject attribute"},
		appauth.ProviderEmail:      {"SMTP server", "SMTP username", "SMTP password", "Clear the stored SMTP password", "Sender"},
		appauth.ProviderSIWE:       {},
		appauth.ProviderCredential: {},
	} {
		draft := p.Read(m.SignIn)
		draft.Provider = provider
		p.Set(m.SignIn, draft)
		p.Advance(time.Second)
		for _, label := range labels {
			if _, ok := p.Find(label); !ok {
				t.Fatalf("%q is missing for %s", label, provider)
			}
		}
	}
	if !hasText(p, "Saving restarts the tunnel and signs visitors out.") {
		t.Fatal("the sign-in form does not disclose the restart")
	}
}

// An HTTP endpoint is a link to copy or open; a TCP one is an address to
// copy, never handed to a browser. A TCP tunnel shows its address next to
// the URL that the relay also reports for it.
func TestDesktopShowsEndpointsByTransport(t *testing.T) {
	t.Parallel()
	m := newModel(t.TempDir(), "", "")
	p := newProbe(t, m)
	answer(p, m, sampleStatus(), nil)

	for _, label := range []string{
		"Copy https://web.relay-one.example.com/", "Open https://web.relay-one.example.com/",
		"Copy https://web-0x12.relay-one.example.com/", "Open https://web-0x12.relay-one.example.com/",
		"Copy relay-one.example.com:40001", "Copy https://game.relay-one.example.com/",
	} {
		if _, ok := p.Find(label); !ok {
			t.Fatalf("%q is missing", label)
		}
	}
	if _, ok := p.Find("Open relay-one.example.com:40001"); ok {
		t.Fatal("a TCP address must not be offered to the browser")
	}
	p.Tap("Copy https://web.relay-one.example.com/")
	if got := p.Clipboard().Read(); got != "https://web.relay-one.example.com/" {
		t.Fatalf("clipboard = %q, want the alias URL", got)
	}
	if !hasText(p, "Waiting for the relay operator to approve this tunnel.") {
		t.Fatal("a relay waiting for approval must say so")
	}
	if _, ok := p.Find("Copy https://relay-two.example.com"); ok {
		t.Fatal("a relay that carries nothing has no endpoint to copy")
	}
}

func TestDesktopShowsTunnelAndRelayErrors(t *testing.T) {
	t.Parallel()
	m := newModel(t.TempDir(), "", "")
	p := newProbe(t, m)
	answer(p, m, agent.AgentStatusResponse{Tunnels: []agent.AgentTunnelStatus{{
		ID: "web", State: "error", LastError: "dial tcp 127.0.0.1:3000: connection refused",
		Relays: []agent.AgentRelayStatus{{RelayURL: "https://relay.example.com", State: sdk.RelayFailed, Failure: sdk.RelayFailureMITM, CertificateError: "issuance refused"}},
	}}}, nil)

	for _, text := range []string{"Tunnel error: dial tcp 127.0.0.1:3000: connection refused", "Relay failure: mitm", "Certificate: issuance refused"} {
		if !hasText(p, text) {
			t.Fatalf("diagnostic %q is hidden", text)
		}
	}
}

// A relay that was disconnected stays on the card with Connect, so that the
// user can undo the disconnect.
func TestDesktopOffersConnectForADisconnectedRelay(t *testing.T) {
	t.Parallel()
	m := newModel(t.TempDir(), "", "")
	p := newProbe(t, m)
	answer(p, m, agent.AgentStatusResponse{Tunnels: []agent.AgentTunnelStatus{{
		ID: "web", State: "running",
		Relays: []agent.AgentRelayStatus{{RelayURL: "https://relay.example.com", State: agent.RelayDisconnected}},
	}}}, nil)

	if _, ok := p.Find("Connect https://relay.example.com"); !ok {
		t.Fatal("a disconnected relay offers no Connect")
	}
	if _, ok := p.Find("Disconnect https://relay.example.com"); ok {
		t.Fatal("a disconnected relay offers Disconnect")
	}
}

// At the smallest window size, in Portal's theme, the forms scroll above
// their actions, so the actions stay in the window even with an error under
// the form, and the actions of the notice without an agent keep their width.
func TestDesktopFormsKeepTheirActionsInTheSmallestWindow(t *testing.T) {
	t.Parallel()
	light, _, err := portalThemes()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	m := newModel(dir, filepath.Join(dir, "agent", "config.toml"), filepath.Join(dir, "portal"))
	p := ggui.NewProbe(uitheme.With(light, window(m)), ggui.Sz(minWidth, minHeight))
	t.Cleanup(p.Close)
	answer(p, m, sampleStatus(), nil)
	inWindow := func(form, label string) {
		t.Helper()
		p.Set(m.FormError, strings.Repeat("the agent refused the request. ", 10))
		p.Advance(time.Second)
		button, ok := p.Find(label)
		if r := button.Rect; !ok || r.Size.H <= 0 || r.Origin.Y+r.Size.H > minHeight || r.Origin.X+r.Size.W > minWidth {
			t.Fatalf("%s: %q is outside the window at %v", form, label, button.Rect)
		}
	}

	p.Tap("Expose a service")
	p.Advance(time.Second)
	inWindow("expose", "Expose")
	inWindow("expose", "Cancel")
	p.Tap("Cancel")
	p.Advance(time.Second)

	p.Tap("Settings for web")
	p.Advance(time.Second)
	inWindow("settings", "Save")
	p.Tap("Cancel")
	p.Advance(time.Second)

	answer(p, m, agent.AgentStatusResponse{}, agent.ErrNotRunning)
	actions := []string{"Set up and start", "Copy command", "Agent guide"}
	widths := map[string]float64{}
	p.Resize(ggui.Sz(probeWidth, minHeight))
	p.Advance(time.Second)
	for _, label := range actions {
		button, _ := p.Find(label)
		widths[label] = button.Rect.Size.W
	}
	p.Resize(ggui.Sz(minWidth, minHeight))
	p.Advance(time.Second)
	for _, label := range actions {
		button, ok := p.Find(label)
		if r := button.Rect; !ok || r.Size.W < widths[label] || r.Origin.Y+r.Size.H > minHeight || r.Origin.X+r.Size.W > minWidth {
			t.Fatalf("no agent: %q is %v, %v wide in a wide window", label, button.Rect, widths[label])
		}
	}
	p.Tap("Set up and start")
	p.Advance(time.Second)
	inWindow("setup", "Install and start")
}

func notificationIDs(p *ggui.Probe) []string {
	var ids []string
	for _, n := range p.Notifications() {
		ids = append(ids, n.ID)
	}
	slices.Sort(ids)
	return ids
}

func TestDesktopShowsNoticesAboveScrolledTunnels(t *testing.T) {
	light, _, err := portalThemes()
	if err != nil {
		t.Fatal(err)
	}
	dir := startAgent(t)
	m := newModel(dir, filepath.Join(dir, "config.toml"), filepath.Join(dir, "portal"))
	p := ggui.NewProbe(uitheme.With(light, window(m)), ggui.Sz(minWidth, minHeight))
	t.Cleanup(p.Close)
	// The fourth tunnel has already been removed by another client. The
	// window still shows the old list when the user tries to delete it.
	status := waitForAgent(t, p, dir)
	for i := range 8 {
		status.Tunnels = append(status.Tunnels, agent.AgentTunnelStatus{ID: fmt.Sprintf("site-%d", i+1), State: "running"})
	}
	answer(p, m, status, nil)
	p.Advance(time.Second)
	fourth, ok := p.FindText("Delete site-4")
	if !ok {
		t.Fatal("the fourth tunnel is missing")
	}
	p.ScrollPixels(ggui.Pt(260, 270), ggui.Pt(0, 145-fourth.Full.Origin.Y), ggui.Mods{})
	p.Advance(time.Second)
	if b, ok := p.FindText("Settings for site-1"); ok && b.Rect.Size.H > 0 {
		t.Fatal("the first tunnel should be scrolled out of view")
	}
	visible := func(label string) {
		t.Helper()
		p.Advance(time.Second)
		b, ok := p.FindText(label)
		if r := b.Rect; !ok || r.Size.H == 0 || r.Origin.Y < 0 || r.Origin.Y+r.Size.H > minHeight || r.Origin.X+r.Size.W > minWidth {
			t.Errorf("%q is off screen after scrolling: %v", label, r)
		}
	}
	visible("Delete site-4")
	p.Tap("Delete site-4")
	p.Advance(time.Second)
	p.Tap("Delete")
	waitFor(t, p, "the refused deletion", func() bool { return p.Read(m.Problem) != "" })
	visible(p.Read(m.Problem))
	visible("Dismiss")
	answer(p, m, agent.AgentStatusResponse{}, agent.ErrNotRunning)
	visible("Set up and start")
	answer(p, m, status, nil)
	p.Tap("Dismiss")
	p.Set(m.OtherConfig, filepath.Join(dir, "other.toml"))
	visible("Dismiss")
	// A long diagnostic can itself scroll. A later outage must still
	// reveal the recovery action without moving the tunnel list.
	p.Set(m.Problem, strings.Repeat("The agent refused a change. ", 80))
	p.Advance(time.Second)
	p.ScrollPixels(ggui.Pt(260, 180), ggui.Pt(0, -800), ggui.Mods{})
	p.Advance(time.Second)
	answer(p, m, agent.AgentStatusResponse{}, agent.ErrNotRunning)
	visible("Set up and start")
}

func TestDesktopNotifiesFirstFailureAfterIntentionalStop(t *testing.T) {
	t.Parallel()
	m := newModel(t.TempDir(), "", "")
	p := newProbe(t, m)
	running := agent.AgentStatusResponse{Tunnels: []agent.AgentTunnelStatus{{ID: "site", State: "running", Serve: "site"}}}
	answer(p, m, running, nil)
	p.Set(m.Connection, stopping)
	answer(p, m, agent.AgentStatusResponse{}, agent.ErrNotRunning)
	if ids := notificationIDs(p); len(ids) != 0 {
		t.Fatalf("unexpected outage alert for requested stop: %v", ids)
	}
	// The site's directory moved while the agent was stopped.
	failed := agent.AgentStatusResponse{Tunnels: []agent.AgentTunnelStatus{{ID: "site", State: "error", Serve: "site", LastError: "missing index.html"}}}
	answer(p, m, failed, nil)
	if ids := notificationIDs(p); !slices.Equal(ids, []string{"tunnel/site"}) {
		t.Fatalf("missed a real tunnel failure on restart: %v", ids)
	}
}

// The first answer is the baseline; later changes worth attention, and the
// agent going away, are notified, and a recovery withdraws the outage.
func TestDesktopNotifiesStateChanges(t *testing.T) {
	t.Parallel()
	m := newModel(t.TempDir(), "", "")
	p := newProbe(t, m)
	quiet := agent.AgentStatusResponse{Tunnels: []agent.AgentTunnelStatus{{
		ID: "web", State: "running",
		Relays: []agent.AgentRelayStatus{{RelayURL: "https://relay.example.com", State: sdk.RelayReady}},
	}}}
	answer(p, m, quiet, nil)
	answer(p, m, quiet, nil)
	if ids := notificationIDs(p); len(ids) != 0 {
		t.Fatalf("notifications without a change: %v", ids)
	}

	failing := agent.AgentStatusResponse{Tunnels: []agent.AgentTunnelStatus{{
		ID: "web", State: "error", LastError: "boom",
		Relays: []agent.AgentRelayStatus{{RelayURL: "https://relay.example.com", State: sdk.RelayConnecting, Approval: sdk.RelayApprovalPending}},
	}}}
	answer(p, m, failing, nil)
	want := []string{"relay/web/https://relay.example.com", "tunnel/web"}
	if ids := notificationIDs(p); !slices.Equal(ids, want) {
		t.Fatalf("notifications = %v, want %v", ids, want)
	}

	answer(p, m, agent.AgentStatusResponse{}, agent.ErrNotRunning)
	if ids := notificationIDs(p); !slices.Contains(ids, "agent") {
		t.Fatalf("losing the agent was not notified: %v", ids)
	}
	answer(p, m, quiet, nil)
	if ids := notificationIDs(p); slices.Contains(ids, "agent") {
		t.Fatalf("the outage notification outlived the agent's return: %v", ids)
	}
}

// A desktop that opened at login is hidden, so it notifies once when the
// agent has not answered by the end of the wait.
func TestDesktopNotifiesAnAgentMissingAfterAHiddenStart(t *testing.T) {
	t.Parallel()
	m := newModel(t.TempDir(), "", "")
	p := newProbe(t, m)
	m.noticeAfter = time.Now().Add(time.Hour)
	answer(p, m, agent.AgentStatusResponse{}, agent.ErrNotRunning)
	if ids := notificationIDs(p); len(ids) != 0 {
		t.Fatalf("notified before the wait ended: %v", ids)
	}
	m.noticeAfter = time.Now().Add(-time.Second)
	answer(p, m, agent.AgentStatusResponse{}, agent.ErrNotRunning)
	if ids := notificationIDs(p); !slices.Equal(ids, []string{"agent"}) {
		t.Fatalf("a missing agent after a hidden start was not notified: %v", ids)
	}
}

// A tunnel can fail while the agent starts at login, before the hidden
// desktop first asks. No window shows that first answer, so it notifies the
// failure.
func TestDesktopNotifiesTunnelsThatFailedBeforeAHiddenStart(t *testing.T) {
	t.Parallel()
	m := newModel(t.TempDir(), "", "")
	p := newProbe(t, m)
	m.noticeAfter = time.Now().Add(time.Hour)
	failed := agent.AgentStatusResponse{Tunnels: []agent.AgentTunnelStatus{{ID: "site", State: "error", Serve: "site", LastError: "missing index.html"}}}
	answer(p, m, failed, nil)
	if ids := notificationIDs(p); !slices.Equal(ids, []string{"tunnel/site"}) {
		t.Fatalf("a tunnel that failed before a hidden start was not notified: %v", ids)
	}
}

// The switch in the window registers Portal Desktop to open at login and
// removes it again. Windows does not offer it.
func TestDesktopOpensAtLogin(t *testing.T) {
	// The window reads the login item when it opens, and the setup of an
	// earlier test may have left one.
	if openAtLoginOffered {
		if err := platform.SetOpenAtLogin(appID, false); err != nil {
			t.Fatal(err)
		}
	}
	m := newModel(t.TempDir(), "", "")
	p := newProbe(t, m)
	answer(p, m, sampleStatus(), nil)
	if !openAtLoginOffered {
		if _, ok := p.Find(openAtLoginLabel); ok {
			t.Fatal("Open at login is offered where the desktop could not read the agent service")
		}
		return
	}
	for _, want := range []bool{true, false} {
		p.Tap(openAtLoginLabel)
		p.Advance(time.Second)
		if on, err := platform.OpenAtLogin(appID); err != nil || on != want || p.Read(m.OpenAtLogin) != want {
			t.Fatalf("open at login = %v (%v), switch %v, want %v", on, err, p.Read(m.OpenAtLogin), want)
		}
	}
}

// Losing the agent keeps the last list and the user's draft, holds back
// requests, and says how to start the agent again.
func TestDesktopKeepsContextWhileTheAgentIsAway(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	m := newModel(dir, filepath.Join(dir, "config.toml"), "")
	p := newProbe(t, m)
	answer(p, m, sampleStatus(), nil)
	p.Tap("Expose a service")
	p.Advance(time.Second)
	draft := tunnelDraft{Name: "docs", Target: "8080", Discovery: true}
	p.Set(m.Draft, draft)

	answer(p, m, agent.AgentStatusResponse{}, agent.ErrNotRunning)
	if !p.Read(m.Adding) || p.Read(m.Draft) != draft {
		t.Fatal("the add form or its draft was lost while the agent was away")
	}
	if !hasText(p, startCommand) {
		t.Fatal("the window does not say how to start the agent")
	}
	if _, ok := p.Find("Expose"); ok {
		t.Fatal("Expose must be disabled while the agent is away")
	}
	p.Tap("Cancel")
	p.Advance(time.Second)
	if !hasText(p, "Forwards to 127.0.0.1:3000 · discovery on · up to 3 relays") {
		t.Fatal("the last known tunnels were dropped")
	}
	if _, ok := p.Find("Delete web"); ok {
		t.Fatal("Delete must wait for the agent")
	}
	p.Tap("Copy command")
	if got := p.Clipboard().Read(); got != startCommand {
		t.Fatalf("clipboard = %q, want %q", got, startCommand)
	}
}

// Setting up the agent creates its config and installs it as a service only
// after the user agrees, and keeps the sheet open with the reason when
// portal agent run fails.
func TestDesktopAsksBeforeItSetsUpTheAgent(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	configPath := filepath.Join(dir, "agent", "config.toml")
	m := newModel(dir, configPath, filepath.Join(dir, "missing", "portal"))
	p := newProbe(t, m)
	answer(p, m, agent.AgentStatusResponse{}, agent.ErrNotRunning)

	p.Tap("Set up and start")
	p.Advance(time.Second)
	p.Tap("Cancel")
	p.Advance(time.Second)
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatalf("the config was created without consent: %v", err)
	}

	p.Tap("Set up and start")
	p.Advance(time.Second)
	p.Tap("Install and start")
	waitFor(t, p, "the failure of portal agent run", func() bool { return p.Read(m.FormError) != "" })
	if _, err := agent.LoadExistingConfig(configPath); err != nil {
		t.Fatalf("the agreed config was not created: %v", err)
	}
	if !p.Read(m.SettingUp) {
		t.Fatal("the setup sheet closed though the agent did not start")
	}

	without := newModel(dir, configPath, "")
	q := newProbe(t, without)
	answer(q, without, agent.AgentStatusResponse{}, agent.ErrNotRunning)
	if _, ok := q.Find("Set up and start"); ok {
		t.Fatal("setup was offered without a portal CLI to run")
	}

	// --state-dir named an agent that the config does not describe.
	elsewhere := newModel(dir, "", filepath.Join(dir, "missing", "portal"))
	r := newProbe(t, elsewhere)
	answer(r, elsewhere, agent.AgentStatusResponse{}, agent.ErrNotRunning)
	if _, ok := r.Find("Set up and start"); ok {
		t.Fatal("setup was offered for an agent that the config does not describe")
	}
}

func TestTunnelDraftRequest(t *testing.T) {
	t.Parallel()
	req, err := tunnelDraft{
		Name: " web ", Target: "3000", Relays: "relay-one.example.com, https://relay-two.example.com", Discovery: false, MaxRelays: "2",
		Overlay: true, OverlayRequire: true, Replica: true, Inspect: true, InspectBodies: true, Direct: true, DirectRelayedOnly: true,
	}.request()
	if err != nil {
		t.Fatal(err)
	}
	if req.Name != "web" || req.TargetAddr != "127.0.0.1:3000" || req.Discovery == nil || *req.Discovery || req.MaxActiveRelays != 2 ||
		!slices.Equal(req.RelayURLs, []string{"relay-one.example.com", "https://relay-two.example.com"}) ||
		!req.Overlay || !req.OverlayRequire || !req.Replica || !req.Inspect || !req.InspectBodies || !req.Direct || !req.DirectRelayedOnly {
		t.Fatalf("request = %+v", req)
	}
	for _, draft := range []tunnelDraft{{Name: "web"}, {Name: "web", Target: "3000", MaxRelays: "0"}, {Name: "web", Target: "3000", MaxRelays: "many"}} {
		if _, err := draft.request(); err == nil {
			t.Fatalf("draft %+v was accepted", draft)
		}
	}
}

// Clearing the tags field clears the tags: the agent keeps the tags of a
// request without a list, so the request must carry an empty one.
func TestSettingsDraftClearsTags(t *testing.T) {
	t.Parallel()
	req, err := settingsDraft{Tags: " , "}.request()
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var got agent.AgentTunnelUpdateRequest
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Metadata == nil || got.Metadata.Tags == nil || len(*got.Metadata.Tags) != 0 {
		t.Fatalf("request %s does not clear the tags", body)
	}
}

// A save sends the relay count only when the user changed it, so that it
// does not write the agent's default into the config, and refuses an
// emptied count, which the agent cannot take back to its default.
func TestSettingsDraftSendsOnlyAChangedRelayCount(t *testing.T) {
	t.Parallel()
	opened := settingsOf(agent.AgentTunnelStatus{MaxActiveRelays: 3})
	req, err := opened.request()
	if err != nil || req.MaxActiveRelays != nil {
		t.Fatalf("unchanged count: request = %+v, err = %v", req, err)
	}
	changed := opened
	changed.MaxRelays = " 5 "
	if req, err := changed.request(); err != nil || req.MaxActiveRelays == nil || *req.MaxActiveRelays != 5 {
		t.Fatalf("changed count: request = %+v, err = %v", req, err)
	}
	cleared := opened
	cleared.MaxRelays = ""
	if _, err := cleared.request(); err == nil {
		t.Fatal("an emptied relay count was accepted")
	}
}

// A later launch that names another agent is reported, so that it is not
// dropped without a word; one that names nothing or this window's agent is
// not.
func TestOtherAgentOfALaterLaunch(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	configPath := filepath.Join(dir, "a.toml")
	stateDir := filepath.Join(dir, "state")
	for _, tc := range []struct {
		args []string
		want string
	}{
		{},
		{args: []string{"--hidden"}},
		{args: []string{"--config", "a.toml"}},
		{args: []string{"--config", configPath}},
		{args: []string{"--config", "b.toml"}, want: filepath.Join(dir, "b.toml")},
		{args: []string{"--state-dir", filepath.Join(dir, "other")}, want: filepath.Join(dir, "other")},
		{args: []string{"--unknown"}},
	} {
		if got := otherAgent(platform.Launch{Args: tc.args, Dir: dir}, configPath, stateDir); got != tc.want {
			t.Errorf("otherAgent(%q) = %q, want %q", tc.args, got, tc.want)
		}
	}
}

// The window wears Portal's colors and radius: theme.css holds the
// declarations of the frontend's stylesheet, which stays their source.
// theme.css holds the :root and .dark blocks of the web UI's stylesheet,
// declaration for declaration, and the --radius of its @theme block.
func TestThemeMatchesTheFrontend(t *testing.T) {
	t.Parallel()
	frontend, err := os.ReadFile(filepath.Join("..", "..", "frontend", "src", "index.css"))
	if err != nil {
		t.Fatal(err)
	}
	index := string(frontend)
	root := cssDecls(themeCSS, ":root")
	radius := slices.IndexFunc(root, func(decl string) bool { return strings.HasPrefix(decl, "--radius:") })
	if radius < 0 || !slices.Contains(cssDecls(index, "@theme"), root[radius]) {
		t.Fatal("theme.css must set --radius as the @theme block of frontend/src/index.css does")
	}
	root = slices.Delete(root, radius, radius+1)
	for _, block := range []struct {
		sel         string
		theme, want []string
	}{
		{":root", root, cssDecls(index, ":root")},
		{".dark", cssDecls(themeCSS, ".dark"), cssDecls(index, ".dark")},
	} {
		if !slices.Equal(block.theme, block.want) {
			t.Errorf("%s of theme.css differs from frontend/src/index.css:\n got %q\nwant %q", block.sel, block.theme, block.want)
		}
	}
}

// cssDecls are the custom property declarations of the first block of css
// whose selector is sel, without comments.
func cssDecls(css, sel string) []string {
	var decls []string
	for decl := range strings.SplitSeq(cssBlock(css, sel), ";") {
		if end := strings.LastIndex(decl, "*/"); end >= 0 {
			decl = decl[end+2:]
		}
		if decl = strings.TrimSpace(decl); strings.HasPrefix(decl, "--") {
			decls = append(decls, decl)
		}
	}
	return decls
}

func TestTunnelDraftPublishesFolderAndPaidRoutes(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	req, err := tunnelDraft{Name: "site", Publish: publishFolder, Serve: folder}.request()
	if err != nil {
		t.Fatal(err)
	}
	if req.Serve != folder || req.TargetAddr != "" || len(req.HTTPRoutes) != 0 {
		t.Fatalf("folder request = %+v", req)
	}

	req, err = tunnelDraft{
		Name: "routed", Publish: publishRoutes,
		Routes:    "/api=3001\n/paid=127.0.0.1:3002 GET:0.01\n",
		X402PayTo: " 0xabc ", X402Testnet: true, X402Network: " SUI:TESTNET ",
		X402Asset: " SUI ", X402Endpoints: "https://pay-one.example, https://pay-two.example",
	}.request()
	if err != nil {
		t.Fatal(err)
	}
	if len(req.HTTPRoutes) != 2 || req.HTTPRoutes[0].Prefix != "/api" || req.HTTPRoutes[0].Upstream != "3001" ||
		req.HTTPRoutes[1].Amount != "0.01" || !slices.Equal(req.HTTPRoutes[1].Methods, []string{"GET"}) {
		t.Fatalf("routes = %+v", req.HTTPRoutes)
	}
	if req.PayTo != "0xabc" || !req.Testnet || req.Network != "sui:testnet" || req.Asset != "SUI" ||
		!slices.Equal(req.Endpoints, []string{"https://pay-one.example", "https://pay-two.example"}) {
		t.Fatalf("payment config = %+v", req.X402Config)
	}

	for _, draft := range []tunnelDraft{
		{Name: "empty", Publish: publishRoutes},
		{Name: "duplicate", Publish: publishRoutes, Routes: "/api=3001\n/api=3002"},
		{Name: "unpaid", Publish: publishRoutes, Routes: "/paid=3001 0.01"},
	} {
		if _, err := draft.request(); err == nil {
			t.Fatalf("draft %+v was accepted", draft)
		}
	}
}

func authString(t *testing.T, req agent.AgentTunnelUpdateRequest, key string) string {
	t.Helper()
	var value string
	if err := json.Unmarshal(req.Auth[key], &value); err != nil {
		t.Fatalf("%s in %+v: %v", key, req.Auth, err)
	}
	return value
}

func TestSignInDraftRequestsEachProviderAndOff(t *testing.T) {
	t.Parallel()
	stored := agent.AgentTunnelStatus{}
	for _, tc := range []struct {
		provider string
		draft    signInDraft
		key      string
		value    string
	}{
		{appauth.ProviderCredential, signInDraft{Provider: appauth.ProviderCredential}, "auth", appauth.ProviderCredential},
		{appauth.ProviderSIWE, signInDraft{Provider: appauth.ProviderSIWE, Allowed: "0x1111111111111111111111111111111111111111"}, "auth", appauth.ProviderSIWE},
		{appauth.ProviderOIDC, signInDraft{Provider: appauth.ProviderOIDC, Allowed: "a@example.com", OIDCIssuer: "https://idp.example", OIDCClientID: "portal"}, "auth_oidc_issuer", "https://idp.example"},
		{appauth.ProviderSAML, signInDraft{Provider: appauth.ProviderSAML, Allowed: "a@example.com", SAMLMetadataURL: "https://idp.example/metadata"}, "auth_saml_metadata_url", "https://idp.example/metadata"},
		{appauth.ProviderEmail, signInDraft{Provider: appauth.ProviderEmail, Allowed: "a@example.com", SMTPAddr: "smtp.example:587", SMTPFrom: "Portal <login@example.com>"}, "auth_smtp_addr", "smtp.example:587"},
	} {
		req := tc.draft.request(stored)
		if req.Empty() || authString(t, req, "auth") != tc.provider {
			t.Fatalf("%s request = %+v", tc.provider, req.Auth)
		}
		if tc.key != "auth" && authString(t, req, tc.key) != tc.value {
			t.Fatalf("%s request misses %s: %+v", tc.provider, tc.key, req.Auth)
		}
	}

	on := signInDraft{Provider: appauth.ProviderCredential}
	stored.AuthConfig = tunnel.AuthConfig{Provider: appauth.ProviderCredential}
	if req := on.request(stored); !req.Empty() {
		t.Fatalf("unchanged sign-in request = %+v", req.Auth)
	}
	off := signInDraft{}
	req := off.request(stored)
	if len(req.Auth) != 1 || authString(t, req, "auth") != "" {
		t.Fatalf("off request = %+v", req.Auth)
	}
}

func TestSignInDraftClearsTheOldProviderSecret(t *testing.T) {
	t.Parallel()
	stored := agent.AgentTunnelStatus{
		AuthConfig: tunnel.AuthConfig{
			Provider:   appauth.ProviderOIDC,
			EmailList:  []string{"a@example.com"},
			OIDCConfig: appauth.OIDCConfig{OIDCIssuerURL: "https://idp.example", OIDCClientID: "portal"},
		},
		AuthOIDCClientSecretSet: true,
	}
	draft := signInOf(stored)
	if req := draft.request(stored); !req.Empty() {
		t.Fatalf("opening sign-in changed the request: %+v", req.Auth)
	}
	draft.ClearOIDCSecret = true
	req := draft.request(stored)
	if got := authString(t, req, "auth_oidc_client_secret"); got != "" {
		t.Fatalf("clear secret request = %+v", req.Auth)
	}

	draft = signInOf(stored)
	draft.Provider = appauth.ProviderEmail
	draft.Allowed = "a@example.com"
	draft.SMTPAddr, draft.SMTPFrom = "smtp.example:587", "Portal <login@example.com>"
	req = draft.request(stored)
	if got := authString(t, req, "auth_oidc_client_secret"); got != "" {
		t.Fatalf("changing provider kept the old secret: %+v", req.Auth)
	}
	if authString(t, req, "auth") != appauth.ProviderEmail || authString(t, req, "auth_smtp_addr") != "smtp.example:587" {
		t.Fatalf("email request = %+v", req.Auth)
	}
}

// The desktop writes routed HTTP with its payment settings and a static
// folder into the real agent config.
func TestDesktopPublishesFolderAndPaidRoutes(t *testing.T) {
	stateDir := startAgent(t)
	m := newModel(stateDir, "", "")
	p := ggui.NewProbe(window(m), ggui.Sz(probeWidth, 1400))
	go m.poll(p.Port())
	waitFor(t, p, "the agent", func() bool { return p.Read(m.Connection) == connected })
	folder := filepath.Join(stateDir, "site")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "index.html"), []byte("site"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, draft := range []tunnelDraft{
		{Name: "site", Publish: publishFolder, Serve: folder, Relays: "https://127.0.0.1:9"},
		{Name: "routed", Publish: publishRoutes, Routes: "/api=3001\n/paid=3002 GET:0.01", Relays: "https://127.0.0.1:9",
			X402PayTo: "0xabc", X402Network: "sui:testnet", X402Asset: "SUI", X402Testnet: true, X402Endpoints: "https://pay.example"},
	} {
		p.Tap("Expose a service")
		p.Advance(time.Second)
		p.Set(m.Draft, draft)
		p.Tap("Expose")
		waitFor(t, p, "the tunnel", func() bool { return p.Read(m.FormError) != "" || !p.Read(m.Adding) })
		if msg := p.Read(m.FormError); msg != "" {
			t.Fatalf("form error %q", msg)
		}
	}
	p.Advance(time.Second)
	cfg, err := agent.LoadExistingConfig(filepath.Join(stateDir, "config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Tunnels) != 2 {
		t.Fatalf("saved tunnels = %+v", cfg.Tunnels)
	}
	if cfg.Tunnels[0].Serve != folder || cfg.Tunnels[0].TargetAddr != "" {
		t.Fatalf("folder tunnel = %+v", cfg.Tunnels[0])
	}
	routed := cfg.Tunnels[1]
	if len(routed.HTTPRoutes) != 2 || routed.HTTPRoutes[1].Amount != "0.01" || routed.PayTo != "0xabc" ||
		routed.Network != "sui:testnet" || routed.Asset != "SUI" || !routed.Testnet || !slices.Equal(routed.Endpoints, []string{"https://pay.example"}) {
		t.Fatalf("routed tunnel = %+v", routed)
	}
}

// Sign-in can be set, changed to another provider, and turned off through
// the real agent Control API.
func TestDesktopEditsSignIn(t *testing.T) {
	stateDir := startAgent(t)
	m := newModel(stateDir, "", "")
	p := ggui.NewProbe(window(m), ggui.Sz(probeWidth, 1400))
	go m.poll(p.Port())
	waitFor(t, p, "the agent", func() bool { return p.Read(m.Connection) == connected })
	if err := agent.AddTunnel(context.Background(), stateDir, agent.AgentTunnelRequest{
		Name: "web", TargetAddr: "127.0.0.1:1", RelayURLs: []string{"https://127.0.0.1:9"},
	}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, p, "the tunnel", func() bool {
		_, ok := findTunnel(p.Read(m.Status), "web")
		return ok
	})
	p.Advance(time.Second)

	for _, draft := range []signInDraft{
		{Provider: appauth.ProviderCredential},
		{Provider: appauth.ProviderSIWE, Allowed: "0x1111111111111111111111111111111111111111"},
		{},
	} {
		p.Tap("Sign-in for web")
		p.Advance(time.Second)
		p.Set(m.SignIn, draft)
		p.Tap("Save")
		waitFor(t, p, "the sign-in save", func() bool { return p.Read(m.FormError) != "" || p.Read(m.SigningIn) == "" })
		if msg := p.Read(m.FormError); msg != "" {
			t.Fatalf("form error %q", msg)
		}
		p.Advance(time.Second)
	}
	cfg, err := agent.LoadExistingConfig(filepath.Join(stateDir, "config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Tunnels) != 1 || cfg.Tunnels[0].Provider != "" || !cfg.Tunnels[0].IsZero() {
		t.Fatalf("sign-in did not turn off: %+v", cfg.Tunnels)
	}
}

// startAgent runs a real agent with no tunnels, as `portal agent run
// --foreground` would, and returns its state directory.
func startAgent(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	config := fmt.Sprintf("[agent]\nstate_dir = '%s'\ncontrol_addr = '127.0.0.1:0'\n", dir)
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := agent.LoadExistingConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- agent.Run(ctx, cfg) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Error("agent did not stop")
		}
	})
	return dir
}

// waitFor runs frames until cond holds: the agent's answers land in frames.
func waitFor(t *testing.T, p *ggui.Probe, what string, cond func() bool) {
	t.Helper()
	if !p.WaitFor(cond, 20*time.Second) {
		t.Fatalf("timed out waiting for %s", what)
	}
}

// The desktop adds and deletes a tunnel through a real agent's Control API,
// and closing it leaves the agent running.
func TestDesktopManagesTunnelsThroughTheAgent(t *testing.T) {
	stateDir := startAgent(t)
	m := newModel(stateDir, "", "")
	p := ggui.NewProbe(window(m), ggui.Sz(probeWidth, 1400))
	go m.poll(p.Port())
	waitFor(t, p, "the agent", func() bool { return p.Read(m.Connection) == connected })

	p.Tap("Expose a service")
	p.Advance(time.Second)
	p.Set(m.Draft, tunnelDraft{
		Name: "web", Target: "127.0.0.1:1", Relays: "https://127.0.0.1:9", Discovery: false,
		Overlay: true, OverlayRequire: true, Inspect: true, InspectBodies: true, Direct: true, DirectRelayedOnly: true,
	})
	p.Tap("Expose")
	waitFor(t, p, "the new tunnel", func() bool {
		_, ok := findTunnel(p.Read(m.Status), "web")
		return ok && !p.Read(m.Adding)
	})
	p.Advance(time.Second)
	if msg := p.Read(m.FormError); msg != "" {
		t.Fatalf("form error %q", msg)
	}
	saved, err := agent.LoadExistingConfig(filepath.Join(stateDir, "config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.Tunnels) != 1 {
		t.Fatalf("saved tunnels = %+v", saved.Tunnels)
	}
	web := saved.Tunnels[0]
	if !web.Overlay || !web.OverlayRequire || !web.Inspect || !web.InspectBodies || !web.Direct || !web.DirectRelayedOnly {
		t.Fatalf("saved advanced options = %+v", web.Config)
	}

	p.Tap("Expose a service")
	p.Advance(time.Second)
	p.Set(m.Draft, tunnelDraft{Name: "web", Target: "3000"})
	p.Tap("Expose")
	waitFor(t, p, "the refusal of a duplicate", func() bool { return p.Read(m.FormError) != "" })
	p.Tap("Cancel")
	p.Advance(time.Second)

	p.Tap("Delete web")
	p.Advance(time.Second)
	p.Tap("Delete")
	waitFor(t, p, "the deletion", func() bool { return len(p.Read(m.Status).Tunnels) == 0 })

	p.Tap("Expose a service")
	p.Advance(time.Second)
	p.Set(m.Draft, tunnelDraft{Name: "copy", Target: "127.0.0.1:1", Replica: true})
	p.Tap("Expose")
	waitFor(t, p, "the replica tunnel", func() bool {
		_, ok := findTunnel(p.Read(m.Status), "copy")
		return ok && !p.Read(m.Adding)
	})
	p.Advance(time.Second)
	if msg := p.Read(m.FormError); msg != "" {
		t.Fatalf("form error %q", msg)
	}
	saved, err = agent.LoadExistingConfig(filepath.Join(stateDir, "config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.Tunnels) != 1 || !saved.Tunnels[0].Replica {
		t.Fatalf("saved replica tunnels = %+v", saved.Tunnels)
	}

	p.Tap("Delete copy")
	p.Advance(time.Second)
	p.Tap("Delete")
	waitFor(t, p, "the replica deletion", func() bool { return len(p.Read(m.Status).Tunnels) == 0 })

	p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := agent.Status(ctx, stateDir); err != nil {
		t.Fatalf("the agent stopped with the desktop: %v", err)
	}
}
