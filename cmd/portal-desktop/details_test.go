package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ironpark/ggui"
	uitheme "github.com/ironpark/ggui/ui/theme"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/agent"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/gateway"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
	"github.com/gosuda/portal-tunnel/v2/types"
)

// Exercise the real text fields and Save, including a second, unchanged
// save. The agent is local to the test and never uses discovery.
func TestDesktopEditsDirectoryMetadata(t *testing.T) {
	dir := startAgent(t)
	path := filepath.Join(dir, "config.toml")
	m := newModel(dir, path, "")
	light, _, err := portalThemes()
	if err != nil {
		t.Fatal(err)
	}
	p := ggui.NewProbe(uitheme.With(light, window(m)), ggui.Sz(minWidth, minHeight))
	t.Cleanup(p.Close)
	go m.poll(p.Port())
	waitFor(t, p, "the agent", func() bool { return p.Read(m.Connection) == connected })
	p.Tap("Expose a service")
	p.Advance(time.Second)
	p.Set(m.Draft, tunnelDraft{Name: "site", Target: "3000", Relays: "https://127.0.0.1:9"})
	p.Tap("Expose")
	waitFor(t, p, "the tunnel", func() bool { return !p.Read(m.Adding) })
	p.Advance(time.Second)

	const owner, thumbnail = "Site team", "https://example.org/logo.png"
	for edit := range 2 {
		p.Tap("Settings for site")
		p.Advance(time.Second)
		if edit == 0 {
			p.ScrollPixels(ggui.Pt(330, 190), ggui.Pt(0, -155), ggui.Mods{})
			p.Advance(time.Second)
			p.Tap("Owner")
			p.Text(owner)
			p.Tap("Thumbnail")
			p.Text(thumbnail)
		}
		if d := p.Read(m.Settings); d.Owner != owner || d.Thumbnail != thumbnail {
			t.Fatal("the form lost the owner or thumbnail")
		}
		p.Tap("Save")
		waitFor(t, p, "the saved settings", func() bool { return p.Read(m.Editing) == "" })
		p.Advance(time.Second)
		cfg, err := agent.LoadExistingConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.Tunnels) != 1 || cfg.Tunnels[0].Owner != owner || cfg.Tunnels[0].Thumbnail != thumbnail || cfg.Tunnels[0].MaxActiveRelays != 0 {
			t.Fatal("the agent did not preserve the directory fields and implicit relay limit")
		}
	}
}

func TestSettingsCanKeepOrClearDirectoryFields(t *testing.T) {
	t.Parallel()
	d := settingsOf(agent.AgentTunnelStatus{Metadata: types.LeaseMetadata{
		Owner: "Team", Thumbnail: "https://example.org/icon?token=private",
	}})
	if d.Owner != "Team" || d.Thumbnail != "https://example.org/icon" {
		t.Fatal("the public fields should omit URL credentials")
	}
	req, err := d.request()
	if err != nil || req.Metadata.Owner != nil || req.Metadata.Thumbnail != nil || req.Auth != nil {
		t.Fatal("a save would overwrite unchanged metadata or sign-in settings")
	}
	d.Owner, d.Thumbnail = "", ""
	req, err = d.request()
	if err != nil || req.Metadata.Owner == nil || *req.Metadata.Owner != "" || req.Metadata.Thumbnail == nil || *req.Metadata.Thumbnail != "" {
		t.Fatal("clearing the text fields did not clear both values")
	}
}

func TestDesktopShowsPublicTunnelSettings(t *testing.T) {
	t.Parallel()
	m := newModel(t.TempDir(), "", "")
	p := newProbe(t, m)
	const inspector = "http://127.0.0.1:8123"
	const destination = "test.b32.i2p"
	const statement = "private-signed-statement"
	status := agent.AgentTunnelStatus{
		ID: "service-1", Name: "site", Address: "0x1234", State: "running",
		Overlay: true, OverlayRequire: true, Direct: true, DirectRelayedOnly: true,
		Inspect: true, InspectBodies: true, InspectorURL: inspector,
		DirectDestination: destination, DirectStatement: statement,
		HTTPRoutes: []tunnel.HTTPRoute{
			{Prefix: "/api", Upstream: "127.0.0.1:8080"},
			{Prefix: "/paid", Upstream: "http://user:private@localhost:8080/path?token=private", Methods: []string{"GET", "POST"}, Amount: "0.01"},
		},
		AuthConfig: tunnel.AuthConfig{
			Provider: "oidc", EmailList: []string{"a@example.com"}, IdentityHeaders: true,
			OIDCConfig: appauth.OIDCConfig{OIDCIssuerURL: "https://idp.example", OIDCClientID: "site", OIDCClientSecret: "private"},
		},
		AuthOIDCClientSecretSet: true, AuthProviderChecked: true,
		X402Config: gateway.X402Config{
			PayTo: "0xabc", Network: "sui:testnet", Asset: "SUI", Testnet: true, FacilitatorToken: "private",
			Endpoints: []string{"https://rpc.example?token=private"}, Options: map[string]string{"token": "private"},
		},
		Relays: []agent.AgentRelayStatus{{RelayURL: "https://relay.example?token=private", Version: "v2.9.0", State: sdk.RelayReady}},
	}
	answer(p, m, agent.AgentStatusResponse{Tunnels: []agent.AgentTunnelStatus{status}}, nil)
	for _, text := range []string{
		"Tunnel ID: service-1", "Identity: 0x1234", "Relay version v2.9.0",
		"Route: /api → 127.0.0.1:8080", "Route: /paid → http://localhost:8080/path · GET, POST · costs 0.01",
		"Options: overlay required · inspection with request bodies · Direct Connect via relays only",
		"Payments: to 0xabc · network sui:testnet · asset SUI · testnet · endpoint https://rpc.example",
		"Sign-in: oidc · allowed a@example.com · identity headers · issuer https://idp.example · client ID site · client secret set · provider checked",
	} {
		if !hasText(p, text) {
			t.Errorf("missing %q", text)
		}
	}
	if _, ok := p.Find("Open " + inspector); !ok {
		t.Fatal("the local inspector has no Open action")
	}
	if _, ok := p.Find("Open " + destination); ok {
		t.Fatal("Direct destinations are copy-only")
	}
	for _, item := range []struct{ label, value string }{
		{inspector, inspector}, {destination, destination}, {"Direct statement for site", statement},
	} {
		p.Tap("Copy " + item.label)
		if p.Clipboard().Read() != item.value {
			t.Fatalf("Copy %s did not copy the exact value", item.label)
		}
	}
	for _, node := range p.Semantics().All() {
		if strings.Contains(node.Name+node.Value, "private") {
			t.Fatal("sensitive data appeared in the window or a copy toast")
		}
	}
	p.Resize(ggui.Sz(minWidth, minHeight))
	p.Advance(time.Second)
	for _, node := range p.Semantics().All() {
		if r := node.Full; node.Role == ggui.RoleButton && (r.Origin.X < 0 || r.Origin.X+r.Size.W > minWidth) {
			t.Fatal("a tunnel action overflowed the smallest window")
		}
	}

	status.State = "error"
	status.LastError = "request to https://user:private@rpc.example/path?token=private failed"
	status.AuthProviderError = "authorization: Bearer private"
	answer(p, m, agent.AgentStatusResponse{Tunnels: []agent.AgentTunnelStatus{status}}, nil)
	if !hasText(p, "Tunnel error: request to https://rpc.example/path failed") {
		t.Fatal("lost the diagnostic's public address")
	}
	for _, n := range p.Notifications() {
		if strings.Contains(n.Body+n.Title+n.ID, "private") {
			t.Fatal("sensitive diagnostic in a notification")
		}
	}
	for _, node := range p.Semantics().All() {
		if strings.Contains(node.Name+node.Value, "private") {
			t.Fatal("sensitive diagnostic appeared in the window")
		}
	}
}

func TestTunnelSettingsOnlyShowActiveOptions(t *testing.T) {
	t.Parallel()
	var status agent.AgentTunnelStatus
	if lines := tunnelSettings(status); len(lines) != 0 {
		t.Fatalf("empty tunnel shows %v", lines)
	}
	status.Replica, status.Inspect, status.Direct = true, true, true
	status.Provider, status.SMTPAddr, status.SMTPFrom = "email", "smtp.example:587", "a@example.org"
	status.SMTPUsername, status.SMTPPassword, status.AuthSMTPPasswordSet = "team", "private", true
	status.AuthProviderChecked, status.AuthProviderError = true, "unavailable"
	got := strings.Join(tunnelSettings(status), "\n")
	if !strings.Contains(got, "replica · inspection · Direct Connect") || !strings.Contains(got, "SMTP smtp.example:587 · sender a@example.org · user team · SMTP password set") ||
		strings.Contains(got, "private") || strings.Contains(got, "provider checked") {
		t.Fatal("email settings or provider error are misrepresented")
	}
	status = agent.AgentTunnelStatus{Overlay: true, Serve: "/srv/site"}
	status.Provider, status.SAMLMetadataURL = "saml", "https://idp.example/metadata?token=private"
	status.SAMLEntityID, status.SAMLSubjectAttribute = "urn:site", "email"
	status.Options = map[string]string{"nano_require_binding": "true", "nano_claims_file": "/var/data"}
	got = strings.Join(tunnelSettings(status), "\n")
	if !strings.HasPrefix(tunnelDetails(status), "Serves /srv/site") || !strings.Contains(got, "Options: overlay") ||
		!strings.Contains(got, "metadata https://idp.example/metadata · entity ID urn:site · subject email") ||
		!strings.Contains(got, "nano_claims_file=/var/data · nano_require_binding=true") {
		t.Fatal("static site, SAML or payment settings are missing")
	}
}

func TestInspectorURLRequiresALocalWebListener(t *testing.T) {
	t.Parallel()
	for _, input := range []string{"http://127.0.0.1:8080", "https://[::1]:1234/", "http://localhost:4000"} {
		if inspectorURL(input) != input {
			t.Errorf("refused %s", input)
		}
	}
	for _, input := range []string{
		"", "file:///tmp/test", "javascript:alert(1)", "http:///path", "http://127.0.0.1:0",
		"https://other.example:443", "http://localhost:99999", "http://user:pass@localhost:4000",
		"http://localhost:4000?token=private", "http://localhost:4000/#private", "http://localhost:4000/secret",
	} {
		if inspectorURL(input) != "" {
			t.Errorf("accepted %q", input)
		}
	}
}
