package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/portal/discovery"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

const unreachableRelay = "https://127.0.0.1:1"

const unreachableIssuer = "http://127.0.0.1:1"

func testTunnel(id string) TunnelConfig {
	discovery := false
	return TunnelConfig{ID: id, Config: tunnel.Config{TargetAddr: "127.0.0.1:3000", RelayURLs: []string{unreachableRelay}, Discovery: &discovery}}
}

func TestTunnelStatusDoesNotShareStoredMetadataOrRoutes(t *testing.T) {
	cfg := testTunnel("web")
	cfg.Tags = []string{"original"}
	cfg.HTTPRoutes = []tunnel.HTTPRoute{{Prefix: "/", Upstream: "3000", Methods: []string{"GET"}}}
	cfg.Options = map[string]string{"key": "original"}
	status := cfg.renderTunnelStatus(nil, nil, "", "")
	status.Options["key"] = "changed"
	status.Metadata.Tags[0] = "changed"
	status.HTTPRoutes[0].Prefix = "/changed"
	status.HTTPRoutes[0].Methods[0] = "POST"
	if cfg.Tags[0] != "original" || cfg.HTTPRoutes[0].Prefix != "/" || cfg.HTTPRoutes[0].Methods[0] != "GET" || cfg.Options["key"] != "original" {
		t.Fatal("editing a status response changed stored tunnel settings")
	}
}

func testManager(t *testing.T, tunnels ...TunnelConfig) (*manager, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	cfg := Config{Agent: AgentConfig{StateDir: dir}, Tunnels: tunnels}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	saveConfigFixture(t, path, 0o600, cfg)
	loaded, err := LoadExistingConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	m := newManager(loaded, DefaultControlAddr)
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer stopCancel()
		_ = m.Stop(stopCtx)
	})
	return m, path
}

func startManager(t *testing.T, m *manager) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	m.Start(ctx)
	t.Cleanup(func() {
		cancel()
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer stopCancel()
		_ = m.Stop(stopCtx)
	})
}

func eventually(t *testing.T, what string, condition func() bool) {
	t.Helper()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.After(10 * time.Second)
	for !condition() {
		select {
		case <-ticker.C:
		case <-timeout:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func tunnelStatus(t *testing.T, m *manager, id string) AgentTunnelStatus {
	t.Helper()
	for _, status := range m.Snapshot().Tunnels {
		if status.ID == id {
			return status
		}
	}
	t.Fatalf("tunnel %q not in status", id)
	return AgentTunnelStatus{}
}

func oidcTunnel(id, issuer, secret string) TunnelConfig {
	cfg := testTunnel(id)
	cfg.Provider = "oidc"
	cfg.Allow = []string{"alice@example.com"}
	cfg.OIDCIssuerURL = issuer
	cfg.OIDCClientID = "client-123"
	cfg.OIDCClientSecret = secret
	return cfg
}

func TestTunnelStatusAuthSettings(t *testing.T) {
	const secret = "s3cret-client-secret"
	const smtpPassword = "s3cret-smtp-password"
	credential := testTunnel("credential")
	credential.Provider = "credential"
	email := testTunnel("email")
	email.Provider = "email"
	email.EmailList = []string{"alice@example.com"}
	email.SMTPAddr = "smtp.example.com:587"
	email.SMTPUsername = "portal"
	email.SMTPPassword = smtpPassword
	email.SMTPFrom = "login@example.com"
	m, _ := testManager(t,
		oidcTunnel("oidc", "https://accounts.example.com", secret),
		credential,
		email,
		testTunnel("plain"),
	)
	data := marshalTunnelStatus(t, m)
	if strings.Contains(string(data), secret) || strings.Contains(string(data), smtpPassword) {
		t.Fatalf("status exposes a secret: %s", data)
	}

	byID := tunnelStatusByID(t, data)
	if got := byID["oidc"]["auth_allowed_wallets"]; !slices.Equal(toStrings(got), []string{"alice@example.com"}) {
		t.Fatalf("oidc auth_allowed_wallets = %v", got)
	}
	if byID["oidc"]["auth_oidc_client_secret_set"] != true {
		t.Fatalf("oidc auth_oidc_client_secret_set = %v, want true", byID["oidc"]["auth_oidc_client_secret_set"])
	}
	if byID["email"]["auth_smtp_password_set"] != true || byID["email"]["auth_smtp_addr"] != "smtp.example.com:587" {
		t.Fatalf("email status = %v, want the SMTP server and auth_smtp_password_set", byID["email"])
	}
	for _, key := range []string{"auth_allowed_wallets", "auth_oidc_client_secret_set", "auth_smtp_password_set", "auth_provider_checked", "auth_provider_error"} {
		for _, id := range []string{"credential", "plain"} {
			if _, ok := byID[id][key]; ok {
				t.Fatalf("tunnel %q reports %s without it being configured", id, key)
			}
		}
	}
	if _, ok := byID["oidc"]["auth_provider_checked"]; ok {
		t.Fatal("stopped oidc tunnel reports a provider check")
	}
}

func marshalTunnelStatus(t *testing.T, m *manager) []byte {
	t.Helper()
	data, err := json.Marshal(m.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func tunnelStatusByID(t *testing.T, data []byte) map[string]map[string]any {
	t.Helper()
	var wire struct {
		Tunnels []map[string]any `json:"tunnels"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	byID := make(map[string]map[string]any, len(wire.Tunnels))
	for _, tunnel := range wire.Tunnels {
		byID[tunnel["id"].(string)] = tunnel
	}
	return byID
}

func toStrings(value any) []string {
	items, _ := value.([]any)
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, item.(string))
	}
	return out
}

func TestTunnelStatusOIDCProviderCheck(t *testing.T) {
	siwe := testTunnel("siwe")
	siwe.Provider = "siwe"
	m, _ := testManager(t, oidcTunnel("oidc", unreachableIssuer, ""), siwe)
	startManager(t, m)

	eventually(t, "the oidc provider to be checked and the siwe tunnel to run", func() bool {
		return tunnelStatus(t, m, "oidc").AuthProviderChecked && tunnelStatus(t, m, "siwe").State == "running"
	})
	if got := tunnelStatus(t, m, "oidc"); got.AuthProviderError == "" {
		t.Fatal("unreachable provider reports no error")
	}
	if got := tunnelStatus(t, m, "siwe"); got.AuthProviderChecked || got.AuthProviderError != "" {
		t.Fatalf("siwe tunnel reports an oidc provider check: %+v", got)
	}
}

func callControl(t *testing.T, m *manager, method, path, body string) (int, string) {
	t.Helper()
	handler := &controlHandler{manager: m, token: "test-token", authority: "127.0.0.1:4018", localhostAuthority: "localhost:4018"}
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = "127.0.0.1:4018"
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func savedTunnel(t *testing.T, path, id string) TunnelConfig {
	t.Helper()
	cfg, err := LoadExistingConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tunnel := range cfg.Tunnels {
		if tunnel.ID == id {
			return tunnel
		}
	}
	t.Fatalf("tunnel %q not saved", id)
	return TunnelConfig{}
}

func TestAddTunnelWithAuth(t *testing.T) {
	const secret = "created-client-secret"
	wallet := "0x0000000000000000000000000000000000000001"
	common := `"discovery":false,"relays":["` + unreachableRelay + `"]`

	t.Run("accepted", func(t *testing.T) {
		checkAddTunnelWithAuthAccepted(t, secret, wallet, common)
	})

	t.Run("rejected", func(t *testing.T) {
		checkAddTunnelWithAuthRejected(t, secret, common)
	})
}

func checkAddTunnelWithAuthAccepted(t *testing.T, secret, wallet, common string) {
	t.Helper()
	m, path := testManager(t)
	startManager(t, m)
	for _, body := range []string{
		`{"id":"siwe","target_addr":"127.0.0.1:3000","auth":" SIWE ","auth_allowed_wallets":["` + wallet + `"],"auth_identity_headers":true,` + common + `}`,
		`{"id":"oidc","target_addr":"127.0.0.1:3000","auth":"oidc","auth_allowed_wallets":["alice@example.com"],"auth_oidc_issuer":"` + unreachableIssuer + `","auth_oidc_client_id":"client-123","auth_oidc_client_secret":"` + secret + `",` + common + `}`,
	} {
		code, resp := callControl(t, m, http.MethodPost, types.PathAgentTunnels, body)
		if code != http.StatusAccepted || strings.Contains(resp, secret) {
			t.Fatalf("status = %d, body = %s", code, resp)
		}
	}

	siwe := savedTunnel(t, path, "siwe")
	if siwe.Provider != "siwe" || !slices.Equal(siwe.Allow, []string{wallet}) || !siwe.IdentityHeaders {
		t.Fatalf("saved siwe tunnel = %+v", siwe)
	}
	if oidc := savedTunnel(t, path, "oidc"); oidc.Provider != "oidc" || oidc.OIDCClientID != "client-123" || oidc.OIDCClientSecret != secret {
		t.Fatalf("saved oidc tunnel = %+v", oidc)
	}
	if got := tunnelStatus(t, m, "oidc"); !got.AuthOIDCClientSecretSet || got.OIDCClientID != "client-123" {
		t.Fatalf("oidc tunnel status = %+v", got)
	}
}

func checkAddTunnelWithAuthRejected(t *testing.T, secret, common string) {
	t.Helper()
	m, path := testManager(t, testTunnel("existing"))
	for _, tc := range []addTunnelRejection{
		{name: "oidc without allowlist", want: "oidc requires at least one",
			body: `{"id":"app","auth":"oidc","auth_oidc_issuer":"` + unreachableIssuer + `","auth_oidc_client_id":"client-123","auth_oidc_client_secret":"` + secret + `",` + common + `}`},
		{name: "invalid wallet", want: "address must start with 0x",
			body: `{"id":"app","auth":"siwe","auth_allowed_wallets":["alice"],` + common + `}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkAddTunnelRejection(t, m, path, secret, tc)
		})
	}
}

type addTunnelRejection struct {
	name string
	body string
	want string
}

func checkAddTunnelRejection(t *testing.T, m *manager, path, secret string, tc addTunnelRejection) {
	t.Helper()
	fileBefore, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	code, resp := callControl(t, m, http.MethodPost, types.PathAgentTunnels, tc.body)
	if code != http.StatusBadRequest || !strings.Contains(resp, tc.want) || strings.Contains(resp, secret) {
		t.Fatalf("status = %d, body = %s; want 400 mentioning %q", code, resp, tc.want)
	}
	if fileAfter, err := os.ReadFile(path); err != nil || !bytes.Equal(fileBefore, fileAfter) {
		t.Fatalf("rejected tunnel changed the config file (err %v):\n%s", err, fileAfter)
	}
	if got := len(m.Snapshot().Tunnels); got != 1 {
		t.Fatalf("tunnels = %d, want only the existing one", got)
	}
}

func TestAddTunnelStaticSite(t *testing.T) {
	site := t.TempDir()
	if err := os.WriteFile(filepath.Join(site, "index.html"), []byte("<h1>hi</h1>"), 0o600); err != nil {
		t.Fatal(err)
	}
	siteJSON, err := json.Marshal(site)
	if err != nil {
		t.Fatal(err)
	}
	common := `"discovery":false,"relays":["` + unreachableRelay + `"]`

	t.Run("accepted", func(t *testing.T) {
		checkStaticSiteAccepted(t, site, siteJSON, common)
	})

	t.Run("with target", func(t *testing.T) {
		checkStaticSiteWithTargetRejected(t, siteJSON, common)
	})
}

func checkStaticSiteAccepted(t *testing.T, site string, siteJSON []byte, common string) {
	t.Helper()
	m, path := testManager(t)
	startManager(t, m)
	if code, resp := callControl(t, m, http.MethodPost, types.PathAgentTunnels, `{"id":"site","serve":`+string(siteJSON)+`,`+common+`}`); code != http.StatusAccepted {
		t.Fatalf("status = %d, body = %s", code, resp)
	}
	if saved := savedTunnel(t, path, "site"); saved.Serve != site || saved.TargetAddr != "" {
		t.Fatalf("saved static tunnel = %+v", saved)
	}
}

func checkStaticSiteWithTargetRejected(t *testing.T, siteJSON []byte, common string) {
	t.Helper()
	m, path := testManager(t, testTunnel("existing"))
	fileBefore, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"id":"site","serve":` + string(siteJSON) + `,"target_addr":"127.0.0.1:3000",` + common + `}`
	if code, resp := callControl(t, m, http.MethodPost, types.PathAgentTunnels, body); code != http.StatusBadRequest || !strings.Contains(resp, "static serving cannot be combined") {
		t.Fatalf("status = %d, body = %s; want 400 refusing the combination", code, resp)
	}
	if fileAfter, err := os.ReadFile(path); err != nil || !bytes.Equal(fileBefore, fileAfter) {
		t.Fatalf("refused tunnel changed the config file (err %v):\n%s", err, fileAfter)
	}
}

func TestRawTunnelRequiresExplicitTarget(t *testing.T) {
	t.Setenv("CSPR_CLOUD_API_KEY", "http-only")
	m, _ := testManager(t)
	startManager(t, m)
	for _, protocol := range []string{"tcp", "udp"} {
		body := `{"id":"` + protocol + `","protocol":"` + protocol + `","discovery":false,"relays":["` + unreachableRelay + `"]}`
		code, response := callControl(t, m, http.MethodPost, types.PathAgentTunnels, body)
		if code != http.StatusBadRequest || !strings.Contains(response, "target is required") {
			t.Fatalf("%s without target: %d %s", protocol, code, response)
		}
		body = strings.TrimSuffix(body, "}") + `,"target_addr":"1234"}`
		if code, response := callControl(t, m, http.MethodPost, types.PathAgentTunnels, body); code != http.StatusAccepted {
			t.Fatalf("%s with target: %d %s", protocol, code, response)
		}
		if tunnelStatus(t, m, protocol).X402FacilitatorTokenSet {
			t.Fatalf("%s inherited the HTTP payment token", protocol)
		}
	}
}

func TestAddTunnelSavesOnlyWhatWasSent(t *testing.T) {
	m, path := testManager(t)
	startManager(t, m)
	body := `{"id":"web","discovery":false,"relays":["` + unreachableRelay + `"]}`
	if code, resp := callControl(t, m, http.MethodPost, types.PathAgentTunnels, body); code != http.StatusAccepted {
		t.Fatalf("status = %d, body = %s", code, resp)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(saved), "max_active_relays") || !strings.Contains(string(saved), "discovery = false") {
		t.Fatalf("saved config:\n%s", saved)
	}
	if status := tunnelStatus(t, m, "web"); status.Discovery || status.MaxActiveRelays != discovery.DefaultMaxActiveRelays {
		t.Fatalf("status = %+v", status)
	}
}

func TestUpdateTunnelAuthChangesOnlyWhatIsSent(t *testing.T) {
	const oldSecret, newSecret = "old-client-secret", "new-client-secret"
	m, path := testManager(t, oidcTunnel("app", unreachableIssuer, oldSecret))
	startManager(t, m)

	for _, step := range tunnelAuthUpdateSteps(oldSecret, newSecret) {
		t.Run(step.name, func(t *testing.T) {
			checkTunnelAuthUpdateStep(t, m, path, newSecret, step)
		})
	}
}

type tunnelAuthUpdateStep struct {
	name  string
	body  string
	check func(t *testing.T, saved TunnelConfig, status AgentTunnelStatus)
}

func tunnelAuthUpdateSteps(oldSecret, newSecret string) []tunnelAuthUpdateStep {
	return []tunnelAuthUpdateStep{
		{
			name: "metadata leaves sign-in alone",
			body: `{"metadata":{"description":"hello"}}`,
			check: func(t *testing.T, saved TunnelConfig, status AgentTunnelStatus) {
				checkAuthUpdateLeavesSignInAlone(t, saved, oldSecret)
			},
		},
		{
			name: "allowlist replaces only the allowlist",
			body: `{"auth_allowed_wallets":["Bob@Example.com","sub:42"]}`,
			check: func(t *testing.T, saved TunnelConfig, status AgentTunnelStatus) {
				checkAuthUpdateReplacesAllowlist(t, saved, status, oldSecret)
			},
		},
		{
			name: "null leaves a field as it is",
			body: `{"metadata":{"description":"again"},"auth_allowed_wallets":null,"auth_oidc_issuer":null}`,
			check: func(t *testing.T, saved TunnelConfig, status AgentTunnelStatus) {
				checkAuthUpdateNullKeepsField(t, saved)
			},
		},
		{
			name: "secret is replaced and never echoed",
			body: `{"auth_oidc_client_secret":"` + newSecret + `"}`,
			check: func(t *testing.T, saved TunnelConfig, status AgentTunnelStatus) {
				checkAuthUpdateReplacesSecret(t, saved, status, newSecret)
			},
		},
		{
			name: "empty secret clears it",
			body: `{"auth_oidc_client_secret":""}`,
			check: func(t *testing.T, saved TunnelConfig, status AgentTunnelStatus) {
				checkAuthUpdateClearsSecret(t, saved, status)
			},
		},
	}
}

func checkAuthUpdateLeavesSignInAlone(t *testing.T, saved TunnelConfig, oldSecret string) {
	t.Helper()
	if saved.Description != "hello" || saved.Provider != "oidc" || saved.OIDCClientSecret != oldSecret ||
		!slices.Equal(saved.Allow, []string{"alice@example.com"}) {
		t.Fatalf("saved = %+v", saved)
	}
}

func checkAuthUpdateReplacesAllowlist(t *testing.T, saved TunnelConfig, status AgentTunnelStatus, oldSecret string) {
	t.Helper()
	if !slices.Equal(saved.Allow, []string{"bob@example.com", "sub:42"}) ||
		!slices.Equal(status.Allow, saved.Allow) ||
		saved.OIDCIssuerURL != unreachableIssuer || saved.OIDCClientID != "client-123" || saved.OIDCClientSecret != oldSecret {
		t.Fatalf("saved = %+v, status allowlist = %v", saved, status.Allow)
	}
}

func checkAuthUpdateNullKeepsField(t *testing.T, saved TunnelConfig) {
	t.Helper()
	if !slices.Equal(saved.Allow, []string{"bob@example.com", "sub:42"}) || saved.OIDCIssuerURL != unreachableIssuer {
		t.Fatalf("saved = %+v", saved)
	}
}

func checkAuthUpdateReplacesSecret(t *testing.T, saved TunnelConfig, status AgentTunnelStatus, newSecret string) {
	t.Helper()
	if saved.OIDCClientSecret != newSecret || !status.AuthOIDCClientSecretSet {
		t.Fatalf("saved secret = %q, secret set = %v", saved.OIDCClientSecret, status.AuthOIDCClientSecretSet)
	}
	if data, _ := json.Marshal(status); strings.Contains(string(data), newSecret) {
		t.Fatalf("status exposes the client secret: %s", data)
	}
}

func checkAuthUpdateClearsSecret(t *testing.T, saved TunnelConfig, status AgentTunnelStatus) {
	t.Helper()
	if saved.OIDCClientSecret != "" || status.AuthOIDCClientSecretSet || saved.Provider != "oidc" {
		t.Fatalf("saved = %+v, secret set = %v", saved, status.AuthOIDCClientSecretSet)
	}
}

func checkTunnelAuthUpdateStep(t *testing.T, m *manager, path, newSecret string, step tunnelAuthUpdateStep) {
	t.Helper()
	code, body := callControl(t, m, http.MethodPatch, types.PathAgentTunnelsPrefix+"app", step.body)
	if code != http.StatusAccepted {
		t.Fatalf("status = %d, body = %s", code, body)
	}
	if strings.Contains(body, newSecret) {
		t.Fatalf("response echoes the client secret: %s", body)
	}
	step.check(t, savedTunnel(t, path, "app"), tunnelStatus(t, m, "app"))
}

func TestUpdateTunnelEmptyAuthTurnsSignInOff(t *testing.T) {
	cfg := oidcTunnel("app", unreachableIssuer, "client-secret")
	cfg.IdentityHeaders = true
	m, path := testManager(t, cfg)
	startManager(t, m)

	if code, body := callControl(t, m, http.MethodPatch, types.PathAgentTunnelsPrefix+"app", `{"auth":""}`); code != http.StatusAccepted {
		t.Fatalf("status = %d, body = %s", code, body)
	}
	saved := savedTunnel(t, path, "app")
	status := tunnelStatus(t, m, "app")
	if auth := saved.AuthConfig; !auth.IsZero() {
		t.Fatalf("saved auth = %+v", auth)
	}
	if data, _ := json.Marshal(status); strings.Contains(string(data), `"auth`) {
		t.Fatalf("status still reports sign-in: %s", data)
	}
}

func TestUpdateTunnelAuthRejectionChangesNothing(t *testing.T) {
	const secret = "rejected-client-secret"
	wallet := "0x0000000000000000000000000000000000000001"
	signedIn := testTunnel("signedin")
	signedIn.Provider = "siwe"
	signedIn.Allow = []string{wallet}
	tcp := testTunnel("tcp")
	tcp.Protocol = tunnel.ProtocolTCP
	udp := testTunnel("udp")
	udp.Protocol = tunnel.ProtocolUDP
	m, path := testManager(t, testTunnel("plain"), signedIn, tcp, udp)

	for _, tc := range []updateRejectionCase{
		{name: "oidc without allowlist", id: "plain", want: "oidc requires at least one",
			body: `{"auth":"oidc","auth_oidc_issuer":"https://accounts.example.com","auth_oidc_client_id":"client-123","auth_oidc_client_secret":"` + secret + `"}`},
		{name: "oidc without issuer", id: "plain", want: "issuer",
			body: `{"auth":"oidc","auth_allowed_wallets":["alice@example.com"],"auth_oidc_client_id":"client-123","auth_oidc_client_secret":"` + secret + `"}`},
		{name: "oidc settings under siwe", id: "signedin", want: "oidc settings require",
			body: `{"auth_oidc_issuer":"https://accounts.example.com","auth_oidc_client_secret":"` + secret + `"}`},
		{name: "invalid wallet", id: "signedin", want: "address must start with 0x", body: `{"auth_allowed_wallets":["alice"]}`},
		{name: "unknown provider", id: "plain", want: "unsupported application auth provider", body: `{"auth":"magic"}`},
		{name: "allowlist without provider", id: "plain", want: "unsupported application auth provider", body: `{"auth_allowed_wallets":["` + wallet + `"]}`},
		{name: "settings together with sign-in turned off", id: "signedin", want: "leave out the other auth fields",
			body: `{"auth":"","auth_oidc_issuer":"https://accounts.example.com"}`},
		{name: "unknown auth field", id: "signedin", want: "unknown field", body: `{"auth_oidc_isuer":"https://accounts.example.com"}`},
		{name: "tcp", id: "tcp", want: "HTTP settings require protocol", body: `{"auth":"siwe"}`},
		{name: "udp", id: "udp", want: "HTTP settings require protocol", body: `{"auth":"credential"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkUpdateRejectionUnchanged(t, m, path, secret, tc)
		})
	}
}

type updateRejectionCase struct {
	name, id, body, want string
}

func checkUpdateRejectionUnchanged(t *testing.T, m *manager, path, secret string, tc updateRejectionCase) {
	t.Helper()
	fileBefore, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	statusBefore := tunnelStatus(t, m, tc.id)

	code, body := callControl(t, m, http.MethodPatch, types.PathAgentTunnelsPrefix+tc.id, tc.body)
	if code != http.StatusBadRequest || !strings.Contains(body, tc.want) {
		t.Fatalf("status = %d, body = %s; want 400 mentioning %q", code, body, tc.want)
	}
	if strings.Contains(body, secret) {
		t.Fatalf("error echoes the client secret: %s", body)
	}
	fileAfter, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fileBefore, fileAfter) {
		t.Fatalf("rejected update changed the config file:\n%s", fileAfter)
	}
	if statusAfter := tunnelStatus(t, m, tc.id); !reflect.DeepEqual(statusBefore, statusAfter) {
		t.Fatalf("rejected update changed the tunnel: %+v -> %+v", statusBefore, statusAfter)
	}
}

func TestAgentUpdatePreservesConfigSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows refuses a config that is a symlink")
	}
	target := filepath.Join(t.TempDir(), "actual.toml")
	writeConfigFixture(t, target, "[[tunnels]]\nid = 'site'\nserve = './site'\n")
	link := filepath.Join(t.TempDir(), "config.toml")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	m := newManager(loadConfigFixture(t, link), DefaultControlAddr)
	if err := m.UpdateTunnel("site", AgentTunnelUpdateRequest{MaxActiveRelays: new(3)}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Readlink(link); err != nil {
		t.Fatalf("update replaced the configured symlink: %v", err)
	}
	got := loadConfigFixture(t, target).Tunnels[0]
	if got.MaxActiveRelays != 3 || got.Serve != filepath.Join(filepath.Dir(link), "site") {
		t.Fatalf("target settings after update: %+v", got)
	}
}

func TestZeroModeConfigCannotBeStaged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	writeConfigFixture(t, path, "# locked")
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
	if _, err := stageConfigDocument(path, 0, Config{}); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("stage mode-000 config: %v, want permission error", err)
	}
}

// A service often owns its config but not the folder, such as a file in /etc
// or a container mount of the one file.
func TestAgentUpdatesConfigInReadOnlyFolder(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "config.toml")
	writeConfigFixture(t, path, "")
	saveConfigFixture(t, path, 0o644, Config{Agent: AgentConfig{StateDir: t.TempDir()}, Tunnels: []TunnelConfig{testTunnel("web")}})
	m := newManager(loadConfigFixture(t, path), DefaultControlAddr)
	t.Cleanup(func() { _ = m.Stop(context.Background()) })
	if err := os.Chmod(folder, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(folder, 0o755) })
	if probe, err := os.Create(filepath.Join(folder, "probe")); err == nil {
		_ = probe.Close()
		t.Skip("this user can write to a read-only folder")
	}

	description := "new"
	if err := m.UpdateTunnel("web", AgentTunnelUpdateRequest{Metadata: &AgentMetadataRequest{Description: &description}}); err != nil {
		t.Fatal(err)
	}
	if got := loadConfigFixture(t, path).Tunnels[0].Description; got != description {
		t.Fatalf("saved description = %q, want %q", got, description)
	}
	discovery := false
	if err := m.AddTunnel(AgentTunnelRequest{ID: "secret", RelayURLs: []string{unreachableRelay}, Discovery: &discovery, X402FacilitatorToken: "token"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("mode of a config with a secret = %o, want 600", info.Mode().Perm())
	}
}

func TestReadOnlyConfigKeepsLiveTunnelOnRejectedRestart(t *testing.T) {
	web := testTunnel("web")
	web.Provider = "credential"
	m, path := testManager(t, web)
	startManager(t, m)
	eventually(t, "web to run", func() bool { return tunnelStatus(t, m, "web").State == "running" })
	relay, err := utils.NormalizeRelayURL("https://127.0.0.1:2")
	if err != nil {
		t.Fatal(err)
	}
	connectTunnelRelay(t, m, "web", relay)
	before := readConfigFixture(t, path)
	if err := os.Chmod(path, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })

	req := AgentTunnelUpdateRequest{Auth: map[string]json.RawMessage{"auth": json.RawMessage(`""`)}}
	if err := m.UpdateTunnel("web", req); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("update read-only config: %v, want permission error", err)
	}
	if !bytes.Equal(readConfigFixture(t, path), before) {
		t.Fatal("rejected restart changed the config")
	}
	if got := tunnelStatus(t, m, "web"); got.State != "running" || got.Provider != "credential" || !statusHasRelay(got, relay) {
		t.Fatalf("rejected restart disrupted the live tunnel: %+v", got)
	}
}

func TestNoOpPatchDoesNotApplyExternalEdits(t *testing.T) {
	a, b := testTunnel("a"), testTunnel("b")
	a.Description = "unchanged"
	m, path := testManager(t, a, b)
	startManager(t, m)
	eventually(t, "b to run", func() bool { return tunnelStatus(t, m, "b").State == "running" })
	relay, err := utils.NormalizeRelayURL("https://127.0.0.1:2")
	if err != nil {
		t.Fatal(err)
	}
	connectTunnelRelay(t, m, "b", relay)

	edited := loadConfigFixture(t, path)
	edited.Tunnels[1].TargetAddr = "127.0.0.1:4000"
	saveConfigFixture(t, path, 0o600, edited)
	document := "# pending external edits\n" + string(readConfigFixture(t, path))
	writeConfigFixture(t, path, document)
	for _, patch := range []string{`{"metadata":{"description":"unchanged"}}`, `{"auth_allowed_wallets":[],"auth_email_list":[]}`} {
		code, body := callControl(t, m, http.MethodPatch, types.PathAgentTunnelsPrefix+"a", patch)
		if code != http.StatusAccepted {
			t.Fatalf("PATCH %s: status = %d, body = %s", patch, code, body)
		}
	}
	if got := tunnelStatus(t, m, "b"); got.State != "running" || got.TargetAddr != b.TargetAddr || !statusHasRelay(got, relay) {
		t.Fatalf("no-op PATCH to a reloaded b: %+v", got)
	}
	if string(readConfigFixture(t, path)) != document {
		t.Fatal("no-op PATCH rewrote the edited config")
	}
}

func TestNoOpPatchRestartsStoppedTunnel(t *testing.T) {
	web := testTunnel("web")
	web.MaxActiveRelays = 2
	m, _ := testManager(t, web)
	startManager(t, m)
	eventually(t, "web to run", func() bool { return tunnelStatus(t, m, "web").State == "running" })
	if err := m.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := m.UpdateTunnel("web", AgentTunnelUpdateRequest{MaxActiveRelays: new(2)}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "web to resume after retry", func() bool { return tunnelStatus(t, m, "web").State == "running" })
}

func TestTunnelRestartTimeoutRetainsRuntimeUntilRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testTunnel("web")
		cfg.Overlay = true
		cfg.Provider = "credential"
		m, _ := testManager(t, cfg)
		old := m.tunnels["web"]
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan struct{})
		old.cancel, old.done = cancel, done

		req := AgentTunnelUpdateRequest{Auth: map[string]json.RawMessage{"auth": json.RawMessage(`""`)}}
		if err := m.UpdateTunnel("web", req); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("restart = %v, want stop timeout", err)
		}
		if ctx.Err() == nil || m.tunnels["web"] != old || old.done != done {
			t.Fatal("restart lost the still-stopping runtime")
		}
		if tunnelStatus(t, m, "web").Provider != "credential" {
			t.Fatal("reported replacement settings before the old runtime stopped")
		}
		if err := m.Stop(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("second stop = %v, want to wait on the same runtime", err)
		}

		close(done)
		if err := m.UpdateTunnel("web", req); err != nil {
			t.Fatalf("retry change: %v", err)
		}
		status := tunnelStatus(t, m, "web")
		if status.Provider != "" || status.State == "stopped" {
			t.Fatalf("retry did not start the replacement: %+v", status)
		}
	})
}

func TestUpdateKeepsConfigEditedWhileTunnelStops(t *testing.T) {
	m, path := testManager(t, testTunnel("web"), testTunnel("other"))
	edited := bytes.ReplaceAll(readConfigFixture(t, path), []byte("127.0.0.1:3000"), []byte("127.0.0.1:9999"))
	done := make(chan struct{})
	m.tunnels["web"].done = done
	m.tunnels["web"].cancel = func() {
		writeConfigFixture(t, path, string(edited))
		close(done)
	}

	token := "token"
	req := AgentTunnelUpdateRequest{X402FacilitatorToken: &token}
	if err := m.UpdateTunnel("web", req); err == nil {
		t.Fatal("update replaced a config that was edited in the meantime")
	}
	if got := readConfigFixture(t, path); !bytes.Equal(got, edited) {
		t.Fatalf("config after the refused update:\n%s\nwant:\n%s", got, edited)
	}
	if err := m.UpdateTunnel("web", req); err != nil {
		t.Fatalf("retry on the edited config: %v", err)
	}
	if got := readConfigFixture(t, path); !bytes.Contains(got, []byte("127.0.0.1:9999")) || !bytes.Contains(got, []byte(token)) {
		t.Fatalf("retry lost one of the two edits:\n%s", got)
	}
}

func TestTunnelConfigRetryAfterDelayedDeletion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, path := testManager(t, testTunnel("old"))
		done := make(chan struct{})
		m.tunnels["old"].done = done
		if err := m.DeleteTunnel("old"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("delete with pending shutdown: %v", err)
		}
		add := AgentTunnelRequest{ID: "new", RelayURLs: []string{unreachableRelay}, Discovery: new(false), Overlay: true}
		if err := m.AddTunnel(add); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("add with pending shutdown: %v", err)
		}
		if files, err := os.ReadDir(filepath.Dir(path)); err != nil || len(files) != 1 || files[0].Name() != filepath.Base(path) {
			t.Fatalf("failed joins left files beside the config: %v, %v", files, err)
		}
		close(done)
		if err := m.DeleteTunnel("old"); err != nil {
			t.Fatal(err)
		}
		if err := m.AddTunnel(add); err != nil {
			t.Fatal(err)
		}
		if err := m.AddTunnel(add); err == nil {
			t.Fatal("duplicate addition succeeded")
		}
		if cfg, err := LoadExistingConfig(path); err != nil || len(cfg.Tunnels) != 1 || cfg.Tunnels[0].ID != "new" {
			t.Fatalf("retry did not commit the desired configuration: %v", err)
		}
	})
}

func TestCanceledManagerRejectsNewTunnels(t *testing.T) {
	m, path := testManager(t)
	ctx, cancel := context.WithCancel(t.Context())
	m.Start(ctx)
	cancel()
	if err := m.AddTunnel(AgentTunnelRequest{ID: "late"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("add during shutdown: %v", err)
	}
	if cfg, err := LoadExistingConfig(path); err != nil || len(cfg.Tunnels) != 0 || len(m.Snapshot().Tunnels) != 0 {
		t.Fatalf("shutdown admitted a new tunnel: %v", err)
	}
}

func TestUpdateTunnelAuthRestartsOnlyThatTunnel(t *testing.T) {
	addedRelay, err := utils.NormalizeRelayURL("https://127.0.0.1:2")
	if err != nil {
		t.Fatal(err)
	}
	edited := testTunnel("a")
	edited.Provider = "credential"
	m, _ := testManager(t, edited, testTunnel("b"))
	startManager(t, m)
	eventually(t, "both tunnels to run", func() bool {
		return tunnelStatus(t, m, "a").State == "running" && tunnelStatus(t, m, "b").State == "running"
	})
	connectTunnelRelay(t, m, "b", addedRelay)
	if b := tunnelStatus(t, m, "b"); !statusHasRelay(b, addedRelay) {
		t.Fatalf("relay was not connected to b: %+v", b.Relays)
	}

	body := `{"auth":"oidc","auth_allowed_wallets":["alice@example.com"],"auth_oidc_issuer":"` + unreachableIssuer + `","auth_oidc_client_id":"client-123"}`
	if code, resp := callControl(t, m, http.MethodPatch, types.PathAgentTunnelsPrefix+"a", body); code != http.StatusAccepted {
		t.Fatalf("status = %d, body = %s", code, resp)
	}
	if b := tunnelStatus(t, m, "b"); b.State != "running" || !statusHasRelay(b, addedRelay) {
		t.Fatalf("sign-in change on a restarted b: %+v", b)
	}
	eventually(t, "a to run with the oidc gate", func() bool {
		return tunnelStatus(t, m, "a").AuthProviderError != ""
	})

	connectTunnelRelay(t, m, "a", addedRelay)
	body = `{"metadata":{"description":"in place"},"auth":"oidc","auth_oidc_issuer":"` + unreachableIssuer + `"}`
	if code, resp := callControl(t, m, http.MethodPatch, types.PathAgentTunnelsPrefix+"a", body); code != http.StatusAccepted {
		t.Fatalf("status = %d, body = %s", code, resp)
	}
	if status := tunnelStatus(t, m, "a"); status.State != "running" || !statusHasRelay(status, addedRelay) || status.Metadata.Description != "in place" {
		t.Fatalf("tunnel was rebuilt for a metadata change: %+v", status)
	}
}

func connectTunnelRelay(t *testing.T, m *manager, tunnelID, relayURL string) {
	t.Helper()
	if code, body := callControl(t, m, http.MethodPost, types.PathAgentTunnelsPrefix+tunnelID+"/relays", `{"relay_url":"`+relayURL+`"}`); code != http.StatusAccepted {
		t.Fatalf("connect relay: status = %d, body = %s", code, body)
	}
}

func statusHasRelay(status AgentTunnelStatus, relayURL string) bool {
	return slices.ContainsFunc(status.Relays, func(relay AgentRelayStatus) bool { return relay.RelayURL == relayURL })
}

func TestClearFacilitatorTokenRestoresEnvironmentFallback(t *testing.T) {
	const fallback = "env-cspr-token"
	t.Setenv("CSPR_CLOUD_API_KEY", " "+fallback+" ")
	cfg := testTunnel("paid")
	cfg.FacilitatorToken = "override"
	m, path := testManager(t, cfg)
	if cfg.effectiveFacilitatorToken() != "override" {
		t.Fatal("the environment took precedence over the tunnel token")
	}
	code, resp := callControl(t, m, http.MethodPatch, types.PathAgentTunnelsPrefix+"paid", `{"x402_facilitator_token":""}`)
	if code != http.StatusAccepted || strings.Contains(resp, fallback) {
		t.Fatalf("clear status = %d, body = %s", code, resp)
	}
	saved := savedTunnel(t, path, "paid")
	if saved.FacilitatorToken != "" || saved.effectiveFacilitatorToken() != fallback {
		t.Fatal("clearing the override must restore the fallback without saving it")
	}
	data := marshalTunnelStatus(t, m)
	if bytes.Contains(data, []byte(fallback)) || tunnelStatusByID(t, data)["paid"]["x402_facilitator_token_set"] != true {
		t.Fatalf("status should report only the presence of the environment token: %s", data)
	}
}

func TestX402FacilitatorTokenWriteOnlyLifecycle(t *testing.T) {
	t.Setenv("CSPR_CLOUD_API_KEY", "")
	const initialToken = "cspr-secret-token-1"
	const updatedToken = "cspr-secret-token-2"
	m, path := testManager(t)

	createBody := `{"id":"paid","http_routes":[{"prefix":"/","upstream":"127.0.0.1:3000"}],"x402_facilitator_token":"` + initialToken + `","discovery":false,"relays":["` + unreachableRelay + `"]}`
	if code, resp := callControl(t, m, http.MethodPost, types.PathAgentTunnels, createBody); code != http.StatusAccepted || strings.Contains(resp, initialToken) {
		t.Fatalf("create status = %d, body = %s", code, resp)
	}
	if saved := savedTunnel(t, path, "paid"); saved.FacilitatorToken != initialToken {
		t.Fatalf("saved FacilitatorToken = %q, want %q", saved.FacilitatorToken, initialToken)
	}
	status := tunnelStatus(t, m, "paid")
	if !status.X402FacilitatorTokenSet {
		t.Fatal("expected X402FacilitatorTokenSet = true after create")
	}
	if data := marshalTunnelStatus(t, m); strings.Contains(string(data), initialToken) {
		t.Fatalf("status leaked facilitator token: %s", data)
	}

	if code, resp := callControl(t, m, http.MethodPatch, types.PathAgentTunnelsPrefix+"paid", `{"x402_facilitator_token":"`+updatedToken+`"}`); code != http.StatusAccepted || strings.Contains(resp, updatedToken) {
		t.Fatalf("update status = %d, body = %s", code, resp)
	}
	if saved := savedTunnel(t, path, "paid"); saved.FacilitatorToken != updatedToken {
		t.Fatalf("updated FacilitatorToken = %q, want %q", saved.FacilitatorToken, updatedToken)
	}
	if data := marshalTunnelStatus(t, m); strings.Contains(string(data), updatedToken) {
		t.Fatalf("status leaked updated facilitator token: %s", data)
	}

	if code, resp := callControl(t, m, http.MethodPatch, types.PathAgentTunnelsPrefix+"paid", `{"x402_facilitator_token":""}`); code != http.StatusAccepted {
		t.Fatalf("clear status = %d, body = %s", code, resp)
	}
	if saved := savedTunnel(t, path, "paid"); saved.FacilitatorToken != "" {
		t.Fatalf("cleared FacilitatorToken = %q, want empty", saved.FacilitatorToken)
	}
	if tunnelStatus(t, m, "paid").X402FacilitatorTokenSet {
		t.Fatal("expected X402FacilitatorTokenSet = false after clear")
	}
}
