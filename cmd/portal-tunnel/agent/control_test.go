package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/gateway"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
	"github.com/gosuda/portal-tunnel/v2/types"
)

func TestControlHandlerRejectsUntrustedHostAndOrigin(t *testing.T) {
	handler := &controlHandler{
		authority:          "127.0.0.1:4018",
		localhostAuthority: "localhost:4018",
	}
	tests := []struct {
		name    string
		host    string
		origins []string
		want    int
	}{
		{name: "bound host without origin", host: "127.0.0.1:4018", want: http.StatusOK},
		{name: "bound host and origin", host: "127.0.0.1:4018", origins: []string{"http://127.0.0.1:4018"}, want: http.StatusOK},
		{name: "localhost alias", host: "localhost:4018", origins: []string{"http://localhost:4018"}, want: http.StatusOK},
		{name: "attacker host", host: "attack.example:4018", want: http.StatusForbidden},
		{name: "attacker host and origin", host: "attack.example:4018", origins: []string{"http://attack.example:4018"}, want: http.StatusForbidden},
		{name: "other loopback port", host: "127.0.0.1:4019", want: http.StatusForbidden},
		{name: "other loopback address", host: "127.0.0.2:4018", want: http.StatusForbidden},
		{name: "other origin", host: "127.0.0.1:4018", origins: []string{"http://attack.example"}, want: http.StatusForbidden},
		{name: "other scheme", host: "127.0.0.1:4018", origins: []string{"https://127.0.0.1:4018"}, want: http.StatusForbidden},
		{name: "null origin", host: "127.0.0.1:4018", origins: []string{"null"}, want: http.StatusForbidden},
		{name: "multiple origins", host: "127.0.0.1:4018", origins: []string{"http://127.0.0.1:4018", "http://attack.example"}, want: http.StatusForbidden},
		{name: "empty origin", host: "127.0.0.1:4018", origins: []string{""}, want: http.StatusForbidden},
		{name: "empty host", host: "", want: http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkUntrustedHostAndOrigin(t, handler, tt.host, tt.origins, tt.want)
		})
	}
}

func checkUntrustedHostAndOrigin(t *testing.T, handler *controlHandler, host string, origins []string, want int) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, types.PathAgentAuthStatus, nil)
	req.Host = host
	for _, origin := range origins {
		req.Header.Add("Origin", origin)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != want {
		t.Fatalf("status = %d, want %d; body = %s", rec.Code, want, rec.Body.String())
	}
}

func TestAddTunnelPromotesEmbeddedFacilitatorToken(t *testing.T) {
	var got AgentTunnelRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != types.PathAgentTunnels {
			http.NotFound(w, r)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"ok":true,"data":{}}`)
	}))
	defer server.Close()

	stateDir := t.TempDir()
	endpointJSON := fmt.Sprintf(`{"control_addr":%q,"token":"control-token"}`, strings.TrimPrefix(server.URL, "http://"))
	if err := os.WriteFile(filepath.Join(stateDir, endpointFilename), []byte(endpointJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	req := AgentTunnelRequest{X402Config: gateway.X402Config{FacilitatorToken: " facilitator-token "}}
	if err := AddTunnel(context.Background(), stateDir, req); err != nil {
		t.Fatal(err)
	}
	if got.X402FacilitatorToken != "facilitator-token" {
		t.Fatalf("X402FacilitatorToken = %q, want promoted trimmed embedded token", got.X402FacilitatorToken)
	}
}

func TestControlHandlerRejectsUntrustedHostBeforeAuthorization(t *testing.T) {
	for _, endpoint := range []struct {
		path   string
		method string
	}{
		{types.PathAgentAuthChallenge, http.MethodPost},
		{types.PathAgentAuthLogin, http.MethodPost},
		{types.PathAgentAuthLogout, http.MethodPost},
		{types.PathAgentAuthStatus, http.MethodGet},
		{types.PathAgentShutdown, http.MethodPost},
	} {
		t.Run(endpoint.path, func(t *testing.T) {
			checkUntrustedHostWithAuth(t, endpoint.method, endpoint.path)
		})
	}
}

func checkUntrustedHostWithAuth(t *testing.T, method, path string) {
	t.Helper()
	handler := &controlHandler{
		token:              "secret",
		authority:          "127.0.0.1:4018",
		localhostAuthority: "localhost:4018",
	}
	req := httptest.NewRequest(method, path, nil)
	req.Host = "attack.example:4018"
	req.Header.Set("Authorization", "Bearer secret")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want forbidden", rec.Code)
	}
}

func TestWalletSessionDoesNotSeeTunnelAllowlists(t *testing.T) {
	siteDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(siteDir, "index.html"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	tunnelCfg := testTunnel("web")
	tunnelCfg.TargetAddr = ""
	tunnelCfg.Serve = siteDir
	tunnelCfg.Provider = "credential"
	tunnelCfg.Allow = []string{"alice", "bob"}
	tunnelCfg.HTTPRoutes = nil
	paidCfg := testTunnel("paid")
	paidCfg.TargetAddr = ""
	paidCfg.HTTPRoutes = []tunnel.HTTPRoute{{Prefix: "/", Upstream: "127.0.0.1:3000", Amount: "0.01"}}
	paidCfg.X402Config = gateway.X402Config{
		Network:          "nano:mainnet",
		PayTo:            "nano_1111111111111111111111111111111111111111111111111117353trpda",
		FacilitatorToken: "secret-token",
		Options:          map[string]string{"nano_claims_file": filepath.Join(siteDir, "claims.json")},
	}
	mailCfg := testTunnel("mail")
	mailCfg.Provider = appauth.ProviderEmail
	mailCfg.EmailList = []string{"carol@example.com"}
	mailCfg.EmailConfig = appauth.EmailConfig{SMTPAddr: "smtp.example.com:587", SMTPUsername: "me@example.com", SMTPPassword: "not-a-real-secret-0123", SMTPFrom: "login@example.com"}
	oidcCfg := testTunnel("sso")
	oidcCfg.Provider = appauth.ProviderOIDC
	oidcCfg.EmailList = []string{"@corp.example"}
	oidcCfg.OIDCConfig = appauth.OIDCConfig{OIDCIssuerURL: "https://idp.corp.example", OIDCClientID: "portal-sso", OIDCClientSecret: "oidc-secret"}
	m, _ := testManager(t, tunnelCfg, paidCfg, mailCfg, oidcCfg)
	m.tunnels["web"].lastError = "resolve static site " + siteDir

	auth, err := newWalletAuthenticator(walletAuthConfig{AllowAnyAddress: true})
	if err != nil {
		t.Fatal(err)
	}
	const domain = "127.0.0.1:4018"
	session := testWalletSession(t, auth, domain)

	handler := &controlHandler{manager: m, token: "control-token", auth: auth, authority: domain, localhostAuthority: "localhost:4018"}
	tokenResp, token := fetchTunnelStatusResponse(t, handler, domain, func(r *http.Request) { r.Header.Set("Authorization", "bearer control-token") })
	signedInResp, signedIn := fetchTunnelStatusResponse(t, handler, domain, func(r *http.Request) { r.AddCookie(&http.Cookie{Name: agentCookieName, Value: session}) })
	if tokenResp.ConfigPath == "" {
		t.Fatal("control token status missing ConfigPath")
	}
	if signedInResp.ConfigPath != "" {
		t.Fatalf("wallet session sees ConfigPath %q, want empty", signedInResp.ConfigPath)
	}
	if token["web"].LastError == "" || signedIn["web"].LastError != "" || signedIn["web"].State != "error" {
		t.Fatal("wallet status must retain the failure state without the local diagnostic")
	}
	checkTunnelAllowlistViews(t, token, signedIn)
}

func TestWalletStatusPreservesProviderFailureWithoutDiagnostics(t *testing.T) {
	saml := testTunnel("saml")
	saml.Provider = appauth.ProviderSAML
	saml.Allow = []string{"@example.com"}
	saml.SAMLMetadataURL = unreachableIssuer + "/metadata"
	saml.SAMLEntityID = "urn:portal:sso"
	saml.SAMLSubjectAttribute = "email"
	m, _ := testManager(t, oidcTunnel("oidc", unreachableIssuer, ""), saml)
	startManager(t, m)
	eventually(t, "failed provider checks", func() bool {
		return tunnelStatus(t, m, "oidc").AuthProviderError != "" && tunnelStatus(t, m, "saml").AuthProviderError != ""
	})
	auth, err := newWalletAuthenticator(walletAuthConfig{AllowAnyAddress: true})
	if err != nil {
		t.Fatal(err)
	}
	const domain = "127.0.0.1:4018"
	session := testWalletSession(t, auth, domain)
	handler := &controlHandler{manager: m, auth: auth, authority: domain, localhostAuthority: "localhost:4018"}
	_, wallet := fetchTunnelStatusResponse(t, handler, domain, func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: agentCookieName, Value: session})
	})
	for _, id := range []string{"oidc", "saml"} {
		status := wallet[id]
		if !status.AuthProviderChecked || status.AuthProviderError == "" || status.AuthProviderError == tunnelStatus(t, m, id).AuthProviderError || strings.Contains(status.AuthProviderError, "127.0.0.1") {
			t.Fatalf("%s check lost failure status or exposed diagnostics: %q", id, status.AuthProviderError)
		}
	}
}

func fetchTunnelStatusResponse(t *testing.T, handler *controlHandler, domain string, authorize func(*http.Request)) (AgentStatusResponse, map[string]AgentTunnelStatus) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, types.PathAgentStatus, nil)
	req.Host = domain
	authorize(req)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Data AgentStatusResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	tunnels := make(map[string]AgentTunnelStatus, len(body.Data.Tunnels))
	for _, tunnel := range body.Data.Tunnels {
		tunnels[tunnel.ID] = tunnel
	}
	return body.Data, tunnels
}

func testWalletSession(t *testing.T, auth *walletAuthenticator, domain string) string {
	t.Helper()
	now := time.Now().UTC()
	_, login := testSignedWalletLogin(t, auth, domain, now)
	session, _, err := auth.login(login, domain, now)
	if err != nil {
		t.Fatal(err)
	}
	return session
}

func checkTunnelAllowlistViews(t *testing.T, token, signedIn map[string]AgentTunnelStatus) {
	t.Helper()
	if got := token["web"].Allow; !slices.Equal(got, []string{"alice", "bob"}) {
		t.Fatalf("control token sees allowlist %v, want [alice bob]", got)
	}
	if token["web"].Serve == "" || !token["paid"].X402FacilitatorTokenSet || token["paid"].Options["nano_claims_file"] == "" {
		t.Fatalf("control token missing local serve/x402 fields: web=%+v paid=%+v", token["web"], token["paid"])
	}
	if got := token["mail"]; !slices.Equal(got.EmailList, []string{"carol@example.com"}) || got.SMTPUsername != "me@example.com" || got.SMTPPassword != "" || !got.AuthSMTPPasswordSet {
		t.Fatalf("control token sees %+v, want the list and the account, not the password", got.AuthConfig)
	}
	if got := signedIn["web"]; len(got.Allow) != 0 || got.Serve != "" {
		t.Fatalf("wallet session sees allowlist or local serve path: %+v", got)
	}
	if got := signedIn["paid"]; got.X402FacilitatorTokenSet || len(got.Options) != 0 || got.PayTo != "" {
		t.Fatalf("wallet session sees x402 internals: %+v", got)
	}
	if got := signedIn["mail"]; len(got.EmailList) != 0 || got.EmailConfig != (appauth.EmailConfig{}) || got.AuthSMTPPasswordSet {
		t.Fatalf("wallet session sees %+v, want no list and no mail account", got.AuthConfig)
	}
	if got := signedIn["sso"]; len(got.EmailList) != 0 || got.OIDCConfig != (appauth.OIDCConfig{}) || got.AuthOIDCClientSecretSet {
		t.Fatalf("wallet session sees OIDC config: %+v (secretSet=%v)", got.AuthConfig, got.AuthOIDCClientSecretSet)
	}
}

func TestControlRelayEndpointsRefuseTheWrongMethod(t *testing.T) {
	m, _ := testManager(t, testTunnel("web"))
	handler := &controlHandler{
		manager:            m,
		token:              "secret",
		authority:          "127.0.0.1:4018",
		localhostAuthority: "localhost:4018",
	}
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodPatch} {
		req := httptest.NewRequest(method, types.PathAgentTunnelsPrefix+"web/relays", nil)
		req.Host = "127.0.0.1:4018"
		req.Header.Set("Authorization", "Bearer secret")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s status = %d, want %d", method, rec.Code, http.StatusMethodNotAllowed)
		}
	}
}

func TestConfigValidateRequiresLoopbackControlAddr(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:4018", "localhost:0", "[::1]:4018"} {
		cfg := Config{Agent: AgentConfig{StateDir: t.TempDir(), ControlAddr: addr, ServiceName: DefaultServiceName}}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate(%q) unexpected error: %v", addr, err)
		}
	}
	for _, addr := range []string{"", ":4018", "0.0.0.0:4018", "192.168.1.10:4018", "bad-addr"} {
		cfg := Config{Agent: AgentConfig{StateDir: t.TempDir(), ControlAddr: addr, ServiceName: DefaultServiceName}}
		if err := cfg.Validate(); err == nil {
			t.Fatalf("Validate(%q) unexpectedly succeeded", addr)
		}
	}
}
