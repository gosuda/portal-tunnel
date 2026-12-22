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
	tunnelCfg := testTunnel("web")
	tunnelCfg.Provider = "credential"
	tunnelCfg.Allow = []string{"alice", "bob"}
	mailCfg := testTunnel("mail")
	mailCfg.Provider = appauth.ProviderEmail
	mailCfg.EmailList = []string{"carol@example.com"}
	mailCfg.EmailConfig = appauth.EmailConfig{SMTPAddr: "smtp.example.com:587", SMTPUsername: "me@example.com", SMTPPassword: "not-a-real-secret-0123", SMTPFrom: "login@example.com"}
	m, _ := testManager(t, tunnelCfg, mailCfg)

	auth, err := newWalletAuthenticator(walletAuthConfig{AllowAnyAddress: true})
	if err != nil {
		t.Fatal(err)
	}
	const domain = "127.0.0.1:4018"
	session := testWalletSession(t, auth, domain)

	handler := &controlHandler{manager: m, token: "control-token", auth: auth, authority: domain, localhostAuthority: "localhost:4018"}
	token := fetchTunnelStatusMap(t, handler, domain, func(r *http.Request) { r.Header.Set("Authorization", "bearer control-token") })
	signedIn := fetchTunnelStatusMap(t, handler, domain, func(r *http.Request) { r.AddCookie(&http.Cookie{Name: agentCookieName, Value: session}) })
	checkTunnelAllowlistViews(t, token, signedIn)
}

func fetchTunnelStatusMap(t *testing.T, handler *controlHandler, domain string, authorize func(*http.Request)) map[string]AgentTunnelStatus {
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
	return tunnels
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
	if got := token["mail"]; !slices.Equal(got.EmailList, []string{"carol@example.com"}) || got.SMTPUsername != "me@example.com" || got.SMTPPassword != "" || !got.AuthSMTPPasswordSet {
		t.Fatalf("control token sees %+v, want the list and the account, not the password", got.AuthConfig)
	}
	if got := signedIn["web"].Allow; len(got) != 0 {
		t.Fatalf("wallet session sees allowlist %v, want none", got)
	}
	if got := signedIn["mail"]; len(got.EmailList) != 0 || got.EmailConfig != (appauth.EmailConfig{}) || got.AuthSMTPPasswordSet {
		t.Fatalf("wallet session sees %+v, want no list and no mail account", got.AuthConfig)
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
