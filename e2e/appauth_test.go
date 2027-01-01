package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/agent"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/portal"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
	"github.com/gosuda/portal-tunnel/v2/types"
)

type stubOIDCProvider struct {
	*httptest.Server
	key *rsa.PrivateKey

	mu        sync.Mutex
	nonce     string
	challenge string
}

func registerStubOIDCRoutes(p *stubOIDCProvider, mux *http.ServeMux, key *rsa.PrivateKey) {
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 p.URL,
			"authorization_endpoint": p.URL + "/authorize",
			"token_endpoint":         p.URL + "/token",
			"jwks_uri":               p.URL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "stub", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		p.mu.Lock()
		p.nonce, p.challenge = query.Get("nonce"), query.Get("code_challenge")
		p.mu.Unlock()
		back, err := url.Parse(query.Get("redirect_uri"))
		if err != nil {
			http.Error(w, "bad redirect_uri", http.StatusBadRequest)
			return
		}
		back.RawQuery = url.Values{"code": {"stub-code"}, "state": {query.Get("state")}}.Encode()
		http.Redirect(w, r, back.String(), http.StatusFound)
	})
}

func startStubOIDCProvider(t *testing.T) *stubOIDCProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &stubOIDCProvider{key: key}
	mux := http.NewServeMux()
	registerStubOIDCRoutes(p, mux, key)
	mux.HandleFunc("/token", p.serveToken(t))
	p.Server = httptest.NewServer(mux)
	t.Cleanup(p.Close)
	return p
}

func (p *stubOIDCProvider) serveToken(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		p.mu.Lock()
		nonce, challenge := p.nonce, p.challenge
		p.mu.Unlock()
		verifier := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(verifier[:]) != challenge {
			http.Error(w, "pkce mismatch", http.StatusBadRequest)
			return
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: p.key, KeyID: "stub"}}, nil)
		if err != nil {
			t.Error(err)
			return
		}
		now := time.Now()
		token, err := jwt.Signed(signer).Claims(jwt.Claims{
			Issuer:   p.URL,
			Subject:  "user-123",
			Audience: jwt.Audience{"embedder"},
			IssuedAt: jwt.NewNumericDate(now),
			Expiry:   jwt.NewNumericDate(now.Add(time.Hour)),
		}).Claims(map[string]any{"nonce": nonce, "email": "alice@example.com", "email_verified": true}).Serialize()
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "stub", "token_type": "Bearer", "id_token": token})
	}
}

type swappableHandler struct{ current atomic.Value }

func (h *swappableHandler) set(handler http.Handler) { h.current.Store(&handler) }

func (h *swappableHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	(*h.current.Load().(*http.Handler)).ServeHTTP(w, r)
}

func bootLocalhostRelay(t *testing.T, ctx context.Context) (string, int) {
	t.Helper()
	port := harnessPort(t, "localhost")
	sniAddr := net.JoinHostPort("localhost", strconv.Itoa(port))
	relay, err := portal.NewServer(portal.ServerConfig{
		TenantCertificates: true,
		PortalURL:          "https://" + sniAddr,
		StateDir:           t.TempDir(),
		SNIListenAddr:      sniAddr,
		SNIPort:            port,
	})
	if err != nil {
		t.Fatalf("create relay: %v", err)
	}
	if err := relay.Start(ctx, relayHandler(relay, nil)); err != nil {
		t.Fatalf("start relay: %v", err)
	}
	t.Cleanup(func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = relay.Shutdown(shutdownCtx)
		_ = relay.Wait()
	})
	return sniAddr, port
}

func guardAppWithOIDC(t *testing.T, ctx context.Context, app http.Handler, providerURL string) (types.Identity, *swappableHandler, appauth.Config) {
	t.Helper()
	id, err := identity.Generate("embed")
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	cfg := appauth.Config{
		Provider:   appauth.ProviderOIDC,
		EmailList:  []string{"sub:user-123"},
		OIDCConfig: appauth.OIDCConfig{OIDCIssuerURL: providerURL, OIDCClientID: "embedder"},
	}
	if err := appauth.Check(ctx, cfg); err != nil {
		t.Fatalf("check provider: %v", err)
	}
	gate, err := appauth.New(app, id, cfg)
	if err != nil {
		t.Fatalf("build gate: %v", err)
	}
	front := &swappableHandler{}
	front.set(gate)
	return id, front, cfg
}

func awaitAppLease(t *testing.T, ctx context.Context, exposure *sdk.Exposure) (string, *url.URL) {
	t.Helper()
	waitCtx, waitCancel := context.WithTimeout(ctx, 60*time.Second)
	defer waitCancel()
	ready, err := exposure.WaitReady(waitCtx)
	if err != nil {
		t.Fatalf("wait for lease: %v", err)
	}
	if len(ready) != 1 || ready[0].PublicURL == "" {
		t.Fatalf("relay status = %+v, want one public URL", ready)
	}
	publicURL := strings.TrimSuffix(ready[0].PublicURL, "/")
	public, err := url.Parse(publicURL)
	if err != nil {
		t.Fatal(err)
	}
	return publicURL, public
}

func serveAppThroughRelay(t *testing.T, ctx context.Context, cancel context.CancelFunc, id types.Identity, sniAddr string, front http.Handler) (string, *url.URL) {
	t.Helper()
	exposure, err := sdk.Expose(ctx, id, []string{"https://" + sniAddr})
	if err != nil {
		t.Fatalf("expose: %v", err)
	}
	runDone := make(chan error, 1)
	go func() { runDone <- sdk.RunHTTP(ctx, exposure, front, "") }()
	t.Cleanup(func() {
		_ = exposure.Close()
		cancel()
		select {
		case err := <-runDone:
			if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) {
				t.Errorf("run: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("RunHTTP did not stop")
		}
	})
	return awaitAppLease(t, ctx, exposure)
}

func newAppSessionClients(t *testing.T, providerURL, sniAddr string, public *url.URL) (*http.Client, *http.Client) {
	t.Helper()
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == strings.TrimPrefix(providerURL, "http://") {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, sniAddr)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 20 * time.Second, Jar: jar, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext:       dial,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: public.Hostname(), MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}},
	}}
	noRedirect := *client
	noRedirect.Jar = nil
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client, &noRedirect
}

func getAppSession(t *testing.T, ctx context.Context, client *http.Client, publicURL, path string, header http.Header) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, publicURL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range header {
		req.Header[name] = values
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

func dialAppSocket(t *testing.T, ctx context.Context, noRedirect *http.Client, public *url.URL, cookie string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	header := http.Header{"Origin": {"https://" + public.Host}}
	if cookie != "" {
		header.Set("Cookie", cookie)
	}
	return websocket.Dial(ctx, "wss://"+public.Host+"/ws", &websocket.DialOptions{HTTPClient: noRedirect, HTTPHeader: header})
}

func refuteSpoofedSession(t *testing.T, ctx context.Context, noRedirect *http.Client, publicURL string, public *url.URL) {
	t.Helper()
	spoofed := http.Header{
		types.HeaderPortalUser: {"mallory"},
		types.HeaderPortalAuth: {"oidc"},
		"X_Portal_User":        {"mallory"},
		"X_portal_auth":        {"oidc"},
	}
	if code, _ := getAppSession(t, ctx, noRedirect, publicURL, "/whoami", spoofed); code != http.StatusSeeOther {
		t.Fatalf("no session: status = %d, want %d", code, http.StatusSeeOther)
	}
	if conn, resp, err := dialAppSocket(t, ctx, noRedirect, public, ""); err == nil {
		_ = conn.CloseNow()
		t.Fatal("a WebSocket without a session was accepted")
	} else if resp == nil || resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("no session: WebSocket answer %+v, error %v", resp, err)
	}
}

func assertAuthenticatedSession(t *testing.T, ctx context.Context, client *http.Client, publicURL string, public *url.URL) string {
	t.Helper()
	spoofed := http.Header{
		types.HeaderPortalUser: {"mallory"},
		types.HeaderPortalAuth: {"oidc"},
		"X_Portal_User":        {"mallory"},
		"X_portal_auth":        {"oidc"},
	}
	code, body := getAppSession(t, ctx, client, publicURL, "/whoami", spoofed)
	if code != http.StatusOK {
		t.Fatalf("after sign-in: status = %d, body %s", code, body)
	}
	var seen map[string]string
	if err := json.Unmarshal([]byte(body), &seen); err != nil {
		t.Fatalf("whoami body %q: %v", body, err)
	}
	if seen["provider"] != appauth.ProviderOIDC || seen["subject"] != "sub:user-123" || seen["email"] != "alice@example.com" {
		t.Fatalf("principal = %v", seen)
	}
	if seen["header"] != "" {
		t.Fatalf("a spoofed %s reached the program: %v", types.HeaderPortalUser, seen)
	}
	sessionURL := &url.URL{Scheme: "https", Host: public.Host, Path: "/"}
	var cookie string
	for _, c := range client.Jar.Cookies(sessionURL) {
		if strings.HasPrefix(c.Name, "__Host-portal_access") {
			cookie = c.Name + "=" + c.Value
		}
	}
	if cookie == "" {
		t.Fatal("the browser holds no session")
	}
	return cookie
}

func assertSessionSocket(t *testing.T, ctx context.Context, noRedirect *http.Client, public *url.URL, cookie string) {
	t.Helper()
	conn, _, err := dialAppSocket(t, ctx, noRedirect, public, cookie)
	if err != nil {
		t.Fatalf("WebSocket with a session: %v", err)
	}
	if _, message, err := conn.Read(ctx); err != nil || string(message) != "alice@example.com" {
		t.Fatalf("WebSocket message = %q, error %v", message, err)
	}
	_ = conn.CloseNow()
}

func rebuildAppGate(t *testing.T, app http.Handler, id types.Identity, front *swappableHandler, cfg appauth.Config) {
	t.Helper()
	rebuilt, err := appauth.New(app, id, cfg)
	if err != nil {
		t.Fatalf("rebuild gate: %v", err)
	}
	front.set(rebuilt)
}

func awaitHeldLease(t *testing.T, ctx context.Context, runtime *tunnel.Runtime) []sdk.RelayStatus {
	t.Helper()
	waitCtx, waitCancel := context.WithTimeout(ctx, 60*time.Second)
	defer waitCancel()
	ready, err := runtime.Exposure.WaitReady(waitCtx)
	if err != nil {
		t.Fatal(err)
	}
	if len(ready) != 1 || ready[0].PublicURL == "" || ready[0].AliasURL == "" {
		t.Fatalf("relay status = %+v, want a public URL and an alias", ready)
	}
	return ready
}

func startHeldTunnel(t *testing.T, ctx context.Context, sniAddr, upstreamURL, identityPath string) (sdk.RelayStatus, func(), types.Identity) {
	t.Helper()
	runtime, err := tunnel.Start(ctx, tunnel.Config{
		TLSAuto:         true,
		TLSStateDir:     identityPath + ".tls",
		TLSRequireLocal: true,
		Name:            "held", IdentityPath: identityPath,
		RelayURLs: []string{"https://" + sniAddr}, Discovery: new(false),
		TargetAddr: strings.TrimPrefix(upstreamURL, "http://"),
		AuthConfig: appauth.Config{Provider: appauth.ProviderCredential},
	})
	if err != nil {
		t.Fatal(err)
	}
	runDone := make(chan error, 1)
	go func() { runDone <- runtime.Run(ctx) }()
	ready := awaitHeldLease(t, ctx, runtime)
	return ready[0], func() {
		t.Helper()
		_ = runtime.Close()
		select {
		case err := <-runDone:
			if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) {
				t.Errorf("run: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("the tunnel did not stop")
		}
	}, runtime.Identity
}

func newHeldSessionClient(sniAddr string) *http.Client {
	return &http.Client{
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, sniAddr)
			},
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}},
		},
	}
}

func sendSessionRequest(t testing.TB, client *http.Client, req *http.Request) *http.Response {
	t.Helper()
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	return response
}

func signInSession(t testing.TB, ctx context.Context, client *http.Client, id types.Identity, publicURL string) *http.Cookie {
	t.Helper()
	parsed, err := url.Parse(publicURL)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := appauth.IssueCredential(id, parsed.Host, "alice", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"credential": credential})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, publicURL+types.PathApplicationAuthRedeem, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "https://"+parsed.Host)
	response := sendSessionRequest(t, client, req)
	if response.StatusCode != http.StatusOK || len(response.Cookies()) != 1 {
		t.Fatalf("sign-in at %s = %d, cookies %v", publicURL, response.StatusCode, response.Cookies())
	}
	return response.Cookies()[0]
}

func openSessionPage(t *testing.T, ctx context.Context, client *http.Client, publicURL string, session *http.Cookie, host string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, publicURL+"/private", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	if session != nil {
		req.AddCookie(session)
	}
	return sendSessionRequest(t, client, req).StatusCode
}
func TestEmbeddedApplicationAuth(t *testing.T) {
	provider := startStubOIDCProvider(t)
	reachedWithoutSession := make(chan string, 8)

	app := http.NewServeMux()
	app.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
		principal, ok := appauth.PrincipalFromContext(r.Context())
		if !ok {
			reachedWithoutSession <- r.URL.Path
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"provider": principal.Provider,
			"subject":  principal.Subject,
			"email":    principal.Email,
			"header":   r.Header.Get(types.HeaderPortalUser),
			"proof":    r.Header.Get(types.HeaderPortalProof),
		})
	})
	app.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		principal, ok := appauth.PrincipalFromContext(r.Context())
		if !ok {
			reachedWithoutSession <- r.URL.Path
		}
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Errorf("accept: %v", err)
			return
		}
		defer func() { _ = conn.CloseNow() }()
		_ = conn.Write(r.Context(), websocket.MessageText, []byte(principal.Email))
		_, _, _ = conn.Read(r.Context())
	})

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	sniAddr, _ := bootLocalhostRelay(t, ctx)
	id, front, cfg := guardAppWithOIDC(t, ctx, app, provider.URL)
	publicURL, public := serveAppThroughRelay(t, ctx, cancel, id, sniAddr, front)
	client, noRedirect := newAppSessionClients(t, provider.URL, sniAddr, public)

	refuteSpoofedSession(t, ctx, noRedirect, publicURL, public)
	cookie := assertAuthenticatedSession(t, ctx, client, publicURL, public)
	assertSessionSocket(t, ctx, noRedirect, public, cookie)
	rebuildAppGate(t, app, id, front, cfg)
	if code, _ := getAppSession(t, ctx, noRedirect, publicURL, "/whoami", http.Header{"Cookie": {cookie}}); code != http.StatusOK {
		t.Fatalf("after a rebuild: status = %d, want %d", code, http.StatusOK)
	}

	select {
	case path := <-reachedWithoutSession:
		t.Fatalf("%s was reached without a principal", path)
	default:
	}
}
func TestSessionsFollowTheHostsATunnelHolds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	sniAddr, port := bootLocalhostRelay(t, ctx)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	t.Cleanup(upstream.Close)
	identityPath := filepath.Join(t.TempDir(), "identity.json")
	client := newHeldSessionClient(sniAddr)

	status, stop, id := startHeldTunnel(t, ctx, sniAddr, upstream.URL, identityPath)
	canonicalSession := signInSession(t, ctx, client, id, status.PublicURL)
	aliasSession := signInSession(t, ctx, client, id, status.AliasURL)
	if code := openSessionPage(t, ctx, client, status.PublicURL, canonicalSession, ""); code != http.StatusNoContent {
		t.Fatalf("canonical session = %d; want 204", code)
	}
	if code := openSessionPage(t, ctx, client, status.AliasURL, aliasSession, ""); code != http.StatusNoContent {
		t.Fatalf("alias session = %d; want 204", code)
	}
	if code := openSessionPage(t, ctx, client, status.PublicURL, canonicalSession, "elsewhere.localhost:"+strconv.Itoa(port)); code != http.StatusMisdirectedRequest {
		t.Fatalf("a host the tunnel does not hold = %d; want 421", code)
	}

	stop()
	restarted, stop, _ := startHeldTunnel(t, ctx, sniAddr, upstream.URL, identityPath)
	t.Cleanup(stop)
	if code := openSessionPage(t, ctx, client, restarted.PublicURL, canonicalSession, ""); code != http.StatusNoContent {
		t.Fatalf("canonical session after a restart = %d; want 204", code)
	}
	if code := openSessionPage(t, ctx, client, restarted.AliasURL, aliasSession, ""); code != http.StatusSeeOther {
		t.Fatalf("alias session after a restart = %d; want the login redirect", code)
	}
	if code := openSessionPage(t, ctx, client, restarted.AliasURL, signInSession(t, ctx, client, id, restarted.AliasURL), ""); code != http.StatusNoContent {
		t.Fatalf("new alias session = %d; want 204", code)
	}
	assertCanonicalHTTP2AndChannelBinding(t, ctx, sniAddr, restarted.PublicURL, canonicalSession)
}

func TestAgentSessionsFollowTheHostsATunnelHolds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	sniAddr, _ := bootLocalhostRelay(t, ctx)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	t.Cleanup(upstream.Close)
	identityPath := filepath.Join(t.TempDir(), "identity.json")
	client := newHeldSessionClient(sniAddr)

	startHeldAgent := func() (agent.AgentRelayStatus, func(), types.Identity) {
		agentCtx, agentCancel := context.WithCancel(ctx)
		dir := startAgentWithConfig(t, agentCtx, agentCancel, tunnel.Config{
			TLSAuto:         true,
			TLSStateDir:     identityPath + ".tls",
			TLSRequireLocal: true,
			Name:            "held",
			IdentityPath:    identityPath,
			RelayURLs:       []string{"https://" + sniAddr},
			Discovery:       new(false),
			TargetAddr:      strings.TrimPrefix(upstream.URL, "http://"),
			AuthConfig:      appauth.Config{Provider: appauth.ProviderCredential},
		})
		var ready agent.AgentRelayStatus
		for deadline := time.Now().Add(30 * time.Second); ready.PublicURL == "" || ready.AliasURL == ""; <-time.After(50 * time.Millisecond) {
			status, err := agent.Status(agentCtx, dir)
			if err == nil && len(status.Tunnels) == 1 && len(status.Tunnels[0].Relays) == 1 {
				r := status.Tunnels[0].Relays[0]
				if r.State == sdk.RelayReady && r.PublicURL != "" && r.AliasURL != "" {
					ready = r
				}
			}
			if (ready.PublicURL == "" || ready.AliasURL == "") && time.Now().After(deadline) {
				t.Fatalf("agent canonical tunnel never became ready on %s", sniAddr)
			}
		}
		id, err := identity.LoadOrCreate("held", identityPath, "")
		if err != nil {
			t.Fatal(err)
		}
		return ready, agentCancel, id
	}

	status, stopAgent, id := startHeldAgent()
	if code := openSessionPage(t, ctx, client, status.PublicURL, nil, ""); code != http.StatusSeeOther {
		t.Fatalf("unauthenticated canonical request = %d; want 303", code)
	}
	canonicalSession := signInSession(t, ctx, client, id, status.PublicURL)
	aliasSession := signInSession(t, ctx, client, id, status.AliasURL)
	if code := openSessionPage(t, ctx, client, status.PublicURL, canonicalSession, ""); code != http.StatusNoContent {
		t.Fatalf("canonical session = %d; want 204", code)
	}
	assertCanonicalHTTP2AndChannelBinding(t, ctx, sniAddr, status.PublicURL, canonicalSession)

	stopAgent()
	restarted, stopRestarted, _ := startHeldAgent()
	t.Cleanup(stopRestarted)
	if restarted.PublicURL != status.PublicURL {
		t.Fatalf("restarted agent canonical URL = %q, want %q", restarted.PublicURL, status.PublicURL)
	}
	if code := openSessionPage(t, ctx, client, restarted.PublicURL, canonicalSession, ""); code != http.StatusNoContent {
		t.Fatalf("canonical session after agent restart = %d; want 204", code)
	}
	if code := openSessionPage(t, ctx, client, restarted.AliasURL, aliasSession, ""); code != http.StatusSeeOther {
		t.Fatalf("alias session after agent restart = %d; want login redirect", code)
	}
}

func assertCanonicalHTTP2AndChannelBinding(t *testing.T, ctx context.Context, sniAddr, publicURL string, session *http.Cookie) {
	t.Helper()
	parsed, err := url.Parse(publicURL)
	if err != nil {
		t.Fatal(err)
	}
	boundConn, err := sdk.DialCanonicalTLS(ctx, sniAddr, parsed.Hostname(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("sdk.DialCanonicalTLS(%q): %v", parsed.Hostname(), err)
	}
	_ = boundConn.Close()

	h2Transport := &http.Transport{
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, sniAddr)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}},
	}
	defer h2Transport.CloseIdleConnections()
	h2Client := &http.Client{
		Timeout:       15 * time.Second,
		Transport:     h2Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, publicURL+"/private", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(session)
	resp, err := h2Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || resp.ProtoMajor != 2 {
		t.Fatalf("canonical HTTP/2 response = (%d, %s), want (204, HTTP/2.0)", resp.StatusCode, resp.Proto)
	}
}
