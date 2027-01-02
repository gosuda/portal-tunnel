package tunnel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
	"github.com/gosuda/portal-tunnel/v2/types"
)

func startOIDCRuntime(t *testing.T, issuer string) *Runtime {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	runtime, err := Start(ctx, Config{
		Name: "auth-check", IdentityPath: filepath.Join(t.TempDir(), "identity.json"),
		RelayURLs: []string{"https://127.0.0.1:1"}, Discovery: new(false),
		TargetAddr: "127.0.0.1:3000",
		AuthConfig: appauth.Config{
			Provider:   appauth.ProviderOIDC,
			Allow:      []string{"alice@example.com"},
			OIDCConfig: appauth.OIDCConfig{OIDCIssuerURL: issuer, OIDCClientID: "client-123"},
		},
	})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = runtime.Close()
	})
	return runtime
}

func newOIDCIssuer(t *testing.T, release <-chan struct{}, healthy bool) (*httptest.Server, <-chan struct{}) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k", Algorithm: "ES256", Use: "sig"}}}
	requested := make(chan struct{})
	var once sync.Once
	var issuer *httptest.Server
	issuer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(requested) })
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		switch {
		case !healthy:
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		case r.URL.Path == "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":                 issuer.URL,
				"authorization_endpoint": issuer.URL + "/authorize",
				"token_endpoint":         issuer.URL + "/token",
				"jwks_uri":               issuer.URL + "/jwks",
			})
		case r.URL.Path == "/jwks":
			_ = json.NewEncoder(w).Encode(jwks)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(issuer.Close)
	return issuer, requested
}

func waitForAuthProviderCheck(t *testing.T, runtime *Runtime) error {
	t.Helper()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.After(10 * time.Second)
	for {
		if checked, err := runtime.AuthProviderCheck(); checked {
			return err
		}
		select {
		case <-ticker.C:
		case <-timeout:
			t.Fatal("auth provider check did not finish")
			return nil
		}
	}
}

func TestRuntimeAuthProviderCheck(t *testing.T) {
	t.Run("usable provider", func(t *testing.T) {
		release := make(chan struct{})
		issuer, requested := newOIDCIssuer(t, release, true)
		runtime := startOIDCRuntime(t, issuer.URL)
		select {
		case <-requested:
		case <-time.After(10 * time.Second):
			t.Fatal("provider was never asked")
		}
		if checked, _ := runtime.AuthProviderCheck(); checked {
			t.Fatal("checked before the provider answered")
		}
		close(release)
		if err := waitForAuthProviderCheck(t, runtime); err != nil {
			t.Fatalf("usable provider reported %v", err)
		}
	})

	t.Run("unusable provider", func(t *testing.T) {
		release := make(chan struct{})
		close(release)
		issuer, _ := newOIDCIssuer(t, release, false)
		runtime := startOIDCRuntime(t, issuer.URL)
		if err := waitForAuthProviderCheck(t, runtime); err == nil {
			t.Fatal("unusable provider reported no error")
		}
	})
}

func TestAllowsPublicHostForRelays(t *testing.T) {
	t.Parallel()

	const addrHex = "0123456789abcdef0123456789abcdef01234567"
	namedID := types.Identity{Address: "0x" + addrHex, Name: "demo"}
	unnamedID := types.Identity{Address: "0x" + addrHex}

	// State is RelayConnecting (Active() == false) while lease URLs are present,
	// simulating a burst where all idle reverse sessions are busy.
	relays := []sdk.RelayStatus{
		{
			State:     sdk.RelayConnecting,
			AliasURL:  "https://demo.portal.example.com",
			PublicURL: "https://demo-" + addrHex + ".portal.example.com",
		},
		{
			State:    sdk.RelayReady,
			AliasURL: "https://demo.localhost:8443",
		},
	}

	for _, okHost := range []string{
		"demo.portal.example.com",
		"DEMO.Portal.Example.com.:443",
		"demo-" + addrHex + ".portal.example.com",
		"demo." + addrHex + ".portal.example.com",
		"demo.localhost:8443",
		"demo." + addrHex + ".localhost:8443",
	} {
		if !allowsPublicHostForRelays(namedID, relays, true, okHost) {
			t.Errorf("allowsPublicHostForRelays(named, %q) = false, want true", okHost)
		}
	}

	for _, badHost := range []string{
		"",
		"other.portal.example.com",
		"other." + addrHex + ".portal.example.com",
		"demo.ffffffffffffffffffffffffffffffffffffffff.portal.example.com",
		"demo.portal.example.com:8443",
		"demo.localhost",
		"demo.portal.example.com/evil",
		"http://demo.portal.example.com",
		"https://demo.portal.example.com/path",
		"demo.portal.example.com?x=1",
	} {
		if allowsPublicHostForRelays(namedID, relays, true, badHost) {
			t.Errorf("allowsPublicHostForRelays(named, %q) = true, want false", badHost)
		}
	}

	// Unnamed service uses "default.<addr>.<root>" canonical label.
	unnamedRelays := []sdk.RelayStatus{
		{
			State:     sdk.RelayReady,
			PublicURL: "https://portal-" + addrHex + ".portal.example.com",
		},
	}
	if !allowsPublicHostForRelays(unnamedID, unnamedRelays, true, "default."+addrHex+".portal.example.com") {
		t.Error("unnamed canonical default.<addr>.<root> should be allowed")
	}
	if allowsPublicHostForRelays(unnamedID, unnamedRelays, true, "demo."+addrHex+".portal.example.com") {
		t.Error("unnamed service should reject non-default canonical label")
	}
	// Cleared lease URLs during refresh must fail closed.
	if allowsPublicHostForRelays(namedID, []sdk.RelayStatus{{State: sdk.RelayConnecting}}, true, "demo.portal.example.com") {
		t.Error("cleared lease URLs should reject host")
	}
}

func TestWebUpgradeStreamHandlerStripsConfiguredRequestHeaders(t *testing.T) {
	t.Parallel()

	var seenRole, seenKeep string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenRole = r.Header.Get("X-Internal-Role")
		seenKeep = r.Header.Get("Range")
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Content-Length", "4")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data"))
	}))
	defer upstream.Close()

	cfg, err := (Config{
		Name:                "strip-upgrade",
		IdentityPath:        filepath.Join(t.TempDir(), "identity.json"),
		TargetAddr:          upstream.URL,
		RelayURLs:           []string{"https://127.0.0.1:1"},
		Discovery:           new(false),
		UpgradePaths:        []string{"/downloads"},
		StripRequestHeaders: []string{"X-Internal-Role"},
	}).Resolve()
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	routes, err := buildExposedRoutes(cfg)
	if err != nil {
		t.Fatalf("buildExposedRoutes() error = %v", err)
	}
	rt := &Runtime{Identity: types.Identity{Address: "0x0000000000000000000000000000000000000001", Name: "strip-upgrade"}}
	t.Cleanup(func() { _ = rt.Close() })
	if _, err := composeTunnelHandler(cfg, rt, rt.Identity, routes); err != nil {
		t.Fatalf("composeTunnelHandler() error = %v", err)
	}

	streamHandler := rt.WebUpgradeStreamHandler()
	if streamHandler == nil {
		t.Fatal("WebUpgradeStreamHandler() = nil")
	}
	req := httptest.NewRequest(http.MethodGet, "https://strip-upgrade.example/downloads/file.bin", nil)
	req.Header.Set("X-Internal-Role", "admin")
	req.Header.Set("X_INTERNAL_ROLE", "bypass")
	req.Header.Set("Range", "bytes=0-3")
	rec := httptest.NewRecorder()
	streamHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("StreamHandler status = %d, body = %q", rec.Code, rec.Body.String())
	}
	if seenRole != "" {
		t.Fatalf("StripRequestHeaders bypassed on WebUpgradeStreamHandler: X-Internal-Role = %q", seenRole)
	}
	if seenKeep != "bytes=0-3" {
		t.Fatalf("Range header lost: %q", seenKeep)
	}
}
