package portal

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/gosuda/portal-tunnel/v2/portal/acme"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

func TestRegisterChallengeWireLimit(t *testing.T) {
	// Exercise the full 8 KiB metadata budget with six-byte JSON escapes.
	meta := types.LeaseMetadata{Description: strings.Repeat("<", 4096), Thumbnail: strings.Repeat("&", 2048)}
	for range 16 {
		meta.Tags = append(meta.Tags, strings.Repeat(">", 128))
	}
	payload, err := json.Marshal(types.RegisterChallengeRequest{
		Identity: newTestLeaseIdentity(t, "wire-limit"), Metadata: meta,
	})
	if err != nil {
		t.Fatal(err)
	}
	const limit = 64 << 10
	if len(payload) > limit {
		t.Fatalf("valid SDK challenge exceeds 64 KiB: %d bytes", len(payload))
	}
	payload = append(payload, bytes.Repeat([]byte(" "), limit+1-len(payload))...)
	server := &Server{registry: newTestRegistry(t, false, false)}
	for _, size := range []int{limit, limit + 1} {
		req := httptest.NewRequest(http.MethodPost, "https://example.com"+types.PathSDKRegisterChallenge, bytes.NewReader(payload[:size]))
		w := httptest.NewRecorder()
		_, _, ok := server.HandleRegisterChallenge(w, req, netip.MustParseAddr("203.0.113.10"))
		if size == limit && !ok || size > limit && (ok || w.Code != http.StatusRequestEntityTooLarge) {
			t.Fatalf("%d bytes: accepted=%v status=%d body=%s", size, ok, w.Code, w.Body)
		}
	}
}

func TestLongIssuerLeaseLifecycle(t *testing.T) {
	registry := newTestRegistry(t, false, false)
	registry.tokenIssuer = "https://example.com/" + strings.Repeat("a", 50_000)
	server := &Server{registry: registry}
	source := netip.MustParseAddr("203.0.113.10")
	owner := newTestLeaseIdentity(t, "long-issuer")
	_, _, lease, err := registry.Register(types.RegisterChallengeRequest{Identity: owner}, source, "", types.RelayDescriptor{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	registry.setIdentityAccess(owner.ServiceKey(), types.LeaseRoutable, 1)

	// All three requests accept a JSON object containing only the issued token.
	body, err := json.Marshal(types.UnregisterRequest{AccessToken: lease.AccessToken})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{types.PathSDKReverse, types.PathSDKRenew, types.PathSDKUnregister} {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		w := httptest.NewRecorder()
		switch path {
		case types.PathSDKReverse:
			server.HandleReverseEndpoint(w, req)
		case types.PathSDKRenew:
			server.HandleRenew(w, req, source)
		case types.PathSDKUnregister:
			server.HandleUnregister(w, req)
		}
		if w.Code != http.StatusOK {
			t.Fatalf("%s with %d-byte request: HTTP %d", path, len(body), w.Code)
		}
	}
}

func TestServerRelayIdentityReturnsNamedWrapper(t *testing.T) {
	var nilServer *Server
	if nilServer.RelayIdentity() != (identity.RelayIdentity{}) {
		t.Fatal("nil server RelayIdentity() should return the zero value")
	}
	server := &Server{identity: identity.RelayIdentity{Identity: types.Identity{Name: "relay.example.com", Address: "0x1"}}}
	relay := server.RelayIdentity()
	if relay.Name != "relay.example.com" {
		t.Fatalf("RelayIdentity().Name = %q, want %q", relay.Name, "relay.example.com")
	}
	if relay.Address != "0x1" {
		t.Fatalf("RelayIdentity().Address = %q, want %q", relay.Address, "0x1")
	}
	relay.Name = "mutated.example.com"
	if server.RelayIdentity().Name != "relay.example.com" {
		t.Fatalf("RelayIdentity() must return a copy: mutated returned value changed server identity to %q", server.RelayIdentity().Name)
	}
}

func TestTenantIssuanceStartupRequiresUsableState(t *testing.T) {
	stateDir := t.TempDir()
	filePath := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(filePath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	blockedJournal := t.TempDir()
	if err := os.Mkdir(filepath.Join(blockedJournal, "tenant-orders.jsonl"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, portalURL, directory string
		enabled, wantError         bool
	}{
		{"missing setting", "https://example.com", "", true, true},
		{"missing directory", "https://example.com", filepath.Join(stateDir, "missing"), true, true},
		{"not a directory", "https://example.com", filePath, true, true},
		{"unusable journal", "https://example.com", blockedJournal, true, true},
		{"usable directory", "https://example.com", stateDir, true, false},
		{"disabled", "https://example.com", "", false, false},
		{"local issuance", "https://localhost", "", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateServerConfig(ServerConfig{
				PortalURL: tc.portalURL, StateDir: t.TempDir(),
				TenantCertificates: tc.enabled,
				ACME:               acme.Config{TenantIssuanceStateDir: tc.directory},
			})
			if (err != nil) != tc.wantError {
				t.Fatalf("ValidateServerConfig() error = %v, want error %v", err, tc.wantError)
			}
			if err != nil && !strings.Contains(err.Error(), "TENANT_ISSUANCE_STATE_DIR") {
				t.Fatalf("startup error does not identify the setting: %v", err)
			}
		})
	}
}

func TestPublicIngressAggregateAdmissionAndRelease(t *testing.T) {
	var server Server
	conns := fillIngressBudget(t, &server)
	extra, peer := net.Pipe()
	defer extra.Close()
	defer peer.Close()
	checkIngressSaturation(t, &server, extra)
	checkIngressCapacityReuse(t, &server, conns, extra)
	checkIngressShutdown(t, &server, conns, extra)
}

func newInspectionTestServer(perSource int) *Server {
	return &Server{cfg: utils.NewSnapshot(ServerConfig{InspectionsPerSource: perSource}, ServerConfig.snapshot)}
}

func TestPublicIngressInspectionPreservesCapacityAcrossSources(t *testing.T) {
	const perSource = 16
	server := newInspectionTestServer(perSource)
	var held []net.Conn
	for i := range perSource {
		conn := newPublicIngressTestConn(t, net.IPv4(192, 0, 2, 1), 10000+i)
		if !server.admitIngress(conn, true) {
			t.Fatal("connection within source inspection limit rejected")
		}
		held = append(held, conn)
	}
	if server.admitIngress(newPublicIngressTestConn(t, net.IPv4(192, 0, 2, 1), 20000), true) {
		t.Fatal("source port bypassed inspection source limit")
	}
	other := newPublicIngressTestConn(t, net.IPv4(192, 0, 2, 2), 20001)
	if !server.admitIngress(other, true) {
		t.Fatal("saturated source blocked a different source")
	}

	server.releaseIngress(held[0], true)
	released := newPublicIngressTestConn(t, net.IPv4(192, 0, 2, 1), 20002)
	if !server.admitIngress(released, true) {
		t.Fatal("released source capacity was not reusable")
	}
	if !server.promoteIngress(held[1]) {
		t.Fatal("inspection could not be promoted with tenant capacity available")
	}
	promoted := newPublicIngressTestConn(t, net.IPv4(192, 0, 2, 1), 20003)
	if !server.admitIngress(promoted, true) {
		t.Fatal("promoted inspection did not release source capacity")
	}

	server.releaseIngress(held[1], false)
	for _, conn := range held[2:] {
		server.releaseIngress(conn, true)
	}
	server.releaseIngress(other, true)
	server.releaseIngress(released, true)
	server.releaseIngress(promoted, true)
	server.ingressWorkers.Wait()
}

// Behind a TCP proxy every visitor shares the proxy's address. With the
// per-source budget disabled, one address reaches the server-wide budget and
// no further.
func TestPublicIngressInspectionSharedProxySource(t *testing.T) {
	proxy := net.IPv4(10, 0, 0, 1)
	for _, tc := range []struct {
		name      string
		perSource int
		admitted  int
	}{
		{"per-source budget", 16, 16},
		{"per-source budget raised", 64, 64},
		{"per-source budget disabled", 0, publicInspectionLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := newInspectionTestServer(tc.perSource)
			var conns []net.Conn
			for i := range publicInspectionLimit + 1 {
				conn := newPublicIngressTestConn(t, proxy, 10000+i)
				if server.admitIngress(conn, true) {
					conns = append(conns, conn)
				}
			}
			if len(conns) != tc.admitted {
				t.Fatalf("admitted %d inspections from one proxy address, want %d", len(conns), tc.admitted)
			}
			for _, conn := range conns {
				server.releaseIngress(conn, true)
			}
			server.ingressWorkers.Wait()
		})
	}
}

func TestPublicIngressInspectionRetainsAggregateLimit(t *testing.T) {
	server := newInspectionTestServer(16)
	var conns []net.Conn
	for i := range publicInspectionLimit {
		conn := newPublicIngressTestConn(t, net.IPv4(198, 51, 100, byte(i+1)), 10000+i)
		if !server.admitIngress(conn, true) {
			t.Fatal("connection below aggregate inspection limit rejected")
		}
		conns = append(conns, conn)
	}
	extra := newPublicIngressTestConn(t, net.IPv4(203, 0, 113, 1), 20000)
	if server.admitIngress(extra, true) {
		t.Fatal("connection bypassed aggregate inspection limit")
	}
	for _, conn := range conns {
		server.releaseIngress(conn, true)
	}
	server.ingressWorkers.Wait()
}

func TestOneSourceCannotTakeEveryTenantPlace(t *testing.T) {
	visitor := net.IPv4(192, 0, 2, 1)
	for _, tc := range []struct {
		name                string
		perSource, admitted int
	}{
		{"visitor addresses", 16, publicIngressPerSource},
		{"shared proxy address", 0, publicIngressLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := newInspectionTestServer(tc.perSource)
			var held []net.Conn
			for i := range publicIngressLimit + 1 {
				// Raw TCP ports and TLS ingress share the places.
				conn := newPublicIngressTestConn(t, visitor, 10000+i)
				if i%2 == 0 {
					if !server.admitIngress(conn, true) {
						t.Fatal("tenant connections used up the inspection budget")
					}
					if !server.promoteIngress(conn) {
						server.releaseIngress(conn, true)
						continue
					}
				} else if !server.admitIngress(conn, false) {
					continue
				}
				held = append(held, conn)
			}
			if len(held) != tc.admitted {
				t.Fatalf("one address holds %d tenant places, want %d", len(held), tc.admitted)
			}
			server.releaseIngress(held[0], false)
			held[0] = newPublicIngressTestConn(t, visitor, 20000)
			if !server.admitIngress(held[0], false) {
				t.Fatal("a released place was not reusable")
			}
			if other := newPublicIngressTestConn(t, net.IPv4(192, 0, 2, 2), 20001); tc.admitted < publicIngressLimit {
				if !server.admitIngress(other, false) {
					t.Fatal("one address shut out another")
				}
				held = append(held, other)
			}
			for _, conn := range held {
				server.releaseIngress(conn, false)
			}
			server.ingressWorkers.Wait()
		})
	}
}

func TestRemoteSourcePrefixGroupsAddressAliases(t *testing.T) {
	for _, tc := range []struct {
		name   string
		remote net.Addr
		want   netip.Prefix
	}{
		{"IPv4", &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 10000}, netip.MustParsePrefix("192.0.2.1/32")},
		{"different port", &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 20000}, netip.MustParsePrefix("192.0.2.1/32")},
		{"IPv6", &net.TCPAddr{IP: net.ParseIP("2001:db8:1:2::1"), Port: 10000}, netip.MustParsePrefix("2001:db8:1:2::/64")},
		{"same IPv6 network", &net.TCPAddr{IP: net.ParseIP("2001:db8:1:2:ffff::2"), Port: 20000}, netip.MustParsePrefix("2001:db8:1:2::/64")},
		{"unknown peer", &net.UnixAddr{Name: "unknown", Net: "unix"}, netip.Prefix{}},
		{"nil peer", nil, netip.Prefix{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := remoteSourcePrefix(tc.remote)
			if got != tc.want || ok != tc.want.IsValid() {
				t.Fatalf("source prefix = %v, %v; want %v, %v", got, ok, tc.want, tc.want.IsValid())
			}
		})
	}
}

type publicIngressTestConn struct {
	net.Conn
	remote net.Addr
}

func (c *publicIngressTestConn) RemoteAddr() net.Addr {
	return c.remote
}

func newPublicIngressTestConn(t *testing.T, ip net.IP, port int) net.Conn {
	t.Helper()
	conn, peer := net.Pipe()
	t.Cleanup(func() { _ = conn.Close(); _ = peer.Close() })
	return &publicIngressTestConn{Conn: conn, remote: &net.TCPAddr{IP: ip, Port: port}}
}

func fillIngressBudget(t *testing.T, server *Server) []net.Conn {
	t.Helper()
	var conns []net.Conn
	for range publicIngressLimit {
		conn, peer := net.Pipe()
		t.Cleanup(func() { _ = conn.Close(); _ = peer.Close() })
		if !server.admitIngress(conn, false) {
			t.Fatal("connection below aggregate limit rejected")
		}
		conns = append(conns, conn)
	}
	return conns
}

func checkIngressSaturation(t *testing.T, server *Server, extra net.Conn) {
	t.Helper()
	if server.admitIngress(extra, false) {
		t.Fatal("raw TCP bypassed tenant connection budget")
	}
	if !server.admitIngress(extra, true) {
		t.Fatal("tenant saturation blocked root inspection")
	}
	if server.promoteIngress(extra) {
		t.Fatal("SNI tenant bypassed tenant connection budget")
	}
}

func checkIngressCapacityReuse(t *testing.T, server *Server, conns []net.Conn, extra net.Conn) {
	t.Helper()
	server.releaseIngress(conns[0], false)
	if !server.promoteIngress(extra) {
		t.Fatal("released tenant capacity was not reusable")
	}
}

func checkIngressShutdown(t *testing.T, server *Server, conns []net.Conn, extra net.Conn) {
	t.Helper()
	server.closeIngress()
	if server.admitIngress(conns[0], false) {
		t.Fatal("connection admitted after shutdown")
	}
	server.releaseIngress(extra, false)
	for _, conn := range conns[1:] {
		server.releaseIngress(conn, false)
	}
	server.ingressWorkers.Wait()
}

func TestCertificateSignerMismatchRejectsStartup(t *testing.T) {
	certPEM := loadMismatchedCert(t)
	keyPEM := loadMismatchedKey(t)
	stateDir := writeMismatchedStateDir(t, certPEM, keyPEM)
	checkMismatchedKeyRejected(t, stateDir)
}

func loadMismatchedCert(t *testing.T) []byte {
	t.Helper()
	managerA, err := acme.NewManager(acme.Config{BaseDomain: "localhost", KeyDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if err := managerA.EnsureTLSMaterial(t.Context()); err != nil {
		t.Fatal(err)
	}
	certFile, _, err := managerA.TLSFiles()
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	return certPEM
}

func loadMismatchedKey(t *testing.T) []byte {
	t.Helper()
	managerB, err := acme.NewManager(acme.Config{BaseDomain: "localhost", KeyDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if err := managerB.EnsureTLSMaterial(t.Context()); err != nil {
		t.Fatal(err)
	}
	_, keyFile, err := managerB.TLSFiles()
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	return keyPEM
}

func writeMismatchedStateDir(t *testing.T, certPEM, keyPEM []byte) string {
	t.Helper()
	stateDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(stateDir, "fullchain.pem"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "privatekey.pem"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return stateDir
}

func checkMismatchedKeyRejected(t *testing.T, stateDir string) {
	t.Helper()
	relay, err := NewServer(ServerConfig{
		PortalURL:     "https://localhost",
		StateDir:      stateDir,
		SNIListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	err = relay.Start(t.Context(), http.NotFoundHandler())
	if err == nil {
		_ = relay.Shutdown(context.Background())
		t.Fatal("Start() succeeded with mismatched certificate and private key")
	}
	if !strings.Contains(err.Error(), "private key does not match public key") {
		t.Fatalf("Start() error = %q, want key mismatch", err)
	}
}

func TestRelayHTTPRedirectListener(t *testing.T) {
	t.Run("enabled answers only with the canonical origin", func(t *testing.T) {
		for _, hsts := range []bool{false, true} {
			t.Run("hsts="+strconv.FormatBool(hsts), func(t *testing.T) {
				wantHSTS := ""
				if hsts {
					wantHSTS = "max-age=31536000"
				}
				verifyCanonicalRedirect(t, wantHSTS)
			})
		}
	})

	t.Run("disabled leaves the configured address unbound", func(t *testing.T) {
		verifyDisabledRedirect(t)
	})

	t.Run("bind failure cleans up and retries", func(t *testing.T) {
		verifyContendedRedirect(t)
	})
}

func reserveRedirectAddrs(t *testing.T) (string, string) {
	t.Helper()
	redirectListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	redirectAddr := redirectListener.Addr().String()
	_ = redirectListener.Close()
	sniListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sniAddr := sniListener.Addr().String()
	_ = sniListener.Close()
	return redirectAddr, sniAddr
}

func newRedirectProbeClient(t *testing.T) *http.Client {
	t.Helper()
	client := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       5 * time.Second,
	}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func startCanonicalRedirectServer(t *testing.T, redirectAddr, sniAddr, wantHSTS string) (*Server, context.Context, context.CancelFunc) {
	t.Helper()
	server, err := NewServer(ServerConfig{
		PortalURL:     "https://localhost:4017/base/?configured=discarded#fragment",
		StateDir:      t.TempDir(),
		SNIListenAddr: sniAddr,
		HTTPRedirect:  HTTPRedirectConfig{Enabled: true, Addr: redirectAddr, HSTS: wantHSTS != ""},
	})
	if err != nil {
		t.Fatalf("create portal server: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	if err := server.Start(ctx, http.NotFoundHandler()); err != nil {
		t.Fatalf("start portal server: %v", err)
	}
	return server, ctx, cancel
}

func checkRedirectMethod(t *testing.T, client *http.Client, redirectAddr, method, wantHSTS string) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+redirectAddr+"//tenant/path?secret=discarded", nil)
	if err != nil {
		t.Fatalf("build %s request: %v", method, err)
	}
	if method == http.MethodOptions {
		req.URL.Path = "*"
		req.URL.RawQuery = ""
	}
	req.Host = "attacker.example"
	req.Header.Set("X-Forwarded-Host", "other-attacker.example")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s redirect request: %v", method, err)
	}
	_ = resp.Body.Close()
	const wantLocation = "https://localhost:4017/base"
	if resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != wantLocation {
		t.Fatalf("%s: status=%d Location=%q, want 301 to %s", method, resp.StatusCode, resp.Header.Get("Location"), wantLocation)
	}
	if got := resp.Header.Get("Strict-Transport-Security"); got != wantHSTS {
		t.Fatalf("%s: Strict-Transport-Security=%q, want %q", method, got, wantHSTS)
	}
}

func checkRedirectShutdown(t *testing.T, server *Server, redirectAddr string) {
	t.Helper()
	shutdownCtx, c := context.WithTimeout(context.Background(), 5*time.Second)
	defer c()
	if err := server.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if err := server.Wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}
	released, err := net.Listen("tcp", redirectAddr)
	if err != nil {
		t.Fatalf("redirect port not released after shutdown: %v", err)
	}
	_ = released.Close()
}

func verifyCanonicalRedirect(t *testing.T, wantHSTS string) {
	t.Helper()
	redirectAddr, sniAddr := reserveRedirectAddrs(t)
	server, _, cancel := startCanonicalRedirectServer(t, redirectAddr, sniAddr, wantHSTS)
	defer cancel()
	client := newRedirectProbeClient(t)
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodOptions} {
		checkRedirectMethod(t, client, redirectAddr, method, wantHSTS)
	}
	checkRedirectShutdown(t, server, redirectAddr)
}

func startDisabledRedirectServer(t *testing.T, redirectAddr, sniAddr string) (*Server, context.Context, context.CancelFunc) {
	t.Helper()
	server, err := NewServer(ServerConfig{
		PortalURL:     "https://localhost:4017",
		StateDir:      t.TempDir(),
		SNIListenAddr: sniAddr,
		HTTPRedirect:  HTTPRedirectConfig{Addr: redirectAddr},
	})
	if err != nil {
		t.Fatalf("create portal server: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	if err := server.Start(ctx, http.NotFoundHandler()); err != nil {
		t.Fatalf("start portal server: %v", err)
	}
	t.Cleanup(func() {
		shutdownCtx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		_ = server.Shutdown(shutdownCtx)
		_ = server.Wait()
	})
	return server, ctx, cancel
}

func checkDisabledRedirectUnbound(t *testing.T, redirectAddr string) {
	t.Helper()
	listener, err := net.Listen("tcp", redirectAddr)
	if err != nil {
		t.Fatalf("disabled redirect must not bind the configured address %s: %v", redirectAddr, err)
	}
	_ = listener.Close()
}

func verifyDisabledRedirect(t *testing.T) {
	t.Helper()
	redirectAddr, sniAddr := reserveRedirectAddrs(t)
	_, _, cancel := startDisabledRedirectServer(t, redirectAddr, sniAddr)
	defer cancel()
	checkDisabledRedirectUnbound(t, redirectAddr)
}

func reserveOccupiedRedirectAddrs(t *testing.T) (net.Listener, string, string) {
	t.Helper()
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("occupy redirect address: %v", err)
	}
	redirectAddr := occupied.Addr().String()
	sniListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = occupied.Close()
		t.Fatal(err)
	}
	sniAddr := sniListener.Addr().String()
	_ = sniListener.Close()
	return occupied, redirectAddr, sniAddr
}

func newContendedRedirectServer(t *testing.T, cfg ServerConfig, occupied net.Listener) *Server {
	t.Helper()
	server, err := NewServer(cfg)
	if err != nil {
		_ = occupied.Close()
		t.Fatalf("create portal server: %v", err)
	}
	return server
}

func checkContendedRedirectStart(t *testing.T, ctx context.Context, server *Server, occupied net.Listener, sniAddr string) {
	t.Helper()
	if startErr := server.Start(ctx, http.NotFoundHandler()); startErr == nil {
		shutdownCtx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		_ = server.Shutdown(shutdownCtx)
		_ = server.Wait()
		_ = occupied.Close()
		t.Fatal("Start() succeeded with the redirect address already occupied")
	}
	if err := occupied.Close(); err != nil {
		t.Fatalf("release occupied redirect address: %v", err)
	}
	rebound, err := net.Listen("tcp", sniAddr)
	if err != nil {
		t.Fatalf("failed Start leaked the SNI listener: %v", err)
	}
	_ = rebound.Close()
}

func startRetryRedirectServer(ctx context.Context, t *testing.T, cfg ServerConfig) *Server {
	t.Helper()
	retry, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("create retry portal server: %v", err)
	}
	if err := retry.Start(ctx, http.NotFoundHandler()); err != nil {
		t.Fatalf("retry Start() after releasing the redirect address: %v", err)
	}
	return retry
}

func checkRetryRedirect(t *testing.T, client *http.Client, redirectAddr string) {
	t.Helper()
	resp, err := client.Get("http://" + redirectAddr + "/ignored")
	if err != nil {
		t.Fatalf("GET retry redirect: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != "https://localhost:4017" {
		t.Fatalf("retry: status=%d Location=%q, want 301 to the canonical origin", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func verifyContendedRedirect(t *testing.T) {
	t.Helper()
	occupied, redirectAddr, sniAddr := reserveOccupiedRedirectAddrs(t)
	cfg := ServerConfig{
		PortalURL:     "https://localhost:4017",
		StateDir:      t.TempDir(),
		SNIListenAddr: sniAddr,
		HTTPRedirect:  HTTPRedirectConfig{Enabled: true, Addr: redirectAddr},
	}
	server := newContendedRedirectServer(t, cfg, occupied)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	checkContendedRedirectStart(t, ctx, server, occupied, sniAddr)
	retry := startRetryRedirectServer(ctx, t, cfg)
	defer func() {
		shutdownCtx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		_ = retry.Shutdown(shutdownCtx)
		_ = retry.Wait()
	}()
	client := newRedirectProbeClient(t)
	checkRetryRedirect(t, client, redirectAddr)
}

func TestServerStatsLeaseLifecycleAndCumulativeTraffic(t *testing.T) {
	registry, server := newStatsLeaseFixture(t)
	response := registerStatsLease(t, registry)
	left, client := net.Pipe()
	right, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	bridgeDone := make(chan struct{})
	go func() {
		defer close(bridgeDone)
		server.proxy.bridge(t.Context(), left, right, types.ServiceIdentityKey{}, registry.bps)
	}()
	writeDone := make(chan error, 1)
	go func() {
		_, err := client.Write([]byte("hello"))
		writeDone <- err
	}()
	drainStatsBridge(t, peer, writeDone)
	checkStatsLeaseRegistered(t, server)
	_ = client.Close()
	_ = peer.Close()
	<-bridgeDone
	unregisterStatsLease(t, registry, response)
	checkStatsLeaseUnregistered(t, server)
}

func newStatsLeaseFixture(t *testing.T) (*leaseRegistry, *Server) {
	t.Helper()
	registry := newTestRegistry(t, false, false)
	server := &Server{registry: registry}
	if got := server.Stats(); got != (ServerStats{}) {
		t.Fatalf("initial Stats() = %+v", got)
	}
	if got := (*Server)(nil).Stats(); got != (ServerStats{}) {
		t.Fatalf("nil Stats() = %+v", got)
	}
	return registry, server
}

func registerStatsLease(t *testing.T, registry *leaseRegistry) types.RegisterResponse {
	t.Helper()
	_, _, response, err := registry.Register(types.RegisterChallengeRequest{
		Identity: newTestLeaseIdentity(t, "stats"),
	}, netip.MustParseAddr("203.0.113.10"), "", types.RelayDescriptor{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func checkStatsLeaseRegistered(t *testing.T, server *Server) {
	t.Helper()
	if got := server.Stats(); got.ActiveLeases != 1 || got.ActiveConnections != 1 {
		t.Fatalf("registered Stats() = %+v", got)
	}
}

func unregisterStatsLease(t *testing.T, registry *leaseRegistry, response types.RegisterResponse) {
	t.Helper()
	if _, err := registry.Unregister(types.UnregisterRequest{AccessToken: response.AccessToken}); err != nil {
		t.Fatal(err)
	}
}

func checkStatsLeaseUnregistered(t *testing.T, server *Server) {
	t.Helper()
	if got := server.Stats(); got != (ServerStats{ForwardedBytes: 5}) {
		t.Fatalf("unregistered Stats() = %+v", got)
	}
}
func drainStatsBridge(t *testing.T, peer net.Conn, writeDone <-chan error) {
	t.Helper()
	buf := make([]byte, 5)
	if _, err := io.ReadFull(peer, buf); err != nil {
		t.Fatal(err)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
}

func TestTransportPolicyPortRange(t *testing.T) {
	for _, tc := range []struct {
		name     string
		min, max int
		valid    bool
	}{
		{"disabled", 0, 0, false},
		{"missing minimum", 0, 3000, false},
		{"missing maximum", 3000, 0, false},
		{"negative", -1, 3000, false},
		{"overflow", 3000, 65536, false},
		{"reversed", 3001, 3000, false},
		{"single port", 3000, 3000, true},
		{"full range", 1, 65535, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := ServerConfig{MinPort: tc.min, MaxPort: tc.max}
			for _, udp := range []bool{false, true} {
				if err := cfg.ValidateTransportPolicy(udp, 0, !udp, 0); (err == nil) != tc.valid {
					t.Fatalf("range %d..%d, UDP %v: %v", tc.min, tc.max, udp, err)
				}
			}
			if err := cfg.ValidateTransportPolicy(false, 0, false, 0); err != nil {
				t.Fatalf("disabled transports require no port range: %v", err)
			}
		})
	}
}

func TestTransportPolicyValidationDoesNotChangeEnforcement(t *testing.T) {
	server, err := NewServer(ServerConfig{
		PortalURL: "https://localhost", StateDir: t.TempDir(),
		MinPort: 12000, MaxPort: 12010,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.ValidateTransportPolicy(true, 1, true, 2); err != nil {
		t.Fatal(err)
	}
	if server.supportsUDP() || server.supportsTCP() {
		t.Fatal("validation enabled transports before the policy was applied")
	}
	if err := server.SetTransportPolicy(true, 1, true, 2); err != nil {
		t.Fatal(err)
	}
	if err := server.SetTransportPolicy(false, -1, false, 0); err == nil {
		t.Fatal("negative capacity was accepted")
	}
	if !server.supportsUDP() || !server.supportsTCP() {
		t.Fatal("rejected policy changed transport enforcement")
	}
}

func TestServerStatsConcurrentLeaseLifecycle(t *testing.T) {
	registry, server, leaseIdentity := newConcurrentStatsFixture(t)
	var readers sync.WaitGroup
	for range 4 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for range 100 {
				checkConcurrentStatsBounds(t, server)
			}
		}()
	}
	reregisterConcurrentLeases(t, registry, leaseIdentity)
	readers.Wait()
	checkConcurrentStatsFinal(t, server)
}

func newConcurrentStatsFixture(t *testing.T) (*leaseRegistry, *Server, types.Identity) {
	t.Helper()
	registry := newTestRegistry(t, false, false)
	server := &Server{registry: registry}
	leaseIdentity := newTestLeaseIdentity(t, "stats-concurrent")
	return registry, server, leaseIdentity
}

func checkConcurrentStatsBounds(t *testing.T, server *Server) {
	t.Helper()
	if got := server.Stats(); got.ActiveLeases < 0 || got.ActiveLeases > 1 {
		t.Errorf("Stats() during registration = %+v", got)
	}
}

func reregisterConcurrentLeases(t *testing.T, registry *leaseRegistry, leaseIdentity types.Identity) {
	t.Helper()
	for range 10 {
		_, _, response, err := registry.Register(types.RegisterChallengeRequest{
			Identity: leaseIdentity,
		}, netip.MustParseAddr("203.0.113.10"), "", types.RelayDescriptor{}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := registry.Unregister(types.UnregisterRequest{AccessToken: response.AccessToken}); err != nil {
			t.Fatal(err)
		}
	}
}

func checkConcurrentStatsFinal(t *testing.T, server *Server) {
	t.Helper()
	if got := server.Stats(); got.ActiveLeases != 0 {
		t.Fatalf("final Stats() = %+v", got)
	}
}

func TestBackhaulPendingSourcesSharesIPv6SubnetBudget(t *testing.T) {
	sources := newBackhaulPendingSources()
	held := fillSubnetBudget(t, sources)
	extra := &net.UDPAddr{IP: net.ParseIP("2001:db8:1234:5678::ffff"), Port: 23456}
	other := &net.UDPAddr{IP: net.ParseIP("2001:db8:1234:5679::1"), Port: 23456}
	checkSubnetBudgetOverflow(t, sources, extra, other)
	checkSubnetBudgetRelease(t, sources, held, extra)
}

func fillSubnetBudget(t *testing.T, sources *backhaulPendingSources) []*net.UDPAddr {
	t.Helper()
	var held []*net.UDPAddr
	for i := 0; i < quicBackhaulPerSourceLimit; i++ {
		ip := net.ParseIP("2001:db8:1234:5678::1")
		ip[len(ip)-1] = byte(i + 1)
		remote := &net.UDPAddr{IP: ip, Port: 12345 + i}
		if !sources.acquire(remote) {
			t.Fatalf("address %s rejected within subnet budget", remote)
		}
		held = append(held, remote)
	}
	return held
}

func checkSubnetBudgetOverflow(t *testing.T, sources *backhaulPendingSources, extra, other *net.UDPAddr) {
	t.Helper()
	if sources.acquire(extra) {
		t.Fatal("another address in the same /64 bypassed the subnet budget")
	}
	if !sources.acquire(other) {
		t.Fatal("a different /64 did not have an independent budget")
	}
}

func checkSubnetBudgetRelease(t *testing.T, sources *backhaulPendingSources, held []*net.UDPAddr, extra *net.UDPAddr) {
	t.Helper()
	sources.release(held[0])
	if !sources.acquire(extra) {
		t.Fatal("released subnet slot could not be acquired by another address")
	}
	if sources.acquire(held[0]) {
		t.Fatal("reacquiring the released subnet slot exceeded the shared budget")
	}
}
func TestNewServerRejectsPortalURLCredentialsWithoutEchoingThem(t *testing.T) {
	_, err := NewServer(ServerConfig{
		PortalURL: "https://user:secret@localhost",
		StateDir:  t.TempDir(),
	})
	if err == nil {
		t.Fatal("NewServer() error = nil, want credential rejection")
	}
	if strings.Contains(err.Error(), "user") || strings.Contains(err.Error(), "secret") {
		t.Fatalf("NewServer() error exposes PORTAL_URL credentials: %q", err)
	}
}

func TestHTTPRedirectTargetValidation(t *testing.T) {
	for _, target := range []string{"http://localhost:4017", "http://relay.example", "//relay.example", "https://user:pass@relay.example", "https://relay.example:0", "https://relay.example:65536", "https://relay.example:bad", "https://relay.example:", "https:///missing-host", "https://./"} {
		t.Run(target, func(t *testing.T) {
			rejectRedirectTarget(t, target)
		})
	}

	for _, scheme := range []string{"HTTPS", "hTtPs"} {
		t.Run(scheme, func(t *testing.T) {
			admitRedirectTarget(t, scheme)
		})
	}
}

func rejectRedirectTarget(t *testing.T, target string) {
	t.Helper()
	if _, err := NormalizeHTTPRedirectConfig(HTTPRedirectConfig{Enabled: true}, target); err == nil {
		t.Fatal("NormalizeHTTPRedirectConfig() error = nil, want invalid redirect target rejection")
	}
}

func admitRedirectTarget(t *testing.T, scheme string) {
	t.Helper()
	hsts := scheme != "HTTPS"
	cfg, err := NormalizeHTTPRedirectConfig(HTTPRedirectConfig{
		Enabled: true,
		HSTS:    hsts,
	}, scheme+"://localhost:4017/base/?configured=discarded#fragment")
	if err != nil {
		t.Fatalf("NormalizeHTTPRedirectConfig() error = %v, want %q scheme accepted", err, scheme)
	}
	if !cfg.Enabled || cfg.Addr != DefaultHTTPRedirectAddr || cfg.HSTS != hsts {
		t.Fatalf("NormalizeHTTPRedirectConfig() cfg = %+v, want enabled config with default redirect address and hsts=%v", cfg, hsts)
	}
}

func TestNewServerSeparatesPublicAndLocalSNIPorts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		portalURL     string
		localSNIPort  int
		wantLocalPort int
	}{
		{"default ports", "https://relay.example.com", 0, 443},
		{"negative port falls back to HTTPS", "https://relay.example.com:9443", -1, 443},
		{"local bind override", "https://relay.example.com", 8443, 8443},
		{"explicit public port", "https://relay.example.com:9443", 443, 443},
		{"unoverridden listener follows public port", "https://relay.example.com:9443", 0, 9443},
		{"explicit override keeps mapped listener", "https://localhost:8443", 443, 443},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := ValidateServerConfig(ServerConfig{
				PortalURL: tc.portalURL,
				StateDir:  t.TempDir(),
				SNIPort:   tc.localSNIPort,
			})
			if err != nil {
				t.Fatalf("ValidateServerConfig() error = %v", err)
			}
			if got := cfg.SNIPort; got != tc.wantLocalPort {
				t.Fatalf("ServerConfig.SNIPort = %d, want local port %d", got, tc.wantLocalPort)
			}
		})
	}
}

func TestRegisterLeaseWithUDPAndRawTCP(t *testing.T) {
	registry := newTestRegistry(t, true, true)
	_, _, resp, err := registry.Register(types.RegisterChallengeRequest{
		Identity:   newTestLeaseIdentity(t, "demo"),
		UDPEnabled: true,
		TCPEnabled: true,
	}, netip.MustParseAddr("203.0.113.10"), "", types.RelayDescriptor{}, nil, nil)
	if err != nil {
		t.Fatalf("registry.Register() error = %v", err)
	}
	if !resp.UDPEnabled || !resp.TCPEnabled || resp.UDPAddr == "" || resp.TCPAddr == "" {
		t.Fatalf("RegisterResponse transports = %+v, want UDP and raw TCP endpoints", resp)
	}
	if _, ok := registry.Lookup("demo.example.com"); !ok {
		t.Fatal("Lookup(derived public hostname) = false, want registered lease")
	}
}

func TestRawPortsAreAllocatedPerIdentity(t *testing.T) {
	registry := newTestRegistry(t, true, true)
	register := func(clientIP string) types.RegisterResponse {
		t.Helper()
		_, _, resp, err := registry.Register(types.RegisterChallengeRequest{
			Identity:   newTestLeaseIdentity(t, "shared"),
			UDPEnabled: true,
			TCPEnabled: true,
		}, netip.MustParseAddr(clientIP), "", types.RelayDescriptor{}, nil, nil)
		if err != nil {
			t.Fatalf("registry.Register() error = %v", err)
		}
		return resp
	}

	first := register("203.0.113.10")
	second := register("203.0.113.11")
	if first.UDPAddr == second.UDPAddr || first.TCPAddr == second.TCPAddr {
		t.Fatalf("different identities shared raw endpoints: first=%+v second=%+v", first, second)
	}
}

func TestConnectRejectsWebSocketWithoutCapability(t *testing.T) {
	t.Parallel()

	_, relayURL, capability := newConnectTestRelay(t)
	for name, opts := range map[string]*websocket.DialOptions{
		"no capability": {Subprotocols: []string{types.ReverseSubprotocol}},
		"no marker":     {Subprotocols: []string{capability}},
		"header only": {
			Subprotocols: []string{types.ReverseSubprotocol},
		},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		socket, _, err := websocket.Dial(ctx, wsURL(relayURL), opts)
		cancel()
		if err == nil {
			_ = socket.CloseNow()
			t.Errorf("%s: Dial() error = nil, want the session refused", name)
		}
	}
}

func newConnectTestRelay(t *testing.T) (*Server, *url.URL, string) {
	t.Helper()

	registry := newTestRegistry(t, false, false)
	record, _, registered, err := registry.Register(types.RegisterChallengeRequest{
		Identity: newTestLeaseIdentity(t, "browser"),
	}, netip.MustParseAddr("203.0.113.10"), "", types.RelayDescriptor{}, nil, nil)
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	registry.setIdentityAccess(record.ServiceKey(), types.LeaseRoutable, 1)
	server := &Server{registry: registry}
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		server.HandleConnect(w, r, netip.MustParseAddr("203.0.113.10"))
	}))
	t.Cleanup(relay.Close)

	relayURL, err := url.Parse(relay.URL + types.PathSDKConnect)
	if err != nil {
		t.Fatal(err)
	}
	return server, relayURL, registered.ReverseEndpoint.Capability
}

func wsURL(relayURL *url.URL) string {
	return strings.Replace(relayURL.String(), "http://", "ws://", 1)
}

// A visitor over its share on one replica may use a sibling. Over its share on
// all of them it is refused at once instead of holding relay-wide capacity.
func TestReplicaSourceLimitTriesSiblingsThenRefuses(t *testing.T) {
	registry := newTestRegistry(t, false, false)
	server := &Server{registry: registry}
	identity := newTestLeaseIdentity(t, "shares")
	full, _ := registerHTTPReplica(t, registry, identity)
	sibling, _ := registerHTTPReplica(t, registry, identity)
	source := netip.MustParsePrefix("192.0.2.1/32")
	exhaust := func(record *leaseRecord) {
		for range defaultLeaseWaitersPerSource {
			if _, err := registry.admitBridge(t.Context(), record, source, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	offer := func(record *leaseRecord) net.Conn {
		stream, origin := net.Pipe()
		t.Cleanup(func() { _ = origin.Close() })
		if err := record.reverse.Offer(stream); err != nil {
			t.Fatal(err)
		}
		return origin
	}
	connect := func() (net.Conn, chan error) {
		inbound, client := net.Pipe()
		t.Cleanup(func() { _ = client.Close() })
		result := make(chan error, 1)
		go func() { result <- server.bridgeLeaseConn(t.Context(), inbound, source, full, nil) }()
		return client, result
	}

	exhaust(full)
	offer(full)
	// The exhausted replica is the least recently selected, so it is tried first.
	// Its sibling has room but gets a ready stream only later.
	sibling.lastSelected = 1
	client, result := connect()
	<-time.After(50 * time.Millisecond)
	origin := offer(sibling)
	_ = origin.SetReadDeadline(time.Now().Add(3 * time.Second))
	frame := make([]byte, 1+types.TLSBindingSize)
	if _, err := io.ReadFull(origin, frame); err != nil || frame[0] != types.ReverseMarkerTLSStart {
		t.Fatalf("connection did not move to the sibling with room: %v", err)
	}
	_ = origin.Close()
	_ = client.Close()
	if err := <-result; err != nil {
		t.Fatalf("bridge through the sibling = %v", err)
	}

	exhaust(sibling)
	offer(sibling)
	_, result = connect()
	select {
	case err := <-result:
		if !errors.Is(err, errLeaseSourceLimit) {
			t.Fatalf("connection over every share = %v, want %v", err, errLeaseSourceLimit)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("connection over every share was held instead of refused")
	}
}

// A held connection takes one of the relay's tenant places, which no visitor
// limit covers, so a tunnel whose replicas are all full must refuse at once.
func TestFullReplicasRefuseInsteadOfHolding(t *testing.T) {
	registry := newTestRegistry(t, false, false)
	server := &Server{registry: registry}
	identity := newTestLeaseIdentity(t, "full")
	first, _ := registerHTTPReplica(t, registry, identity)
	second, _ := registerHTTPReplica(t, registry, identity)
	for _, record := range []*leaseRecord{first, second} {
		for range defaultLeaseBridgeLimit {
			if _, err := registry.admitBridge(t.Context(), record, netip.Prefix{}, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	inbound, client := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	result := make(chan error, 1)
	go func() {
		result <- server.bridgeLeaseConn(t.Context(), inbound, netip.MustParsePrefix("192.0.2.1/32"), first, nil)
	}()
	select {
	case err := <-result:
		if !errors.Is(err, errLeaseRejected) {
			t.Fatalf("connection to full replicas = %v, want %v", err, errLeaseRejected)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("connection to full replicas was held instead of refused")
	}
}

// A crashed client keeps its replica lease until expiry. Waiting on it must
// not hold an incoming connection while a sibling refills a stream.
func TestReplicaWaitMovesToSiblingThatRefills(t *testing.T) {
	registry := newTestRegistry(t, false, false)
	server := &Server{registry: registry}
	identity := newTestLeaseIdentity(t, "refill")
	dead, _ := registerHTTPReplica(t, registry, identity)
	healthy, _ := registerHTTPReplica(t, registry, identity)
	// The dead replica is the least recently selected, so it is waited on first.
	healthy.lastSelected = 1
	inbound, client := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	result := make(chan error, 1)
	go func() { result <- server.bridgeLeaseConn(t.Context(), inbound, netip.Prefix{}, dead, nil) }()

	<-time.After(50 * time.Millisecond)
	stream, origin := net.Pipe()
	t.Cleanup(func() { _ = origin.Close() })
	if err := healthy.reverse.Offer(stream); err != nil {
		t.Fatal(err)
	}
	// The claim frame reaches the healthy replica long before the 10 s deadline.
	_ = origin.SetReadDeadline(time.Now().Add(3 * time.Second))
	frame := make([]byte, 1+types.TLSBindingSize)
	if _, err := io.ReadFull(origin, frame); err != nil || frame[0] != types.ReverseMarkerTLSStart {
		t.Fatalf("connection did not move to the refilled replica: %v", err)
	}
	_ = client.Close()
	_ = origin.Close()
	if err := <-result; err != nil {
		t.Fatalf("bridge: %v", err)
	}
}

func TestCacheFallbackRevocationInterruptsDownstreamWrite(t *testing.T) {
	registry := newTestRegistry(t, false, false)
	record, _, _, err := registry.Register(types.RegisterChallengeRequest{
		Identity: newTestLeaseIdentity(t, "fallback"), Cache: true,
	}, netip.Addr{}, "", types.RelayDescriptor{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	registry.setIdentityAccess(record.ServiceKey(), types.LeaseRoutable, 1)
	bridge, err := registry.admitBridge(t.Context(), record, netip.Prefix{}, nil)
	if err != nil {
		t.Fatal(err)
	}

	var p proxy
	writing, done := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		defer close(done)
		p.serveHTTPBridge(w, req, record, bridge, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			close(writing)
			data := make([]byte, 32<<10)
			for {
				if _, err := w.Write(data); err != nil {
					return
				}
			}
		}))
	}))
	defer server.Close()
	client, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	// Leave the response unread. Closing the origin alone cannot wake Write.
	select {
	case <-writing:
	case <-time.After(2 * time.Second):
		t.Fatal("response did not start")
	}
	bridge.cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stalled response retained its bridge after cancellation")
	}
	if len(record.bridges) != 0 || p.activeConnectionCount() != 0 {
		t.Fatal("canceled fallback retained capacity")
	}
}

func TestServeHTTPBridgeRetainsBridgeSlotUntilWorkerExits(t *testing.T) {
	registry := newTestRegistry(t, false, false)
	record, _, _, err := registry.Register(types.RegisterChallengeRequest{
		Identity: newTestLeaseIdentity(t, "slot-hold"), Cache: true,
	}, netip.Addr{}, "", types.RelayDescriptor{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	registry.setIdentityAccess(record.ServiceKey(), types.LeaseRoutable, 1)
	bridge, err := registry.admitBridge(t.Context(), record, netip.Prefix{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var p proxy
	entered, releaseWorker, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://localhost/", nil)
		p.serveHTTPBridge(rec, req, record, bridge, http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
			close(entered)
			<-req.Context().Done()
			<-releaseWorker
		}))
	}()
	<-entered
	bridge.cancel()
	time.Sleep(20 * time.Millisecond)
	record.mu.Lock()
	inFlight := len(record.bridges)
	record.mu.Unlock()
	close(releaseWorker)
	<-done
	if inFlight != 1 {
		t.Fatalf("revoked fallback worker released bridge slot before exiting: len(record.bridges) = %d, want 1", inFlight)
	}
	record.mu.Lock()
	remaining := len(record.bridges)
	record.mu.Unlock()
	if remaining != 0 || p.activeConnectionCount() != 0 {
		t.Fatalf("finished fallback worker retained capacity: bridges=%d active=%d", remaining, p.activeConnectionCount())
	}
}

func TestCacheFallbackCancellationEndsUploadAndDeliversError(t *testing.T) {
	registry := newTestRegistry(t, false, false)
	record, _, _, err := registry.Register(types.RegisterChallengeRequest{
		Identity: newTestLeaseIdentity(t, "upload"), Cache: true,
	}, netip.Addr{}, "", types.RelayDescriptor{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	registry.setIdentityAccess(record.ServiceKey(), types.LeaseRoutable, 1)
	bridge, err := registry.admitBridge(t.Context(), record, netip.Prefix{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var p proxy
	started := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		p.serveHTTPBridge(w, req, record, bridge, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			close(started)
			if _, err := io.Copy(io.Discard, req.Body); err != nil {
				w.WriteHeader(http.StatusBadGateway)
			}
		}))
	}))
	defer server.Close()
	client, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(client, "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\nx"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
		bridge.cancel()
	case <-time.After(2 * time.Second):
		t.Fatal("upload did not start")
	}
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("canceled upload returned %s", resp.Status)
	}
}

func TestCacheFallbackDiscardsBindingAndHonorsBridgeRevocation(t *testing.T) {
	dir := t.TempDir()
	server, err := NewServer(ServerConfig{
		PortalURL: "https://localhost",
		StateDir:  dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.prepareAPITLS(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.acmeManager.Stop(context.Background()) })

	leaseID := newTestLeaseIdentity(t, "cached-site")
	record, _, _, err := server.registry.Register(types.RegisterChallengeRequest{
		Identity: leaseID,
		Cache:    true,
	}, netip.MustParseAddr("203.0.113.10"), "", types.RelayDescriptor{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	server.SetServiceIdentityAccess(record.ServiceKey(), types.LeaseRoutable, 1)
	bridge, err := server.registry.admitBridge(t.Context(), record, netip.MustParsePrefix("198.51.100.1/32"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer record.releaseBridge(bridge)

	stream, origin := net.Pipe()
	t.Cleanup(func() { _ = origin.Close() })
	if err := record.reverse.Offer(stream); err != nil {
		t.Fatal(err)
	}

	observedBinding := make(chan []byte, 1)
	go func() {
		frame := make([]byte, 1+types.TLSBindingSize)
		if _, err := io.ReadFull(origin, frame); err == nil && frame[0] == types.ReverseMarkerTLSStart {
			observedBinding <- append([]byte(nil), frame[1:]...)
		}
		_ = origin.Close()
	}()

	tr := server.serveCachedSiteFallbackTransport(record.Hostname, record, bridge)
	defer tr.CloseIdleConnections()
	if _, err := tr.DialTLSContext(t.Context(), "tcp", record.Hostname+":443"); err == nil {
		t.Fatal("expected failed TLS handshake when origin closes stream")
	}

	binding := <-observedBinding
	if err := server.registry.bindings.ValidateAndConsume(binding, record.id, nil); err == nil {
		t.Fatal("cache fallback leaked TLS binding in BindingRegistry after DialTLSContext returned")
	}

	// Verify revocation cancels an active fallback bridge waiting for an origin stream.
	waitBridge, err := server.registry.admitBridge(t.Context(), record, netip.MustParsePrefix("198.51.100.2/32"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer record.releaseBridge(waitBridge)

	waitTr := server.serveCachedSiteFallbackTransport(record.Hostname, record, waitBridge)
	defer waitTr.CloseIdleConnections()
	dialErr := make(chan error, 1)
	go func() {
		_, err := waitTr.DialTLSContext(waitBridge.ctx, "tcp", record.Hostname+":443")
		dialErr <- err
	}()
	time.Sleep(25 * time.Millisecond)
	server.SetServiceIdentityAccess(record.ServiceKey(), types.LeaseDenied, 2)
	select {
	case err := <-dialErr:
		if err == nil {
			t.Fatal("expected revoked fallback bridge dial to fail")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("revoking identity access did not abort active cache fallback bridge")
	}
}
