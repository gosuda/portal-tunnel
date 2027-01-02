package e2e_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/localtls"
	"github.com/gosuda/portal-tunnel/v2/portal/namespace"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/types"
)

func writeTenantCertificate(t *testing.T, hostnames ...string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(762),
		Subject:      pkix.Name{CommonName: "local tenant test"},
		DNSNames:     hostnames,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tenant.pem"), filepath.Join(dir, "tenant.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// An exact tenant leaf uses separate trust from the relay and never needs to
// cover the friendly alias, which stays on the Keyless path.
func TestLocalTenantCertificate(t *testing.T) {
	h := newHarness(t)
	h.waitForPublicURL()
	id, err := identity.Generate("manual")
	if err != nil {
		t.Fatal(err)
	}
	hostname, err := namespace.LocalTLSHostname(id.Name, id.Address, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := writeTenantCertificate(t, hostname)
	_, ready := namespaceService(t, h, id, marker, sdk.WithTLSCertificate(certFile, keyFile))
	if body, ok := tenantGet(h.sniAddr, certFile, ready.PublicURL); !ok || body != marker {
		t.Fatalf("manual leaf response=%q ok=%v", body, ok)
	}
	if _, ok := tenantGet(h.sniAddr, h.certificate, ready.PublicURL); ok {
		t.Fatal("tenant unexpectedly used relay certificate")
	}
	if ready.AliasURL == "" {
		t.Fatal("manual leaf unnecessarily suppressed friendly alias")
	}
	if body, ok := tenantGet(h.sniAddr, h.certificate, ready.AliasURL); !ok || body != marker {
		t.Fatalf("friendly keyless response=%q ok=%v", body, ok)
	}
}

func TestLocalTenantCertificateWrongHostnameFailsReady(t *testing.T) {
	certFile, keyFile := writeTenantCertificate(t, "other.example")
	h := newHarness(t, sdk.WithTLSCertificate(certFile, keyFile))
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	_, err := h.exposure.WaitReady(ctx)
	var hostnameErr x509.HostnameError
	if !errors.Is(err, localtls.ErrLocalCertificate) || !errors.As(err, &hostnameErr) {
		t.Fatalf("WaitReady=%v, want local hostname error", err)
	}
	for _, status := range h.exposure.Relays() {
		if status.PublicURL != "" {
			t.Fatalf("invalid certificate advertised canonical: %+v", status)
		}
	}
	publicURL := "https://" + net.JoinHostPort(hostnameErr.Host, strconv.Itoa(h.sniPort))
	if _, ok := tenantGet(h.sniAddr, h.certificate, publicURL); ok {
		t.Fatal("invalid manual certificate fell back to relay signing")
	}
}

func TestLocalCertificateExpiryWithdrawsCanonical(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.waitForPublicURL()
	id, err := identity.Generate("expiry")
	if err != nil {
		t.Fatal(err)
	}
	hostname, err := namespace.LocalTLSHostname(id.Name, id.Address, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := writeTenantCertificate(t, hostname)
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	leaf.NotAfter = time.Now().Add(4 * time.Second).Truncate(time.Second)
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, leaf.PublicKey, pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	exposure, ready := namespaceService(t, h, id, marker, sdk.WithTLSCertificate(certFile, keyFile))
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	published := false
	for !published {
		for _, lease := range h.server.PublicLeases() {
			if lease.CanonicalHostname == hostname && lease.CanonicalReady {
				published = true
			}
		}
		if !published {
			select {
			case <-tick.C:
			case <-ctx.Done():
				t.Fatal("relay did not receive canonical readiness through lease renewal")
			}
		}
	}
	// Expiry must arrive as a lifecycle event without a request, reconnect,
	// certificate reload, or a caller querying Relays to repair its snapshot.
	for {
		select {
		case update := <-exposure.Updates():
			if update.State != sdk.RelayReady || update.PublicURL != "" || update.AliasURL != ready.AliasURL {
				continue
			}
			if status := exposure.Relays()[0]; status.PublicURL != "" || status.AliasURL != ready.AliasURL {
				t.Fatalf("snapshot disagrees with expiry event: %+v", status)
			}
			for _, lease := range h.server.PublicLeases() {
				if lease.CanonicalHostname == hostname && lease.CanonicalReady {
					t.Fatal("relay still advertises the expired canonical")
				}
			}
			if body, ok := tenantGet(h.sniAddr, h.certificate, ready.AliasURL); !ok || body != marker {
				t.Fatalf("expiry removed the separate legacy endpoint: %q, %v", body, ok)
			}
			return
		case <-ctx.Done():
			t.Fatal("no canonical withdrawal event at certificate expiry")
		}
	}
}

// namespaceService exercises the public HTTP server against an ordinary h1-only
// origin. It intentionally does not replace any production transport or issuer.
func namespaceService(t *testing.T, h *harness, id types.Identity, body string, opts ...sdk.Option) (*sdk.Exposure, sdk.RelayStatus) {
	t.Helper()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 1 {
			t.Errorf("origin protocol = %s, want HTTP/1.1", r.Proto)
		}
		w.Header().Set("Cache-Control", "public, max-age=60")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(origin.Close)
	target, _ := url.Parse(origin.URL)
	exposure, err := sdk.Expose(t.Context(), id, []string{"https://" + h.sniAddr}, opts...)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- sdk.RunHTTP(t.Context(), exposure, httputil.NewSingleHostReverseProxy(target), "") }()
	t.Cleanup(func() {
		_ = exposure.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("HTTP service did not stop")
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	ready, err := exposure.WaitReady(ctx)
	if err != nil || len(ready) != 1 {
		t.Fatalf("namespace readiness = %+v, %v", ready, err)
	}
	for ready[0].PublicURL == "" && ready[0].CertificateError == nil {
		select {
		case <-ctx.Done():
			t.Fatalf("canonical URL not ready: %+v", exposure.Relays())
		case <-exposure.Updates():
			ready = exposure.Relays()
		}
	}
	return exposure, ready[0]
}

func namespaceResponse(t *testing.T, h *harness, publicURL, body string, h2 bool) *x509.Certificate {
	t.Helper()
	client, transport, ok := tenantTLSClient(h.sniAddr, h.certificate)
	if !ok {
		t.Fatal("load tenant trust")
	}
	transport.ForceAttemptHTTP2 = h2
	if h2 {
		transport.TLSClientConfig.NextProtos = []string{"h2", "http/1.1"}
	}
	defer transport.CloseIdleConnections()
	response, err := client.Get(publicURL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	wantProto := 1
	if h2 {
		wantProto = 2
	}
	if err != nil || response.StatusCode != 200 || string(data) != body || response.ProtoMajor != wantProto {
		t.Fatalf("namespace response: status=%d body=%q proto=%s error=%v", response.StatusCode, data, response.Proto, err)
	}
	if response.Header.Get("Cache-Control") != "public, max-age=60" {
		t.Fatal("browser cache policy was lost")
	}
	return response.TLS.PeerCertificates[0]
}

func TestServiceNamespaceHTTPAndSiblingIsolation(t *testing.T) {
	h := newHarness(t)
	h.waitForPublicURL() // Another identity already owns e2e.localhost.
	id, err := identity.Generate("e2e")
	if err != nil {
		t.Fatal(err)
	}
	first, blog := namespaceService(t, h, id, "blog", sdk.WithAutomaticTLS(t.TempDir(), true))
	if blog.AliasURL != "" {
		t.Fatalf("global alias collision acquired alias: %+v", blog)
	}
	id.Name = "api"
	_, api := namespaceService(t, h, id, "api", sdk.WithAutomaticTLS(t.TempDir(), true))
	address := strings.ToLower(strings.TrimPrefix(id.Address, "0x"))
	var leaves []*x509.Certificate
	for _, service := range []struct {
		status     sdk.RelayStatus
		name, body string
	}{{blog, "e2e", "blog"}, {api, "api", "api"}} {
		parsed, err := url.Parse(service.status.PublicURL)
		if err != nil {
			t.Fatal(err)
		}
		if parsed.Hostname() != service.name+"."+address+".localhost" {
			t.Fatalf("canonical URL = %s", parsed)
		}
		for _, h2 := range []bool{false, true} {
			leaf := namespaceResponse(t, h, service.status.PublicURL, service.body, h2)
			if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != parsed.Hostname() || leaf.IsCA {
				t.Fatalf("canonical leaf SANs=%v CA=%v", leaf.DNSNames, leaf.IsCA)
			}
			if !h2 {
				leaves = append(leaves, leaf)
			}
			client, transport, _ := tenantTLSClient(h.sniAddr, h.certificate)
			transport.ForceAttemptHTTP2 = h2
			if h2 {
				transport.TLSClientConfig.NextProtos = []string{"h2", "http/1.1"}
			}
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, service.status.PublicURL, nil)
			req.Host = "other." + address + ".localhost"
			response, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			transport.CloseIdleConnections()
			if response.StatusCode != http.StatusMisdirectedRequest {
				t.Fatalf("sibling authority mismatch (h2=%v) = %d", h2, response.StatusCode)
			}
		}
		conn, err := sdk.DialCanonicalTLS(t.Context(), h.sniAddr, parsed.Hostname(), &tls.Config{RootCAs: loadRelayCertPool(t, h.certificate)})
		if err != nil {
			t.Fatalf("native canonical binding: %v", err)
		}
		conn.Close()
	}
	if bytes.Equal(leaves[0].RawSubjectPublicKeyInfo, leaves[1].RawSubjectPublicKeyInfo) {
		t.Fatal("sibling services share leaf private key")
	}
	if api.AliasURL == "" {
		t.Fatalf("compatibility URLs missing: %+v", api)
	}
	for _, legacy := range []string{api.AliasURL} {
		leaf := namespaceResponse(t, h, legacy, "api", false)
		if !leaf.IsCA {
			t.Fatal("friendly/legacy path switched to tenant leaf")
		}
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	namespaceResponse(t, h, api.PublicURL, "api", true)
	if _, ok := tenantGet(h.sniAddr, h.certificate, blog.PublicURL); ok {
		t.Fatal("closed canonical returned retained response")
	}
}

func TestUnnamedNamespaceReservesDefaultService(t *testing.T) {
	h := newHarness(t)
	h.waitForPublicURL()
	id, err := identity.Generate("")
	if err != nil {
		t.Fatal(err)
	}
	_, ready := namespaceService(t, h, id, "unnamed", sdk.WithAutomaticTLS(t.TempDir(), true))
	parsed, _ := url.Parse(ready.PublicURL)
	address := strings.ToLower(strings.TrimPrefix(id.Address, "0x"))
	if parsed.Hostname() != "default."+address+".localhost" || ready.AliasURL != "" {
		t.Fatalf("unnamed canonical=%+v", ready)
	}
	namespaceResponse(t, h, ready.PublicURL, "unnamed", true)
	id.Name = "default"
	reserved, err := sdk.Expose(t.Context(), id, []string{"https://" + h.sniAddr}, sdk.WithAutomaticTLS(t.TempDir(), true))
	if err == nil {
		defer reserved.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		_, err = reserved.WaitReady(ctx)
	}
	if err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("explicit reserved service should be rejected: %v", err)
	}
	namespaceResponse(t, h, ready.PublicURL, "unnamed", true)
}

func TestLocalTLSForwardsCleartextGRPCStreamAndTrailers(t *testing.T) {
	h := newHarness(t)
	h.waitForPublicURL()

	grpcServer := grpc.NewServer()
	healthpb.RegisterHealthServer(grpcServer, health.NewServer())
	t.Cleanup(grpcServer.Stop)
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case healthpb.Health_Check_FullMethodName:
			grpcServer.ServeHTTP(w, r)
		case "/status":
			if r.ProtoMajor != 1 {
				http.Error(w, "status expected HTTP/1.1", http.StatusHTTPVersionNotSupported)
				return
			}
			_, _ = io.WriteString(w, "OK.")
		case "/polycentric.v2.FeedsService/GetExploreFeed":
			if r.ProtoMajor != 2 || r.Header.Get("Te") != "trailers" {
				http.Error(w, "gRPC expected h2c with TE: trailers", http.StatusHTTPVersionNotSupported)
				return
			}
			w.Header().Set("Content-Type", "application/grpc")
			w.WriteHeader(http.StatusOK)
			rc := http.NewResponseController(w)
			_ = rc.Flush()

			msg := make([]byte, 5)
			if _, err := io.ReadFull(r.Body, msg); err != nil {
				return
			}
			_, _ = w.Write([]byte("feed:" + string(msg)))
			_ = rc.Flush()
			w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
		default:
			http.NotFound(w, r)
		}
	}))
	origin.Config.Protocols = new(http.Protocols)
	origin.Config.Protocols.SetHTTP1(true)
	origin.Config.Protocols.SetUnencryptedHTTP2(true)
	origin.Start()
	t.Cleanup(origin.Close)

	routes, err := sdk.NewHTTPRoutes([]sdk.HTTPRouteConfig{{Prefix: "/", Upstream: origin.URL}})
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.Generate("harbor")
	if err != nil {
		t.Fatal(err)
	}
	exposure, err := sdk.Expose(t.Context(), id, []string{"https://" + h.sniAddr}, sdk.WithAutomaticTLS(t.TempDir(), true))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- sdk.RunHTTP(t.Context(), exposure, routes, "") }()
	t.Cleanup(func() {
		_ = exposure.Close()
		<-done
	})

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	ready, err := exposure.WaitReady(ctx)
	if err != nil || len(ready) != 1 {
		t.Fatalf("WaitReady = %+v, %v", ready, err)
	}
	for ready[0].PublicURL == "" && ready[0].CertificateError == nil {
		select {
		case <-ctx.Done():
			t.Fatalf("canonical URL not ready: %+v", exposure.Relays())
		case <-exposure.Updates():
			ready = exposure.Relays()
		}
	}

	client, transport, ok := tenantTLSClient(h.sniAddr, h.certificate)
	if !ok {
		t.Fatal("load tenant trust")
	}
	transport.ForceAttemptHTTP2 = true
	transport.TLSClientConfig.NextProtos = []string{"h2", "http/1.1"}
	defer transport.CloseIdleConnections()

	// Ordinary HTTP requests still reach the same upstream over HTTP/1.1.
	statusResp, err := client.Get(ready[0].PublicURL + "/status")
	if err != nil {
		t.Fatalf("GET /status: %v", err)
	}
	statusBody, _ := io.ReadAll(statusResp.Body)
	statusResp.Body.Close()
	if statusResp.StatusCode != http.StatusOK || statusResp.ProtoMajor != 2 || string(statusBody) != "OK." {
		t.Fatalf("/status = %d %s %q", statusResp.StatusCode, statusResp.Proto, statusBody)
	}

	// Exercise protobuf framing and non-OK RPC status with grpc-go. Dial the
	// harness listener while retaining the tenant authority for SNI and HTTP/2.
	publicURL, err := url.Parse(ready[0].PublicURL)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient("passthrough:///"+publicURL.Host,
		grpc.WithTransportCredentials(credentials.NewTLS(transport.TLSClientConfig)),
		grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			return transport.DialContext(ctx, "tcp", addr)
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	checker := healthpb.NewHealthClient(conn)
	result, err := checker.Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil || result.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		t.Fatalf("Health.Check = %v, %v", result, err)
	}
	if _, err := checker.Check(ctx, &healthpb.HealthCheckRequest{Service: "unknown"}); status.Code(err) != codes.NotFound {
		t.Fatalf("Health.Check(unknown) = %v, want NotFound", err)
	}

	// Verify headers arrive before the request body, then check the raw trailer.
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()
	grpcReq, err := http.NewRequestWithContext(ctx, http.MethodPost, ready[0].PublicURL+"/polycentric.v2.FeedsService/GetExploreFeed", pr)
	if err != nil {
		t.Fatal(err)
	}
	grpcReq.Header.Set("Content-Type", "application/grpc")
	grpcReq.Header.Set("Te", "trailers")

	grpcResp, err := client.Do(grpcReq)
	if err != nil {
		t.Fatalf("gRPC Do: %v", err)
	}
	defer grpcResp.Body.Close()
	if grpcResp.StatusCode != http.StatusOK || grpcResp.ProtoMajor != 2 {
		t.Fatalf("gRPC status=%d proto=%s", grpcResp.StatusCode, grpcResp.Proto)
	}

	if _, err := pw.Write([]byte("hello")); err != nil {
		t.Fatalf("gRPC stream write: %v", err)
	}
	_ = pw.Close()
	grpcBody, err := io.ReadAll(grpcResp.Body)
	if err != nil || string(grpcBody) != "feed:hello" {
		t.Fatalf("gRPC body = %q, %v", grpcBody, err)
	}
	if got := grpcResp.Trailer.Get("Grpc-Status"); got != "0" {
		t.Fatalf("Grpc-Status trailer = %q, want 0", got)
	}
}
