//go:build !js

package portal

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/portal/keyless"
	"github.com/gosuda/portal-tunnel/v2/portal/overlay"
	"github.com/gosuda/portal-tunnel/v2/portal/transport"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

func reserveLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func testOverlayRelayHandler(s *Server) http.Handler {
	mux := http.NewServeMux()
	loopback := netip.MustParseAddr("127.0.0.1")
	mux.HandleFunc(types.PathSDKDomain, s.HandleDomain)
	mux.HandleFunc(types.PathSDKCertificateChain, s.HandleCertificateChain)
	mux.HandleFunc(types.PathSDKRegisterChallenge, func(w http.ResponseWriter, r *http.Request) {
		key, resp, ok := s.HandleRegisterChallenge(w, r, loopback)
		if ok {
			if key.Valid() {
				s.SetServiceIdentityAccess(key, types.LeaseRoutable, 1)
			}
			utils.WriteAPIData(w, http.StatusCreated, resp)
		}
	})
	mux.HandleFunc(types.PathSDKRegister, func(w http.ResponseWriter, r *http.Request) {
		key, resp, ok := s.HandleRegister(w, r, func(types.ServiceIdentityKey) (types.LeaseAccess, func()) {
			return types.LeaseRoutable, func() {}
		})
		if ok {
			if key.Valid() {
				s.SetServiceIdentityAccess(key, types.LeaseRoutable, 1)
			}
			utils.WriteAPIData(w, http.StatusCreated, resp)
		}
	})
	mux.HandleFunc(types.PathSDKRenew, func(w http.ResponseWriter, r *http.Request) {
		s.HandleRenew(w, r, loopback)
	})
	mux.HandleFunc(types.PathSDKReverse, s.HandleReverseEndpoint)
	mux.HandleFunc(types.PathSDKUnregister, s.HandleUnregister)
	mux.HandleFunc(types.PathSDKConnect, func(w http.ResponseWriter, r *http.Request) {
		s.HandleConnect(w, r, loopback)
	})
	mux.HandleFunc(types.PathV1Sign, s.HandleSign)
	mux.HandleFunc(types.PathDiscovery, s.HandleRelayDiscovery)
	return mux
}

func startOverlayTestRelay(t *testing.T, ctx context.Context, port int, bootstraps []string, drainTimeout time.Duration) (*Server, *ivnpnet.Node, string, string, string) {
	t.Helper()
	sniAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	relayURL := "https://" + sniAddr
	stateDir := t.TempDir()

	var (
		nodeMu sync.Mutex
		node   *ivnpnet.Node
	)
	server, err := NewServer(ServerConfig{
		PortalURL:        relayURL,
		StateDir:         stateDir,
		Bootstraps:       bootstraps,
		SNIListenAddr:    sniAddr,
		SNIPort:          port,
		DiscoveryEnabled: true,
		Overlay: OverlayConfig{
			Mode:              ivnpnet.ModeOn,
			Listen:            "127.0.0.1:0",
			Advertise:         "127.0.0.1:0",
			Participation:     ivnpnet.ParticipationContributor,
			DrainTimeout:      drainTimeout,
			AllowPrivatePeers: true,
			DisableReseed:     true,
			CarrierFactory: func(ctx context.Context, cfg ivnpnet.Config) (overlay.Carrier, error) {
				n, err := ivnpnet.New(ctx, cfg)
				if err != nil {
					return nil, err
				}
				nodeMu.Lock()
				node = n
				nodeMu.Unlock()
				return n, nil
			},
		},
	})
	if err != nil {
		t.Fatalf("NewServer(): %v", err)
	}
	if err := server.Start(ctx, testOverlayRelayHandler(server)); err != nil {
		t.Fatalf("server.Start(): %v", err)
	}
	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutCtx)
		_ = server.Wait()
	})
	nodeMu.Lock()
	captured := node
	nodeMu.Unlock()
	if captured == nil {
		t.Fatal("overlay carrier node was not initialized")
	}
	return server, captured, relayURL, sniAddr, filepath.Join(stateDir, "fullchain.pem")
}

type overlayTestBufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *overlayTestBufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func openGatewayReverseStream(ctx context.Context, reverseURL *url.URL, capability string, tlsCfg *tls.Config) (net.Conn, error) {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 10 * time.Second},
		Config:    tlsCfg.Clone(),
	}
	conn, err := dialer.DialContext(ctx, "tcp", utils.EnsurePort(reverseURL.Host))
	if err != nil {
		return nil, err
	}
	req := &http.Request{
		Method: http.MethodGet,
		URL:    reverseURL,
		Host:   reverseURL.Host,
		Header: make(http.Header),
	}
	req.Header.Set(types.HeaderReverseCapability, capability)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "raw")
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, fmt.Errorf("gateway /sdk/connect returned status %d", resp.StatusCode)
	}
	_ = conn.SetDeadline(time.Time{})
	return &overlayTestBufferedConn{Conn: conn, r: reader}, nil
}

type chanListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newChanListener() *chanListener {
	return &chanListener{ch: make(chan net.Conn, 64), done: make(chan struct{})}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

func TestTwoRelayOverlayEndToEndHTTPAndStrictMode(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	// Start two real Portal relays (Ingress + Gateway) with embedded IVNP v0.11+ routers.
	ingressPort := reserveLoopbackPort(t)
	gatewayPort := reserveLoopbackPort(t)
	ingressBootstrap := "https://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(ingressPort))
	gatewayBootstrap := "https://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(gatewayPort))
	ingress, ingressNode, ingressURL, ingressSNI, ingressCert := startOverlayTestRelay(t, ctx, ingressPort, []string{gatewayBootstrap}, 200*time.Millisecond)
	gateway, gatewayNode, gatewayURL, _, gatewayCert := startOverlayTestRelay(t, ctx, gatewayPort, []string{ingressBootstrap}, 200*time.Millisecond)

	// Wire RouterInfo between the two real loopback IVNP routers and wait for convergence.
	riIngress, err := ingressNode.ExportLocalRouterInfo(ivnpnet.NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(ingress): %v", err)
	}
	riGateway, err := gatewayNode.ExportLocalRouterInfo(ivnpnet.NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(gateway): %v", err)
	}
	if _, err := ingressNode.ImportRouterInfo(ctx, ivnpnet.NetworkNameIVNP, riGateway); err != nil {
		t.Fatalf("ingress ImportRouterInfo(gateway): %v", err)
	}
	if _, err := gatewayNode.ImportRouterInfo(ctx, ivnpnet.NetworkNameIVNP, riIngress); err != nil {
		t.Fatalf("gateway ImportRouterInfo(ingress): %v", err)
	}
	if err := ingressNode.WaitReady(ctx); err != nil {
		t.Fatalf("ingressNode.WaitReady(): %v", err)
	}
	if err := gatewayNode.WaitReady(ctx); err != nil {
		t.Fatalf("gatewayNode.WaitReady(): %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for ingress.overlay.Destination() == "" || gateway.overlay.Destination() == "" {
		if time.Now().After(deadline) {
			t.Fatalf("overlay runtimes did not become ready: ingress=%q gateway=%q", ingress.overlay.Destination(), gateway.overlay.Destination())
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Exchange real signed RelayDescriptors via the production discovery verification path.
	now := time.Now().UTC().Truncate(time.Microsecond)
	ingressDesc, err := ingress.newSelfDescriptor(now)
	if err != nil {
		t.Fatalf("ingress.newSelfDescriptor(): %v", err)
	}
	gatewayDesc, err := gateway.newSelfDescriptor(now)
	if err != nil {
		t.Fatalf("gateway.newSelfDescriptor(): %v", err)
	}
	if ingressDesc.IVNPDestination == "" || gatewayDesc.IVNPDestination == "" {
		t.Fatalf("expected IVNP destinations on descriptors: ingress=%q gateway=%q", ingressDesc.IVNPDestination, gatewayDesc.IVNPDestination)
	}
	if _, err := ingress.relaySet.ApplyRelayDiscoveryResponse(gatewayDesc.APIHTTPSAddr, types.DiscoveryResponse{
		ProtocolVersion: types.DiscoveryVersion,
		Relays:          []types.RelayDescriptor{gatewayDesc},
	}, now); err != nil {
		t.Fatalf("ingress ApplyRelayDiscoveryResponse(gateway): %v", err)
	}
	if _, err := gateway.relaySet.ApplyRelayDiscoveryResponse(ingressDesc.APIHTTPSAddr, types.DiscoveryResponse{
		ProtocolVersion: types.DiscoveryVersion,
		Relays:          []types.RelayDescriptor{ingressDesc},
	}, now); err != nil {
		t.Fatalf("gateway ApplyRelayDiscoveryResponse(ingress): %v", err)
	}

	// Register a strict overlay lease directly at Ingress (with ReportedIP suppressed).
	clientID, err := identity.Generate("overlay-e2e")
	if err != nil {
		t.Fatalf("identity.Generate(): %v", err)
	}
	selfDesc, peerDescs, err := ingress.overlayIssueDescriptors(time.Now().UTC())
	if err != nil {
		t.Fatalf("overlayIssueDescriptors(): %v", err)
	}
	// Discovery also finds real public relays, which must not become the gateway.
	peerDescs = slices.DeleteFunc(peerDescs, func(peer types.RelayDescriptor) bool { return peer.APIHTTPSAddr != gatewayURL })
	if len(peerDescs) != 1 {
		t.Fatalf("overlay peers include %d descriptors of the gateway, want 1", len(peerDescs))
	}
	record, _, regResp, err := ingress.registry.Register(types.RegisterChallengeRequest{
		Identity:       clientID,
		Overlay:        true,
		OverlayRequire: true,
		TTL:            120,
	}, netip.MustParseAddr("127.0.0.1"), "", selfDesc, peerDescs, ingress.acmeManager.TLSMaterial())
	if err != nil {
		t.Fatalf("ingress.registry.Register(OverlayRequire): %v", err)
	}
	t.Cleanup(record.Close)
	ingress.SetServiceIdentityAccess(record.ServiceKey(), types.LeaseRoutable, 1)

	if !regResp.ReverseEndpoint.Overlay || regResp.ReverseEndpoint.Gateway == nil {
		t.Fatalf("expected overlay reverse endpoint, got: %+v", regResp.ReverseEndpoint)
	}
	if regResp.ReverseEndpoint.OverlayNetwork != ivnpnet.NetworkNameIVNP {
		t.Fatalf("ReverseEndpoint.OverlayNetwork = %q, want %q", regResp.ReverseEndpoint.OverlayNetwork, ivnpnet.NetworkNameIVNP)
	}
	if regResp.ReverseEndpoint.URL != gatewayURL+types.PathSDKConnect {
		t.Fatalf("ReverseEndpoint.URL = %q, want %q", regResp.ReverseEndpoint.URL, gatewayURL+types.PathSDKConnect)
	}
	if record.ReportedIP != "" {
		t.Fatalf("overlay lease ReportedIP = %q, want empty", record.ReportedIP)
	}

	// Keyless TLS client signs tenant certificates against Ingress just like sdk.Expose.
	tenantTLS, err := keyless.NewClient(ctx, keyless.ClientConfig{
		RelayURL:    ingressURL,
		Hostname:    regResp.Hostname,
		AccessToken: regResp.AccessToken,
	})
	if err != nil {
		t.Fatalf("keyless.NewClient(): %v", err)
	}
	defer tenantTLS.Close()

	// Serve HTTP over reverse streams accepted via Gateway -> IVNP (yamux mux) -> Ingress.
	acceptLn := newChanListener()
	defer acceptLn.Close()
	originSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "overlay-e2e-ok:"+r.URL.Path)
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = originSrv.Serve(acceptLn) }()
	defer originSrv.Close()

	gatewayCertPEM, err := os.ReadFile(gatewayCert)
	if err != nil {
		t.Fatalf("read gateway cert: %v", err)
	}
	gwRoots := x509.NewCertPool()
	gwRoots.AppendCertsFromPEM(gatewayCertPEM)
	gwTLS := &tls.Config{RootCAs: gwRoots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	reverseURL, err := url.Parse(regResp.ReverseEndpoint.URL)
	if err != nil {
		t.Fatalf("parse reverse URL: %v", err)
	}

	// Maintain 6 reverse stream slots connected to Gateway's /sdk/connect.
	slotCtx, slotCancel := context.WithCancel(ctx)
	defer slotCancel()
	readyStream := make(chan struct{}, 6)
	for range 6 {
		go func() {
			for slotCtx.Err() == nil {
				conn, err := openGatewayReverseStream(slotCtx, reverseURL, regResp.ReverseEndpoint.Capability, gwTLS)
				if err != nil {
					if slotCtx.Err() != nil {
						return
					}
					time.Sleep(25 * time.Millisecond)
					continue
				}
				select {
				case readyStream <- struct{}{}:
				default:
				}
				binding, err := transport.ReadStart(slotCtx, conn, 15*time.Second)
				if err != nil {
					_ = conn.Close()
					continue
				}
				tlsConn, err := tenantTLS.TerminateConn(slotCtx, conn, binding)
				if err != nil {
					_ = conn.Close()
					continue
				}
				select {
				case acceptLn.ch <- tlsConn:
				case <-acceptLn.done:
					_ = tlsConn.Close()
					return
				}
			}
		}()
	}
	select {
	case <-readyStream:
	case <-ctx.Done():
		t.Fatal("timed out waiting for gateway reverse stream")
	}

	// Drive 10 concurrent HTTPS/SNI requests through Ingress -> IVNP yamux -> Gateway -> Tunnel!
	ingressCertPEM, err := os.ReadFile(ingressCert)
	if err != nil {
		t.Fatalf("read ingress cert: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ingressCertPEM) {
		t.Fatal("append ingress cert")
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, ingressSNI)
		},
		ForceAttemptHTTP2: false,
	}
	defer tr.CloseIdleConnections()
	httpClient := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	publicURL := "https://" + net.JoinHostPort(regResp.Hostname, strconv.Itoa(ingressPort))

	const workers = 10
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			path := fmt.Sprintf("/stream-%d", idx)
			resp, err := httpClient.Get(publicURL + path)
			if err != nil {
				errCh <- fmt.Errorf("worker %d GET: %w", idx, err)
				return
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				errCh <- fmt.Errorf("worker %d read: %w", idx, err)
				return
			}
			want := "overlay-e2e-ok:" + path
			if resp.StatusCode != http.StatusOK || string(body) != want {
				errCh <- fmt.Errorf("worker %d got status=%d body=%q, want %q", idx, resp.StatusCode, string(body), want)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Verify live IVNP overlay observability reports real traffic across the overlay.
	ingressStats := ingress.OverlayStats()
	gatewayStats := gateway.OverlayStats()
	if !ingressStats.Ready || !gatewayStats.Ready {
		t.Fatalf("expected both overlay stats ready: ingress=%+v gateway=%+v", ingressStats, gatewayStats)
	}
	var totalBytes uint64
	for _, n := range ingressStats.Networks {
		totalBytes += n.SentBytes + n.ReceivedBytes
	}
	if totalBytes == 0 {
		t.Fatalf("expected non-zero IVNP overlay bytes on ingress: %+v", ingressStats)
	}
}
