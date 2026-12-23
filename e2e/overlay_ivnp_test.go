//go:build !js

package e2e_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/portal/keyless"
	"github.com/gosuda/portal-tunnel/v2/portal/transport"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

func startHermeticOverlaySeedMesh(t *testing.T, ctx context.Context, netID uint32) (string, string) {
	t.Helper()
	mesh := &ivnpnet.MeshConfig{
		NetID:     netID,
		Exclusive: new(false),
	}
	meshName := mesh.NetworkName()
	seedNode, err := ivnpnet.New(ctx, ivnpnet.Config{
		Role:              ivnpnet.RoleRelay,
		StateDir:          t.TempDir(),
		Listen:            "127.0.0.1:0",
		Advertise:         "127.0.0.1:0",
		Participation:     ivnpnet.ParticipationContributor,
		AllowPrivatePeers: true,
		DisableReseed:     true,
		Mesh:              mesh,
	})
	if err != nil {
		t.Fatalf("ivnpnet.New(seed): %v", err)
	}
	t.Cleanup(func() { _ = seedNode.Close() })

	seedRI, err := seedNode.ExportLocalRouterInfo(meshName)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(seed): %v", err)
	}
	meshPath := filepath.Join(t.TempDir(), "mesh.json")
	raw, err := json.Marshal(ivnpnet.MeshConfig{
		NetID:      netID,
		Exclusive:  new(false),
		Floodfills: []string{base64.StdEncoding.EncodeToString(seedRI)},
	})
	if err != nil {
		t.Fatalf("marshal mesh config: %v", err)
	}
	if err := os.WriteFile(meshPath, raw, 0o600); err != nil {
		t.Fatalf("write mesh config: %v", err)
	}
	return meshPath, meshName
}

func waitOverlayReady(t *testing.T, relay *portal.Server) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !relay.OverlayStats().Ready {
		if time.Now().After(deadline) {
			t.Fatalf("relay overlay did not become ready: %+v", relay.OverlayStats())
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func TestRelayOverlayCapabilitiesAndDirectPathPreservation(t *testing.T) {
	// A public gateway could let the strict registration replace the live
	// lease before its overlay connection fails. Discover only the local peer.
	bootstraps := types.BootstrapRelays
	types.BootstrapRelays = nil
	t.Cleanup(func() { types.BootstrapRelays = bootstraps })

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	finishResponse := make(chan struct{})
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, marker)
		if r.URL.Path == "/held" {
			w.(http.Flusher).Flush()
			select {
			case <-finishResponse:
				_, _ = io.WriteString(w, marker)
			case <-r.Context().Done():
			}
		}
	}))
	defer service.Close()

	// A verified peer without overlay support exercises gateway selection after
	// the strict registration passes the initial discovery availability check.
	peerPort := harnessPort(t, "127.0.0.1")
	peerAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(peerPort))
	peerURL := "https://" + peerAddr
	peerRelay := startControlRelay(t, ctx, portal.ServerConfig{
		PortalURL:        peerURL,
		StateDir:         t.TempDir(),
		SNIListenAddr:    peerAddr,
		SNIPort:          peerPort,
		DiscoveryEnabled: true,
		Overlay:          portal.OverlayConfig{Mode: ivnpnet.ModeOff},
	})
	t.Cleanup(func() { stopRelay(t, peerRelay) })

	meshPath, meshName := startHermeticOverlaySeedMesh(t, ctx, 210)

	port := harnessPort(t, "127.0.0.1")
	sniAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	relayURL := "https://" + sniAddr
	stateDir := t.TempDir()

	relay := startControlRelay(t, ctx, portal.ServerConfig{
		PortalURL:        relayURL,
		StateDir:         stateDir,
		SNIListenAddr:    sniAddr,
		SNIPort:          port,
		DiscoveryEnabled: true,
		Bootstraps:       []string{peerURL},
		Overlay: portal.OverlayConfig{
			Mode:              ivnpnet.ModeAuto,
			Listen:            "127.0.0.1:0",
			Advertise:         "127.0.0.1:0",
			MeshConfigPath:    meshPath,
			DrainTimeout:      200 * time.Millisecond,
			AllowPrivatePeers: true,
			DisableReseed:     true,
		},
	})
	t.Cleanup(func() { stopRelay(t, relay) })
	waitOverlayReady(t, relay)

	// 1. Verify /sdk/domain advertises IVNP overlay capabilities (mux + fail-closed + mesh + ivnp_net).
	client := relayControlClient(t, stateDir)
	resp, err := client.Get(relayURL + types.PathSDKDomain)
	if err != nil {
		t.Fatalf("GET /sdk/domain: %v", err)
	}
	defer resp.Body.Close()
	var domainEnv types.APIEnvelope[types.DomainResponse]
	if err := json.NewDecoder(resp.Body).Decode(&domainEnv); err != nil {
		t.Fatalf("decode /sdk/domain: %v", err)
	}
	if resp.StatusCode != http.StatusOK || !domainEnv.OK || domainEnv.Data.Overlay == nil {
		t.Fatalf("unexpected /sdk/domain response: status=%d env=%+v", resp.StatusCode, domainEnv)
	}
	ov := domainEnv.Data.Overlay
	if !ov.Mux || !ov.FailClosed || !slices.Contains(ov.Networks, meshName) || !slices.Contains(ov.Networks, ivnpnet.NetworkNameIVNP) {
		t.Fatalf("unexpected overlay capability advertisement: %+v", ov)
	}

	// 2. Verify OverlayStats reports default public relay contributor + floodfill + valid destination.
	stats := relay.OverlayStats()
	if stats.Destination == "" || stats.Participation != ivnpnet.ParticipationContributor || !stats.Floodfill {
		t.Fatalf("unexpected relay.OverlayStats(): %+v", stats)
	}

	// 3. Verify existing HTTPS direct path works completely untouched while overlay is active.
	directID, err := identity.Generate("https-untouched")
	if err != nil {
		t.Fatalf("identity.Generate(): %v", err)
	}
	exposure, err := sdk.Expose(ctx, directID, []string{relayURL})
	if err != nil {
		t.Fatalf("sdk.Expose(): %v", err)
	}
	defer exposure.Close()

	proxyCtx, proxyCancel := context.WithCancel(ctx)
	defer proxyCancel()
	go func() {
		_ = sdk.Proxy(proxyCtx, exposure, service.Listener.Addr().String())
	}()

	ready, err := exposure.WaitReady(ctx)
	if err != nil || len(ready) != 1 || ready[0].PublicURL == "" {
		t.Fatalf("exposure.WaitReady() = %+v, %v", ready, err)
	}
	waitServesMarker(t, "untouched HTTPS direct path", membershipRelay{
		relayURL: relayURL,
		sniAddr:  sniAddr,
		sniPort:  port,
		certPath: filepath.Join(stateDir, "fullchain.pem"),
		stateDir: stateDir,
	}, ready[0].PublicURL, 15*time.Second)

	waitForDiscoveryPeer(t, ctx, client, relayURL, peerURL, false)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ready[0].PublicURL+"/held", nil)
	if err != nil {
		t.Fatal(err)
	}
	held, err := newHeldSessionClient(sniAddr).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Body.Close()
	prefix := make([]byte, len(marker))
	if _, err := io.ReadFull(held.Body, prefix); err != nil || string(prefix) != marker {
		t.Fatalf("held stream before registration: got %q, err=%v", prefix, err)
	}

	strictExp, err := sdk.Expose(ctx, directID, []string{relayURL}, sdk.WithOverlayRequire())
	if err != nil {
		t.Fatalf("sdk.Expose(WithOverlayRequire): %v", err)
	}
	defer strictExp.Close()

	strictCtx, strictCancel := context.WithTimeout(ctx, 10*time.Second)
	defer strictCancel()
	for {
		relays := strictExp.Relays()
		if len(relays) == 1 && relays[0].State == sdk.RelayFailed {
			if relays[0].Failure != sdk.RelayFailureTerminal {
				t.Fatalf("strict overlay failure = %q, want %q (err=%v)", relays[0].Failure, sdk.RelayFailureTerminal, relays[0].Err)
			}
			var apiErr *types.APIRequestError
			if !errors.As(relays[0].Err, &apiErr) || apiErr.Code != types.APIErrorCodeFeatureUnavailable || apiErr.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("strict overlay err = %v, want APIErrorCodeFeatureUnavailable", relays[0].Err)
			}
			break
		}
		select {
		case <-strictExp.Updates():
		case <-strictCtx.Done():
			t.Fatalf("strict overlay did not fail closed with RelayFailed: relays=%+v", strictExp.Relays())
		}
	}

	close(finishResponse)
	if tail, err := io.ReadAll(held.Body); err != nil || string(tail) != marker {
		t.Fatalf("failed strict replacement interrupted the live stream: got %q, err=%v", tail, err)
	}
}

func TestTwoRelayOverlayEndToEndHTTPAndStrictMode(t *testing.T) {
	origBootstraps := types.BootstrapRelays
	types.BootstrapRelays = nil
	t.Cleanup(func() { types.BootstrapRelays = origBootstraps })

	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	meshPath, meshName := startHermeticOverlaySeedMesh(t, ctx, 211)

	ingressPort := harnessPort(t, "127.0.0.1")
	gatewayPort := harnessPort(t, "127.0.0.1")
	ingressSNI := net.JoinHostPort("127.0.0.1", strconv.Itoa(ingressPort))
	gatewaySNI := net.JoinHostPort("127.0.0.1", strconv.Itoa(gatewayPort))
	ingressURL := "https://" + ingressSNI
	gatewayURL := "https://" + gatewaySNI
	ingressDir := t.TempDir()
	gatewayDir := t.TempDir()

	ingress := startControlRelay(t, ctx, portal.ServerConfig{
		PortalURL:        ingressURL,
		StateDir:         ingressDir,
		Bootstraps:       []string{gatewayURL},
		SNIListenAddr:    ingressSNI,
		SNIPort:          ingressPort,
		DiscoveryEnabled: true,
		Overlay: portal.OverlayConfig{
			Mode:              ivnpnet.ModeOn,
			Listen:            "127.0.0.1:0",
			Advertise:         "127.0.0.1:0",
			Participation:     ivnpnet.ParticipationContributor,
			MeshConfigPath:    meshPath,
			DrainTimeout:      200 * time.Millisecond,
			AllowPrivatePeers: true,
			DisableReseed:     true,
		},
	})
	t.Cleanup(func() { stopRelay(t, ingress) })

	gateway := startControlRelay(t, ctx, portal.ServerConfig{
		PortalURL:        gatewayURL,
		StateDir:         gatewayDir,
		Bootstraps:       []string{ingressURL},
		SNIListenAddr:    gatewaySNI,
		SNIPort:          gatewayPort,
		DiscoveryEnabled: true,
		Overlay: portal.OverlayConfig{
			Mode:              ivnpnet.ModeOn,
			Listen:            "127.0.0.1:0",
			Advertise:         "127.0.0.1:0",
			Participation:     ivnpnet.ParticipationContributor,
			MeshConfigPath:    meshPath,
			DrainTimeout:      200 * time.Millisecond,
			AllowPrivatePeers: true,
			DisableReseed:     true,
		},
	})
	t.Cleanup(func() { stopRelay(t, gateway) })

	waitOverlayReady(t, ingress)
	waitOverlayReady(t, gateway)

	ingressClient := relayControlClient(t, ingressDir)
	waitForDiscoveryPeer(t, ctx, ingressClient, ingressURL, gatewayURL, true)

	ingressBase, err := url.Parse(ingressURL)
	if err != nil {
		t.Fatal(err)
	}
	clientID, err := identity.Generate("overlay-e2e")
	if err != nil {
		t.Fatalf("identity.Generate(): %v", err)
	}
	var challenge types.RegisterChallengeResponse
	if err := utils.HTTPDoAPIPath(ctx, ingressClient, ingressBase, http.MethodPost, types.PathSDKRegisterChallenge, types.RegisterChallengeRequest{
		Identity:       clientID,
		Overlay:        true,
		OverlayRequire: true,
		TTL:            120,
	}, nil, &challenge); err != nil {
		t.Fatalf("strict overlay challenge: %v", err)
	}
	signature, err := identity.NewLocalAuthority(clientID).SignEthereumPersonalMessage(challenge.SIWEMessage)
	if err != nil {
		t.Fatalf("sign SIWE: %v", err)
	}
	var regResp types.RegisterResponse
	if err := utils.HTTPDoAPIPath(ctx, ingressClient, ingressBase, http.MethodPost, types.PathSDKRegister, types.RegisterRequest{
		ChallengeID:   challenge.ChallengeID,
		SIWEMessage:   challenge.SIWEMessage,
		SIWESignature: signature,
		ReportedIP:    "198.51.100.42",
	}, nil, &regResp); err != nil {
		t.Fatalf("strict overlay registration: %v", err)
	}
	if !regResp.ReverseEndpoint.Overlay || regResp.ReverseEndpoint.Gateway == nil {
		t.Fatalf("expected overlay reverse endpoint, got: %+v", regResp.ReverseEndpoint)
	}
	if regResp.ReverseEndpoint.OverlayNetwork != meshName {
		t.Fatalf("ReverseEndpoint.OverlayNetwork = %q, want %q", regResp.ReverseEndpoint.OverlayNetwork, meshName)
	}
	if regResp.ReverseEndpoint.URL != gatewayURL+types.PathSDKConnect {
		t.Fatalf("ReverseEndpoint.URL = %q, want %q", regResp.ReverseEndpoint.URL, gatewayURL+types.PathSDKConnect)
	}

	for _, l := range ingress.PolicyLeases() {
		if l.Address == clientID.Address && l.ReportedIP != "" {
			t.Fatalf("overlay lease leaked ReportedIP = %q, want empty", l.ReportedIP)
		}
	}

	tenantTLS, err := keyless.NewClient(ctx, keyless.ClientConfig{
		RelayURL:    ingressURL,
		Hostname:    regResp.Hostname,
		AccessToken: regResp.AccessToken,
	})
	if err != nil {
		t.Fatalf("keyless.NewClient(): %v", err)
	}
	defer tenantTLS.Close()

	acceptLn := newOverlayChanListener()
	defer acceptLn.Close()
	originSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "overlay-e2e-ok:"+r.URL.Path)
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = originSrv.Serve(acceptLn) }()
	defer originSrv.Close()

	gatewayCertPEM, err := os.ReadFile(filepath.Join(gatewayDir, "fullchain.pem"))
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

	ingressCertPEM, err := os.ReadFile(filepath.Join(ingressDir, "fullchain.pem"))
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

type overlayBufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *overlayBufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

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
	return &overlayBufferedConn{Conn: conn, r: reader}, nil
}

type overlayChanListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newOverlayChanListener() *overlayChanListener {
	return &overlayChanListener{ch: make(chan net.Conn, 64), done: make(chan struct{})}
}

func (l *overlayChanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *overlayChanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *overlayChanListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

func waitForDiscoveryPeer(t *testing.T, ctx context.Context, client *http.Client, relayURL, peerURL string, wantOverlay bool) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, relayURL+types.PathDiscovery, nil)
	if err != nil {
		t.Fatal(err)
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var result types.APIEnvelope[types.DiscoveryResponse]
		err = json.NewDecoder(resp.Body).Decode(&result)
		_ = resp.Body.Close()
		if err != nil || !result.OK {
			t.Fatalf("read discovery response: status=%d, err=%v", resp.StatusCode, err)
		}
		for _, descriptor := range result.Data.Relays {
			if descriptor.APIHTTPSAddr == peerURL && (descriptor.IVNPDestination != "") == wantOverlay {
				return
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("relay discovery did not publish peer %s (wantOverlay=%v): %v", peerURL, wantOverlay, ctx.Err())
		case <-ticker.C:
		}
	}
}
