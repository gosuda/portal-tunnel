//go:build !js

package e2e_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal"
	"github.com/gosuda/portal-tunnel/v2/portal/direct"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/types"
)

// pairDirectNodes starts a Direct Connect service and client that know each
// other over loopback, without any public network.
func pairDirectNodes(t testing.TB, ctx context.Context, id types.Identity) (*direct.Listener, *direct.Dialer) {
	t.Helper()
	disableLAN := false
	directLn, err := direct.Listen(ctx, direct.ListenerConfig{
		Identity:          id,
		Listen:            "127.0.0.1:0",
		Advertise:         "127.0.0.1:0",
		DisableAutoNAT:    true,
		Participation:     ivnpnet.ParticipationContributor,
		LAN:               &disableLAN,
		AllowPrivatePeers: true,
		DisableReseed:     true,
	})
	if err != nil {
		t.Fatalf("direct.Listen(): %v", err)
	}
	t.Cleanup(func() { _ = directLn.Close() })

	dialer, err := direct.NewDialer(ctx, direct.DialerConfig{
		Listen:              "127.0.0.1:0",
		Advertise:           "127.0.0.1:0",
		DisableAutoNAT:      true,
		Participation:       ivnpnet.ParticipationContributor,
		EnableInboundDirect: true,
		AllowPrivatePeers:   true,
		DisableReseed:       true,
	})
	if err != nil {
		t.Fatalf("direct.NewDialer(): %v", err)
	}
	t.Cleanup(func() { _ = dialer.Close() })

	// Connect loopback RouterInfos between service and client Direct Connect nodes.
	riServer, err := directLn.Node().ExportLocalRouterInfo(ivnpnet.NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(server): %v", err)
	}
	riClient, err := dialer.Node().ExportLocalRouterInfo(ivnpnet.NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(client): %v", err)
	}
	if _, err := directLn.Node().ImportRouterInfo(ctx, ivnpnet.NetworkNameIVNP, riClient); err != nil {
		t.Fatalf("server ImportRouterInfo(client): %v", err)
	}
	if _, err := dialer.Node().ImportRouterInfo(ctx, ivnpnet.NetworkNameIVNP, riServer); err != nil {
		t.Fatalf("client ImportRouterInfo(server): %v", err)
	}
	if err := directLn.WaitReady(ctx); err != nil {
		t.Fatalf("directLn.WaitReady(): %v", err)
	}
	if err := dialer.WaitReady(ctx); err != nil {
		t.Fatalf("dialer.WaitReady(): %v", err)
	}
	return directLn, dialer
}

func TestDirectConnectParallelWithUntouchedHTTPSPath(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	// Boot a normal Portal HTTPS relay + origin via the standard E2E harness.
	h := newHarness(t)
	publicURL := h.waitForPublicURL()

	// Start a parallel IVNP Direct Connect listener with its own service identity
	// pointing to the exact same origin without modifying the HTTPS path.
	serviceID, err := identity.Generate("direct-parallel")
	if err != nil {
		t.Fatalf("identity.Generate(): %v", err)
	}
	directLn, dialer := pairDirectNodes(t, ctx, serviceID)

	// Proxy Direct Connect streams directly to the local HTTP origin.
	directCtx, directCancel := context.WithCancel(ctx)
	defer directCancel()
	directProxyErr := make(chan error, 1)
	go func() {
		directProxyErr <- direct.ProxyTCP(directCtx, directLn, h.service.Listener.Addr().String())
	}()

	// Issue a secp256k1-signed DirectStatement and verify it on the client side.
	token, err := directLn.StatementToken()
	if err != nil {
		t.Fatalf("StatementToken(): %v", err)
	}
	target, err := direct.ParseTarget(token, time.Now().UTC())
	if err != nil {
		t.Fatalf("ParseTarget(token): %v", err)
	}
	if target.ExpectedAddress != serviceID.Address {
		t.Fatalf("verified address = %q, want %q", target.ExpectedAddress, serviceID.Address)
	}

	// Start local TCP forwarder (`portal connect` engine).
	localLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen local TCP: %v", err)
	}
	fwdCtx, fwdCancel := context.WithCancel(ctx)
	defer fwdCancel()
	fwdErr := make(chan error, 1)
	go func() {
		fwdErr <- dialer.ServeTCPForward(fwdCtx, localLn, target)
	}()

	// Path 1: Untouched HTTPS relay path still serves the marker.
	if got := h.get(publicURL); got != marker {
		t.Fatalf("HTTPS relay path body = %q, want %q", got, marker)
	}

	// Path 2: Parallel IVNP Direct Connect path serves the exact same origin with zero relay traversal.
	httpClient := &http.Client{Timeout: 10 * time.Second}
	resp, err := httpClient.Get("http://" + localLn.Addr().String() + "/marker")
	if err != nil {
		t.Fatalf("Direct Connect GET failed: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read Direct Connect body: %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != marker {
		t.Fatalf("Direct Connect response = (%d, %q), want (200, %q)", resp.StatusCode, string(body), marker)
	}

	// Ensure tampered DirectStatement is rejected before dialing.
	if _, _, err := dialer.DialTarget(ctx, token+"tampered"); err == nil {
		t.Fatal("tampered DirectStatement unexpectedly succeeded")
	}

	// Keep sdk import live and verify exposure still active.
	if len(h.exposure.Relays()) == 0 || h.exposure.Relays()[0].State != sdk.RelayReady {
		t.Fatalf("HTTPS exposure degraded: %+v", h.exposure.Relays())
	}

	fwdCancel()
	directCancel()
	if err := <-fwdErr; err != nil {
		t.Fatalf("ServeTCPForward(): %v", err)
	}
	if err := <-directProxyErr; err != nil {
		t.Fatalf("ProxyTCP(): %v", err)
	}
}

func TestDirectConnectViaPortalAddressMetadataAndIVNPNet(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	// 1. Boot a real Portal relay serving /api/services and standard HTTPS/SNI.
	service, originURL := listenOriginService(t, "127.0.0.1")
	defer service.Close()

	port := harnessPort(t, "127.0.0.1")
	sniAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	relayURL := "https://" + sniAddr
	stateDir := t.TempDir()

	relay, err := portal.NewServer(portal.ServerConfig{
		PortalURL:     relayURL,
		StateDir:      stateDir,
		SNIListenAddr: sniAddr,
		SNIPort:       port,
	})
	if err != nil {
		t.Fatalf("portal.NewServer(): %v", err)
	}
	apiMux := http.NewServeMux()
	apiMux.HandleFunc(types.PathServices, relay.HandleServices)
	if err := relay.Start(ctx, relayHandler(relay, apiMux)); err != nil {
		t.Fatalf("relay.Start(): %v", err)
	}
	t.Cleanup(func() { stopRelay(t, relay) })

	// 2. Start parallel IVNP Direct Connect listener and publish its signed
	// DirectStatement inside the Portal lease metadata (same flow as `portal expose --direct`).
	serviceID, err := identity.Generate("meta-app")
	if err != nil {
		t.Fatalf("identity.Generate(): %v", err)
	}
	disableLAN := false
	directLn, err := direct.Listen(ctx, direct.ListenerConfig{
		Identity:          serviceID,
		Listen:            "127.0.0.1:0",
		Advertise:         "127.0.0.1:0",
		DisableAutoNAT:    true,
		Participation:     ivnpnet.ParticipationContributor,
		LAN:               &disableLAN,
		AllowPrivatePeers: true,
		DisableReseed:     true,
	})
	if err != nil {
		t.Fatalf("direct.Listen(): %v", err)
	}
	defer directLn.Close()

	statementToken, err := directLn.StatementToken()
	if err != nil {
		t.Fatalf("StatementToken(): %v", err)
	}

	exposure, err := sdk.Expose(ctx, serviceID, []string{relayURL}, sdk.WithMetadata(types.LeaseMetadata{
		Description:     "direct-enabled service",
		DirectStatement: statementToken,
	}))
	if err != nil {
		t.Fatalf("sdk.Expose(): %v", err)
	}
	defer exposure.Close()

	proxyCtx, proxyCancel := context.WithCancel(ctx)
	defer proxyCancel()
	go func() {
		_ = sdk.Proxy(proxyCtx, exposure, originURL.Host)
	}()
	directProxyErr := make(chan error, 1)
	go func() {
		directProxyErr <- direct.ProxyTCP(proxyCtx, directLn, originURL.Host)
	}()

	readyRelays, err := exposure.WaitReady(ctx)
	if err != nil || len(readyRelays) == 0 || readyRelays[0].PublicURL == "" {
		t.Fatalf("exposure.WaitReady() = %+v, %v", readyRelays, err)
	}
	publicURL := readyRelays[0].PublicURL

	// 3. Client receives ONLY the existing Portal URL (never given .b32.i2p out-of-band),
	// resolves and verifies DirectStatement from the Portal relay's metadata, and
	// connects internally over ivnp_net!
	resolvedFromURL, err := direct.ResolveTarget(ctx, publicURL, direct.ResolveOptions{})
	if err != nil {
		t.Fatalf("ResolveTarget(%q): %v", publicURL, err)
	}
	if resolvedFromURL.Destination != directLn.Destination() || !strings.EqualFold(resolvedFromURL.ExpectedAddress, serviceID.Address) {
		t.Fatalf("resolved target from Portal URL = %+v, want dest=%s addr=%s", resolvedFromURL, directLn.Destination(), serviceID.Address)
	}

	// Also verify resolution by existing Portal identity (`name:0x...`).
	resolvedFromIdentity, err := direct.ResolveTarget(ctx, "meta-app:"+serviceID.Address, direct.ResolveOptions{
		Relays: []string{relayURL},
	})
	if err != nil {
		t.Fatalf("ResolveTarget(name:address): %v", err)
	}
	if resolvedFromIdentity.Destination != directLn.Destination() {
		t.Fatalf("resolved target from name:address = %+v, want dest=%s", resolvedFromIdentity, directLn.Destination())
	}

	// Pair client IVNP node over loopback ivnp_net and verify end-to-end HTTP over Direct Connect.
	dialer, err := direct.NewDialer(ctx, direct.DialerConfig{
		Listen:              "127.0.0.1:0",
		Advertise:           "127.0.0.1:0",
		DisableAutoNAT:      true,
		Participation:       ivnpnet.ParticipationContributor,
		EnableInboundDirect: true,
		AllowPrivatePeers:   true,
		DisableReseed:       true,
	})
	if err != nil {
		t.Fatalf("direct.NewDialer(): %v", err)
	}
	defer dialer.Close()

	riServer, err := directLn.Node().ExportLocalRouterInfo(ivnpnet.NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(server): %v", err)
	}
	riClient, err := dialer.Node().ExportLocalRouterInfo(ivnpnet.NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(client): %v", err)
	}
	if _, err := directLn.Node().ImportRouterInfo(ctx, ivnpnet.NetworkNameIVNP, riClient); err != nil {
		t.Fatalf("server ImportRouterInfo(client): %v", err)
	}
	if _, err := dialer.Node().ImportRouterInfo(ctx, ivnpnet.NetworkNameIVNP, riServer); err != nil {
		t.Fatalf("client ImportRouterInfo(server): %v", err)
	}
	if err := directLn.WaitReady(ctx); err != nil {
		t.Fatalf("directLn.WaitReady(): %v", err)
	}
	if err := dialer.WaitReady(ctx); err != nil {
		t.Fatalf("dialer.WaitReady(): %v", err)
	}

	localLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen local TCP: %v", err)
	}
	fwdCtx, fwdCancel := context.WithCancel(ctx)
	defer fwdCancel()
	fwdErr := make(chan error, 1)
	go func() {
		fwdErr <- dialer.ServeTCPForward(fwdCtx, localLn, resolvedFromURL)
	}()

	httpClient := &http.Client{Timeout: 10 * time.Second}
	resp, err := httpClient.Get("http://" + localLn.Addr().String() + "/marker")
	if err != nil {
		t.Fatalf("Direct Connect GET failed: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read Direct Connect body: %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != marker {
		t.Fatalf("Direct Connect response = (%d, %q), want (200, %q)", resp.StatusCode, string(body), marker)
	}

	// Existing HTTPS relay path continues serving the exact same origin untouched.
	waitServesMarker(t, "untouched HTTPS relay path", membershipRelay{
		relayURL: relayURL,
		sniAddr:  sniAddr,
		sniPort:  port,
		certPath: stateDir + "/fullchain.pem",
		stateDir: stateDir,
	}, publicURL, 15*time.Second)

	fwdCancel()
	proxyCancel()
	if err := <-fwdErr; err != nil {
		t.Fatalf("ServeTCPForward(): %v", err)
	}
	if err := <-directProxyErr; err != nil {
		t.Fatalf("ProxyTCP(): %v", err)
	}
}

// TestDirectConnectUDPDatagram2ViaPortalMetadata verifies end-to-end Direct Connect UDP
// (1-RTT Datagram2 hybrid X25519+ML-KEM-1024 handshake -> Datagram3 AES-256-GCM fast path)
// resolved via Portal relay lease metadata.
func TestDirectConnectUDPDatagram2ViaPortalMetadata(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	// 1. Local UDP origin server.
	udpOrigin, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen UDP origin: %v", err)
	}
	defer udpOrigin.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, rerr := udpOrigin.ReadFrom(buf)
			if rerr != nil {
				return
			}
			_, _ = udpOrigin.WriteTo(append([]byte("portal-direct-udp:"), buf[:n]...), from)
		}
	}()

	// 2. Real Portal relay serving /api/services (without even enabling relay-side UDP!).
	port := harnessPort(t, "127.0.0.1")
	sniAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	relayURL := "https://" + sniAddr
	stateDir := t.TempDir()

	relay, err := portal.NewServer(portal.ServerConfig{
		PortalURL:     relayURL,
		StateDir:      stateDir,
		SNIListenAddr: sniAddr,
		SNIPort:       port,
	})
	if err != nil {
		t.Fatalf("portal.NewServer(): %v", err)
	}
	apiMux := http.NewServeMux()
	apiMux.HandleFunc(types.PathServices, relay.HandleServices)
	if err := relay.Start(ctx, relayHandler(relay, apiMux)); err != nil {
		t.Fatalf("relay.Start(): %v", err)
	}
	t.Cleanup(func() { stopRelay(t, relay) })

	// 3. Direct Connect listener with Datagram2 enabled + published in Portal lease metadata.
	serviceID, err := identity.Generate("udp-direct")
	if err != nil {
		t.Fatalf("identity.Generate(): %v", err)
	}
	disableLAN := false
	directLn, err := direct.Listen(ctx, direct.ListenerConfig{
		Identity:          serviceID,
		Listen:            "127.0.0.1:0",
		Advertise:         "127.0.0.1:0",
		DisableAutoNAT:    true,
		Participation:     ivnpnet.ParticipationContributor,
		LAN:               &disableLAN,
		EnableUDP:         true,
		AllowPrivatePeers: true,
		DisableReseed:     true,
	})
	if err != nil {
		t.Fatalf("direct.Listen(EnableUDP): %v", err)
	}
	defer directLn.Close()

	statementToken, err := directLn.StatementToken()
	if err != nil {
		t.Fatalf("StatementToken(): %v", err)
	}
	exposure, err := sdk.Expose(ctx, serviceID, []string{relayURL}, sdk.WithMetadata(types.LeaseMetadata{
		DirectStatement: statementToken,
	}))
	if err != nil {
		t.Fatalf("sdk.Expose(): %v", err)
	}
	defer exposure.Close()

	readyRelays, err := exposure.WaitReady(ctx)
	if err != nil || len(readyRelays) == 0 || readyRelays[0].PublicURL == "" {
		t.Fatalf("exposure.WaitReady() = %+v, %v", readyRelays, err)
	}
	publicURL := readyRelays[0].PublicURL

	// 4. Client resolves Portal URL -> verifies DirectStatement -> obtains PacketPort 4020 -> dials over ivnp_net Datagram2.
	resolved, err := direct.ResolveTarget(ctx, publicURL, direct.ResolveOptions{})
	if err != nil {
		t.Fatalf("ResolveTarget(%q): %v", publicURL, err)
	}
	if resolved.Destination != directLn.Destination() || resolved.PacketPort != types.DirectConnectPacketPort {
		t.Fatalf("resolved UDP target = %+v, want dest=%s packet_port=%s", resolved, directLn.Destination(), types.DirectConnectPacketPort)
	}

	dialer, err := direct.NewDialer(ctx, direct.DialerConfig{
		Listen:              "127.0.0.1:0",
		Advertise:           "127.0.0.1:0",
		DisableAutoNAT:      true,
		Participation:       ivnpnet.ParticipationContributor,
		EnableInboundDirect: true,
		AllowPrivatePeers:   true,
		DisableReseed:       true,
	})
	if err != nil {
		t.Fatalf("direct.NewDialer(): %v", err)
	}
	defer dialer.Close()

	riServer, err := directLn.Node().ExportLocalRouterInfo(ivnpnet.NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(server): %v", err)
	}
	riClient, err := dialer.Node().ExportLocalRouterInfo(ivnpnet.NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(client): %v", err)
	}
	if _, err := directLn.Node().ImportRouterInfo(ctx, ivnpnet.NetworkNameIVNP, riClient); err != nil {
		t.Fatalf("server ImportRouterInfo(client): %v", err)
	}
	if _, err := dialer.Node().ImportRouterInfo(ctx, ivnpnet.NetworkNameIVNP, riServer); err != nil {
		t.Fatalf("client ImportRouterInfo(server): %v", err)
	}
	if err := directLn.WaitReady(ctx); err != nil {
		t.Fatalf("directLn.WaitReady(): %v", err)
	}
	if err := dialer.WaitReady(ctx); err != nil {
		t.Fatalf("dialer.WaitReady(): %v", err)
	}

	proxyCtx, proxyCancel := context.WithCancel(ctx)
	defer proxyCancel()
	udpProxyErr := make(chan error, 1)
	go func() {
		udpProxyErr <- directLn.ProxyUDP(proxyCtx, udpOrigin.LocalAddr().String())
	}()

	localUDP, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen local UDP forwarder: %v", err)
	}
	fwdCtx, fwdCancel := context.WithCancel(ctx)
	defer fwdCancel()
	fwdErr := make(chan error, 1)
	go func() {
		fwdErr <- dialer.ServeUDPForward(fwdCtx, localUDP, resolved)
	}()

	clientConn, err := (&net.Dialer{}).DialContext(ctx, "udp4", localUDP.LocalAddr().String())
	if err != nil {
		t.Fatalf("dial local UDP forwarder: %v", err)
	}
	defer clientConn.Close()

	if _, err := clientConn.Write([]byte("hello-datagram2")); err != nil {
		t.Fatalf("write UDP: %v", err)
	}
	_ = clientConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 2048)
	n, err := clientConn.Read(buf)
	if err != nil {
		t.Fatalf("read UDP reply: %v", err)
	}
	if got := string(buf[:n]); got != "portal-direct-udp:hello-datagram2" {
		t.Fatalf("UDP reply = %q, want %q", got, "portal-direct-udp:hello-datagram2")
	}

	fwdCancel()
	proxyCancel()
	if err := <-fwdErr; err != nil {
		t.Fatalf("ServeUDPForward(): %v", err)
	}
	if err := <-udpProxyErr; err != nil {
		t.Fatalf("ProxyUDP(): %v", err)
	}
}
