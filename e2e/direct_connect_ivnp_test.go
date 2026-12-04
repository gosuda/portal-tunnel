//go:build !js

package e2e_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal/direct"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/sdk"
)

func TestDirectConnectParallelWithUntouchedHTTPSPath(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	// Boot a normal Portal HTTPS relay + origin via the standard E2E harness.
	h := newHarness(t)
	publicURL := h.waitForPublicURL()

	// Start a parallel IVNP Direct Connect listener using the same service identity
	// pointing to the exact same origin without modifying the HTTPS path.
	serviceID, err := identity.Generate("direct-parallel")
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
