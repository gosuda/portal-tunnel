//go:build !js

package e2e_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/portal/overlay"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/types"
)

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

	port := harnessPort(t, "127.0.0.1")
	sniAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	relayURL := "https://" + sniAddr
	stateDir := t.TempDir()

	var (
		nodeMu    sync.Mutex
		relayNode *ivnpnet.Node
	)
	relay, err := portal.NewServer(portal.ServerConfig{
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
			DrainTimeout:      200 * time.Millisecond,
			AllowPrivatePeers: true,
			DisableReseed:     true,
			CarrierFactory: func(ctx context.Context, cfg ivnpnet.Config) (overlay.Carrier, error) {
				n, err := ivnpnet.New(ctx, cfg)
				if err != nil {
					return nil, err
				}
				nodeMu.Lock()
				relayNode = n
				nodeMu.Unlock()
				return n, nil
			},
		},
	})
	if err != nil {
		t.Fatalf("NewServer(): %v", err)
	}
	if err := relay.Start(ctx, relayHandler(relay, nil)); err != nil {
		t.Fatalf("relay.Start(): %v", err)
	}
	t.Cleanup(func() { stopRelay(t, relay) })

	// Pair the relay's IVNP node with a loopback peer so ivnp_net converges hermetically.
	peerNode, err := ivnpnet.New(ctx, ivnpnet.Config{
		Role:              ivnpnet.RoleRelay,
		Listen:            "127.0.0.1:0",
		Advertise:         "127.0.0.1:0",
		Participation:     ivnpnet.ParticipationContributor,
		AllowPrivatePeers: true,
		DisableReseed:     true,
	})
	if err != nil {
		t.Fatalf("ivnpnet.New(peer): %v", err)
	}
	t.Cleanup(func() { _ = peerNode.Close() })

	nodeMu.Lock()
	rn := relayNode
	nodeMu.Unlock()
	if rn == nil {
		t.Fatal("relay overlay node was not initialized")
	}
	riRelay, err := rn.ExportLocalRouterInfo(ivnpnet.NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(relay): %v", err)
	}
	riPeer, err := peerNode.ExportLocalRouterInfo(ivnpnet.NetworkNameIVNP)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(peer): %v", err)
	}
	if _, err := rn.ImportRouterInfo(ctx, ivnpnet.NetworkNameIVNP, riPeer); err != nil {
		t.Fatalf("relay ImportRouterInfo(peer): %v", err)
	}
	if _, err := peerNode.ImportRouterInfo(ctx, ivnpnet.NetworkNameIVNP, riRelay); err != nil {
		t.Fatalf("peer ImportRouterInfo(relay): %v", err)
	}
	waitDeadline := time.Now().Add(10 * time.Second)
	for !relay.OverlayStats().Ready {
		if time.Now().After(waitDeadline) {
			t.Fatalf("relay overlay did not become ready: %+v", relay.OverlayStats())
		}
		time.Sleep(15 * time.Millisecond)
	}

	// 1. Verify /sdk/domain advertises IVNP overlay capabilities (mux + fail-closed + ivnp_net).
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
	if !ov.Mux || !ov.FailClosed || !slices.Contains(ov.Networks, ivnpnet.NetworkNameIVNP) {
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
		certPath: stateDir + "/fullchain.pem",
		stateDir: stateDir,
	}, ready[0].PublicURL, 15*time.Second)

	waitForNonOverlayPeer(t, ctx, client, relayURL, peerURL)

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

func waitForNonOverlayPeer(t *testing.T, ctx context.Context, client *http.Client, relayURL, peerURL string) {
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
			if descriptor.APIHTTPSAddr == peerURL && descriptor.IVNPDestination == "" {
				return
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("relay discovery did not publish peer %s: %v", peerURL, ctx.Err())
		case <-ticker.C:
		}
	}
}
