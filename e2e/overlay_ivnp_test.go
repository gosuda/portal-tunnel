//go:build !js

package e2e_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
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
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	service, target := listenOriginService(t, "127.0.0.1")
	defer service.Close()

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
		_ = sdk.Proxy(proxyCtx, exposure, target.Host)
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

	// 4. Verify strict overlay fails closed with terminal RelayFailed when no peer overlay gateway exists.
	strictID, err := identity.Generate("strict-failclosed")
	if err != nil {
		t.Fatalf("identity.Generate(strict): %v", err)
	}
	strictExp, err := sdk.Expose(ctx, strictID, []string{relayURL}, sdk.WithOverlayRequire())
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
			if !errors.As(relays[0].Err, &apiErr) || apiErr.Code != types.APIErrorCodeFeatureUnavailable {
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
}
