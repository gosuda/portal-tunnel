package discovery

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

func TestControllerRelayIntentOpsComposeAtomicUnits(t *testing.T) {
	const (
		relayA = "https://relay-a.example"
		relayB = "https://relay-b.example"
	)
	controller := NewController(nil)
	mustApplyAuthoritative(t, controller.relaySet, mustRelayDescriptor(t, relayA))
	mustApplyAuthoritative(t, controller.relaySet, mustRelayDescriptor(t, relayB))
	controller.SetExplicitRelays([]string{relayA, relayB})

	controller.RemoveRelay(relayA)

	routes := controller.relaySet.selectRelays(routeState{})
	if len(routes) != 1 || routes[0] != relayB {
		t.Fatalf("selection after RemoveRelay = %+v, want only relay B", routes)
	}

	controller.AddRelay(relayA)

	routes = controller.relaySet.selectRelays(routeState{})
	if len(routes) != 2 {
		t.Fatalf("selection after AddRelay = %+v, want both relays eligible again", routes)
	}
}

func TestControllerPassingDiscoveryDoesNotClearRuntimeSuppression(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const failed, healthy = "https://selective.example", "https://healthy.example"
		controller := NewController(nil)
		descriptor := mustRelayDescriptor(t, failed)
		mustApplyAuthoritative(t, controller.relaySet, descriptor)
		mustApplyAuthoritative(t, controller.relaySet, mustRelayDescriptor(t, healthy))
		controller.Report(failed, FailureRuntime)
		mustApplyAuthoritative(t, controller.relaySet, descriptor)
		selected := controller.relaySet.selectRelays(routeState{})
		if !slices.Equal(selected, []string{healthy}) {
			t.Fatalf("passing discovery bypassed runtime suppression: %v", selected)
		}
		synctest.Sleep(defaultDirectRecoveryBackoff + time.Second)
		selected = controller.relaySet.selectRelays(routeState{})
		if len(selected) != 2 || !slices.Contains(selected, healthy) || !slices.Contains(selected, failed) {
			t.Fatalf("temporary failure did not recover both alternatives: %v", selected)
		}
	})
}

func TestControllerLocalSecurityBanSurvivesDiscoveryUntilOperatorOverride(t *testing.T) {
	const blocked, healthy = "https://blocked.example", "https://healthy.example"
	controller := NewController(nil)
	descriptor := mustRelayDescriptor(t, blocked)
	mustApplyAuthoritative(t, controller.relaySet, descriptor)
	mustApplyAuthoritative(t, controller.relaySet, mustRelayDescriptor(t, healthy))
	controller.Report(blocked, FailureMITM)
	_, err := controller.relaySet.ApplyRelayDiscoveryResponse(blocked, types.DiscoveryResponse{
		ProtocolVersion: types.DiscoveryVersion,
		Relays:          []types.RelayDescriptor{descriptor},
	}, time.Now().UTC())
	if err == nil {
		t.Fatal("locally banned relay's advertisement was accepted as a direct target")
	}
	selected := controller.relaySet.selectRelays(routeState{})
	if !slices.Equal(selected, []string{healthy}) {
		t.Fatalf("advertisement changed a local security ban or healthy alternative: %v", selected)
	}
	controller.AddRelay(blocked)
	selected = controller.relaySet.selectRelays(controller.buildRouteState())
	if len(selected) != 2 || !slices.Contains(selected, healthy) || !slices.Contains(selected, blocked) {
		t.Fatalf("explicit operator override did not restore the relay: %v", selected)
	}
}

func toggleEvenRelayIntent(controller *Controller, relayA string) {
	for i := range 25 {
		if i%2 == 0 {
			controller.AddRelay(relayA)
			continue
		}
		controller.RemoveRelay(relayA)
	}
}

func toggleOddRelayIntent(controller *Controller, relayA string) {
	for i := range 25 {
		if i%2 == 1 {
			controller.AddRelay(relayA)
			continue
		}
		controller.RemoveRelay(relayA)
	}
}

func driveRelayIntentOps(controller *Controller, relayA string) {
	intentLoops := []func(){
		func() { toggleEvenRelayIntent(controller, relayA) },
		func() { toggleOddRelayIntent(controller, relayA) },
	}
	var wg sync.WaitGroup
	for _, loop := range intentLoops {
		wg.Go(loop)
	}
	wg.Wait()
}

func checkRelayIntentLinearized(t *testing.T, controller *Controller, relayA string) {
	t.Helper()
	controller.mu.Lock()
	inExplicit := slices.Contains(controller.explicitRelays, relayA)
	controller.mu.Unlock()
	if suppressed := controller.relaySet.IsSuppressed(relayA, time.Now().UTC()); inExplicit == suppressed {
		t.Fatalf("relay A inExplicit=%v suppressed=%v; intent ops must linearize (inExplicit requires !suppressed)", inExplicit, suppressed)
	}
}

func TestControllerRelayIntentOpsLinearizeUnderConcurrency(t *testing.T) {
	const relayA = "https://relay-a.example"
	controller := NewController(nil)
	mustApplyAuthoritative(t, controller.relaySet, mustRelayDescriptor(t, relayA))
	controller.SetExplicitRelays([]string{relayA})
	driveRelayIntentOps(controller, relayA)
	checkRelayIntentLinearized(t, controller, relayA)
}

func TestControllerReportMITMBansRelay(t *testing.T) {
	const relayURL = "https://relay.example"
	controller := NewController([]string{relayURL})

	controller.Report(relayURL, FailureMITM)

	routes := controller.relaySet.selectRelays(routeState{
		ExplicitRelayURLs: []string{relayURL},
	})
	if len(routes) != 0 {
		t.Fatalf("selected routes = %+v, want banned relay excluded", routes)
	}
}

func TestControllerFailureDedupeSkipsSuppressedRelay(t *testing.T) {
	const relayURL = "https://relay.example"
	controller := NewController([]string{relayURL})
	mustApplyAuthoritative(t, controller.relaySet, mustRelayDescriptor(t, relayURL))

	controller.Report(relayURL, FailureRuntime)
	if failures := activeFailuresFor(controller, relayURL); failures != 1 {
		t.Fatalf("active failures = %d, want 1 after first report", failures)
	}
	if !controller.relaySet.IsSuppressed(relayURL, time.Now().UTC()) {
		t.Fatal("relay should be suppressed after first failure")
	}

	controller.Report(relayURL, FailureRuntime)
	if failures := activeFailuresFor(controller, relayURL); failures != 1 {
		t.Fatalf("active failures = %d, want still 1 (deduped while suppressed)", failures)
	}

	expireSuppression(controller, relayURL)
	controller.Report(relayURL, FailureRuntime)
	if failures := activeFailuresFor(controller, relayURL); failures != 2 {
		t.Fatalf("active failures = %d, want 2 after suppression expiry", failures)
	}
}

func TestControllerReportMITMVsRuntimeDistinctOutcomes(t *testing.T) {
	const (
		relayA = "https://relay-a.example"
		relayB = "https://relay-b.example"
	)
	controller := NewController([]string{relayA, relayB})
	mustApplyAuthoritative(t, controller.relaySet, mustRelayDescriptor(t, relayA))
	mustApplyAuthoritative(t, controller.relaySet, mustRelayDescriptor(t, relayB))

	controller.Report(relayA, FailureMITM)
	routes := controller.relaySet.selectRelays(routeState{
		ExplicitRelayURLs: []string{relayA, relayB},
	})
	for _, r := range routes {
		if r == relayA {
			t.Fatal("MITM-banned relay A should not appear in selection")
		}
	}

	controller.Report(relayB, FailureRuntime)
	if !controller.relaySet.IsSuppressed(relayB, time.Now().UTC()) {
		t.Fatal("relay B should be suppressed after runtime failure")
	}
	if controller.relaySet.IsSuppressed(relayA, time.Now().UTC()) {
		t.Fatal("relay A should not be suppressed (MITM is a ban, not suppression)")
	}
}

func TestControllerExplicitRelayFailureRepublishesMembership(t *testing.T) {
	const (
		relayA = "https://relay-a.example"
		relayB = "https://relay-b.example"
	)
	controller := NewController(nil)
	controller.SetExplicitRelays([]string{relayA, relayB})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	initial, err := controller.Next(ctx)
	if err != nil {
		t.Fatalf("initial Next() error = %v", err)
	}
	if len(initial) != 2 {
		t.Fatalf("initial published membership = %v, want both explicit relays", initial)
	}

	controller.Report(relayA, FailureRuntime)

	republished, err := controller.Next(ctx)
	if err != nil {
		t.Fatalf("Next() after Report error = %v: reconciled membership was not published before the deadline", err)
	}
	if len(republished) != 1 || republished[0] != relayB {
		t.Fatalf("republished membership = %v, want only relay B", republished)
	}
}

func activeFailuresFor(controller *Controller, relayURL string) int {
	for _, state := range controller.relaySet.currentRelayStates(time.Now().UTC()) {
		if state.Descriptor.APIHTTPSAddr == relayURL {
			return state.activeFailures
		}
	}
	return -1
}

func expireSuppression(controller *Controller, relayURL string) {
	controller.relaySet.mu.Lock()
	defer controller.relaySet.mu.Unlock()
	state := controller.relaySet.relays[relayURL]
	state.suppressActiveUntil = time.Now().UTC().Add(-time.Minute)
	controller.relaySet.relays[relayURL] = state
}

func TestControllerOverlayRequirementFiltersNonOverlayRelays(t *testing.T) {
	const (
		directOnly  = "https://direct-only.example"
		overlayCap  = "https://overlay-ready.example"
		destOverlay = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p"
	)
	controller := NewController(nil)
	directDesc := mustRelayDescriptor(t, directOnly)
	overlayAuthority := identity.NewLocalAuthority(mustSigningIdentity(t))
	now := time.Now().UTC().Truncate(time.Microsecond)
	overlayDesc, err := SignRelayDescriptor(types.RelayDescriptor{
		APIHTTPSAddr:    overlayCap,
		IVNPDestination: destOverlay,
		IssuedAt:        now,
		ExpiresAt:       now.Add(DiscoveryDescriptorTTL),
	}, overlayAuthority)
	if err != nil {
		t.Fatalf("SignRelayDescriptor() error = %v", err)
	}
	mustApplyAuthoritative(t, controller.relaySet, directDesc)
	mustApplyAuthoritative(t, controller.relaySet, overlayDesc)

	// Without overlay requirement, both relays are selectable.
	all := controller.relaySet.selectRelays(controller.buildRouteState())
	if len(all) != 2 {
		t.Fatalf("selectRelays without overlay requirement = %v, want 2 relays", all)
	}

	controller.SetOverlayRequirement(true)
	filtered := controller.relaySet.selectRelays(controller.buildRouteState())
	if !slices.Equal(filtered, []string{overlayCap}) {
		t.Fatalf("selectRelays with overlay requirement = %v, want only %q", filtered, overlayCap)
	}

	controller.SetOverlayRequirement(false)
	restored := controller.relaySet.selectRelays(controller.buildRouteState())
	if len(restored) != 2 {
		t.Fatalf("selectRelays after clearing overlay requirement = %v, want 2 relays", restored)
	}
}

type isolatedRelayStandIn struct {
	url       string
	authority identity.Authority
	ivnpDest  string
	relaySet  *RelaySet
	refresher *Refresher
	server    *httptest.Server
	announces atomic.Int32

	dropAnnounced bool
}

func newIsolatedRelayStandIn(t *testing.T, publicURL, ivnpDest string) *isolatedRelayStandIn {
	t.Helper()
	relaySet := NewRelaySet(nil)
	standIn := &isolatedRelayStandIn{
		url:       publicURL,
		authority: identity.NewLocalAuthority(mustSigningIdentity(t)),
		ivnpDest:  ivnpDest,
		relaySet:  relaySet,
		refresher: NewRefresher(relaySet),
	}
	mux := http.NewServeMux()
	mux.HandleFunc(types.PathDiscovery, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		now := time.Now().UTC()
		selfDesc := standIn.selfDescriptor(t, now)
		utils.WriteAPIData(w, http.StatusOK, types.DiscoveryResponse{
			ProtocolVersion: types.DiscoveryVersion,
			GeneratedAt:     now,
			Relays:          standIn.relaySet.Descriptors(selfDesc),
			ReleaseVersion:  types.ReleaseVersion,
		})
	})
	mux.HandleFunc(types.PathDiscoveryAnnounce, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		standIn.announces.Add(1)
		var req types.DiscoveryAnnounceRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			utils.WriteAPIError(w, http.StatusBadRequest, types.APIErrorCodeInvalidRequest, err.Error())
			return
		}
		desc, err := NormalizeRelayDescriptor(req.Descriptor)
		if err != nil {
			utils.WriteAPIError(w, http.StatusBadRequest, types.APIErrorCodeInvalidRequest, err.Error())
			return
		}
		if !standIn.dropAnnounced {
			if err := standIn.relaySet.InsertCandidate(desc, time.Now().UTC()); err != nil {
				utils.WriteAPIError(w, http.StatusBadRequest, types.APIErrorCodeInvalidRequest, err.Error())
				return
			}
		}
		utils.WriteAPIData(w, http.StatusAccepted, types.DiscoveryAnnounceResponse{
			ProtocolVersion: types.DiscoveryVersion,
			Accepted:        true,
		})
	})
	standIn.server = httptest.NewTLSServer(mux)
	t.Cleanup(func() {
		standIn.refresher.httpClient.CloseIdleConnections()
		standIn.refresher.publicHTTPClient.CloseIdleConnections()
		standIn.server.Close()
	})
	return standIn
}

func (r *isolatedRelayStandIn) selfDescriptor(t *testing.T, now time.Time) types.RelayDescriptor {
	t.Helper()
	now = now.UTC().Truncate(time.Microsecond)
	desc, err := SignRelayDescriptor(types.RelayDescriptor{
		APIHTTPSAddr:    r.url,
		IVNPDestination: r.ivnpDest,
		SupportsTCP:     true,
		SupportsUDP:     true,
		IssuedAt:        now,
		ExpiresAt:       now.Add(DiscoveryDescriptorTTL),
	}, r.authority)
	if err != nil {
		t.Fatalf("SignRelayDescriptor(%s) error = %v", r.url, err)
	}
	return desc
}

func newDiscoveryTestHTTPClient(t *testing.T, peers ...*isolatedRelayStandIn) *http.Client {
	t.Helper()
	roots := x509.NewCertPool()
	hostTargets := make(map[string]string, len(peers))
	var serverName string
	for _, peer := range peers {
		cert := peer.server.Certificate()
		roots.AddCert(cert)
		if serverName == "" && len(cert.DNSNames) > 0 {
			serverName = cert.DNSNames[0]
		}
		hostTargets[relayOriginHost(peer.url)] = peer.server.Listener.Addr().String()
	}
	transport := peers[0].server.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	transport.TLSClientConfig.RootCAs = roots
	transport.TLSClientConfig.ServerName = serverName
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		target, ok := hostTargets[utils.NormalizeHostname(host)]
		if !ok {
			return nil, fmt.Errorf("unmapped test discovery host %q", host)
		}
		return (&net.Dialer{}).DialContext(ctx, network, target)
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{
		Transport:     transport,
		CheckRedirect: rejectDiscoveryRedirect,
		Timeout:       defaultRequestTimeout,
	}
}

func TestControllerBridgesIsolatedActiveRelaysEndToEnd(t *testing.T) {
	const (
		urlA  = "https://relay-a.example"
		urlB  = "https://relay-b.example"
		destA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p"
		destB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbba.b32.i2p"
	)

	relayA := newIsolatedRelayStandIn(t, urlA, destA)
	relayB := newIsolatedRelayStandIn(t, urlB, destB)
	routedClient := newDiscoveryTestHTTPClient(t, relayA, relayB)

	relayA.refresher.httpClient = routedClient
	relayA.refresher.publicHTTPClient = routedClient
	relayB.refresher.httpClient = routedClient
	relayB.refresher.publicHTTPClient = routedClient

	controller := NewController([]string{urlA})
	controller.refresher.httpClient = routedClient
	controller.refresher.publicHTTPClient = routedClient
	controller.SetExplicitRelays([]string{urlB})

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	// 1. Initial selection runs before tunnel listeners report active sessions:
	// no peer bridging announces are emitted yet.
	selected, err := controller.Next(ctx)
	if err != nil {
		t.Fatalf("initial Next() error = %v", err)
	}
	if !slices.Contains(selected, urlA) || !slices.Contains(selected, urlB) {
		t.Fatalf("initial selection = %v, want both %s and %s", selected, urlA, urlB)
	}
	if relayA.announces.Load() != 0 || relayB.announces.Load() != 0 {
		t.Fatalf("announces before active sessions = (%d, %d), want (0, 0)", relayA.announces.Load(), relayB.announces.Load())
	}

	// 2. Once the tunnel activates on both isolated relays, the controller
	// polls unobserved active relay B and bridges verified descriptors A <-> B
	// immediately without waiting for the 30s poll timer.
	nextDone := make(chan error, 1)
	waitCtx, stopWait := context.WithCancel(ctx)
	go func() {
		_, waitErr := controller.Next(waitCtx)
		nextDone <- waitErr
	}()
	controller.SetActiveRelays([]string{urlA, urlB})

	deadline := time.Now().Add(3 * time.Second)
	for relayA.announces.Load() < 1 || relayB.announces.Load() < 1 {
		if time.Now().After(deadline) {
			stopWait()
			t.Fatalf("isolated relays did not receive bridged announces: A=%d B=%d", relayA.announces.Load(), relayB.announces.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	stopWait()
	<-nextDone

	if relayA.announces.Load() != 1 || relayB.announces.Load() != 1 {
		t.Fatalf("bridged announce counts = (%d, %d), want (1, 1)", relayA.announces.Load(), relayB.announces.Load())
	}

	// 3. Each isolated relay probes the announced candidate directly and
	// promotes it to verified, exposing its IVNP overlay destination.
	if err := relayA.refresher.Refresh(ctx, nil); err != nil {
		t.Fatalf("relayA.Refresh() error = %v", err)
	}
	if err := relayB.refresher.Refresh(ctx, nil); err != nil {
		t.Fatalf("relayB.Refresh() error = %v", err)
	}

	now := time.Now().UTC()
	descriptorsOnA := relayA.relaySet.Descriptors(relayA.selfDescriptor(t, now))
	descriptorsOnB := relayB.relaySet.Descriptors(relayB.selfDescriptor(t, now))
	if !slices.ContainsFunc(descriptorsOnA, func(d types.RelayDescriptor) bool {
		return d.APIHTTPSAddr == urlB && d.IVNPDestination == destB
	}) {
		t.Fatalf("relay A descriptors = %+v, want verified %s (%s)", descriptorsOnA, urlB, destB)
	}
	if !slices.ContainsFunc(descriptorsOnB, func(d types.RelayDescriptor) bool {
		return d.APIHTTPSAddr == urlA && d.IVNPDestination == destA
	}) {
		t.Fatalf("relay B descriptors = %+v, want verified %s (%s)", descriptorsOnB, urlA, destA)
	}

	// 4. Subsequent refreshes observe both peers in each relay's /discovery
	// snapshot and emit zero steady-state announces even after cooldown reset.
	controller.refresher.clearBridgeCooldown(urlA, urlB)
	controller.refresher.clearBridgeCooldown(urlB, urlA)
	if err := controller.refresher.RefreshController(ctx, []string{urlA, urlB}, true); err != nil {
		t.Fatalf("steady-state RefreshController() error = %v", err)
	}
	if relayA.announces.Load() != 1 || relayB.announces.Load() != 1 {
		t.Fatalf("steady-state announce counts = (%d, %d), want no extra announces (1, 1)", relayA.announces.Load(), relayB.announces.Load())
	}
}

func TestControllerBridgeRespectsCooldownBansAndLocalRelays(t *testing.T) {
	const (
		urlA  = "https://relay-a.example"
		urlB  = "https://relay-b.example"
		destA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p"
		destB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbba.b32.i2p"
	)

	relayA := newIsolatedRelayStandIn(t, urlA, destA)
	relayA.dropAnnounced = true
	relayB := newIsolatedRelayStandIn(t, urlB, destB)
	relayB.dropAnnounced = true
	routedClient := newDiscoveryTestHTTPClient(t, relayA, relayB)

	controller := NewController(nil)
	controller.refresher.httpClient = routedClient
	controller.refresher.publicHTTPClient = routedClient

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	// Local/non-public active endpoints and locally banned relays must never be bridged.
	localDesc := mustRelayDescriptor(t, "https://127.0.0.1:44443")
	controller.relaySet.relays[localDesc.APIHTTPSAddr] = relayState{
		Descriptor: localDesc,
		Bootstrap:  true,
		Trust:      relayVerified,
		LastSeenAt: time.Now().UTC(),
	}

	active := []string{urlA, urlB, localDesc.APIHTTPSAddr}
	controller.SetActiveRelays(active)
	if err := controller.refresher.RefreshController(ctx, active, true); err != nil {
		t.Fatalf("first RefreshController() error = %v", err)
	}
	if relayA.announces.Load() != 1 || relayB.announces.Load() != 1 {
		t.Fatalf("first announce counts = (%d, %d), want (1, 1) with local relay excluded", relayA.announces.Load(), relayB.announces.Load())
	}

	// Cooldown suppresses repeated announces when peers still omit each other.
	if err := controller.refresher.RefreshController(ctx, active, true); err != nil {
		t.Fatalf("second RefreshController() error = %v", err)
	}
	if relayA.announces.Load() != 1 || relayB.announces.Load() != 1 {
		t.Fatalf("cooldown announce counts = (%d, %d), want still (1, 1)", relayA.announces.Load(), relayB.announces.Load())
	}

	// Banning relay B prevents any further bridging to or of relay B even after cooldown clears.
	controller.refresher.clearBridgeCooldown(urlA, urlB)
	controller.refresher.clearBridgeCooldown(urlB, urlA)
	controller.Report(urlB, FailureMITM)
	if err := controller.refresher.RefreshController(ctx, active, true); err != nil {
		t.Fatalf("post-ban RefreshController() error = %v", err)
	}
	if relayA.announces.Load() != 1 || relayB.announces.Load() != 1 {
		t.Fatalf("post-ban announce counts = (%d, %d), want no announces involving banned relay", relayA.announces.Load(), relayB.announces.Load())
	}
}
