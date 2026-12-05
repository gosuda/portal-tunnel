package overlay

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gosuda.org/ivnp"

	"github.com/gosuda/portal-tunnel/v2/portal/discovery"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/types"
)

type peerConn struct {
	net.Conn
	remote net.Addr
}

func (c peerConn) RemoteAddr() net.Addr { return c.remote }

type hijackRecorder struct {
	*httptest.ResponseRecorder
	conn net.Conn
}

func (h *hijackRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return h.conn, bufio.NewReadWriter(bufio.NewReader(h.conn), bufio.NewWriter(h.conn)), nil
}

func TestGatewayKeepsTheRefusalReason(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		status byte
		code   int
		api    string
	}{
		{types.OverlayStatusPending, http.StatusForbidden, types.APIErrorCodeLeaseRejected},
		{types.OverlayStatusDenied, http.StatusForbidden, types.APIErrorCodeLeaseDenied},
		{types.OverlayStatusCapacity, http.StatusTooManyRequests, types.APIErrorCodeRateLimited},
		{types.OverlayStatusUnavailable, http.StatusForbidden, types.APIErrorCodeUnauthorized},
		{9, http.StatusForbidden, types.APIErrorCodeUnauthorized},
	} {
		checkRefusalReasonCase(t, tc.status, tc.code, tc.api)
	}
}

func newRefusalReasonCarrier(t *testing.T, status byte) carrierStub {
	t.Helper()
	return carrierStub{
		destination: testDestination("gateway"),
		dial: func(context.Context, string, string) (net.Conn, error) {
			local, remote := net.Pipe()
			go func() {
				defer remote.Close()
				var size uint16
				if binary.Read(remote, binary.BigEndian, &size) != nil {
					return
				}
				if _, err := io.ReadFull(remote, make([]byte, size)); err != nil {
					return
				}
				_, _ = remote.Write([]byte{status})
			}()
			return peerConn{Conn: local, remote: ivnp.Addr{Hash: sha256.Sum256([]byte("ingress")), Port: 4017}}, nil
		},
	}
}

func checkRefusalReasonCase(t *testing.T, status byte, code int, api string) {
	t.Helper()
	gate, capability := testGateway(t)
	gate.disableMux = true
	gate.sourceLimiter = newSourceLimiter(1000, 1000)
	gate.carrier = newRefusalReasonCarrier(t, status)
	response := httptest.NewRecorder()
	gate.HandleConnect(response, httptest.NewRequest(http.MethodGet, "/sdk/connect", nil), capability, netip.MustParseAddr("192.0.2.1"))
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code != code || body.Error.Code != api {
		t.Fatalf("status %d answered %d %q, want %d %q", status, response.Code, body.Error.Code, code, api)
	}
}

func TestGatewayTruncatedUpstreamResponseIsUnavailable(t *testing.T) {
	t.Parallel()
	gate, capability := testGateway(t)
	gate.disableMux = true
	gate.sourceLimiter = newSourceLimiter(1000, 1000)
	gate.carrier = carrierStub{
		destination: testDestination("gateway"),
		dial: func(context.Context, string, string) (net.Conn, error) {
			local, remote := net.Pipe()
			go func() {
				defer remote.Close()
				var size uint16
				if binary.Read(remote, binary.BigEndian, &size) != nil {
					return
				}
				_, _ = io.CopyN(io.Discard, remote, int64(size))
			}()
			return peerConn{Conn: local, remote: ivnp.Addr{Hash: sha256.Sum256([]byte("ingress")), Port: 4017}}, nil
		},
	}
	response := httptest.NewRecorder()
	gate.HandleConnect(response, httptest.NewRequest(http.MethodGet, "/sdk/connect", nil), capability, netip.MustParseAddr("192.0.2.1"))
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusServiceUnavailable || body.Error.Code != types.APIErrorCodeFeatureUnavailable {
		t.Fatalf("truncated upstream answered %d %q, want %d %q", response.Code, body.Error.Code, http.StatusServiceUnavailable, types.APIErrorCodeFeatureUnavailable)
	}
}

var errDialFailed = errors.New("dial failed")

type carrierStub struct {
	destination string
	networks    []string
	dial        func(context.Context, string, string) (net.Conn, error)
}

func (c carrierStub) Destination() string { return c.destination }
func (c carrierStub) Networks() []string {
	if len(c.networks) == 0 {
		return []string{ivnpnet.NetworkNameIVNP}
	}
	return c.networks
}
func (c carrierStub) Ready() bool                     { return true }
func (c carrierStub) WaitReady(context.Context) error { return nil }
func (c carrierStub) ListenStream(context.Context, string) (net.Listener, error) {
	return nil, errors.New("listen stub")
}
func (c carrierStub) DialStream(ctx context.Context, destination, port string) (net.Conn, error) {
	return c.dial(ctx, destination, port)
}
func (c carrierStub) Stats() ivnpnet.Stats {
	return ivnpnet.Stats{Destination: c.destination, Ready: true}
}
func (c carrierStub) Drain(context.Context) error { return nil }
func (c carrierStub) Close() error                { return nil }

func testGateway(t *testing.T) (*Runtime, string) {
	t.Helper()
	ingressAuthority := testAuthority(t, "ingress")
	gatewayAuthority := testAuthority(t, "gateway")
	ingress := testDescriptor(t, ingressAuthority, "https://ingress.example", testDestination("ingress"), 0)
	capability, err := signCapability(ingressAuthority, capabilityClaims{
		Version:            1,
		LeaseIdentity:      types.Identity{Name: "lease", Address: ingressAuthority.Identity().Address},
		LeaseID:            "lease_1",
		ExpiresAt:          time.Now().UTC().Add(time.Minute),
		Ingress:            ingress,
		GatewayAddress:     gatewayAuthority.Identity().Address,
		GatewayDestination: testDestination("gateway"),
	})
	if err != nil {
		t.Fatal(err)
	}
	runtime := &Runtime{
		config:        Config{Authority: gatewayAuthority},
		ctx:           context.Background(),
		activeSources: make(map[netip.Prefix]int),
	}
	runtime.ready.Store(true)
	return runtime, capability
}

func TestGatewayLimitsSourceRequestsBeforeDial(t *testing.T) {
	t.Parallel()
	gate, capability := testGateway(t)
	gate.disableMux = true
	dials := 0
	gate.carrier = carrierStub{
		destination: testDestination("gateway"),
		dial: func(context.Context, string, string) (net.Conn, error) {
			dials++
			return nil, errDialFailed
		},
	}
	gate.sourceLimiter = newSourceLimiter(1, 2)
	for range 2 {
		response := httptest.NewRecorder()
		gate.HandleConnect(response, httptest.NewRequest(http.MethodGet, "/sdk/connect", nil), capability, netip.MustParseAddr("192.0.2.1"))
		if response.Code != http.StatusServiceUnavailable {
			t.Fatalf("dial-failed request status = %d, want %d", response.Code, http.StatusServiceUnavailable)
		}
	}
	response := httptest.NewRecorder()
	gate.HandleConnect(response, httptest.NewRequest(http.MethodGet, "/sdk/connect", nil), capability, netip.MustParseAddr("192.0.2.1"))
	if response.Code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited request status = %d, want %d", response.Code, http.StatusTooManyRequests)
	}
	if dials != 2 {
		t.Fatalf("dial invocations = %d, want 2: the over-budget request must not reach the dial", dials)
	}
}

func TestSourceLimiterSharesIPv6PrefixBudget(t *testing.T) {
	t.Parallel()
	limiter := newSourceLimiter(1, 2)
	if retry := limiter.Allow(netip.MustParseAddr("2001:db8:1:2::1"), 1); retry != 0 {
		t.Fatalf("first IPv6 addr denied: %v", retry)
	}
	if retry := limiter.Allow(netip.MustParseAddr("2001:db8:1:2:ffff::2"), 1); retry != 0 {
		t.Fatalf("second IPv6 addr in same /64 denied: %v", retry)
	}
	if retry := limiter.Allow(netip.MustParseAddr("2001:db8:1:2:aaaa::3"), 1); retry == 0 {
		t.Fatal("third IPv6 addr in same /64 bypassed shared /64 budget")
	}
	if retry := limiter.Allow(netip.MustParseAddr("2001:db8:1:3::1"), 1); retry != 0 {
		t.Fatalf("different IPv6 /64 denied: %v", retry)
	}
}

func TestGatewayReservesCapacityForOtherSources(t *testing.T) {
	t.Parallel()
	gate, capability := testGateway(t)
	gate.disableMux = true
	gate.sourceLimiter = newSourceLimiter(1000, 1000)
	entered := make(chan struct{}, sourceConnectionLimit+1)
	release := make(chan struct{})
	gate.carrier = newBlockingGatewayCarrier(t, entered, release)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{}, sourceConnectionLimit+1)
	for range sourceConnectionLimit {
		go runGatewayConnectForSource(t, ctx, gate, capability, "192.0.2.1", done)
	}
	checkGatewaySourcesEntered(t, entered)
	checkGatewayOverBudgetRejected(t, gate, capability)
	go runGatewayConnectForSource(t, ctx, gate, capability, "192.0.2.2", done)
	checkOtherGatewaySourceEntered(t, entered)
	close(release)
	for range sourceConnectionLimit + 1 {
		<-done
	}
	checkGatewayCapacityReleased(t, gate, capability)
}

func newBlockingGatewayCarrier(t *testing.T, entered chan struct{}, release chan struct{}) carrierStub {
	t.Helper()
	return carrierStub{
		destination: testDestination("gateway"),
		dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			entered <- struct{}{}
			select {
			case <-release:
			case <-ctx.Done():
			}
			return nil, errDialFailed
		},
	}
}

func runGatewayConnectForSource(t *testing.T, ctx context.Context, gate *Runtime, capability, source string, done chan struct{}) {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "/sdk/connect", nil).WithContext(ctx)
	gate.HandleConnect(httptest.NewRecorder(), request, capability, netip.MustParseAddr(source))
	done <- struct{}{}
}

func checkGatewaySourcesEntered(t *testing.T, entered <-chan struct{}) {
	t.Helper()
	for range sourceConnectionLimit {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("source connections did not enter the dial")
		}
	}
}

func checkGatewayOverBudgetRejected(t *testing.T, gate *Runtime, capability string) {
	t.Helper()
	response := httptest.NewRecorder()
	gate.HandleConnect(response, httptest.NewRequest(http.MethodGet, "/sdk/connect", nil), capability, netip.MustParseAddr("192.0.2.1"))
	if response.Code != http.StatusTooManyRequests {
		t.Fatalf("over-budget source status = %d, want %d", response.Code, http.StatusTooManyRequests)
	}
}

func checkOtherGatewaySourceEntered(t *testing.T, entered <-chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("one source's full budget blocked a different source")
	}
}

func checkGatewayCapacityReleased(t *testing.T, gate *Runtime, capability string) {
	t.Helper()
	for _, source := range []string{"192.0.2.1", "192.0.2.2"} {
		response := httptest.NewRecorder()
		gate.HandleConnect(response, httptest.NewRequest(http.MethodGet, "/sdk/connect", nil), capability, netip.MustParseAddr(source))
		if response.Code != http.StatusServiceUnavailable {
			t.Fatalf("released capacity for %s: status=%d", source, response.Code)
		}
	}
}

func TestDialRequiresAuthenticatedIVNPPeer(t *testing.T) {
	hash := sha256.Sum256([]byte("ingress"))
	destination := testDestination("ingress")
	for _, tc := range []struct {
		name   string
		remote net.Addr
		accept bool
	}{
		{name: "authenticated destination", remote: ivnp.Addr{Hash: hash, Port: 4017}, accept: true},
		{name: "wrong destination", remote: ivnp.Addr{Hash: sha256.Sum256([]byte("other")), Port: 4017}},
		{name: "missing identity", remote: ivnp.Addr{Port: 4017}},
		{name: "unbound peer", remote: ivnp.Addr{Hash: hash}},
		{name: "untrusted address text", remote: &net.UnixAddr{Net: "i2p", Name: destination + ":4017"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.accept {
				checkAuthenticatedDialAccepted(t, destination, tc.remote)
				return
			}
			checkAuthenticatedDialRejected(t, destination, tc.remote)
		})
	}
}

func newAuthenticatedPeerRuntime(t *testing.T, destination string, local net.Conn, remoteAddr net.Addr) *Runtime {
	t.Helper()
	return &Runtime{carrier: carrierStub{
		destination: testDestination("gateway"),
		dial: func(_ context.Context, target, port string) (net.Conn, error) {
			if target != destination || port != types.OverlayStreamPort {
				t.Fatalf("dial = %q %q, want %q %q", target, port, destination, types.OverlayStreamPort)
			}
			return peerConn{Conn: local, remote: remoteAddr}, nil
		},
	}}
}

func checkAuthenticatedDialAccepted(t *testing.T, destination string, remoteAddr net.Addr) {
	t.Helper()
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	if err := remote.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	runtime := newAuthenticatedPeerRuntime(t, destination, local, remoteAddr)
	conn, err := runtime.dial(t.Context(), destination)
	if err != nil || conn == nil {
		t.Fatalf("authenticated dial = %v, %v", conn, err)
	}
}

func checkAuthenticatedDialRejected(t *testing.T, destination string, remoteAddr net.Addr) {
	t.Helper()
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	if err := remote.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	runtime := newAuthenticatedPeerRuntime(t, destination, local, remoteAddr)
	conn, err := runtime.dial(t.Context(), destination)
	if err == nil || conn != nil {
		t.Fatalf("untrusted dial = %v, %v", conn, err)
	}
	if _, err := remote.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("rejected peer connection was not closed: %v", err)
	}
}

func TestStartRejectsInvalidMeshConfiguration(t *testing.T) {
	for _, content := range []string{
		"", "null", `{"unknown":true}`, `{"net_id": 42} {}`,
		`{"net_id": 256}`, `{"net_id": 105}`,
	} {
		t.Run(content, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "mesh.json")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			runtime := &Runtime{config: Config{
				Authority: testAuthority(t, "relay"),
				IVNP:      ivnpnet.Config{Role: ivnpnet.RoleRelay, MeshConfigPath: path},
			}}
			defer runtime.Close()
			if err := runtime.Start(t.Context()); err == nil {
				t.Fatal("invalid mesh configuration was accepted")
			}
			if runtime.activeCarrier() != nil {
				t.Fatal("invalid configuration started a carrier")
			}
		})
	}
}

func TestUnavailableOverlayStartsAndShutsDownWithoutPeers(t *testing.T) {
	for _, mode := range []string{"cancel run", "close runtime"} {
		t.Run(mode, func(t *testing.T) {
			checkUnavailableOverlayMode(t, mode)
		})
	}
}

func checkUnavailableOverlayMode(t *testing.T, mode string) {
	t.Helper()
	runtime, err := New(Config{
		Authority: testAuthority(t, "relay"),
		IVNP: ivnpnet.Config{
			Role:              ivnpnet.RoleRelay,
			Listen:            "127.0.0.1:0",
			Advertise:         "127.0.0.1:0",
			AllowPrivatePeers: true,
			DisableAutoNAT:    true,
			DisableReseed:     true,
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer runtime.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	if err := runtime.Start(ctx); err != nil {
		t.Fatalf("local startup without peers: %v", err)
	}
	if endpoint, useOverlay, err := runtime.IssueEndpoint(IssueInput{}); err != nil || useOverlay || endpoint.URL != "" {
		t.Fatalf("unavailable overlay must retain direct fallback: %v, %v, %v", endpoint, useOverlay, err)
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	done := make(chan error, 1)
	go func() { done <- runtime.Run(runCtx) }()
	if mode == "cancel run" {
		cancelRun()
	} else {
		runtime.Close()
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("overlay shutdown: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("shutdown did not cancel destination warmup")
	}
	if runtime.Destination() != "" {
		t.Fatal("shutdown left the overlay available")
	}
}

func TestGatewayTieBreakDistributesAcrossLeases(t *testing.T) {
	t.Parallel()
	ingressAuthority := testAuthority(t, "ingress")
	gwA := testAuthority(t, "gw-a")
	gwB := testAuthority(t, "gw-b")
	gwC := testAuthority(t, "gw-c")

	ingressDest := testDestination("ingress")
	ingress := testDescriptor(t, ingressAuthority, "https://ingress.example", ingressDest, 0)
	descriptors := []types.RelayDescriptor{
		testDescriptor(t, gwA, "https://a.example", testDestination("gw-a"), 0),
		testDescriptor(t, gwB, "https://b.example", testDestination("gw-b"), 0),
		testDescriptor(t, gwC, "https://c.example", testDestination("gw-c"), 0),
	}

	chosen := make(map[string]int)
	for i := range 60 {
		runtime := newRotationRuntime(t, ingressAuthority, ingressDest)
		ep, ok, err := runtime.IssueEndpoint(IssueInput{
			LeaseIdentity: types.Identity{Name: "lease", Address: ingressAuthority.Identity().Address},
			LeaseID:       fmt.Sprintf("lease_%d", i),
			ExpiresAt:     time.Now().UTC().Add(time.Minute),
			Self:          ingress,
			Descriptors:   descriptors,
		})
		if err != nil || !ok {
			t.Fatalf("IssueEndpoint(%d) = %v, %v", i, ok, err)
		}
		chosen[ep.URL]++
	}
	if len(chosen) < 2 {
		t.Fatalf("equal-load gateways herded onto a single gateway: %v", chosen)
	}
}

func TestRealTwoRelayOverlayMultiplexedStreams(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ingressAuth := testAuthority(t, "ingress")
	gatewayAuth := testAuthority(t, "gateway")
	var ingressNode, gatewayNode *ivnpnet.Node

	ingressRuntime, err := New(Config{
		Authority: ingressAuth,
		IVNP: ivnpnet.Config{
			Role:              ivnpnet.RoleRelay,
			StateDir:          t.TempDir(),
			Listen:            "127.0.0.1:0",
			Advertise:         "127.0.0.1:0",
			AllowPrivatePeers: true,
			DisableAutoNAT:    true,
			DisableReseed:     true,
			Mesh:              &ivnpnet.MeshConfig{NetID: 91},
		},
		CarrierFactory: func(ctx context.Context, cfg ivnpnet.Config) (Carrier, error) {
			n, err := ivnpnet.New(ctx, cfg)
			ingressNode = n
			return n, err
		},
	})
	if err != nil {
		t.Fatalf("New(ingress): %v", err)
	}
	defer ingressRuntime.Close()

	gatewayRuntime, err := New(Config{
		Authority: gatewayAuth,
		IVNP: ivnpnet.Config{
			Role:              ivnpnet.RoleRelay,
			StateDir:          t.TempDir(),
			Listen:            "127.0.0.1:0",
			Advertise:         "127.0.0.1:0",
			AllowPrivatePeers: true,
			DisableAutoNAT:    true,
			DisableReseed:     true,
			Mesh:              &ivnpnet.MeshConfig{NetID: 91},
		},
		CarrierFactory: func(ctx context.Context, cfg ivnpnet.Config) (Carrier, error) {
			n, err := ivnpnet.New(ctx, cfg)
			gatewayNode = n
			return n, err
		},
	})
	if err != nil {
		t.Fatalf("New(gateway): %v", err)
	}
	defer gatewayRuntime.Close()

	if err := ingressRuntime.Start(ctx); err != nil {
		t.Fatalf("Start(ingress): %v", err)
	}
	if err := gatewayRuntime.Start(ctx); err != nil {
		t.Fatalf("Start(gateway): %v", err)
	}

	const meshName = "mesh_91"
	riIn, err := ingressNode.ExportLocalRouterInfo(meshName)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(ingress): %v", err)
	}
	riGw, err := gatewayNode.ExportLocalRouterInfo(meshName)
	if err != nil {
		t.Fatalf("ExportLocalRouterInfo(gateway): %v", err)
	}
	if _, err := gatewayNode.ImportRouterInfo(ctx, meshName, riIn); err != nil {
		t.Fatalf("ImportRouterInfo(gw<-in): %v", err)
	}
	if _, err := ingressNode.ImportRouterInfo(ctx, meshName, riGw); err != nil {
		t.Fatalf("ImportRouterInfo(in<-gw): %v", err)
	}

	runCtx, runCancel := context.WithCancel(ctx)
	var runWG sync.WaitGroup
	runWG.Add(2)
	go func() { defer runWG.Done(); _ = ingressRuntime.Run(runCtx) }()
	go func() { defer runWG.Done(); _ = gatewayRuntime.Run(runCtx) }()
	t.Cleanup(func() {
		runCancel()
		ingressRuntime.Close()
		gatewayRuntime.Close()
		runWG.Wait()
	})

	deadline := time.Now().Add(20 * time.Second)
	for ingressRuntime.Destination() == "" || gatewayRuntime.Destination() == "" {
		if time.Now().After(deadline) {
			t.Fatalf("overlay runtimes did not become ready (in=%q gw=%q)", ingressRuntime.Destination(), gatewayRuntime.Destination())
		}
		time.Sleep(25 * time.Millisecond)
	}

	ingressDesc := testDescriptor(t, ingressAuth, "https://ingress.example", ingressRuntime.Destination(), 0)
	gatewayDesc := testDescriptor(t, gatewayAuth, "https://gateway.example", gatewayRuntime.Destination(), 0)
	tenantID := types.Identity{Name: "app", Address: ingressAuth.Identity().Address}
	ep, ok, err := ingressRuntime.IssueEndpoint(IssueInput{
		LeaseIdentity: tenantID,
		LeaseID:       "lease_e2e",
		ExpiresAt:     time.Now().UTC().Add(time.Minute),
		Self:          ingressDesc,
		Descriptors:   []types.RelayDescriptor{gatewayDesc},
	})
	if err != nil || !ok || !ep.Overlay || ep.OverlayNetwork != meshName {
		t.Fatalf("IssueEndpoint = (%+v, %v, %v)", ep, ok, err)
	}

	// Echo accepted reverse offers on the ingress side.
	go func() {
		for {
			select {
			case <-runCtx.Done():
				return
			case offer := <-ingressRuntime.ReverseOffers():
				go func(o ReverseOffer) {
					defer o.Close()
					if err := o.Accept(); err != nil {
						return
					}
					_, _ = io.Copy(o.Connection(), o.Connection())
				}(offer)
			}
		}
	}()

	// Exercise 24 concurrent streams (> old 16-connection source cap) over the
	// internal yamux session between gateway and ingress.
	const streamCount = 24
	var wg sync.WaitGroup
	errCh := make(chan error, streamCount*4)
	for i := range streamCount {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			clientEnd, serverEnd := net.Pipe()
			defer clientEnd.Close()
			rec := &hijackRecorder{ResponseRecorder: httptest.NewRecorder(), conn: serverEnd}
			req := httptest.NewRequest(http.MethodGet, "/sdk/connect", nil).WithContext(ctx)

			doneBridge := make(chan struct{})
			go func() {
				defer close(doneBridge)
				c, up, svcKey := gatewayRuntime.HandleConnect(rec, req, ep.Capability, netip.MustParseAddr("192.0.2.50"))
				if c == nil || up == nil {
					errCh <- fmt.Errorf("stream %d: HandleConnect rejected status=%d body=%s", idx, rec.Code, rec.Body.String())
					return
				}
				if svcKey != tenantID.ServiceKey() {
					errCh <- fmt.Errorf("stream %d: serviceKey=%v, want %v", idx, svcKey, tenantID.ServiceKey())
				}
				defer c.Close()
				defer up.Close()
				go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
				_, _ = io.Copy(c, up)
			}()

			// Read HTTP/1.1 101 upgrade response on client side.
			br := bufio.NewReader(clientEnd)
			line, err := br.ReadString('\n')
			if err != nil || !strings.Contains(line, "101 Switching Protocols") {
				errCh <- fmt.Errorf("stream %d: upgrade line = %q: %w", idx, line, err)
				return
			}
			for {
				hdr, err := br.ReadString('\n')
				if err != nil {
					errCh <- fmt.Errorf("stream %d: upgrade header: %w", idx, err)
					return
				}
				if hdr == "\r\n" {
					break
				}
			}
			payload := fmt.Sprintf("stream-payload-%02d", idx)
			if _, err := io.WriteString(clientEnd, payload); err != nil {
				errCh <- fmt.Errorf("stream %d: write: %w", idx, err)
				return
			}
			reply := make([]byte, len(payload))
			if _, err := io.ReadFull(br, reply); err != nil {
				errCh <- fmt.Errorf("stream %d: read: %w", idx, err)
				return
			}
			if string(reply) != payload {
				errCh <- fmt.Errorf("stream %d: echo=%q, want %q", idx, reply, payload)
			}
			_ = clientEnd.Close()
			<-doneBridge
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	gatewayRuntime.muxMu.Lock()
	muxCount := len(gatewayRuntime.muxSessions)
	gatewayRuntime.muxMu.Unlock()
	if muxCount != 1 {
		t.Fatalf("pooled mux sessions = %d, want 1", muxCount)
	}

	if caps := ingressRuntime.Capabilities(); caps == nil || !caps.Mux || !caps.FailClosed || len(caps.Networks) != 1 || caps.Networks[0] != meshName {
		t.Fatalf("unexpected Capabilities: %+v", caps)
	}
}

func testAuthority(t *testing.T, name string) identity.Authority {
	t.Helper()
	generated, err := identity.Generate("relay")
	if err != nil {
		t.Fatal(err)
	}
	generated.Name = name
	return identity.NewLocalAuthority(generated)
}

func testDestination(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	return strings.ToLower(enc.EncodeToString(sum[:])) + ".b32.i2p"
}

func testDescriptor(t *testing.T, authority identity.Authority, rawURL, destination string, connections int64) types.RelayDescriptor {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	descriptor, err := discovery.SignRelayDescriptor(types.RelayDescriptor{
		Address:           authority.Identity().Address,
		Version:           types.DiscoveryVersion,
		IssuedAt:          now,
		ExpiresAt:         now.Add(5 * time.Minute),
		APIHTTPSAddr:      rawURL,
		IVNPDestination:   destination,
		ActiveConnections: connections,
	}, authority)
	if err != nil {
		t.Fatal(err)
	}
	return descriptor
}

func TestCapabilityBindsIngressGatewayAndLease(t *testing.T) {
	t.Parallel()
	ingressAuthority := testAuthority(t, "ingress")
	gatewayAuthority := testAuthority(t, "gateway")
	ingress := testDescriptor(t, ingressAuthority, "https://ingress.example", testDestination("ingress"), 0)
	claims := capabilityClaims{
		Version:            1,
		LeaseIdentity:      types.Identity{Name: "lease", Address: ingressAuthority.Identity().Address},
		LeaseID:            "lease_1",
		ExpiresAt:          time.Now().UTC().Add(time.Minute).Truncate(time.Second),
		Ingress:            ingress,
		GatewayAddress:     gatewayAuthority.Identity().Address,
		GatewayDestination: testDestination("gateway"),
	}
	capability, err := signCapability(ingressAuthority, claims)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := verifyCapability(capability, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if verified.LeaseID != claims.LeaseID || verified.GatewayDestination != claims.GatewayDestination || verified.Ingress.IVNPDestination != claims.Ingress.IVNPDestination {
		t.Fatalf("verified capability = %#v", verified)
	}

	wrongSigner, err := signCapability(gatewayAuthority, claims)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyCapability(wrongSigner, time.Now().UTC()); err == nil {
		t.Fatal("capability signed by gateway was accepted as ingress capability")
	}
}

func TestIssueEndpointRotatesGatewayWithoutChangingLease(t *testing.T) {
	t.Parallel()
	ingressAuthority := testAuthority(t, "ingress")
	firstAuthority := testAuthority(t, "first")
	secondAuthority := testAuthority(t, "second")
	ingressDestination := testDestination("ingress")
	ingress := testDescriptor(t, ingressAuthority, "https://ingress.example", ingressDestination, 0)
	first := testDescriptor(t, firstAuthority, "https://first.example", testDestination("first"), 1)
	second := testDescriptor(t, secondAuthority, "https://second.example", testDestination("second"), 2)
	relays := newRotationRelaySet(t, first, second)
	runtime := newRotationRuntime(t, ingressAuthority, ingressDestination)
	input := IssueInput{
		LeaseIdentity: types.Identity{Name: "lease", Address: ingressAuthority.Identity().Address},
		LeaseID:       "lease_1",
		ExpiresAt:     time.Now().UTC().Add(time.Minute),
		Self:          ingress,
		Descriptors:   relays.Descriptors(types.RelayDescriptor{}),
	}
	initial := checkInitialEndpoint(t, runtime, input, first)
	input.FailedURL = initial.URL
	replacement := checkReplacementEndpoint(t, runtime, input, second)
	input.FailedURL = replacement.URL
	checkExhaustedEndpoints(t, runtime, input)
}

func newRotationRelaySet(t *testing.T, first, second types.RelayDescriptor) *discovery.RelaySet {
	t.Helper()
	relays := discovery.NewRelaySet(nil)
	for _, descriptor := range []types.RelayDescriptor{first, second} {
		if _, err := relays.ApplyRelayDiscoveryResponse(descriptor.APIHTTPSAddr, types.DiscoveryResponse{
			ProtocolVersion: types.DiscoveryVersion,
			Relays:          []types.RelayDescriptor{descriptor},
		}, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	return relays
}

func newRotationRuntime(t *testing.T, authority identity.Authority, ingressDestination string) *Runtime {
	t.Helper()
	runtime := &Runtime{
		config:      Config{Authority: authority},
		carrier:     carrierStub{destination: ingressDestination},
		assignments: make(map[string]string),
		failures:    make(map[string]map[string]time.Time),
	}
	runtime.ready.Store(true)
	return runtime
}

func checkInitialEndpoint(t *testing.T, runtime *Runtime, input IssueInput, first types.RelayDescriptor) types.ReverseEndpoint {
	t.Helper()
	initial, ok, err := runtime.IssueEndpoint(input)
	if err != nil || !ok || initial.URL != "https://first.example/sdk/connect" {
		t.Fatalf("initial endpoint = %#v, %v, %v", initial, ok, err)
	}
	if initial.Gateway == nil || initial.Gateway.APIHTTPSAddr != first.APIHTTPSAddr {
		t.Fatalf("initial endpoint gateway = %#v, want signed first descriptor", initial.Gateway)
	}
	if _, err := discovery.VerifyRelayDescriptor(*initial.Gateway); err != nil {
		t.Fatalf("initial gateway descriptor is not signed: %v", err)
	}
	return initial
}

func checkReplacementEndpoint(t *testing.T, runtime *Runtime, input IssueInput, second types.RelayDescriptor) types.ReverseEndpoint {
	t.Helper()
	replacement, ok, err := runtime.IssueEndpoint(input)
	if err != nil || !ok || replacement.URL != "https://second.example/sdk/connect" {
		t.Fatalf("replacement endpoint = %#v, %v, %v", replacement, ok, err)
	}
	if replacement.Gateway == nil || replacement.Gateway.APIHTTPSAddr != second.APIHTTPSAddr {
		t.Fatalf("replacement endpoint gateway = %#v, want signed second descriptor", replacement.Gateway)
	}
	return replacement
}

func TestInboundMuxPerPeerCapAndClosedMuxDialRejection(t *testing.T) {
	t.Parallel()

	rt, err := New(Config{Authority: testAuthority(t, "ingress")})
	if err != nil {
		t.Fatal(err)
	}
	const peer = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p"
	for i := range maxInboundMuxSessionsPerPeer {
		if !rt.acquireInboundMuxSlot(peer) {
			t.Fatalf("acquireInboundMuxSlot(%d) = false, want true", i)
		}
	}
	if rt.acquireInboundMuxSlot(peer) {
		t.Fatal("acquireInboundMuxSlot exceeded maxInboundMuxSessionsPerPeer")
	}
	rt.releaseInboundMuxSlot(peer)
	if !rt.acquireInboundMuxSlot(peer) {
		t.Fatal("acquireInboundMuxSlot failed after releasing slot")
	}
	for range maxInboundMuxSessionsPerPeer {
		rt.releaseInboundMuxSlot(peer)
	}

	// Post-Close mux session lookups and inbound mux slot acquisitions must fail closed.
	rt.Close()
	if rt.acquireInboundMuxSlot(peer) {
		t.Fatal("acquireInboundMuxSlot succeeded after Close")
	}
	if _, err := rt.getOrDialMuxSession(t.Context(), peer); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("getOrDialMuxSession after Close = %v, want %v", err, net.ErrClosed)
	}
}

func checkExhaustedEndpoints(t *testing.T, runtime *Runtime, input IssueInput) {
	t.Helper()
	if endpoint, ok, err := runtime.IssueEndpoint(input); err != nil || ok || endpoint.URL != "" {
		t.Fatalf("exhausted gateways did not fall back to direct transport: %#v, %v, %v", endpoint, ok, err)
	}
}
