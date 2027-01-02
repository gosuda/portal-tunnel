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

	"github.com/libp2p/go-yamux/v5"
	"gosuda.org/ivnp"

	"github.com/gosuda/portal-tunnel/v2/portal/discovery"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/portal/transport"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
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

func seedHandshakeResponseSession(t *testing.T, gate *Runtime, response []byte) {
	t.Helper()
	local, remote := net.Pipe()
	clientSession, err := transport.NewMuxClient(local, overlayYamuxConfig())
	if err != nil {
		_ = local.Close()
		_ = remote.Close()
		t.Fatal(err)
	}
	serverSession, err := yamux.Server(remote, overlayYamuxConfig(), nil)
	if err != nil {
		_ = clientSession.Close()
		_ = remote.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = clientSession.Close()
		_ = serverSession.Close()
	})
	go func() {
		stream, err := serverSession.AcceptStream()
		if err != nil {
			return
		}
		defer stream.Close()
		var size uint16
		if binary.Read(stream, binary.BigEndian, &size) != nil {
			return
		}
		if _, err := io.CopyN(io.Discard, stream, int64(size)); err != nil {
			return
		}
		if len(response) > 0 {
			_, _ = stream.Write(response)
		}
	}()
	gate.muxSessions[testDestination("ingress")] = clientSession
}

func checkRefusalReasonCase(t *testing.T, status byte, code int, api string) {
	t.Helper()
	gate, capability := testGateway(t)
	gate.sourceLimiter = utils.NewSourceLimiter(1000, 1000, 0, 0)
	seedHandshakeResponseSession(t, gate, []byte{status})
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
	gate.sourceLimiter = utils.NewSourceLimiter(1000, 1000, 0, 0)
	seedHandshakeResponseSession(t, gate, nil)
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

func testGateway(t *testing.T) (*Runtime, string) {
	t.Helper()
	ingressAuthority := testAuthority(t, "ingress")
	gatewayAuthority := testAuthority(t, "gateway")
	ingress := testDescriptor(t, ingressAuthority, "https://ingress.example", testDestination("ingress"), 0)
	relays := discovery.NewRelaySet(nil)
	if _, err := relays.ApplyRelayDiscoveryResponse(ingress.APIHTTPSAddr, types.DiscoveryResponse{
		ProtocolVersion: types.DiscoveryVersion,
		Relays:          []types.RelayDescriptor{ingress},
	}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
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
		config:        Config{Authority: gatewayAuthority, Relays: relays},
		ctx:           context.Background(),
		dest:          testDestination("gateway"),
		networks:      []string{ivnpnet.NetworkNameIVNP},
		activeSources: make(map[netip.Prefix]int),
		muxSessions:   make(map[string]*transport.MuxSession),
		muxDialing:    make(map[string]*muxDialAttempt),
	}
	runtime.ready.Store(true)
	return runtime, capability
}

func TestGatewayRejectsUnverifiedSelfSignedIngress(t *testing.T) {
	t.Parallel()
	gate, _ := testGateway(t)
	gate.sourceLimiter = utils.NewSourceLimiter(1000, 1000, 0, 0)

	rogueAuthority := testAuthority(t, "rogue")
	rogueDesc := testDescriptor(t, rogueAuthority, "https://rogue.example", testDestination("rogue"), 0)
	// Even when announced as an unverified candidate, rogueDesc must be rejected
	// until authoritative direct discovery verifies it.
	if err := gate.config.Relays.InsertCandidate(rogueDesc, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	capability, err := signCapability(rogueAuthority, capabilityClaims{
		Version:            1,
		LeaseIdentity:      types.Identity{Name: "victim", Address: rogueAuthority.Identity().Address},
		LeaseID:            "lease_rogue",
		ExpiresAt:          time.Now().UTC().Add(time.Minute),
		Ingress:            rogueDesc,
		GatewayAddress:     gate.config.Authority.Identity().Address,
		GatewayDestination: gate.Destination(),
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		capability string
		status     int
		code       string
	}{
		{capability, http.StatusServiceUnavailable, types.APIErrorCodeFeatureUnavailable},
		{capability + "!", http.StatusForbidden, types.APIErrorCodeUnauthorized},
	} {
		rec := httptest.NewRecorder()
		_, release, admitted := gate.admitHandleConnectRequest(rec, netip.MustParseAddr("192.0.2.99"), tc.capability)
		var body struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if admitted || release != nil || json.Unmarshal(rec.Body.Bytes(), &body) != nil || rec.Code != tc.status || body.Error.Code != tc.code {
			t.Fatalf("admitted=%t response=%d %s, want rejection %d %s", admitted, rec.Code, rec.Body, tc.status, tc.code)
		}
	}
}

func TestGatewayLimitsSourceRequests(t *testing.T) {
	t.Parallel()
	gate, capability := testGateway(t)
	gate.sourceLimiter = utils.NewSourceLimiter(1, 2, 0, 0)
	source := netip.MustParseAddr("192.0.2.1")
	for range 2 {
		_, release, ok := gate.admitHandleConnectRequest(httptest.NewRecorder(), source, capability)
		if !ok {
			t.Fatal("request within source rate limit rejected")
		}
		release()
	}
	response := httptest.NewRecorder()
	if _, _, ok := gate.admitHandleConnectRequest(response, source, capability); ok || response.Code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited request status = %d, admitted = %t", response.Code, ok)
	}
}

func TestGatewayReservesCapacityForOtherSources(t *testing.T) {
	t.Parallel()
	gate, capability := testGateway(t)
	gate.sourceLimiter = utils.NewSourceLimiter(1000, 1000, 0, 0)
	source := netip.MustParseAddr("192.0.2.1")
	var releases []func()
	for range sourceConnectionLimit {
		_, release, ok := gate.admitHandleConnectRequest(httptest.NewRecorder(), source, capability)
		if !ok {
			t.Fatal("request within source capacity rejected")
		}
		releases = append(releases, release)
	}
	response := httptest.NewRecorder()
	if _, _, ok := gate.admitHandleConnectRequest(response, source, capability); ok || response.Code != http.StatusTooManyRequests {
		t.Fatalf("over-capacity request status = %d, admitted = %t", response.Code, ok)
	}
	_, release, ok := gate.admitHandleConnectRequest(httptest.NewRecorder(), netip.MustParseAddr("192.0.2.2"), capability)
	if !ok {
		t.Fatal("one source's full budget blocked a different source")
	}
	release()
	for _, release := range releases {
		release()
	}
	_, release, ok = gate.admitHandleConnectRequest(httptest.NewRecorder(), source, capability)
	if !ok {
		t.Fatal("released source capacity was not reusable")
	}
	release()
}

func TestDialRequiresAuthenticatedIVNPPeer(t *testing.T) {
	hash := sha256.Sum256([]byte("ingress"))
	destination := testDestination("ingress")
	for _, tc := range []struct {
		name   string
		remote net.Addr
		accept bool
	}{
		{name: "authenticated destination", remote: ivnp.Addr{Hash: hash, Port: 4018}, accept: true},
		{name: "wrong destination", remote: ivnp.Addr{Hash: sha256.Sum256([]byte("other")), Port: 4018}},
		{name: "missing identity", remote: ivnp.Addr{Port: 4018}},
		{name: "unbound peer", remote: ivnp.Addr{Hash: hash}},
		{name: "untrusted address text", remote: &net.UnixAddr{Net: "i2p", Name: destination + ":4018"}},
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

func checkAuthenticatedDialAccepted(t *testing.T, destination string, remoteAddr net.Addr) {
	t.Helper()
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	if err := remote.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	session, err := verifyAndOpenMuxSession(peerConn{Conn: local, remote: remoteAddr}, destination)
	if err != nil || session == nil {
		t.Fatalf("authenticated dial = %v, %v", session, err)
	}
	_ = session.Close()
}

func checkAuthenticatedDialRejected(t *testing.T, destination string, remoteAddr net.Addr) {
	t.Helper()
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	if err := remote.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	session, err := verifyAndOpenMuxSession(peerConn{Conn: local, remote: remoteAddr}, destination)
	if err == nil || session != nil {
		t.Fatalf("untrusted dial = %v, %v", session, err)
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
			if runtime.activeNode() != nil {
				t.Fatal("invalid configuration started a node")
			}
		})
	}
}

func TestIVNPConfigIsolatesMeshChanges(t *testing.T) {
	t.Parallel()
	exclusive := true
	runtime, err := New(Config{
		Authority: testAuthority(t, "relay"),
		IVNP: ivnpnet.Config{Mesh: &ivnpnet.MeshConfig{
			NetID:      91,
			Exclusive:  &exclusive,
			Floodfills: []string{"seed.ri"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()

	mesh := runtime.IVNPConfig().Mesh
	mesh.NetID = 92
	*mesh.Exclusive = false
	mesh.Floodfills[0] = "other.ri"
	got := runtime.IVNPConfig().Mesh
	if got.NetID != 91 || !*got.Exclusive || got.Floodfills[0] != "seed.ri" {
		t.Fatalf("returned configuration mutated runtime mesh: %+v", got)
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
	})
	if err != nil {
		t.Fatalf("New(ingress): %v", err)
	}
	defer ingressRuntime.Close()

	gatewayRelays := discovery.NewRelaySet(nil)
	gatewayRuntime, err := New(Config{
		Authority: gatewayAuth,
		Relays:    gatewayRelays,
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
	ingressNode := ingressRuntime.activeNode()
	gatewayNode := gatewayRuntime.activeNode()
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
	if _, err := gatewayRelays.ApplyRelayDiscoveryResponse(ingressDesc.APIHTTPSAddr, types.DiscoveryResponse{
		ProtocolVersion: types.DiscoveryVersion,
		Relays:          []types.RelayDescriptor{ingressDesc},
	}, time.Now().UTC()); err != nil {
		t.Fatalf("ApplyRelayDiscoveryResponse(ingress): %v", err)
	}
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
			if deadline, ok := ctx.Deadline(); ok {
				_ = clientEnd.SetDeadline(deadline)
				_ = serverEnd.SetDeadline(deadline)
			}
			rec := &hijackRecorder{ResponseRecorder: httptest.NewRecorder(), conn: serverEnd}
			req := httptest.NewRequest(http.MethodGet, "/sdk/connect", nil).WithContext(ctx)

			doneBridge := make(chan struct{})
			go func() {
				defer close(doneBridge)
				c, up := gatewayRuntime.HandleConnect(rec, req, ep.Capability, netip.MustParseAddr("192.0.2.50"))
				if c == nil || up == nil {
					_ = serverEnd.Close()
					errCh <- fmt.Errorf("stream %d: HandleConnect rejected status=%d body=%s", idx, rec.Code, rec.Body.String())
					return
				}
				defer c.Close()
				defer up.Close()
				// Exercise CloseWrite() half-close (matching portal.proxy.bridge) instead
				// of full up.Close() to prove clean bidirectional EOF never deadlocks.
				type closeWriter interface {
					CloseWrite() error
				}
				var copyWG sync.WaitGroup
				copyWG.Add(2)
				go func() {
					defer copyWG.Done()
					_, _ = io.Copy(up, c)
					if cw, ok := up.(closeWriter); ok {
						_ = cw.CloseWrite()
					}
				}()
				go func() {
					defer copyWG.Done()
					_, _ = io.Copy(c, up)
					if cw, ok := c.(closeWriter); ok {
						_ = cw.CloseWrite()
					}
				}()
				copyWG.Wait()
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
		dest:        ingressDestination,
		networks:    []string{ivnpnet.NetworkNameIVNP},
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

func TestInboundMuxCanceledOpensPreserveSiblingAndAuthLimit(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	authority := testAuthority(t, "ingress")
	ingress := newRotationRuntime(t, authority, testDestination("ingress"))
	ingress.ctx = t.Context()
	ingress.inbound = make(chan struct{}, connectionLimit)
	ingress.offers = make(chan ReverseOffer, 1)
	peer := testDestination("gateway")
	capability, err := signCapability(authority, capabilityClaims{
		Version:            1,
		LeaseIdentity:      types.Identity{Name: "lease", Address: authority.Identity().Address},
		LeaseID:            "lease_1",
		ExpiresAt:          time.Now().UTC().Add(time.Minute),
		Ingress:            testDescriptor(t, authority, "https://ingress.example", ingress.Destination(), 0),
		GatewayAddress:     testAuthority(t, "gateway").Identity().Address,
		GatewayDestination: peer,
	})
	if err != nil {
		t.Fatal(err)
	}
	local, remote := net.Pipe()
	go ingress.serveInboundMuxSession(remote, peer)
	client, err := yamux.Client(local, overlayYamuxConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	open := func() *yamux.Stream {
		t.Helper()
		stream, err := client.OpenStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := stream.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		return stream
	}
	sibling := open()
	if err := binary.Write(sibling, binary.BigEndian, uint16(len(capability))); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(sibling, capability); err != nil {
		t.Fatal(err)
	}
	var offer ReverseOffer
	select {
	case offer = <-ingress.ReverseOffers():
		defer offer.Close()
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	for range 8 {
		if err := open().Reset(); err != nil {
			t.Fatal(err)
		}
	}
	// A FIN without a capability, partial frames and invalid sizes still count.
	for _, tc := range []struct {
		frame []byte
		fin   bool
	}{
		{nil, true},
		{[]byte{0}, true},
		{[]byte{0, 2, 'x'}, true},
		{[]byte{0, 0}, false},
		{[]byte{0xff, 0xff}, false},
		{[]byte{1}, true},
		{[]byte{0, 1}, true},
	} {
		stream := open()
		if len(tc.frame) > 0 {
			if _, err := stream.Write(tc.frame); err != nil {
				t.Fatal(err)
			}
		}
		// Invalid lengths are rejected immediately, without waiting for FIN.
		if tc.fin {
			if err := stream.CloseWrite(); err != nil {
				t.Fatal(err)
			}
		}
		var buf [1]byte
		if n, err := stream.Read(buf[:]); n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("frame %x: expected stream FIN, got n=%d err=%v", tc.frame, n, err)
		}
	}
	// The last FIN confirms all preceding opens have been dispatched.
	ingress.inboundMuxWG.Wait()
	if err := offer.Accept(); err != nil {
		t.Fatal(err)
	}
	var status [1]byte
	if _, err := io.ReadFull(sibling, status[:]); err != nil || status[0] != types.OverlayStatusAccepted {
		t.Fatalf("sibling after canceled opens: status=%d err=%v", status[0], err)
	}
	if err := open().CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-client.CloseChan():
	case <-ctx.Done():
		t.Fatal("session survived eight authentication failures")
	}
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
