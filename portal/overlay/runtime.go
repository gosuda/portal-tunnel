package overlay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/portal/discovery"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/portal/transport"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

// HandleConnect verifies a gateway connect request against the relay's
// discovery-verified peer set, frames the upstream handshake, and returns the
// hijacked client connection and upstream gateway stream. It returns nil, nil
// after writing an API error.
func (r *Runtime) HandleConnect(w http.ResponseWriter, request *http.Request, capability string, source netip.Addr) (net.Conn, net.Conn) {
	ingress, release, ok := r.admitHandleConnectRequest(w, source, capability)
	if !ok {
		return nil, nil
	}
	handoff := false
	defer func() {
		if !handoff {
			release()
		}
	}()
	downstream, buffered, upstream, ok := r.openHandleConnectBridge(w, request, capability, ingress.Descriptor().IVNPDestination)
	if !ok {
		return nil, nil
	}
	defer func() {
		if !handoff {
			closeNow(upstream)
		}
	}()
	_ = downstream.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})
	client := &bufferedConn{Conn: downstream, reader: buffered.Reader, release: release}
	stopFn := context.AfterFunc(r.ctx, func() { _ = client.Close() })
	client.stop.Store(&stopFn)
	if r.ctx.Err() != nil {
		_ = client.Close()
	}
	handoff = true
	return client, upstream
}

func (r *Runtime) admitHandleConnectRequest(w http.ResponseWriter, source netip.Addr, capability string) (discovery.VerifiedRelay, func(), bool) {
	dest := r.Destination()
	if dest == "" {
		utils.WriteAPIError(w, http.StatusServiceUnavailable, types.APIErrorCodeFeatureUnavailable, "relay overlay is unavailable")
		return discovery.VerifiedRelay{}, nil, false
	}
	if retry := r.sourceLimiter.Allow(source, 1); retry > 0 {
		utils.WriteAPIError(w, http.StatusTooManyRequests, types.APIErrorCodeRateLimited, "relay overlay request rate exceeded")
		return discovery.VerifiedRelay{}, nil, false
	}
	now := time.Now().UTC()
	claims, err := verifyCapability(capability, now)
	if err != nil || !strings.EqualFold(claims.GatewayAddress, r.config.Authority.Identity().Address) || claims.GatewayDestination != dest {
		utils.WriteAPIError(w, http.StatusForbidden, types.APIErrorCodeUnauthorized, "reverse capability is invalid")
		return discovery.VerifiedRelay{}, nil, false
	}
	if r.config.Relays == nil {
		utils.WriteAPIError(w, http.StatusForbidden, types.APIErrorCodeUnauthorized, "reverse capability is invalid")
		return discovery.VerifiedRelay{}, nil, false
	}
	verifiedIngress, ok := r.config.Relays.VerifyRelay(claims.Ingress, now)
	if !ok {
		utils.WriteAPIError(w, http.StatusForbidden, types.APIErrorCodeUnauthorized, "reverse capability is invalid")
		return discovery.VerifiedRelay{}, nil, false
	}
	sourcePrefix := utils.SourcePrefix(source)
	r.admissionMu.Lock()
	if r.activeSources[sourcePrefix] >= sourceConnectionLimit {
		r.admissionMu.Unlock()
		utils.WriteAPIError(w, http.StatusTooManyRequests, types.APIErrorCodeRateLimited, "relay overlay source capacity exhausted")
		return discovery.VerifiedRelay{}, nil, false
	}
	if r.outbound >= connectionLimit {
		r.admissionMu.Unlock()
		utils.WriteAPIError(w, http.StatusTooManyRequests, types.APIErrorCodeRateLimited, "relay overlay capacity exhausted")
		return discovery.VerifiedRelay{}, nil, false
	}
	r.outbound++
	r.activeSources[sourcePrefix]++
	r.admissionMu.Unlock()
	release := func() {
		r.admissionMu.Lock()
		r.outbound--
		r.activeSources[sourcePrefix]--
		if r.activeSources[sourcePrefix] == 0 {
			delete(r.activeSources, sourcePrefix)
		}
		r.admissionMu.Unlock()
	}
	return verifiedIngress, release, true
}

func (r *Runtime) exchangeHandleConnectUpstream(w http.ResponseWriter, request *http.Request, capability string, destination string) (net.Conn, bool) {
	var (
		upstream net.Conn
		response [1]byte
	)
	for attempt := range 2 {
		ctx, cancel := context.WithTimeout(request.Context(), 10*time.Second)
		session, err := r.getOrDialMuxSession(ctx, destination)
		cancel()
		if err != nil {
			utils.WriteAPIError(w, http.StatusServiceUnavailable, types.APIErrorCodeFeatureUnavailable, "relay overlay route is unavailable")
			return nil, false
		}
		rawStream, openErr := session.OpenStream()
		var conn net.Conn
		var resp [1]byte
		if openErr != nil {
			err = openErr
		} else {
			conn = transport.WrapYamuxStream(rawStream)
			resp, err = transactHandleConnectHandshake(conn, capability)
		}
		if err != nil {
			if conn != nil {
				closeNow(conn)
			}
			// Only drop and close the shared yamux session when opening a stream
			// failed or the session itself is already closed; a single-stream
			// handshake failure must never tear down other live co-tenant streams.
			if openErr != nil || session.IsClosed() {
				r.dropMuxSession(destination, session)
			}
			if attempt == 0 && request.Context().Err() == nil && (openErr != nil || session.IsClosed()) {
				continue
			}
			utils.WriteAPIError(w, http.StatusServiceUnavailable, types.APIErrorCodeFeatureUnavailable, "relay overlay route is unavailable")
			return nil, false
		}
		upstream = conn
		response = resp
		break
	}
	if upstream == nil {
		utils.WriteAPIError(w, http.StatusServiceUnavailable, types.APIErrorCodeFeatureUnavailable, "relay overlay route is unavailable")
		return nil, false
	}
	switch response[0] {
	case types.OverlayStatusAccepted:
	case types.OverlayStatusCapacity:
		utils.WriteAPIError(w, http.StatusTooManyRequests, types.APIErrorCodeRateLimited, "relay overlay capacity exhausted")
		closeNow(upstream)
		return nil, false
	case types.OverlayStatusPending:
		utils.WriteAPIError(w, http.StatusForbidden, types.APIErrorCodeLeaseRejected, "lease is not approved for routing")
		closeNow(upstream)
		return nil, false
	case types.OverlayStatusDenied:
		utils.WriteAPIError(w, http.StatusForbidden, types.APIErrorCodeLeaseDenied, "lease is denied by the relay")
		closeNow(upstream)
		return nil, false
	default:
		utils.WriteAPIError(w, http.StatusForbidden, types.APIErrorCodeUnauthorized, "reverse capability is invalid")
		closeNow(upstream)
		return nil, false
	}
	return upstream, true
}

func transactHandleConnectHandshake(upstream net.Conn, capability string) ([1]byte, error) {
	var response [1]byte
	_ = upstream.SetDeadline(time.Now().Add(10 * time.Second))
	if err := binary.Write(upstream, binary.BigEndian, uint16(len(capability))); err != nil {
		return response, err
	}
	if _, err := io.WriteString(upstream, capability); err != nil {
		return response, err
	}
	if _, err := io.ReadFull(upstream, response[:]); err != nil {
		return response, err
	}
	return response, nil
}

type bufferedConn struct {
	net.Conn
	reader  *bufio.Reader
	stop    atomic.Pointer[func() bool]
	release func()
	close   sync.Once
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func (c *bufferedConn) CloseWrite() error {
	type closeWriter interface {
		CloseWrite() error
	}
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *bufferedConn) Close() error {
	err := c.Conn.Close()
	c.close.Do(func() {
		if fn := c.stop.Swap(nil); fn != nil {
			(*fn)()
		}
		if c.release != nil {
			c.release()
		}
	})
	return err
}

func (r *Runtime) openHandleConnectBridge(w http.ResponseWriter, request *http.Request, capability string, destination string) (net.Conn, *bufio.ReadWriter, net.Conn, bool) {
	upstream, ok := r.exchangeHandleConnectUpstream(w, request, capability, destination)
	if !ok {
		return nil, nil, nil, false
	}
	downstream, buffered, ok := transport.HijackRawUpgrade(w)
	if !ok {
		closeNow(upstream)
		return nil, nil, nil, false
	}
	return downstream, buffered, upstream, true
}

// IssueInput is the complete point-in-time state needed to issue an endpoint.
type IssueInput struct {
	LeaseIdentity types.Identity
	LeaseID       string
	ExpiresAt     time.Time
	FailedURL     string
	Self          types.RelayDescriptor
	Descriptors   []types.RelayDescriptor
}

// IssueEndpoint returns false when direct reverse transport should be used.
// Input carries the caller's current relay-state snapshot; FailedURL excludes
// a failed gateway when the SDK requests replacement.
func (r *Runtime) IssueEndpoint(input IssueInput) (types.ReverseEndpoint, bool, error) {
	if r == nil || !r.ready.Load() {
		return types.ReverseEndpoint{}, false, nil
	}
	now := time.Now().UTC()
	input.LeaseID = strings.TrimSpace(input.LeaseID)
	if input.LeaseID == "" || !input.ExpiresAt.After(now) {
		return types.ReverseEndpoint{}, false, errOverlayLeaseIsInvalid
	}
	ingress, ingressDestination, err := r.checkIssueEndpointIngress(input.Self)
	if err != nil {
		return types.ReverseEndpoint{}, false, err
	}

	candidates := r.gatewayCandidates(input.LeaseID, input.Descriptors, now, ingress.Address, ingressDestination)
	if len(candidates) == 0 {
		return types.ReverseEndpoint{}, false, nil
	}
	gateway, ok := r.selectGateway(input.LeaseID, input.FailedURL, candidates, now)
	if !ok {
		return types.ReverseEndpoint{}, false, nil
	}
	return r.assembleIssueEndpointResponse(input, ingress, gateway)
}

func (r *Runtime) gatewayCandidates(leaseID string, descriptors []types.RelayDescriptor, now time.Time, ingressAddress, ingressDestination string) []types.RelayDescriptor {
	var candidates []types.RelayDescriptor
	seenAddresses := make(map[string]struct{})
	seenDestinations := make(map[string]struct{})
	for _, candidate := range descriptors {
		verified, destination, ok := r.gatewayCandidatesVerify(candidate, now, ingressAddress, ingressDestination)
		if !ok {
			continue
		}
		addressKey := strings.ToLower(verified.Address)
		_, addrSeen := seenAddresses[addressKey]
		_, destSeen := seenDestinations[destination]
		if addrSeen || destSeen {
			continue
		}
		seenAddresses[addressKey] = struct{}{}
		seenDestinations[destination] = struct{}{}
		candidates = append(candidates, verified)
	}
	slices.SortFunc(candidates, func(a, b types.RelayDescriptor) int {
		return gatewayCandidatesCompare(leaseID, a, b)
	})
	return candidates
}

func (r *Runtime) selectGateway(leaseID, failedURL string, candidates []types.RelayDescriptor, now time.Time) (types.RelayDescriptor, bool) {
	r.assignmentMu.Lock()
	defer r.assignmentMu.Unlock()
	failed := r.failures[leaseID]
	if failed != nil {
		selectGatewayPrune(failed, now)
		if len(failed) == 0 {
			delete(r.failures, leaseID)
			failed = nil
		}
	}
	if origin := endpointOrigin(failedURL); origin != "" && slices.ContainsFunc(candidates, func(candidate types.RelayDescriptor) bool {
		return endpointOrigin(candidate.APIHTTPSAddr) == origin
	}) {
		if failed == nil {
			failed = make(map[string]time.Time)
			r.failures[leaseID] = failed
		}
		failed[origin] = now.Add(gatewayRetryDelay)
	}
	if len(failed) > 0 {
		candidates = slices.DeleteFunc(candidates, func(candidate types.RelayDescriptor) bool {
			_, rejected := failed[endpointOrigin(candidate.APIHTTPSAddr)]
			return rejected
		})
	}
	if len(candidates) == 0 {
		delete(r.assignments, leaseID)
		return types.RelayDescriptor{}, false
	}
	return r.selectGatewayAssign(leaseID, failedURL, candidates)
}

func endpointOrigin(rawURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := strings.ToLower(parsed.Hostname())
	port := parsed.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		return scheme + "://" + net.JoinHostPort(host, port)
	}
	if strings.Contains(host, ":") {
		return scheme + "://[" + host + "]"
	}
	return scheme + "://" + host
}

func (r *Runtime) checkIssueEndpointIngress(self types.RelayDescriptor) (types.RelayDescriptor, string, error) {
	ingress, err := discovery.VerifyRelayDescriptor(self)
	if err != nil {
		return types.RelayDescriptor{}, "", err
	}
	ingressDestination, err := utils.ParseIVNPDestination(ingress.IVNPDestination)
	if err != nil || ingressDestination != r.Destination() {
		return types.RelayDescriptor{}, "", errOverlayIngressDescriptorIsInvalid
	}
	return ingress, ingressDestination, nil
}

func (r *Runtime) assembleIssueEndpointResponse(input IssueInput, ingress types.RelayDescriptor, gateway types.RelayDescriptor) (types.ReverseEndpoint, bool, error) {
	capabilityExpiry := input.ExpiresAt.UTC()
	if ingress.ExpiresAt.Before(capabilityExpiry) {
		capabilityExpiry = ingress.ExpiresAt
	}
	if gateway.ExpiresAt.Before(capabilityExpiry) {
		capabilityExpiry = gateway.ExpiresAt
	}
	claims := capabilityClaims{
		Version:            1,
		LeaseIdentity:      input.LeaseIdentity,
		LeaseID:            input.LeaseID,
		ExpiresAt:          capabilityExpiry,
		Ingress:            ingress,
		GatewayAddress:     gateway.Address,
		GatewayDestination: gateway.IVNPDestination,
	}
	capability, err := signCapability(r.config.Authority, claims)
	if err != nil {
		return types.ReverseEndpoint{}, false, err
	}
	gatewayURL, err := url.Parse(gateway.APIHTTPSAddr)
	if err != nil {
		return types.ReverseEndpoint{}, false, err
	}
	var primaryNetwork string
	if nets := r.Networks(); len(nets) > 0 {
		primaryNetwork = nets[0]
	}
	return types.ReverseEndpoint{
		URL:            utils.ResolveAPIURL(gatewayURL, types.PathSDKConnect).String(),
		Capability:     capability,
		ExpiresAt:      capabilityExpiry,
		Overlay:        true,
		OverlayNetwork: primaryNetwork,
		Gateway:        &gateway,
	}, true, nil
}

func (r *Runtime) gatewayCandidatesVerify(candidate types.RelayDescriptor, now time.Time, ingressAddress, ingressDestination string) (types.RelayDescriptor, string, bool) {
	verified, err := discovery.VerifyRelayDescriptor(candidate)
	if err != nil || !verified.ExpiresAt.After(now.Add(minimumGatewayTTL)) || strings.EqualFold(verified.Address, ingressAddress) {
		return types.RelayDescriptor{}, "", false
	}
	destination, err := utils.ParseIVNPDestination(verified.IVNPDestination)
	if err != nil || destination != verified.IVNPDestination || destination == ingressDestination {
		return types.RelayDescriptor{}, "", false
	}
	return verified, destination, true
}

func gatewayCandidatesCompare(leaseID string, a, b types.RelayDescriptor) int {
	if a.ActiveConnections < b.ActiveConnections {
		return -1
	}
	if a.ActiveConnections > b.ActiveConnections {
		return 1
	}
	if a.TCPBPS < b.TCPBPS {
		return -1
	}
	if a.TCPBPS > b.TCPBPS {
		return 1
	}
	// Deterministic per-lease rendezvous hash avoids herd effect on alphabetically
	// first gateways when multiple relays report equal load.
	ha := gatewayTieBreak(leaseID, a.Address)
	hb := gatewayTieBreak(leaseID, b.Address)
	if cmp := bytes.Compare(ha[:], hb[:]); cmp != 0 {
		return cmp
	}
	return strings.Compare(a.APIHTTPSAddr, b.APIHTTPSAddr)
}

func gatewayTieBreak(leaseID, gatewayAddress string) [32]byte {
	h := sha256.New()
	_, _ = io.WriteString(h, leaseID)
	_, _ = h.Write([]byte{0})
	_, _ = io.WriteString(h, strings.ToLower(strings.TrimSpace(gatewayAddress)))
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

func selectGatewayPrune(failed map[string]time.Time, now time.Time) {
	for origin, retryAt := range failed {
		if !retryAt.After(now) {
			delete(failed, origin)
		}
	}
}

func (r *Runtime) selectGatewayAssign(leaseID string, failedURL string, candidates []types.RelayDescriptor) (types.RelayDescriptor, bool) {
	current := r.assignments[leaseID]
	if failedURL == "" {
		for _, candidate := range candidates {
			if strings.EqualFold(candidate.Address, current) {
				return candidate, true
			}
		}
	}
	for _, candidate := range candidates {
		if strings.EqualFold(candidate.Address, current) {
			continue
		}
		r.assignments[leaseID] = candidate.Address
		return candidate, true
	}
	r.assignments[leaseID] = candidates[0].Address
	return candidates[0], true
}

// Start validates overlay configuration and starts the underlying carrier
// without blocking on tunnel convergence.
func (r *Runtime) Start(ctx context.Context) error {
	if r == nil {
		return errOverlayRuntimeIsUnavailable
	}
	normalized, err := r.config.IVNP.Normalize()
	if err != nil {
		return err
	}
	node, err := ivnpnet.New(ctx, normalized)
	if err != nil {
		return err
	}
	r.lifecycleMu.Lock()
	if r.draining || r.node != nil {
		r.lifecycleMu.Unlock()
		_ = node.Close()
		return errOverlayRuntimeIsUnavailable
	}
	r.ctx, r.cancel = context.WithCancel(context.Background())
	r.offerCtx, r.offerCancel = context.WithCancel(r.ctx)
	r.node = node
	r.dest = node.Destination()
	r.networks = node.Networks()
	r.lifecycleMu.Unlock()
	return nil
}

// Run waits for overlay convergence and serves multiplexed reverse streams
// until ctx or Close stops it. Canceling ctx stops the listener without closing
// the underlying IVNP node so callers can Drain transit tunnels before Close.
func (r *Runtime) Run(ctx context.Context) error {
	if r == nil {
		return errOverlayRuntimeIsNotStarted
	}
	r.lifecycleMu.Lock()
	node := r.node
	runCtx := r.ctx
	r.lifecycleMu.Unlock()
	if node == nil || runCtx == nil {
		return errOverlayRuntimeIsNotStarted
	}
	loopCtx, loopCancel := context.WithCancel(runCtx)
	defer loopCancel()
	stopRun := context.AfterFunc(ctx, loopCancel)
	defer stopRun()
	defer r.ready.Store(false)

	if err := node.WaitReady(loopCtx); err != nil {
		if r.stoppedBy(loopCtx, err) {
			return nil
		}
		return err
	}
	muxListener, err := node.ListenStream(loopCtx, types.OverlayMuxPort)
	if err != nil {
		if r.stoppedBy(loopCtx, err) {
			return nil
		}
		return err
	}
	r.lifecycleMu.Lock()
	if r.draining || r.ctx == nil || r.ctx.Err() != nil {
		r.lifecycleMu.Unlock()
		_ = muxListener.Close()
		return nil
	}
	r.muxListener = muxListener
	r.lifecycleMu.Unlock()
	defer func() {
		r.lifecycleMu.Lock()
		if r.muxListener == muxListener {
			r.muxListener = nil
		}
		r.lifecycleMu.Unlock()
		_ = muxListener.Close()
	}()

	stopListener := context.AfterFunc(loopCtx, func() {
		r.ready.Store(false)
		_ = muxListener.Close()
	})
	defer stopListener()

	if !r.publishReady(loopCtx) {
		return nil
	}

	log.Info().
		Str("destination", node.Destination()).
		Strs("networks", node.Networks()).
		Str("participation", string(r.config.IVNP.Participation)).
		Msg("relay overlay ready")

	return r.serveRunInbound(loopCtx, muxListener)
}

func (r *Runtime) stoppedBy(loopCtx context.Context, err error) bool {
	if err == nil {
		return false
	}
	return (loopCtx != nil && loopCtx.Err() != nil) || (r.ctx != nil && r.ctx.Err() != nil)
}

func (r *Runtime) publishReady(loopCtx context.Context) bool {
	r.lifecycleMu.Lock()
	defer r.lifecycleMu.Unlock()
	if r.draining || r.ctx == nil || r.ctx.Err() != nil || (loopCtx != nil && loopCtx.Err() != nil) || r.node == nil {
		return false
	}
	r.ready.Store(true)
	return true
}

func (r *Runtime) serveRunInbound(loopCtx context.Context, listener net.Listener) error {
	for {
		conn, err := listener.Accept()
		if r.stoppedBy(loopCtx, err) || errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			return err
		}
		peer, perr := peerDestination(conn)
		if perr != nil {
			closeNow(conn)
			continue
		}
		if !r.acquireInboundMuxSlot(peer) {
			closeNow(conn)
			continue
		}
		go func() {
			defer r.releaseInboundMuxSlot(peer)
			r.serveInboundMuxSession(conn, peer)
		}()
	}
}

func (r *Runtime) acquireInboundMuxSlot(peer string) bool {
	r.inboundMuxMu.Lock()
	defer r.inboundMuxMu.Unlock()
	if r.inboundMuxClosed {
		return false
	}
	if r.inboundMuxPeers == nil {
		r.inboundMuxPeers = make(map[string]int)
	}
	if r.inboundMuxTotal >= maxInboundMuxSessions || r.inboundMuxPeers[peer] >= maxInboundMuxSessionsPerPeer {
		return false
	}
	r.inboundMuxTotal++
	r.inboundMuxPeers[peer]++
	r.inboundMuxWG.Add(1)
	return true
}

func (r *Runtime) releaseInboundMuxSlot(peer string) {
	r.inboundMuxMu.Lock()
	if r.inboundMuxTotal > 0 {
		r.inboundMuxTotal--
	}
	if n := r.inboundMuxPeers[peer]; n <= 1 {
		delete(r.inboundMuxPeers, peer)
	} else {
		r.inboundMuxPeers[peer] = n - 1
	}
	r.inboundMuxMu.Unlock()
	r.inboundMuxWG.Done()
}

func (r *Runtime) dispatchInboundStream(conn net.Conn, peer string, onAuth func(valid bool)) {
	r.inboundMuxMu.Lock()
	if r.inboundMuxClosed {
		r.inboundMuxMu.Unlock()
		closeNow(conn)
		return
	}
	r.inboundMuxWG.Add(1)
	r.inboundMuxMu.Unlock()

	select {
	case r.inbound <- struct{}{}:
		go func() {
			defer r.inboundMuxWG.Done()
			defer func() { <-r.inbound }()
			r.acceptReverse(conn, peer, onAuth)
		}()
	default:
		r.inboundMuxWG.Done()
		closeNow(conn)
	}
}

func (r *Runtime) serveInboundMuxSession(conn net.Conn, peer string) {
	defer closeNow(conn)
	session, err := yamux.Server(conn, overlayYamuxConfig())
	if err != nil {
		return
	}
	defer func() { _ = session.Close() }()
	stop := context.AfterFunc(r.ctx, func() { _ = session.Close() })
	defer stop()

	var (
		gotValidStream atomic.Bool
		authFailures   atomic.Int32
	)
	authTimer := time.AfterFunc(inboundMuxAuthDeadline, func() {
		if !gotValidStream.Load() {
			_ = session.Close()
		}
	})
	defer authTimer.Stop()

	onAuth := func(valid bool) {
		if valid {
			gotValidStream.Store(true)
			authFailures.Store(0)
			return
		}
		if authFailures.Add(1) >= inboundMuxMaxAuthFailures {
			_ = session.Close()
		}
	}

	for {
		stream, err := session.AcceptStream()
		if err != nil {
			return
		}
		r.dispatchInboundStream(transport.WrapYamuxStream(stream), peer, onAuth)
	}
}

// ReverseOffer is a capability-verified inbound reverse connection awaiting
// portal lease admission. Connection ownership transfers with the offer.
type ReverseOffer struct {
	ServiceIdentity types.ServiceIdentityKey
	LeaseID         string
	conn            net.Conn
}

// Connection returns the connection whose ownership transferred with the offer.
func (o ReverseOffer) Connection() net.Conn { return o.conn }

// Accept writes the accepted status for the reverse-offer protocol.
func (o ReverseOffer) Accept() error {
	_, err := o.respond(types.OverlayStatusAccepted)
	return err
}

// RejectUnavailable writes the unavailable status for the reverse-offer protocol.
func (o ReverseOffer) RejectUnavailable() { _, _ = o.respond(types.OverlayStatusUnavailable) }

// RejectCapacity writes the capacity status for the reverse-offer protocol.
func (o ReverseOffer) RejectCapacity() { _, _ = o.respond(types.OverlayStatusCapacity) }

// RejectPending writes the status of a lease that waits for approval.
func (o ReverseOffer) RejectPending() { _, _ = o.respond(types.OverlayStatusPending) }

// RejectDenied writes the status of a lease the relay denied or banned.
func (o ReverseOffer) RejectDenied() { _, _ = o.respond(types.OverlayStatusDenied) }

// Close releases the connection transferred with the offer.
func (o ReverseOffer) Close() { closeNow(o.conn) }

func (o ReverseOffer) respond(status byte) (int, error) { return o.conn.Write([]byte{status}) }

func (r *Runtime) acceptReverse(conn net.Conn, peer string, onAuth func(valid bool)) {
	handoff := false
	defer func() {
		if !handoff {
			closeNow(conn)
		}
	}()
	raw, ok := acceptReverseRead(conn)
	if !ok {
		onAuth(false)
		return
	}
	claims, ok := r.acceptReverseVerify(conn, peer, raw)
	if !ok {
		onAuth(false)
		return
	}
	onAuth(true)
	offerDone := r.ctx.Done()
	if r.offerCtx != nil {
		offerDone = r.offerCtx.Done()
	}
	select {
	case r.offers <- ReverseOffer{ServiceIdentity: claims.LeaseIdentity.ServiceKey(), LeaseID: claims.LeaseID, conn: conn}:
		handoff = true
	case <-offerDone:
	}
}

func acceptReverseRead(conn net.Conn) ([]byte, bool) {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	var size uint16
	if err := binary.Read(conn, binary.BigEndian, &size); err != nil || size == 0 || int(size) > capabilityLimit {
		return nil, false
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(conn, raw); err != nil {
		return nil, false
	}
	return raw, true
}

func (r *Runtime) acceptReverseVerify(conn net.Conn, peer string, raw []byte) (capabilityClaims, bool) {
	if peer == "" {
		_, _ = conn.Write([]byte{types.OverlayStatusUnavailable})
		return capabilityClaims{}, false
	}
	claims, err := verifyCapability(string(raw), time.Now().UTC())
	if err != nil || !strings.EqualFold(claims.Ingress.Address, r.config.Authority.Identity().Address) || claims.Ingress.IVNPDestination != r.Destination() || claims.GatewayDestination != peer {
		_, _ = conn.Write([]byte{types.OverlayStatusUnavailable})
		return capabilityClaims{}, false
	}
	return claims, true
}

func (r *Runtime) getOrDialMuxSession(ctx context.Context, destination string) (*yamux.Session, error) {
	r.muxMu.Lock()
	if r.muxClosed {
		r.muxMu.Unlock()
		return nil, net.ErrClosed
	}
	if r.muxSessions == nil {
		r.muxSessions = make(map[string]*yamux.Session)
	}
	if existing := r.muxSessions[destination]; existing != nil && !existing.IsClosed() {
		r.muxMu.Unlock()
		return existing, nil
	}
	if r.muxDialing == nil {
		r.muxDialing = make(map[string]*muxDialAttempt)
	}
	attempt := r.muxDialing[destination]
	if attempt == nil {
		attempt = &muxDialAttempt{done: make(chan struct{})}
		r.muxDialing[destination] = attempt
		parentCtx := r.ctx
		if parentCtx == nil {
			parentCtx = context.Background()
		}
		go r.completeMuxDialAttempt(parentCtx, destination, attempt)
	}
	r.muxMu.Unlock()

	select {
	case <-attempt.done:
		return attempt.session, attempt.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (r *Runtime) completeMuxDialAttempt(parentCtx context.Context, destination string, attempt *muxDialAttempt) {
	dialCtx, dialCancel := context.WithTimeout(parentCtx, 10*time.Second)
	session, err := r.dialMuxSession(dialCtx, destination)
	dialCancel()

	var toClose []*yamux.Session
	installed := false

	r.muxMu.Lock()
	if r.muxClosed {
		if session != nil {
			toClose = append(toClose, session)
		}
		session, err = nil, net.ErrClosed
	} else if err == nil && session != nil && !session.IsClosed() {
		if old := r.muxSessions[destination]; old != nil && old != session {
			toClose = append(toClose, old)
		} else if old == nil && len(r.muxSessions) >= maxOutboundMuxSessions {
			for k, s := range r.muxSessions {
				if s == nil || s.IsClosed() {
					delete(r.muxSessions, k)
				}
			}
			if len(r.muxSessions) >= maxOutboundMuxSessions {
				for k, s := range r.muxSessions {
					if s != nil && s.NumStreams() == 0 {
						delete(r.muxSessions, k)
						toClose = append(toClose, s)
						if len(r.muxSessions) < maxOutboundMuxSessions {
							break
						}
					}
				}
			}
			if len(r.muxSessions) >= maxOutboundMuxSessions {
				toClose = append(toClose, session)
				session = nil
				err = errOverlayEndpointIsUnavailable
			}
		}
		if session != nil && err == nil {
			r.muxSessions[destination] = session
			installed = true
		}
	}
	attempt.session, attempt.err = session, err
	delete(r.muxDialing, destination)
	close(attempt.done)
	r.muxMu.Unlock()

	for _, s := range toClose {
		_ = s.Close()
	}
	if installed {
		go func(dest string, s *yamux.Session) {
			<-s.CloseChan()
			r.evictMuxSession(dest, s)
		}(destination, session)
	}
}

func (r *Runtime) evictMuxSession(destination string, session *yamux.Session) {
	r.muxMu.Lock()
	if r.muxSessions[destination] == session {
		delete(r.muxSessions, destination)
	}
	r.muxMu.Unlock()
}

func (r *Runtime) dialMuxSession(ctx context.Context, destination string) (*yamux.Session, error) {
	node := r.activeNode()
	if node == nil {
		return nil, errOverlayEndpointIsUnavailable
	}
	conn, err := node.DialStream(ctx, destination, types.OverlayMuxPort)
	if err != nil {
		return nil, err
	}
	return verifyAndOpenMuxSession(conn, destination)
}

func verifyAndOpenMuxSession(conn net.Conn, destination string) (*yamux.Session, error) {
	peer, err := peerDestination(conn)
	if err != nil || peer != destination {
		closeNow(conn)
		return nil, errOverlayPeerDoesNotMatchDestination
	}
	session, err := yamux.Client(conn, overlayYamuxConfig())
	if err != nil {
		closeNow(conn)
		return nil, err
	}
	return session, nil
}

func (r *Runtime) dropMuxSession(destination string, session *yamux.Session) {
	r.muxMu.Lock()
	if r.muxSessions[destination] == session {
		delete(r.muxSessions, destination)
	}
	r.muxMu.Unlock()
	if session != nil {
		_ = session.Close()
	}
}

func (r *Runtime) closeAllMuxSessions() {
	r.muxMu.Lock()
	r.muxClosed = true
	sessions := make([]*yamux.Session, 0, len(r.muxSessions))
	for _, s := range r.muxSessions {
		sessions = append(sessions, s)
	}
	clear(r.muxSessions)
	r.muxMu.Unlock()
	for _, s := range sessions {
		_ = s.Close()
	}
}

func (r *Runtime) activeNode() *ivnpnet.Node {
	r.lifecycleMu.Lock()
	node := r.node
	r.lifecycleMu.Unlock()
	return node
}

func peerDestination(conn net.Conn) (string, error) {
	dest, err := ivnpnet.PeerDestination(conn)
	if err != nil {
		return "", errOverlayConnectionLacksPeerIdentity
	}
	return dest, nil
}

func overlayYamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = 20 * time.Second
	cfg.ConnectionWriteTimeout = 10 * time.Second
	return cfg
}

func closeNow(conn net.Conn) {
	if conn == nil {
		return
	}
	_ = conn.SetDeadline(time.Now())
	_ = conn.Close()
}

var (
	errOverlayRuntimeConfigurationIsIncomplete = errors.New("overlay runtime configuration is incomplete")
	errOverlayRuntimeIsUnavailable             = errors.New("overlay runtime is unavailable")
	errOverlayRuntimeIsNotStarted              = errors.New("overlay runtime is not started")
	errOverlayLeaseIsInvalid                   = errors.New("overlay lease is invalid")
	errOverlayIngressDescriptorIsInvalid       = errors.New("overlay ingress descriptor is invalid")
	errOverlayEndpointIsUnavailable            = errors.New("overlay endpoint is unavailable")
	errOverlayPeerDoesNotMatchDestination      = errors.New("overlay peer does not match destination")
	errInvalidOverlayCapabilityLength          = errors.New("invalid overlay capability length")
	errInvalidOverlayCapability                = errors.New("invalid overlay capability")
	errInvalidOverlayCapabilityPayload         = errors.New("invalid overlay capability payload")
	errInvalidOverlayCapabilitySignature       = errors.New("invalid overlay capability signature")
	errInvalidOverlayCapabilityClaims          = errors.New("invalid overlay capability claims")
	errNonCanonicalOverlayCapability           = errors.New("non-canonical overlay capability")
	errOverlayCapabilitySignerDoesNotMatch     = errors.New("overlay capability signer does not match ingress")
	errOverlayCapabilityExpiredOrIncomplete    = errors.New("overlay capability is expired or incomplete")
	errOverlayConnectionLacksPeerIdentity      = errors.New("overlay connection lacks peer identity")
)

const (
	capabilityLimit              = 16 << 10
	connectionLimit              = 512
	sourceConnectionLimit        = 64
	sourceRequestsPerMinute      = 240
	sourceRequestBurst           = 64
	gatewayRetryDelay            = 30 * time.Second
	minimumGatewayTTL            = 30 * time.Second
	maxInboundMuxSessions        = 256
	maxInboundMuxSessionsPerPeer = 2
	maxOutboundMuxSessions       = 256
	inboundMuxAuthDeadline       = 15 * time.Second
	inboundMuxMaxAuthFailures    = 8
)

type Config struct {
	IVNP      ivnpnet.Config
	Authority identity.Authority
	Relays    *discovery.RelaySet
}

type muxDialAttempt struct {
	done    chan struct{}
	session *yamux.Session
	err     error
}

// Runtime owns overlay gateway selection, capabilities, framing, peer
// verification, internal yamux pooling, and admission.
type Runtime struct {
	config Config

	ctx           context.Context
	cancel        context.CancelFunc
	offerCtx      context.Context
	offerCancel   context.CancelFunc
	node          *ivnpnet.Node
	dest          string
	networks      []string
	lifecycleMu   sync.Mutex
	draining      bool
	muxListener   net.Listener
	ready         atomic.Bool
	close         sync.Once
	inbound       chan struct{}
	offers        chan ReverseOffer
	sourceLimiter *utils.SourceLimiter
	admissionMu   sync.Mutex
	outbound      int
	activeSources map[netip.Prefix]int

	assignmentMu sync.Mutex
	assignments  map[string]string
	failures     map[string]map[string]time.Time

	muxMu       sync.Mutex
	muxClosed   bool
	muxSessions map[string]*yamux.Session
	muxDialing  map[string]*muxDialAttempt

	inboundMuxMu     sync.Mutex
	inboundMuxClosed bool
	inboundMuxTotal  int
	inboundMuxPeers  map[string]int
	inboundMuxWG     sync.WaitGroup
}

func New(config Config) (*Runtime, error) {
	if config.Authority == nil {
		return nil, errOverlayRuntimeConfigurationIsIncomplete
	}
	if config.IVNP.Role == "" {
		config.IVNP.Role = ivnpnet.RoleRelay
	}
	normalized, err := config.IVNP.Normalize()
	if err != nil {
		return nil, err
	}
	config.IVNP = normalized
	return &Runtime{
		config:        config,
		inbound:       make(chan struct{}, connectionLimit),
		offers:        make(chan ReverseOffer),
		sourceLimiter: utils.NewSourceLimiter(sourceRequestsPerMinute, sourceRequestBurst, 0, 0),
		activeSources: make(map[netip.Prefix]int),
		assignments:   make(map[string]string),
		failures:      make(map[string]map[string]time.Time),
		muxSessions:   make(map[string]*yamux.Session),
		muxDialing:    make(map[string]*muxDialAttempt),
	}, nil
}

// Drain gracefully drains active transit tunnels on the underlying IVNP node and
// closes pooled outbound mux sessions before Close.
func (r *Runtime) Drain(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.inboundMuxMu.Lock()
	r.inboundMuxClosed = true
	r.inboundMuxMu.Unlock()
	r.lifecycleMu.Lock()
	r.draining = true
	r.ready.Store(false)
	muxLn := r.muxListener
	r.muxListener = nil
	if r.offerCancel != nil {
		r.offerCancel()
	}
	node := r.node
	r.lifecycleMu.Unlock()
	if muxLn != nil {
		_ = muxLn.Close()
	}
	r.closeAllMuxSessions()
	if node == nil {
		return nil
	}
	return node.Drain(ctx)
}

func (r *Runtime) Close() {
	if r == nil {
		return
	}
	r.close.Do(func() {
		r.inboundMuxMu.Lock()
		r.inboundMuxClosed = true
		r.inboundMuxMu.Unlock()
		r.lifecycleMu.Lock()
		r.draining = true
		r.ready.Store(false)
		r.dest = ""
		r.networks = nil
		muxLn := r.muxListener
		r.muxListener = nil
		if r.offerCancel != nil {
			r.offerCancel()
		}
		if r.cancel != nil {
			r.cancel()
		}
		node := r.node
		r.lifecycleMu.Unlock()
		if muxLn != nil {
			_ = muxLn.Close()
		}
		r.closeAllMuxSessions()
		r.assignmentMu.Lock()
		clear(r.assignments)
		clear(r.failures)
		r.assignmentMu.Unlock()
		if node != nil {
			_ = node.Close()
		}
		r.inboundMuxMu.Lock()
		r.inboundMuxClosed = true
		r.inboundMuxMu.Unlock()
		r.inboundMuxWG.Wait()
	})
}

func (r *Runtime) Destination() string {
	if r == nil || !r.ready.Load() {
		return ""
	}
	r.lifecycleMu.Lock()
	dest := r.dest
	r.lifecycleMu.Unlock()
	return dest
}

// Networks returns configured overlay network names in priority order.
func (r *Runtime) Networks() []string {
	if r == nil {
		return nil
	}
	r.lifecycleMu.Lock()
	nets := slices.Clone(r.networks)
	r.lifecycleMu.Unlock()
	return nets
}

// IVNPConfig returns an independent copy of the normalized IVNP configuration.
func (r *Runtime) IVNPConfig() ivnpnet.Config {
	if r == nil {
		return ivnpnet.Config{}
	}
	cfg := r.config.IVNP
	cfg.Mesh = cfg.Mesh.Clone()
	return cfg
}

// Capabilities returns the advertised overlay capabilities for /sdk/domain, or
// nil when the overlay runtime is not ready.
func (r *Runtime) Capabilities() *types.OverlayCapabilities {
	if r == nil || !r.ready.Load() {
		return nil
	}
	nets := r.Networks()
	if len(nets) == 0 {
		return nil
	}
	return &types.OverlayCapabilities{
		Networks:   nets,
		Mux:        true,
		FailClosed: true,
	}
}

// Stats returns point-in-time IVNP router metrics for Prometheus observability.
func (r *Runtime) Stats() ivnpnet.Stats {
	if r == nil {
		return ivnpnet.Stats{}
	}
	node := r.activeNode()
	if node == nil {
		return ivnpnet.Stats{}
	}
	stats := node.Stats()
	stats.Ready = r.ready.Load()
	return stats
}

// ReverseOffers hands off verified reverse connections for portal admission.
// The channel is not closed; consumers stop via their own shutdown context.
func (r *Runtime) ReverseOffers() <-chan ReverseOffer {
	if r == nil {
		return nil
	}
	return r.offers
}

func (r *Runtime) ForgetLease(leaseID string) {
	if r == nil || leaseID == "" {
		return
	}
	r.assignmentMu.Lock()
	delete(r.assignments, leaseID)
	delete(r.failures, leaseID)
	r.assignmentMu.Unlock()
}
