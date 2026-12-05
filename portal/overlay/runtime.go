package overlay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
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
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

// HandleConnect verifies a gateway connect request, frames the upstream
// handshake, and returns the hijacked client connection, the upstream gateway
// connection, and the verified tenant service key for BPS accounting. It returns
// nil, nil, zero key after writing an API error.
func (r *Runtime) HandleConnect(w http.ResponseWriter, request *http.Request, capability string, source netip.Addr) (net.Conn, net.Conn, types.ServiceIdentityKey) {
	claims, release, ok := r.admitHandleConnectRequest(w, source, capability)
	if !ok {
		return nil, nil, types.ServiceIdentityKey{}
	}
	handoff := false
	defer func() {
		if !handoff {
			release()
		}
	}()
	downstream, buffered, upstream, ok := r.openHandleConnectBridge(w, request, capability, claims.Ingress.IVNPDestination)
	if !ok {
		return nil, nil, types.ServiceIdentityKey{}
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
	return client, upstream, claims.LeaseIdentity.ServiceKey()
}

func (r *Runtime) admitHandleConnectRequest(w http.ResponseWriter, source netip.Addr, capability string) (capabilityClaims, func(), bool) {
	if r == nil || !r.ready.Load() {
		utils.WriteAPIError(w, http.StatusServiceUnavailable, types.APIErrorCodeFeatureUnavailable, "relay overlay is unavailable")
		return capabilityClaims{}, nil, false
	}
	if retry := r.sourceLimiter.Allow(source, 1); retry > 0 {
		utils.WriteAPIError(w, http.StatusTooManyRequests, types.APIErrorCodeRateLimited, "relay overlay request rate exceeded")
		return capabilityClaims{}, nil, false
	}
	claims, err := verifyCapability(capability, time.Now().UTC())
	if err != nil || !strings.EqualFold(claims.GatewayAddress, r.config.Authority.Identity().Address) || claims.GatewayDestination != r.Destination() {
		utils.WriteAPIError(w, http.StatusForbidden, types.APIErrorCodeUnauthorized, "reverse capability is invalid")
		return capabilityClaims{}, nil, false
	}
	sourcePrefix := utils.SourcePrefix(source)
	r.admissionMu.Lock()
	if r.activeSources[sourcePrefix] >= sourceConnectionLimit {
		r.admissionMu.Unlock()
		utils.WriteAPIError(w, http.StatusTooManyRequests, types.APIErrorCodeRateLimited, "relay overlay source capacity exhausted")
		return capabilityClaims{}, nil, false
	}
	if r.outbound >= connectionLimit {
		r.admissionMu.Unlock()
		utils.WriteAPIError(w, http.StatusTooManyRequests, types.APIErrorCodeRateLimited, "relay overlay capacity exhausted")
		return capabilityClaims{}, nil, false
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
	return claims, release, true
}

func (r *Runtime) exchangeHandleConnectUpstream(w http.ResponseWriter, request *http.Request, capability string, destination string) (net.Conn, bool) {
	var (
		upstream net.Conn
		response [1]byte
	)
	for attempt := range 2 {
		ctx, cancel := context.WithTimeout(request.Context(), 10*time.Second)
		conn, muxSession, err := r.dialUpstream(ctx, destination)
		cancel()
		if err != nil {
			utils.WriteAPIError(w, http.StatusServiceUnavailable, types.APIErrorCodeFeatureUnavailable, "relay overlay route is unavailable")
			return nil, false
		}
		resp, hsErr := transactHandleConnectHandshake(conn, capability)
		if hsErr != nil {
			closeNow(conn)
			if muxSession != nil {
				r.dropMuxSession(destination, muxSession)
				if attempt == 0 && request.Context().Err() == nil {
					continue
				}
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

func upgradeHandleConnectHijack(buffered *bufio.ReadWriter, downstream net.Conn) bool {
	if _, err := fmt.Fprint(buffered, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: raw\r\nConnection: Upgrade\r\n\r\n"); err != nil {
		log.Warn().Err(err).Str("component", "overlay").Msg("gateway bridge upgrade write failed")
		_ = downstream.Close()
		return false
	}
	if err := buffered.Flush(); err != nil {
		log.Warn().Err(err).Str("component", "overlay").Msg("gateway bridge upgrade flush failed")
		_ = downstream.Close()
		return false
	}
	return true
}

type bufferedConn struct {
	net.Conn
	reader  *bufio.Reader
	stop    atomic.Pointer[func() bool]
	release func()
	close   sync.Once
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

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

func acceptHandleConnectHijack(w http.ResponseWriter) (net.Conn, *bufio.ReadWriter, bool) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		utils.WriteAPIError(w, http.StatusInternalServerError, types.APIErrorCodeHijackUnsupported, "hijacking is not supported")
		return nil, nil, false
	}
	downstream, buffered, err := hijacker.Hijack()
	if err != nil {
		log.Warn().Err(err).Str("component", "overlay").Msg("gateway bridge hijack failed")
		return nil, nil, false
	}
	if !upgradeHandleConnectHijack(buffered, downstream) {
		return nil, nil, false
	}
	return downstream, buffered, true
}

func (r *Runtime) openHandleConnectBridge(w http.ResponseWriter, request *http.Request, capability string, destination string) (net.Conn, *bufio.ReadWriter, net.Conn, bool) {
	upstream, ok := r.exchangeHandleConnectUpstream(w, request, capability, destination)
	if !ok {
		return nil, nil, nil, false
	}
	downstream, buffered, ok := acceptHandleConnectHijack(w)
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
	if failed == nil {
		failed = make(map[string]time.Time)
		r.failures[leaseID] = failed
	}
	selectGatewayPrune(failed, now)
	if origin := endpointOrigin(failedURL); origin != "" {
		failed[origin] = now.Add(gatewayRetryDelay)
	}
	candidates = slices.DeleteFunc(candidates, func(candidate types.RelayDescriptor) bool {
		_, rejected := failed[endpointOrigin(candidate.APIHTTPSAddr)]
		return rejected
	})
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
	return strings.ToLower(parsed.Scheme + "://" + parsed.Host)
}

func (r *Runtime) checkIssueEndpointIngress(self types.RelayDescriptor) (types.RelayDescriptor, string, error) {
	ingress, err := discovery.VerifyRelayDescriptor(self)
	if err != nil {
		return types.RelayDescriptor{}, "", err
	}
	ingressDestination, err := normalizeIVNPDestination(ingress.IVNPDestination)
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
	destination, err := normalizeIVNPDestination(verified.IVNPDestination)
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
	factory := r.config.CarrierFactory
	if factory == nil {
		factory = defaultCarrierFactory
	}
	carrier, err := factory(ctx, normalized)
	if err != nil {
		return err
	}
	r.lifecycleMu.Lock()
	r.ctx, r.cancel = context.WithCancel(context.Background())
	r.carrier = carrier
	r.lifecycleMu.Unlock()
	return nil
}

// Run waits for overlay convergence, exposes both raw (4017) and multiplexed
// (4018) reverse stream listeners, and serves inbound reverse offers until ctx
// or Close stops it. Canceling ctx stops the inbound listeners without closing
// the underlying carrier so callers can Drain transit tunnels before Close.
func (r *Runtime) Run(ctx context.Context) error {
	if r == nil {
		return errOverlayRuntimeIsNotStarted
	}
	r.lifecycleMu.Lock()
	carrier := r.carrier
	runCtx := r.ctx
	r.lifecycleMu.Unlock()
	if carrier == nil || runCtx == nil {
		return errOverlayRuntimeIsNotStarted
	}
	loopCtx, loopCancel := context.WithCancel(runCtx)
	defer loopCancel()
	stopRun := context.AfterFunc(ctx, loopCancel)
	defer stopRun()
	defer r.ready.Store(false)

	if err := carrier.WaitReady(loopCtx); err != nil {
		if r.stoppedBy(loopCtx, err) {
			return nil
		}
		return err
	}
	rawListener, err := carrier.ListenStream(loopCtx, types.OverlayStreamPort)
	if err != nil {
		if r.stoppedBy(loopCtx, err) {
			return nil
		}
		return err
	}
	defer func() { _ = rawListener.Close() }()

	muxListener, err := carrier.ListenStream(loopCtx, types.OverlayMuxPort)
	if err != nil {
		if r.stoppedBy(loopCtx, err) {
			return nil
		}
		return err
	}
	defer func() { _ = muxListener.Close() }()

	stopListeners := context.AfterFunc(loopCtx, func() {
		r.ready.Store(false)
		_ = rawListener.Close()
		_ = muxListener.Close()
	})
	defer stopListeners()

	if !r.publishReady(loopCtx) {
		return nil
	}

	log.Info().
		Str("destination", carrier.Destination()).
		Strs("networks", carrier.Networks()).
		Str("participation", string(r.config.IVNP.Participation)).
		Msg("relay overlay ready")

	errCh := make(chan error, 2)
	go func() { errCh <- r.serveRunInbound(loopCtx, rawListener, false) }()
	go func() { errCh <- r.serveRunInbound(loopCtx, muxListener, true) }()

	firstErr := <-errCh
	_ = rawListener.Close()
	_ = muxListener.Close()
	secondErr := <-errCh
	if firstErr != nil {
		return firstErr
	}
	return secondErr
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
	if r.ctx == nil || r.ctx.Err() != nil || (loopCtx != nil && loopCtx.Err() != nil) || r.carrier == nil {
		return false
	}
	r.ready.Store(true)
	return true
}

func (r *Runtime) serveRunInbound(loopCtx context.Context, listener net.Listener, multiplexed bool) error {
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
		if multiplexed {
			if !r.acquireInboundMuxSlot(peer) {
				closeNow(conn)
				continue
			}
			go func(c net.Conn, p string) {
				defer r.releaseInboundMuxSlot(p)
				r.serveInboundMuxSession(c, p)
			}(conn, peer)
			continue
		}
		r.dispatchInboundStream(conn, peer, nil)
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
	select {
	case r.inbound <- struct{}{}:
		go func() {
			defer func() { <-r.inbound }()
			r.acceptReverse(conn, peer, onAuth)
		}()
	default:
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
		r.dispatchInboundStream(stream, peer, onAuth)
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
		if onAuth != nil {
			onAuth(false)
		}
		return
	}
	claims, ok := r.acceptReverseVerify(conn, peer, raw)
	if !ok {
		if onAuth != nil {
			onAuth(false)
		}
		return
	}
	if onAuth != nil {
		onAuth(true)
	}
	select {
	case r.offers <- ReverseOffer{ServiceIdentity: claims.LeaseIdentity.ServiceKey(), LeaseID: claims.LeaseID, conn: conn}:
		handoff = true
	case <-r.ctx.Done():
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

func (r *Runtime) dialUpstream(ctx context.Context, destination string) (net.Conn, *yamux.Session, error) {
	destination, err := normalizeIVNPDestination(destination)
	if err != nil {
		return nil, nil, err
	}
	if !r.disableMux {
		if stream, session, ok := r.openMuxStream(ctx, destination); ok {
			return stream, session, nil
		}
	}
	conn, err := r.dial(ctx, destination)
	return conn, nil, err
}

func (r *Runtime) openMuxStream(ctx context.Context, destination string) (net.Conn, *yamux.Session, bool) {
	session, err := r.getOrDialMuxSession(ctx, destination)
	if err != nil {
		return nil, nil, false
	}
	stream, err := session.OpenStream()
	if err != nil {
		r.dropMuxSession(destination, session)
		return nil, nil, false
	}
	return stream, session, true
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
			for len(r.muxSessions) >= maxOutboundMuxSessions {
				for k, s := range r.muxSessions {
					delete(r.muxSessions, k)
					if s != nil {
						toClose = append(toClose, s)
					}
					break
				}
			}
		}
		r.muxSessions[destination] = session
		installed = true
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
	carrier := r.activeCarrier()
	if carrier == nil {
		return nil, errOverlayEndpointIsUnavailable
	}
	conn, err := carrier.DialStream(ctx, destination, types.OverlayMuxPort)
	if err != nil {
		return nil, err
	}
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

func (r *Runtime) dial(ctx context.Context, destination string) (net.Conn, error) {
	carrier := r.activeCarrier()
	if carrier == nil {
		return nil, errOverlayEndpointIsUnavailable
	}
	destination, err := normalizeIVNPDestination(destination)
	if err != nil {
		return nil, err
	}
	conn, err := carrier.DialStream(ctx, destination, types.OverlayStreamPort)
	if err != nil {
		return nil, err
	}
	peer, err := peerDestination(conn)
	if err != nil || peer != destination {
		closeNow(conn)
		return nil, errOverlayPeerDoesNotMatchDestination
	}
	return conn, nil
}

func (r *Runtime) activeCarrier() Carrier {
	r.lifecycleMu.Lock()
	carrier := r.carrier
	r.lifecycleMu.Unlock()
	return carrier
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
	IVNP           ivnpnet.Config
	Authority      identity.Authority
	CarrierFactory CarrierFactory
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
	carrier       Carrier
	lifecycleMu   sync.Mutex
	ready         atomic.Bool
	close         sync.Once
	inbound       chan struct{}
	offers        chan ReverseOffer
	sourceLimiter *sourceLimiter
	admissionMu   sync.Mutex
	outbound      int
	activeSources map[netip.Prefix]int

	assignmentMu sync.Mutex
	assignments  map[string]string
	failures     map[string]map[string]time.Time

	disableMux  bool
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
		sourceLimiter: newSourceLimiter(sourceRequestsPerMinute, sourceRequestBurst),
		activeSources: make(map[netip.Prefix]int),
		assignments:   make(map[string]string),
		failures:      make(map[string]map[string]time.Time),
		muxSessions:   make(map[string]*yamux.Session),
		muxDialing:    make(map[string]*muxDialAttempt),
	}, nil
}

// Drain gracefully drains active transit tunnels on the underlying carrier and
// closes pooled outbound mux sessions before Close.
func (r *Runtime) Drain(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.ready.Store(false)
	r.closeAllMuxSessions()
	carrier := r.activeCarrier()
	if carrier == nil {
		return nil
	}
	return carrier.Drain(ctx)
}

func (r *Runtime) Close() {
	if r == nil {
		return
	}
	r.close.Do(func() {
		r.lifecycleMu.Lock()
		r.ready.Store(false)
		if r.cancel != nil {
			r.cancel()
		}
		carrier := r.carrier
		r.lifecycleMu.Unlock()
		r.closeAllMuxSessions()
		r.assignmentMu.Lock()
		clear(r.assignments)
		clear(r.failures)
		r.assignmentMu.Unlock()
		if carrier != nil {
			_ = carrier.Close()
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
	carrier := r.activeCarrier()
	if carrier == nil {
		return ""
	}
	return carrier.Destination()
}

// Networks returns configured overlay network names in priority order.
func (r *Runtime) Networks() []string {
	if r == nil {
		return nil
	}
	carrier := r.activeCarrier()
	if carrier == nil {
		return nil
	}
	return carrier.Networks()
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
	carrier := r.activeCarrier()
	if carrier == nil {
		return ivnpnet.Stats{}
	}
	stats := carrier.Stats()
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
