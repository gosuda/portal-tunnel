package sdk

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/portal/cache"
	"github.com/gosuda/portal-tunnel/v2/portal/certmonitor"
	"github.com/gosuda/portal-tunnel/v2/portal/localtls"
	"github.com/gosuda/portal-tunnel/v2/portal/transport"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

var (
	errDatagramFrameTargetsStaleAddress = errors.New("datagram frame targets stale address")
	errRelayTLSConfigIsUnavailable      = errors.New("relay tls config is unavailable")
	errAccessTokenIsNotAvailable        = errors.New("access token is not available")
	errRelayAuthorityIsUnavailable      = errors.New("relay authority is unavailable")
)

const (
	defaultDialTimeout        = 15 * time.Second
	defaultHandshakeTimeout   = 30 * time.Second
	defaultUnregisterTimeout  = 5 * time.Second
	defaultLeaseTTL           = 2 * time.Minute
	defaultRenewBefore        = 30 * time.Second
	defaultReadyTarget        = 8
	defaultRetryWait          = 3 * time.Second
	maxOverlayRetryWait       = time.Minute
	defaultChainCheckInterval = time.Hour

	publicIPCacheTTL       = 15 * time.Minute
	publicIPNegativeTTL    = 30 * time.Second
	publicIPResolveTimeout = 3 * time.Second

	// Matches the relay's bridge limit per lease, so handshakes in progress
	// never hold back a reverse session.
	maxAdmitting = 128
)

type publicIPCache struct {
	mu        sync.Mutex
	value     string
	expiresAt time.Time
	inflight  chan struct{}
	resolveFn func(context.Context) string
	nowFn     func() time.Time
}

var sharedPublicIPCache = &publicIPCache{
	resolveFn: utils.ResolvePublicIP,
	nowFn:     time.Now,
}

func (c *publicIPCache) resolve(ctx context.Context) string {
	if ctx.Err() != nil {
		return ""
	}
	for {
		now := c.nowFn()
		c.mu.Lock()
		if now.Before(c.expiresAt) {
			val := c.value
			c.mu.Unlock()
			return val
		}
		if wait := c.inflight; wait != nil {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return ""
			case <-wait:
				continue
			}
		}
		done := make(chan struct{})
		c.inflight = done
		c.mu.Unlock()

		go func() {
			resolveCtx, cancel := context.WithTimeout(context.Background(), publicIPResolveTimeout)
			ip := c.resolveFn(resolveCtx)
			cancel()

			ttl := publicIPCacheTTL
			if ip == "" {
				ttl = publicIPNegativeTTL
			}
			c.mu.Lock()
			c.value = ip
			c.expiresAt = c.nowFn().Add(ttl)
			c.inflight = nil
			close(done)
			c.mu.Unlock()
		}()

		select {
		case <-ctx.Done():
			return ""
		case <-done:
			c.mu.Lock()
			val := c.value
			c.mu.Unlock()
			return val
		}
	}
}

func (c *publicIPCache) invalidate() {
	c.mu.Lock()
	c.value = ""
	c.expiresAt = time.Time{}
	c.mu.Unlock()
}

type listenerConfig struct {
	Replica            bool
	CertificateMonitor *certmonitor.MonitorConfig
	TLSStateDir        string
	TLSRequireLocal    bool
	TLSCertFile        string
	TLSKeyFile         string
	Cache              *cache.Source
	Identity           types.Identity
	Overlay            bool
	OverlayRequire     bool
	Discovery          bool // another relay can replace this one after a failure
	UDPEnabled         bool
	TCPEnabled         bool
	BanMITM            bool
	Metadata           types.LeaseMetadata
	StartedAt          time.Time
}

type listenerStatus struct {
	state          RelayState
	failure        RelayFailure
	approval       RelayApproval
	certificateErr error
	err            error
	publicURL      string
	aliasURL       string
	aliasEpoch     string
	udpAddr        string
	tcpAddr        string
	version        string
}

var errLeaseRefreshRequired = errors.New("lease refresh required")

func isTerminalRelayError(err error) bool {
	if apiErr, ok := errors.AsType[*types.APIRequestError](err); ok && apiErr.IsRateLimited() {
		return false
	}
	// A replica conflict clears when the exclusive lease expires or the
	// retained cache entry ages out, so the replica keeps retrying.
	if errors.Is(err, &types.APIRequestError{Code: types.APIErrorCodeReplicaConflict}) {
		return false
	}
	if errors.Is(err, errRelayIncompatible) || errors.Is(err, localtls.ErrLocalCertificate) {
		return true
	}
	if errors.Is(err, &types.APIRequestError{Code: types.APIErrorCodeFeatureUnavailable}) ||
		errors.Is(err, &types.APIRequestError{Code: types.APIErrorCodeTransportMismatch}) ||
		errors.Is(err, &types.APIRequestError{Code: types.APIErrorCodeUDPDisabled}) ||
		errors.Is(err, &types.APIRequestError{Code: types.APIErrorCodeTCPPortDisabled}) ||
		errors.Is(err, &types.APIRequestError{Code: types.APIErrorCodeHostnameConflict}) {
		return true
	}
	var apiErr *types.APIRequestError
	return errors.As(err, &apiErr) && apiErr.StatusCode >= 400 && apiErr.StatusCode < 500
}

func relayApprovalFromError(err error) RelayApproval {
	switch {
	case errors.Is(err, &types.APIRequestError{Code: types.APIErrorCodeLeaseRejected}):
		return RelayApprovalPending
	case errors.Is(err, &types.APIRequestError{Code: types.APIErrorCodeLeaseDenied}):
		return RelayApprovalRefused
	default:
		return ""
	}
}

func staleLeaseError(err error) bool {
	return errors.Is(err, errLeaseRefreshRequired) ||
		errors.Is(err, &types.APIRequestError{Code: types.APIErrorCodeLeaseNotFound}) ||
		errors.Is(err, &types.APIRequestError{Code: types.APIErrorCodeUnauthorized})
}

// isTerminalError keeps a strict overlay listener alive through an outage. Once
// the relay has served the overlay, losing it means that the relay or its
// gateway is restarting, not that the relay lacks the feature. With discovery
// the failure stays terminal, so that another relay takes over.
func (l *listener) isTerminalError(err error) bool {
	if l.overlayRequire && l.served.Load() && !l.discovery &&
		(errors.Is(err, errOverlayNotAdvertised) || errors.Is(err, &types.APIRequestError{Code: types.APIErrorCodeFeatureUnavailable})) {
		return false
	}
	return isTerminalRelayError(err)
}

func (l *listener) closeForTerminalRelayError(err error) bool {
	if !l.isTerminalError(err) {
		return false
	}
	log.Error().
		Err(err).
		Str("relay_url", l.api.relayURL.String()).
		Str("address", l.identity.Address).
		Msg("relay operation failed permanently; closing listener")
	l.report(listenerStatus{state: RelayFailed, failure: RelayFailureTerminal, approval: relayApprovalFromError(err), err: err})
	_ = l.Close()
	return true
}

type listener struct {
	certificateMonitor *certmonitor.MonitorConfig
	tlsStateDir        string
	tlsRequireLocal    bool
	tlsCertFile        string
	tlsKeyFile         string
	cancel             context.CancelFunc
	doneCh             <-chan struct{}
	closeOnce          sync.Once
	running            sync.WaitGroup

	startedAt time.Time

	metadataMu        sync.RWMutex
	metadata          types.LeaseMetadata
	identity          types.Identity
	replica           bool
	overlay           bool
	overlayRequire    bool
	served            atomic.Bool // a reverse session was open
	discovery         bool
	warnOverlayDirect sync.Once
	udpEnabled        bool
	tcpEnabled        bool
	cache             *cache.Source

	acceptMu      sync.Mutex
	acceptClosed  bool
	accepted      chan net.Conn
	admitting     chan struct{}
	datagram      *transport.DatagramSession
	mitmManager   *mitmManager
	statusUpdates chan listenerStatus
	reportMu      sync.Mutex
	readySessions atomic.Int32
	http2Enabled  atomic.Bool
	ipCache       *publicIPCache

	api           *apiClient
	reverseTLSMu  sync.Mutex
	reverseTLSURL string
	reverseTLS    *tls.Config
	reverseMu     sync.Mutex

	lease *utils.Snapshot[listenerSnapshot]
}

func newListener(ctx context.Context, relayURL string, cfg listenerConfig) (*listener, error) {
	listenerCtx, cancel := context.WithCancel(ctx)

	entryRelayURL, err := utils.NormalizeRelayURL(relayURL)
	if err != nil {
		cancel()
		return nil, err
	}
	relayurl, err := url.Parse(entryRelayURL)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("parse relay url: %w", err)
	}
	l := &listener{
		cancel:             cancel,
		doneCh:             listenerCtx.Done(),
		metadata:           cfg.Metadata.Copy(),
		identity:           cfg.Identity,
		replica:            cfg.Replica,
		overlay:            cfg.Overlay || cfg.OverlayRequire,
		overlayRequire:     cfg.OverlayRequire,
		discovery:          cfg.Discovery,
		statusUpdates:      make(chan listenerStatus),
		udpEnabled:         cfg.UDPEnabled,
		tcpEnabled:         cfg.TCPEnabled,
		cache:              cfg.Cache,
		tlsCertFile:        cfg.TLSCertFile,
		tlsKeyFile:         cfg.TLSKeyFile,
		tlsStateDir:        cfg.TLSStateDir,
		tlsRequireLocal:    cfg.TLSRequireLocal,
		certificateMonitor: cfg.CertificateMonitor,
		ipCache:            sharedPublicIPCache,
		api:                &apiClient{relayURL: relayurl},
		lease:              utils.NewSnapshot(listenerSnapshot{}),
		startedAt:          cfg.StartedAt,
	}
	l.mitmManager = newMITMManager(l, cfg.BanMITM)
	l.accepted = make(chan net.Conn, defaultReadyTarget*2)
	l.admitting = make(chan struct{}, maxAdmitting)
	if l.udpEnabled {
		l.datagram = transport.NewDatagramSession(256, false)
	}
	l.running.Go(func() { l.run(listenerCtx) })
	return l, nil
}

func (l *listener) metadataSnapshot() types.LeaseMetadata {
	if l == nil {
		return types.LeaseMetadata{}
	}
	l.metadataMu.RLock()
	defer l.metadataMu.RUnlock()
	return l.metadata.Copy()
}

func (l *listener) report(status listenerStatus) {
	if l == nil || l.statusUpdates == nil {
		return
	}
	select {
	case <-l.doneCh:
	case l.statusUpdates <- status:
	}
}

func (l *listener) UpdateMetadata(metadata types.LeaseMetadata) {
	if l == nil {
		return
	}
	l.metadataMu.Lock()
	l.metadata = metadata.Copy()
	l.metadataMu.Unlock()
}

func (l *listener) reportStreamReady() {
	l.served.Store(true)
	l.readySessions.Add(1)
	l.setApproval("")
	l.reportAvailable()
	l.logRawEndpoints()
}

func (l *listener) reportRefusal(err error) {
	approval := relayApprovalFromError(err)
	if approval == "" || !l.setApproval(approval) {
		return
	}
	l.reportAvailable()
}

func (l *listener) setApproval(approval RelayApproval) bool {
	_, changed := l.lease.UpdateIf(func(current listenerSnapshot) (listenerSnapshot, bool) {
		if approval != "" && l.readySessions.Load() > 0 {
			return current, false
		}
		if current.accessToken == "" || current.approval == approval {
			return current, false
		}
		current.approval = approval
		return current, true
	})
	return changed
}

func (l *listener) logRawEndpoints() {
	lease, first := l.lease.UpdateIf(func(current listenerSnapshot) (listenerSnapshot, bool) {
		if current.endpointsLogged || !current.hasRawEndpoint() {
			return current, false
		}
		current.endpointsLogged = true
		return current, true
	})
	if !first {
		return
	}
	event := log.Info().Str("address", l.identity.Address)
	if lease.udpAddr != "" {
		event = event.Str("udp_addr", lease.udpAddr)
	}
	if lease.tcpAddr != "" {
		event = event.Str("tcp_addr", lease.tcpAddr)
	}
	event.Msg("raw transport endpoints allocated")
}

func (l *listener) reportStreamClosed() {
	for {
		current := l.readySessions.Load()
		if current <= 0 {
			return
		}
		if l.readySessions.CompareAndSwap(current, current-1) {
			l.reportAvailable()
			return
		}
	}
}

// reportAvailable reads and reports under one lock. Without it a caller that
// read the older state could report last, and that state would stay visible.
func (l *listener) reportAvailable() {
	l.reportMu.Lock()
	defer l.reportMu.Unlock()
	lease, ok := l.leaseSnapshot()
	if !ok {
		return
	}
	state := RelayConnecting
	if l.readySessions.Load() > 0 && (lease.hostname != "" || lease.hasRawEndpoint()) {
		state = RelayReady
	}
	if state == RelayConnecting && lease.approval != "" {
		l.report(listenerStatus{state: state, approval: lease.approval, version: l.api.relayReleaseVersion()})
		return
	}
	udpAddr := ""
	if l.datagram != nil && l.datagram.Connected() {
		udpAddr = lease.udpAddr
	}
	l.report(listenerStatus{
		state:      state,
		publicURL:  l.leaseURL(lease.hostname),
		aliasURL:   l.aliasURLForLease(lease),
		aliasEpoch: lease.aliasEpoch,
		udpAddr:    udpAddr,
		tcpAddr:    lease.tcpAddr,
		version:    l.api.relayReleaseVersion(),
	})
}

func (l *listener) run(ctx context.Context) {
	var retries, refusals int
	for {
		if retries == 0 {
			l.report(listenerStatus{state: RelayConnecting})
		}
		err := l.registerAndConfigure(ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) {
				return
			}
			if l.closeForTerminalRelayError(err) {
				return
			}
			if approval := relayApprovalFromError(err); approval != "" {
				l.report(listenerStatus{state: RelayConnecting, approval: approval, version: l.api.relayReleaseVersion()})
			}
			retries++
			// Each refusal spends the registration budget of this address, which
			// other tunnels share, so wait longer after each one.
			if apiErr, ok := errors.AsType[*types.APIRequestError](err); ok && apiErr.Code == types.APIErrorCodeFeatureUnavailable {
				refusals++
				apiErr.RetryAfter = max(apiErr.RetryAfter, min(time.Duration(refusals)*defaultRetryWait, maxOverlayRetryWait))
			}
			if !l.waitRetry(ctx, "lease registration", err, retries, 0) {
				if ctx.Err() == nil {
					l.report(listenerStatus{state: RelayFailed, failure: RelayFailureRuntime, err: err})
				}
				_ = l.Close()
				return
			}
			continue
		}
		retries, refusals = 0, 0
		lease, ok := l.leaseSnapshot()
		if !ok || (l.publicURLForLease(lease) == "" && !lease.hasRawEndpoint()) {
			log.Info().Str("address", l.identity.Address).Msg("relay listener registered")
		}
		err = l.runLease(ctx)
		if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) {
			return
		}
		if l.closeForTerminalRelayError(err) {
			return
		}
		if errors.Is(err, errLeaseRefreshRequired) {
			l.resetForLeaseRefresh(ctx, err)
			continue
		}
		log.Error().Err(err).
			Str("relay_url", l.api.relayURL.String()).
			Str("address", l.identity.Address).
			Msg("listener connection retry budget exhausted; closing listener")
		l.report(listenerStatus{state: RelayFailed, failure: RelayFailureRuntime, err: err})
		_ = l.Close()
		return
	}
}

func (l *listener) resetForLeaseRefresh(ctx context.Context, err error) {
	lease := l.clearLease("lease refresh required")
	if l.replica && lease != nil && lease.accessToken != "" {
		unregisterCtx, cancel := context.WithTimeout(ctx, defaultUnregisterTimeout)
		_ = l.api.unregister(unregisterCtx, lease.accessToken)
		cancel()
	}
	if lease != nil && lease.tenantTLS != nil {
		_ = lease.tenantTLS.Close()
		lease.certificateObserver.Close()
	}
	l.api.resetTransport()
	l.clearReverseTLSCache()
	relayURL := l.api.relayURL.String()
	log.Debug().
		Err(err).
		Str("relay_url", relayURL).
		Str("address", l.identity.Address).
		Msg("lease refresh required; re-registering")
}

func (l *listener) unregisterDetached(accessToken string) error {
	if l == nil || l.api == nil || accessToken == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultUnregisterTimeout)
	defer cancel()
	return l.api.unregister(ctx, accessToken)
}

func (l *listener) Close() error {
	var closeErr error
	l.closeOnce.Do(func() {
		closeErr = l.runCloseCleanup()
	})
	return closeErr
}

func (l *listener) runCloseCleanup() error {
	if l.cancel != nil {
		l.cancel()
	}
	l.acceptMu.Lock()
	l.acceptClosed = true
	l.acceptMu.Unlock()
	lease := l.clearLease("")
	l.drainAccepted()
	if l.datagram != nil {
		l.datagram.Close("listener closed")
	}
	var unregisterErr error
	if lease != nil && l.identity.Key() != "" && lease.accessToken != "" {
		unregisterErr = l.unregisterDetached(lease.accessToken)
	}
	var tenantErr error
	if lease != nil && lease.tenantTLS != nil {
		tenantErr = lease.tenantTLS.Close()
		lease.certificateObserver.Close()
	}
	if l.api != nil {
		l.api.resetTransport()
	}
	return errors.Join(unregisterErr, tenantErr)
}

func (l *listener) drainAccepted() {
	if l == nil || l.accepted == nil {
		return
	}
	for {
		select {
		case conn := <-l.accepted:
			if conn != nil {
				_ = conn.Close()
			}
		default:
			return
		}
	}
}

func (l *listener) enqueueAccepted(ctx context.Context, conn net.Conn) {
	if conn == nil {
		return
	}
	if ctx.Err() != nil {
		_ = conn.Close()
		return
	}
	l.acceptMu.Lock()
	if l.acceptClosed || ctx.Err() != nil {
		l.acceptMu.Unlock()
		_ = conn.Close()
		return
	}
	select {
	case l.accepted <- conn:
		l.acceptMu.Unlock()
		return
	default:
		l.acceptMu.Unlock()
	}
	select {
	case <-ctx.Done():
		_ = conn.Close()
	case <-l.doneCh:
		_ = conn.Close()
	case l.accepted <- conn:
		l.acceptMu.Lock()
		closed := l.acceptClosed
		l.acceptMu.Unlock()
		if closed {
			l.drainAccepted()
		}
	}
}

type listenerSnapshot struct {
	hostname string

	aliasHostname       string
	aliasEpoch          string
	udpAddr             string
	tcpAddr             string
	accessToken         string
	reverse             types.ReverseEndpoint
	expiresAt           time.Time
	tenantTLS           tenantTLSClient
	certificateObserver *certmonitor.CertificateObserver

	approval RelayApproval

	endpointsLogged bool

	chainCheckedAt time.Time
}

func (s listenerSnapshot) hasRawEndpoint() bool {
	return s.udpAddr != "" || s.tcpAddr != ""
}

func (l *listener) clearLease(reason string) *listenerSnapshot {
	if l == nil || l.lease == nil {
		return nil
	}
	lease := l.lease.Swap(listenerSnapshot{})

	if l.mitmManager != nil {
		l.mitmManager.reset()
	}
	if l.datagram != nil && reason != "" {
		l.datagram.Clear(reason)
	}
	if lease.accessToken == "" && lease.tenantTLS == nil {
		return nil
	}
	return &lease
}

func (l *listener) leaseSnapshot() (listenerSnapshot, bool) {
	if l == nil || l.lease == nil {
		return listenerSnapshot{}, false
	}
	lease := l.lease.Load()
	if lease.accessToken == "" {
		return listenerSnapshot{}, false
	}
	return lease, true
}

func (l *listener) Accept() (net.Conn, error) {
	if l.accepted == nil {
		return nil, net.ErrClosed
	}
	select {
	case <-l.doneCh:
		return nil, net.ErrClosed
	case conn := <-l.accepted:
		if conn == nil {
			return nil, net.ErrClosed
		}
		return conn, nil
	}
}

// admit completes the tenant handshake outside the reverse session loop: a
// visitor that stalls its handshake must not occupy one of the few sessions.
func (l *listener) admit(ctx context.Context, conn net.Conn, tenantTLS tenantTLSClient, binding []byte) {
	defer func() { <-l.admitting }()

	if len(binding) != 0 {
		handshakeCtx, cancel := context.WithTimeout(ctx, defaultHandshakeTimeout)
		tenantConn, err := tenantTLS.TerminateConn(handshakeCtx, conn, binding)
		cancel()
		if err != nil {
			log.Debug().Err(err).
				Str("relay_url", l.api.relayURL.String()).
				Str("address", l.identity.Address).
				Msg("tenant tls handshake failed")
			return
		}
		conn = tenantConn
	}

	nextConn := conn
	// A raw TCP port carries no probe, and looking for one delays a server that
	// speaks first.
	if !l.tcpEnabled || len(binding) != 0 {
		stopPeek := context.AfterFunc(ctx, func() {
			_ = conn.SetDeadline(time.Unix(1, 0))
		})
		var handled bool
		var err error
		nextConn, handled, err = l.mitmManager.maybeHandleConn(conn)
		if !stopPeek() {
			if nextConn != nil {
				_ = nextConn.Close()
			} else {
				_ = conn.Close()
			}
			return
		}
		if err != nil {
			log.Debug().
				Err(err).
				Str("relay_url", l.api.relayURL.String()).
				Str("address", l.identity.Address).
				Msg("admitting a self-probe or channel binding connection failed")
		}
		if handled {
			return
		}
	}

	l.enqueueAccepted(ctx, nextConn)
}

func (l *listener) acceptDatagram() (types.DatagramFrame, error) {
	if l.datagram == nil {
		return types.DatagramFrame{}, net.ErrClosed
	}

	frame, err := l.datagram.Accept(l.doneCh)
	if err != nil {
		return types.DatagramFrame{}, err
	}

	frame.Payload = bytes.Clone(frame.Payload)
	if lease, ok := l.leaseSnapshot(); ok {
		frame.UDPAddr = lease.udpAddr
	}
	frame.Address = l.identity.Address
	if l.api != nil && l.api.relayURL != nil {
		frame.RelayURL = l.api.relayURL.String()
	}
	return frame, nil
}

func (l *listener) sendDatagram(frame types.DatagramFrame) error {
	if l.datagram == nil {
		return net.ErrClosed
	}

	if l.identity.Address == "" {
		return net.ErrClosed
	}
	if frameAddress := strings.TrimSpace(frame.Address); frameAddress != "" && frameAddress != l.identity.Address {
		return errDatagramFrameTargetsStaleAddress
	}
	return l.datagram.SendFrame(frame)
}

func (l *listener) publicURLForLease(lease listenerSnapshot) string {
	if endpoint, ok := lease.tenantTLS.(*namespaceTLS); ok && !endpoint.local.Ready() {
		return ""
	}
	return l.leaseURL(lease.hostname)
}

func (l *listener) aliasURLForLease(lease listenerSnapshot) string {
	return l.leaseURL(lease.aliasHostname)
}

func (l *listener) leaseURL(hostname string) string {
	baseURL := l.api.relayURL
	if baseURL == nil || strings.TrimSpace(hostname) == "" {
		return ""
	}
	authority := relayAuthority(baseURL, hostname)
	if authority == "" {
		return ""
	}
	scheme := cmp.Or(baseURL.Scheme, "https")
	return (&url.URL{
		Scheme: scheme,
		Host:   authority,
	}).String()
}

func relayAuthority(relayURL *url.URL, hostname string) string {
	if relayURL == nil {
		return ""
	}
	host := cmp.Or(strings.TrimSpace(hostname), strings.TrimSpace(relayURL.Hostname()))
	if host == "" {
		return ""
	}
	port := cmp.Or(relayURL.Port(), "443")
	return net.JoinHostPort(host, port)
}

func (l *listener) runStaticCache(ctx context.Context) {
	lease, registered := l.leaseSnapshot()
	if !registered || lease.aliasHostname == "" {
		log.Warn().Str("relay_url", l.api.relayURL.String()).Msg("relay cache unavailable: no friendly alias granted")
		return
	}
	limits, available := l.api.cacheLimits()
	if !available {
		log.Info().Str("relay_url", l.api.relayURL.String()).Msg("relay cache unavailable; serving through the origin tunnel")
		return
	}
	syncer := l.cache.Subscribe(*l.api.relayURL, limits)
	defer syncer.Close()
	for syncer.Next(ctx) {
		lease, ok := l.leaseSnapshot()
		if !ok {
			return
		}
		if err := syncer.Sync(ctx, l.api.httpClient(), lease.accessToken); err != nil && ctx.Err() == nil {
			log.Warn().Err(err).Str("relay_url", l.api.relayURL.String()).Msg("static cache population skipped; origin tunnel remains available")
			if apiErr, ok := errors.AsType[*types.APIRequestError](err); ok && (apiErr.StatusCode == http.StatusServiceUnavailable || apiErr.IsRateLimited()) {
				delay := cmp.Or(apiErr.RetryAfter, time.Second)
				if !utils.SleepOrDone(ctx, delay) {
					return
				}
			}
		}
	}
}

func (l *listener) runLease(ctx context.Context) error {
	lease, ok := l.leaseSnapshot()
	if !ok || (lease.hostname == "" && !lease.hasRawEndpoint()) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errLeaseRefreshRequired
	}
	leaseCtx, cancel := context.WithCancel(ctx)
	probeReady := make(chan struct{}, 1)
	errCh := make(chan error, defaultReadyTarget+1)
	var workers sync.WaitGroup
	var admitWG sync.WaitGroup
	reverseTransport := newLeaseReverseTransport(l)
	defer func() {
		cancel()
		workers.Wait()
		admitWG.Wait()
		_ = reverseTransport.Close()
	}()

	workers.Go(func() { l.mitmManager.run(leaseCtx, probeReady) })
	if l.cache != nil {
		workers.Go(func() { l.runStaticCache(leaseCtx) })
	}
	for sessionSlot := range defaultReadyTarget {
		sessionSlot++
		workers.Go(func() {
			if err := l.runReverseSessionLoop(leaseCtx, lease.tenantTLS, sessionSlot, reverseTransport, probeReady, &admitWG); err != nil {
				l.runLeaseReportError(leaseCtx, errCh, err)
			}
		})
	}
	// Certificate events update local status immediately. The renewal loop
	// remains the owner of remote reports and access-token rotation.
	var renew chan struct{}
	if endpoint, ok := lease.tenantTLS.(*namespaceTLS); ok {
		renew = make(chan struct{}, 1)
		// Registration has no certificate report; publish usable material now.
		if endpoint.local.Ready() {
			renew <- struct{}{}
		}
		workers.Go(func() { l.runCertificateStatus(leaseCtx, endpoint.local, renew) })
	}
	if l.udpEnabled {
		workers.Go(func() {
			if err := l.runDatagramLoop(leaseCtx); err != nil {
				l.runLeaseReportError(leaseCtx, errCh, err)
			}
		})
	}
	workers.Go(func() {
		if err := l.runRenewLoop(leaseCtx, renew); err != nil {
			l.runLeaseReportError(leaseCtx, errCh, err)
		}
	})
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-errCh:
		return err
	}
}

func (l *listener) runLeaseReportError(leaseCtx context.Context, errCh chan error, reportErr error) {
	select {
	case errCh <- reportErr:
	case <-leaseCtx.Done():
	}
}

// runCertificateStatus publishes installation and expiry without waiting for
// network renewal, then asks the token-owning renewal loop to report remotely.
func (l *listener) runCertificateStatus(ctx context.Context, client *localtls.Client, renew chan<- struct{}) {
	for {
		var expiry <-chan time.Time
		var timer *time.Timer
		if until := time.Until(client.CertificateExpiry()); until > 0 {
			timer = time.NewTimer(until)
			expiry = timer.C
		}
		select {
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		case <-client.CertificateChanges():
		case <-expiry:
		}
		if timer != nil {
			timer.Stop()
		}
		l.reportAvailable()
		select {
		case renew <- struct{}{}:
		default:
		}
	}
}

func (l *listener) runReverseSessionLoop(ctx context.Context, tenantTLS tenantTLSClient, sessionSlot int, reverseTransport *leaseReverseTransport, probeReady chan<- struct{}, admitWG *sync.WaitGroup) error {
	var retries int
	for {
		lease, _ := l.leaseSnapshot()
		operation := "reverse endpoint connect"
		conn, err := reverseTransport.Open(ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			if staleLeaseError(err) {
				return errLeaseRefreshRequired
			}
			l.reportRefusal(err)
		} else {
			l.reportStreamReady()
			select {
			case probeReady <- struct{}{}:
			default:
			}
			err = l.claimReverseSession(ctx, conn, tenantTLS, admitWG)
			if err == nil {
				retries = 0
				continue
			}
			if errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			operation = "reverse endpoint session"
		}
		if l.isAlternateReverseEndpoint(lease.reverse.URL) {
			if refreshErr := l.refreshReverseEndpointAfterFailure(ctx, lease.reverse.Capability); refreshErr != nil {
				return refreshErr
			}
			if !l.waitRetry(ctx, operation, err, 1, sessionSlot) {
				return nil
			}
			continue
		}
		retries++
		if !l.waitRetry(ctx, "reverse session connect", err, retries, sessionSlot) {
			return err
		}
	}
}

func (l *listener) claimReverseSession(ctx context.Context, conn net.Conn, tenantTLS tenantTLSClient, admitWG *sync.WaitGroup) error {
	defer l.reportStreamClosed()
	binding, err := transport.ReadStart(ctx, conn, defaultHandshakeTimeout)
	if err != nil {
		return err
	}

	select {
	case <-ctx.Done():
		_ = conn.Close()
		return ctx.Err()
	case l.admitting <- struct{}{}:
	}
	admitWG.Go(func() { l.admit(ctx, conn, tenantTLS, binding) })
	return nil
}

func (l *listener) runDatagramLoop(ctx context.Context) error {
	if l.datagram == nil {
		return nil
	}

	for {
		select {
		case <-ctx.Done():
			l.datagram.Clear("lease stopped")
			return nil
		default:
		}

		conn, err := l.openQUICBackhaulSession(ctx)
		if err != nil {
			if staleLeaseError(err) {
				l.datagram.Clear("lease refresh required")
				return errLeaseRefreshRequired
			}
			log.Info().
				Err(err).
				Str("component", "sdk-quic-backhaul").
				Str("address", l.identity.Address).
				Msg("quic backhaul unavailable; retrying")
			if !utils.SleepOrDone(ctx, 2*time.Second) {
				l.datagram.Clear("lease stopped")
				return nil
			}
			continue
		}

		log.Info().
			Str("component", "sdk-quic-backhaul").
			Str("address", l.identity.Address).
			Str("remote_addr", conn.RemoteAddr().String()).
			Msg("quic backhaul connected")

		recvDone, err := l.datagram.Bind(conn)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			log.Info().
				Err(err).
				Str("component", "sdk-quic-backhaul").
				Str("address", l.identity.Address).
				Msg("quic backhaul did not bind cleanly; retrying")
			if !utils.SleepOrDone(ctx, time.Second) {
				return nil
			}
			continue
		}

		l.reportAvailable()

		select {
		case <-ctx.Done():
			l.datagram.Clear("lease stopped")
			return nil
		case err := <-recvDone:
			if err != nil {
				log.Info().
					Err(err).
					Str("component", "sdk-quic-backhaul").
					Str("address", l.identity.Address).
					Msg("quic backhaul disconnected; waiting to reconnect")
				l.reportAvailable()
			}
		}

		if !utils.SleepOrDone(ctx, time.Second) {
			return nil
		}
	}
}

func (l *listener) openQUICBackhaulSession(ctx context.Context) (*quic.Conn, error) {
	lease, ok := l.leaseSnapshot()
	if !ok || lease.accessToken == "" {
		return nil, errAccessTokenIsNotAvailable
	}
	tlsCfg := l.api.tlsConfigClone()
	if tlsCfg == nil {
		return nil, errRelayTLSConfigIsUnavailable
	}
	dialAddr := relayAuthority(l.api.relayURL, "")
	if dialAddr == "" {
		return nil, errRelayAuthorityIsUnavailable
	}
	return transport.DialQUICBackhaul(ctx, dialAddr, tlsCfg, lease.accessToken)
}

func (l *listener) runRenewLoop(ctx context.Context, renew <-chan struct{}) error {
	const wakeThreshold = 10 * time.Second

	for {
		interval, err := l.renewDelay(time.Now())
		if err != nil {
			return err
		}

		before := time.Now().Round(0)
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-renew:
		case <-timer.C:
		}
		timer.Stop()
		elapsed := time.Since(before)

		if elapsed > interval+wakeThreshold {
			if cache := l.publicIPResolver(); cache != nil {
				cache.invalidate()
			}
			log.Info().
				Dur("expected", interval).
				Dur("actual", elapsed).
				Str("address", l.identity.Address).
				Msg("system sleep/wake detected; resetting transport and re-registering")
			return errLeaseRefreshRequired
		}

		if err := l.renewLeaseWithRetry(ctx); err != nil {
			return err
		}
		l.reportAvailable()
	}
}

func (l *listener) renewLeaseWithRetry(ctx context.Context) error {
	var retries int
	for {
		err := l.renewLease(ctx)
		if err == nil {
			return nil
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) {
			return err
		}
		if errors.Is(err, errLeaseRefreshRequired) {
			return err
		}
		if l.isTerminalError(err) {
			return err
		}

		retries++
		if !l.waitRetry(ctx, "lease renewal", err, retries, 0) {
			return err
		}
	}
}

func (l *listener) renewDelay(now time.Time) (time.Duration, error) {
	lease, ok := l.leaseSnapshot()
	if !ok || lease.accessToken == "" || !now.Before(lease.expiresAt) {
		return 0, errLeaseRefreshRequired
	}

	renewAt := lease.expiresAt.Add(-defaultRenewBefore)
	if !now.Before(renewAt) {
		return 0, nil
	}
	return renewAt.Sub(now), nil
}

func (l *listener) renewLease(ctx context.Context) error {
	lease, ok := l.leaseSnapshot()
	if !ok || lease.accessToken == "" || !time.Now().Before(lease.expiresAt) {
		return errLeaseRefreshRequired
	}

	requestCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var localTLSNotAfter time.Time
	if endpoint, ok := lease.tenantTLS.(*namespaceTLS); ok && endpoint.local.Ready() {
		localTLSNotAfter = endpoint.local.CertificateExpiry()
	}
	resp, err := l.api.renew(requestCtx, types.RenewRequest{
		LocalTLSNotAfter: localTLSNotAfter,
		AccessToken:      lease.accessToken,
		TTL:              int(defaultLeaseTTL / time.Second),
		ReportedIP:       l.reportedIP(requestCtx),
		Metadata:         l.metadataSnapshot(),
		RepinsChain:      true,
	})
	if err != nil {
		if staleLeaseError(err) {
			return errLeaseRefreshRequired
		}
		return err
	}

	if err := l.validateReverseEndpointTransport(resp.ReverseEndpoint); err != nil {
		return err
	}
	if l.lease == nil {
		return errLeaseRefreshRequired
	}
	return l.applyRenewedLease(ctx, lease, resp)
}

func (l *listener) applyRenewedLease(ctx context.Context, lease listenerSnapshot, resp types.RenewResponse) error {
	_, updated := l.lease.UpdateIf(func(current listenerSnapshot) (listenerSnapshot, bool) {
		if current.accessToken != lease.accessToken {
			return current, false
		}
		next := current
		next.accessToken = resp.AccessToken
		next.reverse = resp.ReverseEndpoint
		next.expiresAt = resp.ExpiresAt
		return next, true
	})
	if !updated {
		return errLeaseRefreshRequired
	}
	if lease.tenantTLS != nil {
		lease.tenantTLS.SetAccessToken(resp.AccessToken)
		if !time.Now().Before(lease.chainCheckedAt.Add(defaultChainCheckInterval)) && l.refreshTenantChain(ctx, lease.tenantTLS) {
			checkedAt := time.Now()
			_, _ = l.lease.UpdateIf(func(current listenerSnapshot) (listenerSnapshot, bool) {
				if current.tenantTLS != lease.tenantTLS {
					return current, false
				}
				current.chainCheckedAt = checkedAt
				return current, true
			})
		}
	}
	return nil
}

func (l *listener) publicIPResolver() *publicIPCache {
	if l != nil && l.ipCache != nil {
		return l.ipCache
	}
	return sharedPublicIPCache
}

func (l *listener) reportedIP(ctx context.Context) string {
	// Suppress public IP self-reporting in overlay mode to prevent origin IP leaks.
	if l.overlay || l.overlayRequire {
		return ""
	}
	return l.publicIPResolver().resolve(ctx)
}

func (l *listener) registerAndConfigure(ctx context.Context) error {
	registerReq := types.RegisterChallengeRequest{
		Replica:        l.replica,
		Identity:       l.identity,
		Metadata:       l.metadataSnapshot(),
		Overlay:        l.overlay,
		OverlayRequire: l.overlayRequire,
		TTL:            int(defaultLeaseTTL / time.Second),
		UDPEnabled:     l.udpEnabled,
		TCPEnabled:     l.tcpEnabled,
		StartedAt:      l.startedAt,
	}
	if l.tlsStateDir != "" || l.tlsCertFile != "" {
		registerReq.Namespace = types.LocalTLSNamespaceV1
	}
	l.cache.ConfigureRegistration(&registerReq)
	resp, err := l.api.register(ctx, registerReq, l.reportedIP(ctx))
	if err != nil {
		return err
	}
	pending := &listenerSnapshot{
		hostname:      cmp.Or(resp.CanonicalHostname, resp.Hostname),
		aliasHostname: resp.Hostname,
		aliasEpoch:    resp.AliasEpoch,
		udpAddr:       resp.UDPAddr,
		tcpAddr:       resp.TCPAddr,
		accessToken:   resp.AccessToken,
		reverse:       resp.ReverseEndpoint,
		expiresAt:     resp.ExpiresAt,
	}
	// Registration owns these resources until the snapshot is installed. The
	// same cleanup handles setup failures and a canceled installation we reclaim.
	defer func() {
		if pending == nil {
			return
		}
		if pending.accessToken != "" {
			_ = l.unregisterDetached(pending.accessToken)
		}
		if pending.tenantTLS != nil {
			_ = pending.tenantTLS.Close()
		}
		pending.certificateObserver.Close()
	}()
	if resp.Namespace != types.LocalTLSNamespaceV1 && (l.tlsRequireLocal || l.tlsCertFile != "") {
		return fmt.Errorf("%w: relay does not support the required Local TLS namespace", errRelayIncompatible)
	}
	if err := l.validateReverseEndpointTransport(resp.ReverseEndpoint); err != nil {
		return err
	}
	if l.udpEnabled && !resp.UDPEnabled {
		return &types.APIRequestError{
			Code:    types.APIErrorCodeFeatureUnavailable,
			Message: "relay did not enable required udp support",
		}
	}
	if l.certificateMonitor != nil {
		pending.certificateObserver, err = certmonitor.StartCertificateObserver(pending.hostname, *l.certificateMonitor)
		if err != nil {
			return err
		}
	}
	pending.tenantTLS, err = l.dialRegistrationTLS(ctx, resp, pending.certificateObserver)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	pending.chainCheckedAt = time.Now()
	oldLease := l.lease.Swap(*pending)
	pending = nil // The installed lease now owns TLS, observations, and the token.
	if l.http2Enabled.Load() {
		l.enableHTTP2()
	}
	if l.replica && oldLease.accessToken != "" {
		_ = l.unregisterDetached(oldLease.accessToken)
	}
	if oldLease.tenantTLS != nil {
		_ = oldLease.tenantTLS.Close()
		oldLease.certificateObserver.Close()
	}
	if err := ctx.Err(); err != nil {
		pending = l.clearLease("registration canceled")
		return err
	}
	if l.udpEnabled && l.datagram != nil {
		l.datagram.Clear("lease updated")
	}
	return nil
}

func (l *listener) waitRetry(ctx context.Context, operation string, err error, retries, reverseSessionSlot int) bool {
	if ctx.Err() != nil {
		return false
	}

	retryWait := defaultRetryWait
	if apiErr, ok := errors.AsType[*types.APIRequestError](err); ok {
		retryWait = max(retryWait, apiErr.RetryAfter)
	}

	if relayApprovalFromError(err) != "" {
		return utils.SleepOrDone(ctx, retryWait)
	}
	relayURL := ""
	if l.api != nil && l.api.relayURL != nil {
		relayURL = l.api.relayURL.String()
	}
	logger := log.With().
		Str("relay_url", relayURL).
		Str("operation", operation).
		Str("address", l.identity.Address).
		Logger()
	if reverseSessionSlot > 0 {
		logger = logger.With().Int("reverse_session_slot", reverseSessionSlot).Logger()
	}

	if retries == 1 {
		var transportName string
		switch {
		case errors.Is(err, &types.APIRequestError{Code: types.APIErrorCodeTCPPortExhausted}):
			transportName = "tcp"
		case errors.Is(err, &types.APIRequestError{Code: types.APIErrorCodeUDPPortExhausted}):
			transportName = "udp"
		}
		if transportName != "" {
			logger.Warn().
				Err(err).
				Str("transport", transportName).
				Dur("retry_wait", retryWait).
				Msg("raw transport port pool exhausted; waiting for a port")
			return utils.SleepOrDone(ctx, retryWait)
		}
		logger.Warn().
			Err(err).
			Dur("retry_wait", retryWait).
			Msg("operation failed; retrying")
		return utils.SleepOrDone(ctx, retryWait)
	}

	logger.Debug().
		Err(err).
		Int("retry_attempt", retries).
		Dur("retry_wait", retryWait).
		Msg("operation failed; retrying")

	return utils.SleepOrDone(ctx, retryWait)
}
