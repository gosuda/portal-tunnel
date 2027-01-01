package sdk

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/portal/discovery"
	"github.com/gosuda/portal-tunnel/v2/portal/transport"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

var (
	errBrowserSDKCannotVerifyResolvedAddresses    = errors.New("browser SDK cannot verify resolved addresses for relay-selected gateways; use a direct relay with overlay disabled")
	errRelayReturnedOverlayReverseEndpointBut     = errors.New("relay returned an overlay reverse endpoint but overlay is disabled")
	errOverlayNotAdvertised                       = fmt.Errorf("%w: relay does not advertise overlay support", errRelayIncompatible)
	errOverlayRequiredButRelayServedDirect        = fmt.Errorf("%w: overlay is required but the relay returned a direct reverse endpoint", errRelayIncompatible)
	errRelayReturnedGatewayMetadataDirectReverse  = errors.New("relay returned gateway metadata for a direct reverse endpoint")
	errRelayReturnedOverlayReverseEndpointWithout = errors.New("relay returned an overlay reverse endpoint without a signed gateway descriptor")
	errOverlayGatewayDescriptorDoesNotCover       = errors.New("overlay gateway descriptor does not cover the reverse endpoint expiry")
	errOverlayGatewayDescriptorHasNoDestination   = errors.New("overlay gateway descriptor has no destination")
	errInvalidOverlayReverseEndpointURL           = errors.New("invalid overlay reverse endpoint URL")
	errOverlayReverseEndpointDoesNotMatch         = errors.New("overlay reverse endpoint does not match the signed gateway URL")
	errReverseCapabilityIsNotAvailable            = errors.New("reverse capability is not available")
	errReverseEndpointHostnameIsUnavailable       = errors.New("reverse endpoint hostname is unavailable")
)

type bufferedConn struct {
	net.Conn
	reader      *bytes.Reader
	done        <-chan struct{}
	resetSource net.Conn
}

func transportDone(conn net.Conn) <-chan struct{} {
	if carrier, ok := conn.(interface{ TransportDone() <-chan struct{} }); ok {
		return carrier.TransportDone()
	}
	return nil
}

func probeReset(conn net.Conn) bool {
	if carrier, ok := conn.(interface{ ProbeReset() bool }); ok {
		return carrier.ProbeReset()
	}
	return false
}

func (c *bufferedConn) TransportDone() <-chan struct{} {
	if c.done != nil {
		return c.done
	}
	return transportDone(c.Conn)
}

func (c *bufferedConn) ProbeReset() bool {
	if c.resetSource != nil {
		return probeReset(c.resetSource)
	}
	return probeReset(c.Conn)
}

func (c *bufferedConn) ConnectionState() tls.ConnectionState {
	if conn, ok := c.Conn.(interface{ ConnectionState() tls.ConnectionState }); ok {
		return conn.ConnectionState()
	}
	return tls.ConnectionState{}
}

func wrapBufferedConn(conn net.Conn, reader *bufio.Reader) net.Conn {
	if reader == nil || reader.Buffered() == 0 {
		return conn
	}
	buf := make([]byte, reader.Buffered())
	if _, err := io.ReadFull(reader, buf); err != nil {
		return conn
	}
	return &bufferedConn{Conn: conn, reader: bytes.NewReader(buf)}
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.reader != nil && c.reader.Len() > 0 {
		return c.reader.Read(p)
	}
	return c.Conn.Read(p)
}

func (c *bufferedConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return nil
}

func (l *listener) isAlternateReverseEndpoint(rawURL string) bool {
	if l.api == nil || l.api.relayURL == nil {
		return false
	}
	endpoint, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	schemeMatches := strings.EqualFold(endpoint.Scheme, l.api.relayURL.Scheme)
	hostMatches := strings.EqualFold(endpoint.Host, l.api.relayURL.Host)
	return !schemeMatches || !hostMatches
}

func (l *listener) validateReverseEndpointTransport(endpoint types.ReverseEndpoint) error {
	alternate := l.isAlternateReverseEndpoint(endpoint.URL)
	if runtime.GOOS == "js" && alternate {
		return errBrowserSDKCannotVerifyResolvedAddresses
	}
	if !l.overlay && endpoint.Overlay {
		return errRelayReturnedOverlayReverseEndpointBut
	}
	if !endpoint.Overlay {
		if alternate {
			return fmt.Errorf("relay reverse endpoint %s does not match the relay URL", endpoint.URL)
		}
		if endpoint.Gateway != nil {
			return errRelayReturnedGatewayMetadataDirectReverse
		}
		if l.overlayRequire {
			return errOverlayRequiredButRelayServedDirect
		}
		if l.overlay {
			l.warnOverlayDirect.Do(func() {
				log.Warn().
					Str("relay_url", l.api.relayURL.String()).
					Msg("overlay requested but the relay serves a direct reverse endpoint; continuing without overlay forwarding")
			})
		}
		return nil
	}

	return l.validateOverlayReverseEndpoint(endpoint)
}

func (l *listener) validateOverlayReverseEndpoint(endpoint types.ReverseEndpoint) error {
	if endpoint.Gateway == nil {
		return errRelayReturnedOverlayReverseEndpointWithout
	}
	gateway, err := discovery.VerifyRelayDescriptor(*endpoint.Gateway)
	if err != nil {
		return fmt.Errorf("verify overlay gateway descriptor: %w", err)
	}
	now := time.Now().UTC()
	if !gateway.ExpiresAt.After(now) || endpoint.ExpiresAt.After(gateway.ExpiresAt) {
		return errOverlayGatewayDescriptorDoesNotCover
	}
	if strings.TrimSpace(gateway.IVNPDestination) == "" {
		return errOverlayGatewayDescriptorHasNoDestination
	}
	gatewayURL, err := url.Parse(gateway.APIHTTPSAddr)
	if err != nil {
		return fmt.Errorf("parse overlay gateway URL: %w", err)
	}
	reverseURL, err := url.Parse(endpoint.URL)
	if err != nil {
		return fmt.Errorf("%w: %w", errInvalidOverlayReverseEndpointURL, err)
	}
	if reverseURL.Host == "" {
		return errInvalidOverlayReverseEndpointURL
	}
	if reverseURL.String() != utils.ResolveAPIURL(gatewayURL, types.PathSDKConnect).String() {
		return errOverlayReverseEndpointDoesNotMatch
	}
	return validatePublicReverseHostname(reverseURL.Hostname())
}

func (l *listener) reverseTarget() (*url.URL, string, error) {
	lease, ok := l.leaseSnapshot()
	if !ok || lease.reverse.Capability == "" {
		return nil, "", errReverseCapabilityIsNotAvailable
	}
	if !lease.reverse.ExpiresAt.After(time.Now().UTC()) {
		return nil, "", errLeaseRefreshRequired
	}

	if err := l.validateReverseEndpointTransport(lease.reverse); err != nil {
		return nil, "", fmt.Errorf("reverse endpoint is not authorized: %w", err)
	}
	if l.api.tlsConfigClone() == nil {
		return nil, "", errRelayTLSConfigIsUnavailable
	}

	reverseURL, err := url.Parse(lease.reverse.URL)
	if err != nil {
		return nil, "", fmt.Errorf("parse reverse endpoint: %w", err)
	}
	return reverseURL, lease.reverse.Capability, nil
}

func (l *listener) reverseTLSConfig(ctx context.Context, endpoint *url.URL) (*tls.Config, error) {
	if endpoint == nil || endpoint.Hostname() == "" {
		return nil, errReverseEndpointHostnameIsUnavailable
	}

	if l.isAlternateReverseEndpoint(endpoint.String()) {
		if err := validatePublicReverseHostname(endpoint.Hostname()); err != nil {
			return nil, err
		}
	}
	if strings.EqualFold(endpoint.Host, l.api.relayURL.Host) {
		return l.api.tlsConfigClone(), nil
	}
	key := strings.ToLower(endpoint.Scheme + "://" + endpoint.Host)
	l.reverseTLSMu.Lock()
	defer l.reverseTLSMu.Unlock()
	if l.reverseTLS != nil && l.reverseTLSURL == key {
		return l.reverseTLS.Clone(), nil
	}
	tlsConfig, _, transportClient, err := utils.NewHTTPTLSClient(ctx, endpoint, defaultDialTimeout)
	if err != nil {
		return nil, err
	}
	transportClient.CloseIdleConnections()
	l.reverseTLSURL = key
	l.reverseTLS = tlsConfig.Clone()
	return tlsConfig, nil
}

func (l *listener) clearReverseTLSCache() {
	l.reverseTLSMu.Lock()
	defer l.reverseTLSMu.Unlock()
	l.reverseTLS = nil
	l.reverseTLSURL = ""
}

func (l *listener) refreshReverseEndpointAfterFailure(ctx context.Context, failedCapability string) error {
	l.reverseMu.Lock()
	defer l.reverseMu.Unlock()
	lease, ok := l.leaseSnapshot()
	if !ok || lease.accessToken == "" || failedCapability == "" {
		return nil
	}
	if lease.reverse.Capability != failedCapability {
		return nil
	}
	endpoint, err := url.Parse(lease.reverse.URL)
	if err != nil || strings.EqualFold(endpoint.Host, l.api.relayURL.Host) {
		return nil
	}
	requestCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	next, err := l.api.requestReverseEndpoint(requestCtx, lease.accessToken, lease.reverse.URL, lease.expiresAt)
	if err != nil {
		if staleLeaseError(err) {
			return errLeaseRefreshRequired
		}
		if l.isTerminalError(err) {
			return err
		}
		return nil
	}
	if err := l.validateReverseEndpointTransport(next); err != nil {
		if l.isTerminalError(err) {
			return err
		}
		log.Debug().
			Err(err).
			Str("relay_url", l.api.relayURL.String()).
			Str("reverse_url", next.URL).
			Msg("relay returned unusable reverse endpoint; keeping current endpoint")
		return nil
	}
	if l.lease == nil {
		return nil
	}
	_, _ = l.lease.UpdateIf(func(current listenerSnapshot) (listenerSnapshot, bool) {
		if current.accessToken != lease.accessToken || current.reverse.Capability != failedCapability {
			return current, false
		}
		current.reverse = next
		return current, true
	})
	return nil
}

type leaseReverseTransport struct {
	listener *listener

	mu  sync.Mutex
	mux *transport.ReverseMux
}

func (t *leaseReverseTransport) Open(ctx context.Context) (net.Conn, error) {
	if runtime.GOOS == "js" {
		return t.openMux(ctx)
	}
	return t.openRaw(ctx)
}

func (t *leaseReverseTransport) Close() error {
	if runtime.GOOS != "js" {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.mux == nil {
		return nil
	}
	return t.mux.Close()
}

func (t *leaseReverseTransport) openRaw(ctx context.Context) (net.Conn, error) {
	conn, reverseURL, capability, err := t.openRawReverseDial(ctx)
	if err != nil {
		return nil, err
	}
	return openRawReverseHandshake(ctx, conn, reverseURL, capability)
}

func (t *leaseReverseTransport) openMux(ctx context.Context) (net.Conn, error) {
	mux, capability, err := t.session(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := mux.Open(ctx, capability)
	if err != nil {
		return nil, fmt.Errorf("open reverse stream: %w", err)
	}
	return stream, nil
}

// Serialize session creation, not stream opens: Close must be able to
// interrupt an open waiting on the peer.
func (t *leaseReverseTransport) session(ctx context.Context) (*transport.ReverseMux, string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	reverseURL, capability, err := t.listener.reverseTarget()
	if err != nil {
		return nil, "", err
	}
	if t.mux == nil || reverseMuxEnded(t.mux) {
		handshakeCtx, cancel := context.WithTimeout(ctx, defaultHandshakeTimeout)
		mux, err := transport.DialReverseMux(handshakeCtx, reverseURL, capability)
		cancel()
		if err != nil {
			return nil, "", err
		}
		t.mux = mux
		// The lease can renew while the WebSocket handshake is pending.
		_, capability, err = t.listener.reverseTarget()
		if err != nil {
			return nil, "", err
		}
	}
	return t.mux, capability, nil
}

func reverseMuxEnded(mux *transport.ReverseMux) bool {
	select {
	case <-mux.Done():
		return true
	default:
		return false
	}
}

func validatePublicReverseHostname(host string) error {
	if utils.IsLocalOnlyRelayHost(host) {
		return fmt.Errorf("overlay gateway host %q is local-only", host)
	}
	if addr, err := netip.ParseAddr(host); err == nil && !utils.IsPublicIP(addr) {
		return fmt.Errorf("overlay gateway address %q is non-public", host)
	}
	return nil
}

func reverseTCPDialer(alternate bool) *net.Dialer {
	dialer := &net.Dialer{Timeout: defaultDialTimeout}
	if !alternate {
		return dialer
	}
	dialer.ControlContext = func(_ context.Context, _, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("parse overlay gateway dial address: %w", err)
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !utils.IsPublicIP(addr) {
			return fmt.Errorf("overlay gateway resolved to non-public address %q", host)
		}
		return nil
	}
	return dialer
}

func (t *leaseReverseTransport) openRawReverseDial(ctx context.Context) (net.Conn, *url.URL, string, error) {
	reverseURL, capability, err := t.listener.reverseTarget()
	if err != nil {
		return nil, nil, "", err
	}
	reverseTLS, err := t.listener.reverseTLSConfig(ctx, reverseURL)
	if err != nil {
		return nil, nil, "", err
	}
	dialer := &tls.Dialer{
		NetDialer: reverseTCPDialer(t.listener.isAlternateReverseEndpoint(reverseURL.String())),
		Config:    reverseTLS,
	}
	conn, err := dialer.DialContext(ctx, "tcp", utils.EnsurePort(reverseURL.Host))
	if err != nil {
		return nil, nil, "", err
	}
	return conn, reverseURL, capability, nil
}

func openRawReverseHandshake(ctx context.Context, conn net.Conn, reverseURL *url.URL, capability string) (net.Conn, error) {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	req := &http.Request{
		Method: http.MethodGet,
		URL:    reverseURL,
		Host:   reverseURL.Host,
		Header: make(http.Header),
	}
	req.Header.Set(types.HeaderReverseCapability, capability)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "raw")

	_ = conn.SetDeadline(time.Now().Add(defaultHandshakeTimeout))
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}

	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		apiErr := utils.DecodeAPIRequestError(resp)
		_ = conn.Close()
		return nil, apiErr
	}

	_ = conn.SetDeadline(time.Time{})
	return wrapBufferedConn(conn, reader), nil
}
