package transport

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/gosuda/portal-tunnel/v2/types"
)

var errQUICBackhaulAccessTokenRequired = errors.New("quic backhaul access token is required")

const (
	quicBackhaulControlTimeout   = 10 * time.Second
	quicBackhaulControlBodyLimit = 4096
	// Headroom above the 128-bridge per-lease limit so MAX_STREAMS credit RTTs
	// and SDK half-closed stream eviction on the 129th stream never stall opens.
	maxQUICReverseStreams = 512
)

type quicBackhaulControlMessage struct {
	AccessToken       string `json:"access_token"`
	ReverseCapability string `json:"reverse_capability,omitempty"`
	Streams           bool   `json:"streams,omitempty"`
}

type quicBackhaulControlResponse struct {
	OK      bool   `json:"ok"`
	Streams bool   `json:"streams,omitempty"`
	Error   string `json:"error,omitempty"`
}

type QUICBackhaulControl struct {
	AccessToken       string
	ReverseCapability string
	Streams           bool
	conn              *quic.Conn
	stream            *quic.Stream
}

func ListenQUICBackhaul(addr string, getCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) (*quic.Listener, error) {
	listener, err := quic.ListenAddr(addr, quicBackhaulServerTLSConfig(getCertificate), quicBackhaulConfig())
	if err != nil {
		return nil, fmt.Errorf("listen quic backhaul: %w", err)
	}
	return listener, nil
}

// DialQUICBackhaul opens an authenticated QUIC backhaul session. When
// reverseCapability is non-empty, the client also negotiates relay-initiated
// reverse streams on the same session; the boolean reports whether the relay
// confirmed stream support.
func DialQUICBackhaul(ctx context.Context, addr string, tlsConfig *tls.Config, accessToken, reverseCapability string) (*quic.Conn, bool, error) {
	accessToken = strings.TrimSpace(accessToken)
	if accessToken == "" {
		return nil, false, errQUICBackhaulAccessTokenRequired
	}
	reverseCapability = strings.TrimSpace(reverseCapability)

	conn, err := dialQUICBackhaulConnection(ctx, addr, quicBackhaulClientTLSConfig(tlsConfig), quicBackhaulClientConfig(reverseCapability != ""))
	if err != nil {
		return nil, false, fmt.Errorf("dial quic backhaul: %w", err)
	}
	streams, err := authorizeBackhaulControl(ctx, conn, accessToken, reverseCapability)
	if err != nil {
		return nil, false, err
	}
	return conn, streams, nil
}

func authorizeBackhaulControl(ctx context.Context, conn *quic.Conn, accessToken, reverseCapability string) (bool, error) {
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		_ = conn.CloseWithError(1, "control stream open failed")
		return false, fmt.Errorf("open quic backhaul control stream: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.CloseWithError(1, "canceled") })
	defer stop()
	_ = stream.SetDeadline(time.Now().Add(quicBackhaulControlTimeout))
	msg := quicBackhaulControlMessage{
		AccessToken:       accessToken,
		ReverseCapability: reverseCapability,
		Streams:           reverseCapability != "",
	}
	if err := json.NewEncoder(stream).Encode(msg); err != nil {
		_ = conn.CloseWithError(1, "control write failed")
		return false, fmt.Errorf("write quic backhaul control message: %w", err)
	}
	var resp quicBackhaulControlResponse
	if err := json.NewDecoder(io.LimitReader(stream, quicBackhaulControlBodyLimit)).Decode(&resp); err != nil {
		_ = conn.CloseWithError(1, "control response read failed")
		if appErr, ok := errors.AsType[*quic.ApplicationError](err); ok && appErr.Remote {
			if code := backhaulRejectionCode(strings.TrimSpace(appErr.ErrorMessage)); code != "" {
				return false, fmt.Errorf("quic backhaul rejected: %w", &types.APIRequestError{Code: code})
			}
		}
		return false, fmt.Errorf("read quic backhaul control response: %w", err)
	}
	_ = stream.SetDeadline(time.Time{})
	_ = stream.Close()
	if !resp.OK {
		errText := strings.TrimSpace(resp.Error)
		errText = cmp.Or(errText, "rejected")
		_ = conn.CloseWithError(1, errText)
		if code := backhaulRejectionCode(errText); code != "" {
			return false, fmt.Errorf("quic backhaul rejected: %w", &types.APIRequestError{Code: code})
		}
		return false, fmt.Errorf("quic backhaul rejected: %s", errText)
	}
	return resp.Streams && reverseCapability != "", nil
}

func dialQUICBackhaulConnection(ctx context.Context, addr string, tlsConfig *tls.Config, quicConfig *quic.Config) (*quic.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addresses) == 0 {
		return nil, &net.DNSError{Err: "no addresses found", Name: host, IsNotFound: true}
	}
	if tlsConfig.ServerName == "" {
		tlsConfig.ServerName = host
	}

	primary, fallback := splitBackhaulAddresses(addresses)
	if len(fallback) == 0 {
		return dialBackhaulAddresses(ctx, primary, port, tlsConfig, quicConfig)
	}
	return raceBackhaulDial(ctx, primary, fallback, port, tlsConfig, quicConfig)
}

func splitBackhaulAddresses(addresses []net.IPAddr) (primary, fallback []net.IPAddr) {
	primaryIPv4 := addresses[0].IP.To4() != nil
	for _, address := range addresses {
		if (address.IP.To4() != nil) == primaryIPv4 {
			primary = append(primary, address)
		} else {
			fallback = append(fallback, address)
		}
	}
	return primary, fallback
}

func dialBackhaulAddresses(ctx context.Context, addresses []net.IPAddr, port string, tlsConfig *tls.Config, quicConfig *quic.Config) (*quic.Conn, error) {
	var firstErr error
	for i, address := range addresses {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		attemptCtx := ctx
		cancel := func() {}
		if deadline, ok := ctx.Deadline(); ok {
			attemptCtx, cancel = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(addresses)-i))
		}
		conn, err := quic.DialAddr(attemptCtx, net.JoinHostPort(address.String(), port), tlsConfig, quicConfig)
		cancel()
		if err == nil {
			return conn, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return nil, firstErr
}

func raceBackhaulDial(ctx context.Context, primary, fallback []net.IPAddr, port string, tlsConfig *tls.Config, quicConfig *quic.Config) (*quic.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	returned := make(chan struct{})
	defer close(returned)
	results := make(chan backhaulRaceResult)
	delivery := backhaulRaceDelivery{results: results, returned: returned}
	go raceBackhaulAddresses(ctx, primary, port, tlsConfig, quicConfig, delivery)
	timer := time.NewTimer(300 * time.Millisecond)
	defer timer.Stop()
	startFallback := func() {
		go raceBackhaulAddresses(ctx, fallback, port, tlsConfig, quicConfig, delivery)
	}
	return awaitBackhaulRace(ctx, timer, results, startFallback)
}

type backhaulRaceResult struct {
	conn *quic.Conn
	err  error
}

type backhaulRaceDelivery struct {
	results  chan backhaulRaceResult
	returned chan struct{}
}

func raceBackhaulAddresses(ctx context.Context, addresses []net.IPAddr, port string, tlsConfig *tls.Config, quicConfig *quic.Config, delivery backhaulRaceDelivery) {
	conn, err := dialBackhaulAddresses(ctx, addresses, port, tlsConfig, quicConfig)
	select {
	case delivery.results <- backhaulRaceResult{conn: conn, err: err}:
	case <-delivery.returned:
		if conn != nil {
			_ = conn.CloseWithError(0, "another relay address connected")
		}
	}
}

func awaitBackhaulRace(ctx context.Context, timer *time.Timer, results <-chan backhaulRaceResult, startFallback func()) (*quic.Conn, error) {
	fallbackStarted := false
	var firstErr error
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
			fallbackStarted = true
			startFallback()
		case result := <-results:
			if result.err == nil {
				return result.conn, nil
			}
			if firstErr != nil {
				return nil, errors.Join(firstErr, result.err)
			}
			firstErr = result.err
			if !fallbackStarted {
				fallbackStarted = true
				timer.Stop()
				startFallback()
			}
		}
	}
}

func backhaulRejectionCode(errText string) string {
	switch errText {
	case types.APIErrorCodeUnauthorized:
		return types.APIErrorCodeUnauthorized
	case types.APIErrorCodeLeaseNotFound, "lease not found":
		return types.APIErrorCodeLeaseNotFound
	case types.APIErrorCodeLeaseRejected, "lease rejected":
		return types.APIErrorCodeLeaseRejected
	case types.APIErrorCodeLeaseDenied, "lease denied":
		return types.APIErrorCodeLeaseDenied
	case types.APIErrorCodeTransportMismatch, "transport mismatch":
		return types.APIErrorCodeTransportMismatch
	case types.APIErrorCodeInvalidRequest, "invalid control message":
		return types.APIErrorCodeInvalidRequest
	}
	return ""
}

func AcceptQUICBackhaulControl(ctx context.Context, conn *quic.Conn) (*QUICBackhaulControl, error) {
	ctx, cancel := context.WithTimeout(ctx, quicBackhaulControlTimeout)
	defer cancel()
	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		return nil, fmt.Errorf("accept quic backhaul control stream: %w", err)
	}

	deadline, _ := ctx.Deadline()
	_ = stream.SetDeadline(deadline)
	canceled := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		stream.CancelRead(1)
		close(canceled)
	})
	defer func() {
		if !stop() {
			<-canceled
		}
	}()
	var msg quicBackhaulControlMessage
	if err := json.NewDecoder(io.LimitReader(stream, quicBackhaulControlBodyLimit)).Decode(&msg); err != nil {
		return nil, fmt.Errorf("read quic backhaul control message: %w", err)
	}

	accessToken := strings.TrimSpace(msg.AccessToken)
	if accessToken == "" {
		return nil, errQUICBackhaulAccessTokenRequired
	}
	reverseCapability := strings.TrimSpace(msg.ReverseCapability)

	return &QUICBackhaulControl{
		AccessToken:       accessToken,
		ReverseCapability: reverseCapability,
		Streams:           msg.Streams,
		conn:              conn,
		stream:            stream,
	}, nil
}

func (c *QUICBackhaulControl) Accept(streams bool) error {
	if c == nil || c.stream == nil {
		return nil
	}
	err := json.NewEncoder(c.stream).Encode(quicBackhaulControlResponse{OK: true, Streams: streams})
	return errors.Join(err, c.stream.Close())
}

func (c *QUICBackhaulControl) Reject(code string) error {
	if c == nil || c.conn == nil {
		return nil
	}
	code = cmp.Or(strings.TrimSpace(code), "rejected")

	var err error
	if c.stream != nil {
		err = errors.Join(
			json.NewEncoder(c.stream).Encode(quicBackhaulControlResponse{OK: false, Error: code}),
			c.stream.Close(),
		)
	}
	return errors.Join(err, c.conn.CloseWithError(1, code))
}

func quicBackhaulServerTLSConfig(getCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	return &tls.Config{
		GetCertificate: getCertificate,
		NextProtos:     []string{types.QUICBackhaulALPN},
		MinVersion:     tls.VersionTLS13,
	}
}

func quicBackhaulClientTLSConfig(base *tls.Config) *tls.Config {
	if base == nil {
		return &tls.Config{
			NextProtos: []string{types.QUICBackhaulALPN},
			MinVersion: tls.VersionTLS13,
		}
	}

	cfg := base.Clone()
	cfg.NextProtos = []string{types.QUICBackhaulALPN}
	if cfg.MinVersion == 0 || cfg.MinVersion < tls.VersionTLS13 {
		cfg.MinVersion = tls.VersionTLS13
	}
	return cfg
}

func quicBackhaulConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams:    true,
		InitialPacketSize:  types.QUICInitialPacketSize,
		KeepAlivePeriod:    15 * time.Second,
		MaxIdleTimeout:     60 * time.Second,
		MaxIncomingStreams: 16,
	}
}

func quicBackhaulClientConfig(streams bool) *quic.Config {
	cfg := quicBackhaulConfig()
	if streams {
		cfg.MaxIncomingStreams = maxQUICReverseStreams
	}
	return cfg
}

// WrapQUICStream adapts a bidirectional QUIC stream into a HalfCloseConn whose
// half-close sends FIN without canceling reads, Close drains buffered writes
// while releasing unread incoming data, and AbortReverseStream resets only
// that stream without disturbing sibling streams on conn.
func WrapQUICStream(conn *quic.Conn, stream *quic.Stream) HalfCloseConn {
	if stream == nil {
		return nil
	}
	return &quicStreamConn{conn: conn, Stream: stream}
}

type quicStreamConn struct {
	conn *quic.Conn
	*quic.Stream
	idle halfCloseIdle

	mu          sync.Mutex
	writing     int
	writeClosed bool
	writeReset  bool
}

func (c *quicStreamConn) LocalAddr() net.Addr {
	if c.conn == nil {
		return nil
	}
	return c.conn.LocalAddr()
}

func (c *quicStreamConn) RemoteAddr() net.Addr {
	if c.conn == nil {
		return nil
	}
	return c.conn.RemoteAddr()
}

func (c *quicStreamConn) Read(p []byte) (int, error) {
	n, err := c.Stream.Read(p)
	if n > 0 {
		c.idle.progress()
	}
	if errors.Is(err, io.EOF) {
		c.idle.start(c.reset)
	}
	return n, err
}

func (c *quicStreamConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.writeClosed || c.writeReset {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	c.writing++
	c.mu.Unlock()

	n, err := c.Stream.Write(p)

	c.mu.Lock()
	c.writing--
	if c.writing == 0 && c.writeClosed && !c.writeReset {
		_ = c.Stream.Close()
	}
	c.mu.Unlock()

	if n > 0 {
		c.idle.progress()
	}
	return n, err
}

func (c *quicStreamConn) CloseWrite() error {
	c.mu.Lock()
	if c.writeReset {
		c.mu.Unlock()
		return net.ErrClosed
	}
	if c.writeClosed {
		c.mu.Unlock()
		return nil
	}
	c.writeClosed = true
	var err error
	if c.writing > 0 {
		_ = c.SetWriteDeadline(time.Now())
	} else {
		err = c.Stream.Close()
	}
	c.mu.Unlock()

	c.idle.start(c.reset)
	return err
}

func (c *quicStreamConn) Close() error {
	c.idle.stop()
	c.CancelRead(0)

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.writeReset {
		return nil
	}
	if c.writing > 0 {
		c.writeClosed = true
		c.writeReset = true
		c.CancelWrite(0)
		return nil
	}
	if c.writeClosed {
		return nil
	}
	c.writeClosed = true
	return c.Stream.Close()
}

func (c *quicStreamConn) abort() {
	c.idle.stop()
	c.reset()
}

func (c *quicStreamConn) reset() {
	c.CancelRead(1)
	c.mu.Lock()
	c.writeClosed = true
	c.writeReset = true
	c.CancelWrite(1)
	c.mu.Unlock()
}
