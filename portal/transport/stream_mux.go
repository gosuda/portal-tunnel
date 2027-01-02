package transport

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/libp2p/go-yamux/v5"

	"github.com/gosuda/portal-tunnel/v2/types"
)

var (
	errReverseStreamIsRequired    = errors.New("reverse stream is required")
	errReverseCapabilityIsInvalid = errors.New("reverse capability is invalid")
)

const (
	reverseStreamAuthTimeout    = 10 * time.Second
	yamuxOpenCleanupTimeout     = time.Second
	reverseHalfCloseIdleTimeout = 5 * time.Minute
	reverseCapabilityLimit      = 8 << 10
	reverseStreamStatusAccepted = byte(0)
	reverseStreamStatusRejected = byte(1)
)

// IsReverseMuxRequest reports whether r asks for the WebSocket carrier rather than the
// raw one. It reads only enough to choose; AcceptReverseMux validates the handshake.
func IsReverseMuxRequest(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
}

// ReverseMuxCapability returns the one capability a connector offered beside the
// ReverseSubprotocol marker, or "" without the marker or with any other count.
func ReverseMuxCapability(r *http.Request) string {
	var marked bool
	var capabilities []string
	for _, raw := range strings.Split(strings.Join(r.Header.Values("Sec-WebSocket-Protocol"), ","), ",") {
		switch value := strings.TrimSpace(raw); value {
		case "":
		case types.ReverseSubprotocol:
			marked = true
		default:
			capabilities = append(capabilities, value)
		}
	}
	if !marked || len(capabilities) != 1 {
		return ""
	}
	return capabilities[0]
}

// HalfCloseConn is a stream connection that supports half-closing its write
// side while still receiving remaining peer bytes until EOF.
type HalfCloseConn interface {
	net.Conn
	CloseWrite() error
}

// WrapYamuxStream bounds idle time after either FIN without interrupting
// traffic in the remaining direction or resetting sibling streams.
func WrapYamuxStream(stream *yamux.Stream) HalfCloseConn {
	if stream == nil {
		return nil
	}
	return &reverseMuxConn{Stream: stream}
}

// ReverseMux is one connector's reverse connections, multiplexed over a WebSocket.
// The connector Opens each reverse connection; the relay Accepts them.
type ReverseMux struct {
	session       *MuxSession
	browserSocket *websocket.Conn
}

type reverseMuxConn struct {
	*yamux.Stream
	mu     sync.Mutex
	idle   *time.Timer
	until  time.Time
	closed bool
	// readDeadline is the current one. go-yamux keeps an older one armed when
	// it is moved or cleared after the peer's FIN.
	readDeadline time.Time
	// readExpired reports that a deadline passed before it was moved.
	readExpired bool

	readMu      sync.Mutex
	activeReads int
}

func (c *reverseMuxConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

func (c *reverseMuxConn) SetReadDeadline(t time.Time) error {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	err := c.Stream.SetReadDeadline(t)
	c.readExpired = c.readExpired || passed(c.readDeadline)
	c.readDeadline = t
	return err
}

func (c *reverseMuxConn) CloseWrite() error {
	if err := c.Stream.CloseWrite(); err != nil {
		return err
	}
	c.startIdle()
	return nil
}

func (c *reverseMuxConn) TransportDone() <-chan struct{} {
	return c.Stream.Session().CloseChan()
}

// ProbeReset reports a reset without consuming buffered stream bytes. yamux
// exposes reset state only through Read, so the probe uses an already-expired
// deadline and restores the caller's deadline. It refuses to race an active
// reader because the temporary deadline is shared stream state.
func (c *reverseMuxConn) ProbeReset() bool {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.activeReads != 0 {
		return false
	}
	c.mu.Lock()
	previous := c.readDeadline
	c.mu.Unlock()
	if err := c.Stream.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		return true
	}
	_, err := c.Stream.Read(nil)
	if restoreErr := c.Stream.SetReadDeadline(previous); restoreErr != nil {
		return true
	}
	return errors.Is(err, yamux.ErrStreamReset)
}

func (c *reverseMuxConn) startIdle() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed && c.idle == nil {
		c.until = time.Now().Add(reverseHalfCloseIdleTimeout)
		c.idle = time.AfterFunc(reverseHalfCloseIdleTimeout, c.expire)
	}
}

func (c *reverseMuxConn) progress() {
	c.mu.Lock()
	if c.idle != nil {
		c.until = time.Now().Add(reverseHalfCloseIdleTimeout)
	}
	c.mu.Unlock()
}

func (c *reverseMuxConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	c.activeReads++
	c.readMu.Unlock()
	defer func() {
		c.readMu.Lock()
		c.activeReads--
		c.readMu.Unlock()
	}()

	c.mu.Lock()
	c.readExpired = false
	c.mu.Unlock()
	n, err := c.Stream.Read(p)
	if n > 0 {
		c.progress()
		// go-yamux returns data together with a failed window update, for example
		// after the session closed. The rest of a finished response is still
		// buffered, so the next Read reports how the stream ended. A passed
		// deadline must stay visible, also when it moved during this Read:
		// the peer never got the update.
		if !errors.Is(err, yamux.ErrTimeout) || !c.readTimedOut() {
			return n, nil
		}
	}
	if errors.Is(err, io.EOF) {
		// A peer that finished its response may no longer be draining
		// our upload. A blocked writer will get no more window updates.
		c.startIdle()
	}
	return n, err
}

func (c *reverseMuxConn) readTimedOut() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.readExpired || passed(c.readDeadline)
}

func passed(deadline time.Time) bool {
	return !deadline.IsZero() && !time.Now().Before(deadline)
}

func (c *reverseMuxConn) Write(p []byte) (int, error) {
	n, err := c.Stream.Write(p)
	if n > 0 {
		c.progress()
	}
	return n, err
}

func (c *reverseMuxConn) expire() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	if remaining := time.Until(c.until); remaining > 0 {
		c.idle.Reset(remaining)
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.mu.Unlock()
	_ = c.Reset()
}

func (c *reverseMuxConn) stopIdle() {
	c.mu.Lock()
	c.closed = true
	if c.idle != nil {
		c.idle.Stop()
		c.idle = nil
	}
	c.mu.Unlock()
}

func (c *reverseMuxConn) Close() error {
	c.stopIdle()
	// Send FIN only. Older yamux readers discard buffered data on RST,
	// even when the FIN arrived first.
	return c.Stream.Close()
}

// AbortReverseStream interrupts both directions of an abandoned stream,
// including a peer blocked writing beyond its remaining window.
func AbortReverseStream(conn net.Conn) {
	if mux, ok := conn.(*reverseMuxConn); ok {
		mux.stopIdle()
		_ = mux.Reset()
		return
	}
	_ = conn.Close()
}

// MuxSession serializes SYN publication, not authentication or stream traffic.
// A stalled session retains at most one abandoned open while callers cancel.
type MuxSession struct {
	*yamux.Session
	opening chan struct{}
}

func NewMuxClient(conn net.Conn, config *yamux.Config) (*MuxSession, error) {
	session, err := yamux.Client(conn, config, nil)
	if err != nil {
		return nil, err
	}
	return &MuxSession{Session: session, opening: make(chan struct{}, 1)}, nil
}

// OpenYamuxStream gives a canceled SYN time to reach the send queue so we
// can reset just that stream without closing other streams on the session.
func (session *MuxSession) OpenYamuxStream(ctx context.Context) (HalfCloseConn, error) {
	select {
	case session.opening <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-session.CloseChan():
		return nil, net.ErrClosed
	}
	release := func() { <-session.opening }
	openCtx, cancel := context.WithCancel(context.Background())
	var stream *yamux.Stream
	var err error
	done := make(chan struct{})
	go func() {
		stream, err = session.OpenStream(openCtx)
		close(done)
	}()
	select {
	case <-done:
		cancel()
		if ctx.Err() == nil {
			release()
			return WrapYamuxStream(stream), err
		}
	case <-ctx.Done():
	}

	go func() {
		defer release()
		timer := time.AfterFunc(yamuxOpenCleanupTimeout, cancel)
		<-done
		timer.Stop()
		cancel()
		// A canceled backlog wait returns context.Canceled and is harmless.
		// go-yamux v5.1.0 returns ErrTimeout for a canceled send instead,
		// leaving an unreachable registered stream on a stalled session.
		if errors.Is(err, yamux.ErrTimeout) {
			_ = session.Close()
		} else if stream != nil {
			// Reset also needs space on the send queue.
			stop := time.AfterFunc(yamuxOpenCleanupTimeout, func() { _ = session.Close() })
			_ = stream.Reset()
			stop.Stop()
		}
	}()
	return nil, ctx.Err()
}

// Open starts a reverse connection from the connector end and authenticates it
// with the capability current at the time the logical stream is opened.
func (m *ReverseMux) Open(ctx context.Context, capability string) (net.Conn, error) {
	conn, err := m.session.OpenYamuxStream(ctx)
	if err != nil {
		return nil, err
	}
	if err := authenticateReverseStream(ctx, conn, capability); err != nil {
		AbortReverseStream(conn)
		return nil, err
	}
	return conn, nil
}

// Accept waits for the connector's next reverse connection and returns the
// capability presented on that logical stream. Authorization belongs to the caller.
func (m *ReverseMux) Accept() (net.Conn, string, error) {
	for {
		stream, err := m.session.AcceptStream()
		if err != nil {
			return nil, "", err
		}
		conn := WrapYamuxStream(stream)
		capability, err := readReverseStreamCapability(conn)
		if err != nil {
			_ = conn.Close()
			continue
		}
		return conn, capability, nil
	}
}

// Close ends the WebSocket and every reverse connection on it.
func (m *ReverseMux) Close() error {
	if m.browserSocket != nil {
		err := m.browserSocket.Close(websocket.StatusNormalClosure, "")
		if err != nil && !errors.Is(err, net.ErrClosed) {
			return errors.Join(err, m.session.Close())
		}
		<-m.session.CloseChan()
	}
	return m.session.Close()
}

// Done is closed once the session has ended, from either end.
func (m *ReverseMux) Done() <-chan struct{} {
	return m.session.CloseChan()
}

func authenticateReverseStream(ctx context.Context, conn net.Conn, capability string) error {
	if conn == nil {
		return errReverseStreamIsRequired
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	capability = strings.TrimSpace(capability)
	if capability == "" || len(capability) > reverseCapabilityLimit {
		return errReverseCapabilityIsInvalid
	}
	deadline := time.Now().Add(reverseStreamAuthTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	stopClose := context.AfterFunc(ctx, func() { AbortReverseStream(conn) })
	defer stopClose()
	defer conn.SetDeadline(time.Time{})
	return exchangeReverseCapability(conn, capability)
}

func exchangeReverseCapability(conn net.Conn, capability string) error {
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], uint16(len(capability)))
	if err := writeReverseStreamFrame(conn, size[:], []byte(capability)); err != nil {
		return err
	}
	var status [1]byte
	if _, err := io.ReadFull(conn, status[:]); err != nil {
		return err
	}
	if status[0] != reverseStreamStatusAccepted {
		return &types.APIRequestError{
			StatusCode: http.StatusForbidden,
			Code:       types.APIErrorCodeUnauthorized,
			Message:    "reverse capability is invalid",
		}
	}
	return nil
}

func readReverseStreamCapability(conn net.Conn) (string, error) {
	if conn == nil {
		return "", errReverseStreamIsRequired
	}
	if err := conn.SetDeadline(time.Now().Add(reverseStreamAuthTimeout)); err != nil {
		return "", err
	}

	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return "", err
	}
	length := int(binary.BigEndian.Uint16(size[:]))
	if length == 0 || length > reverseCapabilityLimit {
		_ = RejectReverseStream(conn, reverseStreamStatusRejected)
		return "", errReverseCapabilityIsInvalid
	}
	raw := make([]byte, length)
	if _, err := io.ReadFull(conn, raw); err != nil {
		return "", err
	}
	return string(raw), nil
}

// RejectReverseStream finishes with FIN rather than RST so the peer can
// consume the status byte even if it has not started reading.
func RejectReverseStream(conn net.Conn, status byte) error {
	_, err := conn.Write([]byte{status})
	if mux, ok := conn.(*reverseMuxConn); ok {
		_ = mux.Close()
	}
	return err
}

// ConfirmReverseStream reports the caller's authorization decision to the connector.
// The stream carries application bytes only after an accepted response.
func ConfirmReverseStream(conn net.Conn, accepted bool) error {
	if conn == nil {
		return errReverseStreamIsRequired
	}
	if !accepted {
		return RejectReverseStream(conn, reverseStreamStatusRejected)
	}
	_, err := conn.Write([]byte{reverseStreamStatusAccepted})
	_ = conn.SetDeadline(time.Time{})
	return err
}

// AcceptReverseMux completes the WebSocket handshake and starts the relay end of the
// session. Only the marker is selected, so the response never echoes the capability.
func AcceptReverseMux(w http.ResponseWriter, r *http.Request) (*ReverseMux, error) {
	socket, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
		Subprotocols:       []string{types.ReverseSubprotocol},
	})
	if err != nil {
		return nil, err
	}
	conn := websocket.NetConn(context.Background(), socket, websocket.MessageBinary)
	session, err := yamux.Server(conn, ReverseMuxConfig(), nil)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &ReverseMux{session: &MuxSession{Session: session, opening: make(chan struct{}, 1)}}, nil
}

// DialReverseMux opens the WebSocket to the reverse endpoint and starts the connector
// end of the session. ctx bounds the handshake only.
func DialReverseMux(ctx context.Context, reverseURL *url.URL, capability string) (*ReverseMux, error) {
	target := *reverseURL
	switch target.Scheme {
	case "https":
		target.Scheme = "wss"
	case "http":
		target.Scheme = "ws"
	}

	socket, resp, err := websocket.Dial(ctx, target.String(), &websocket.DialOptions{
		Subprotocols: []string{types.ReverseSubprotocol, capability},
	})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("dial reverse websocket: %w", err)
	}
	conn := websocket.NetConn(context.Background(), socket, websocket.MessageBinary)
	session, err := NewMuxClient(conn, ReverseMuxConfig())
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("start reverse session: %w", err)
	}
	mux := &ReverseMux{session: session}
	if runtime.GOOS == "js" {
		mux.browserSocket = socket
	}
	return mux, nil
}

// ReverseMuxConfig keeps both reverse carriers on the original yamux window.
func ReverseMuxConfig() *yamux.Config {
	config := yamux.DefaultConfig()
	config.LogOutput = io.Discard
	config.MaxStreamWindowSize = config.InitialStreamWindowSize
	return config
}
