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

// WrapYamuxStream bounds the wait for a peer's FIN without timing out a
// continuously flowing response or resetting sibling streams.
func WrapYamuxStream(stream *yamux.Stream) HalfCloseConn {
	if stream == nil {
		return nil
	}
	return &reverseMuxConn{Stream: stream}
}

// ReverseMux is one connector's reverse connections, multiplexed over a WebSocket.
// The connector Opens each reverse connection; the relay Accepts them.
type ReverseMux struct {
	session *yamux.Session
}

type reverseMuxConn struct {
	*yamux.Stream
	mu     sync.Mutex
	idle   *time.Timer
	until  time.Time
	closed bool
}

func (c *reverseMuxConn) CloseWrite() error {
	if err := c.Stream.CloseWrite(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed && c.idle == nil {
		c.until = time.Now().Add(reverseHalfCloseIdleTimeout)
		c.idle = time.AfterFunc(reverseHalfCloseIdleTimeout, c.expire)
	}
	return nil
}

func (c *reverseMuxConn) Read(p []byte) (int, error) {
	n, err := c.Stream.Read(p)
	if n > 0 {
		c.mu.Lock()
		if c.idle != nil {
			c.until = time.Now().Add(reverseHalfCloseIdleTimeout)
		}
		c.mu.Unlock()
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
	_ = c.Stream.Reset()
}

func (c *reverseMuxConn) Close() error {
	c.mu.Lock()
	c.closed = true
	if c.idle != nil {
		c.idle.Stop()
		c.idle = nil
	}
	c.mu.Unlock()
	// Reply to a peer FIN before resetting. Reset is a no-op after both
	// FINs, but wakes a peer still blocked writing beyond its window.
	_ = c.Stream.CloseWrite()
	return c.Stream.Reset()
}

// OpenYamuxStream lets yamux finish publishing its SYN. Canceling midway
// through publication leaks a registered stream in go-yamux v5.1.0.
func OpenYamuxStream(ctx context.Context, session *yamux.Session) (HalfCloseConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stream, err := session.OpenStream(context.WithoutCancel(ctx))
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = stream.Reset()
		return nil, err
	}
	return WrapYamuxStream(stream), nil
}

// Open starts a reverse connection from the connector end and authenticates it
// with the capability current at the time the logical stream is opened.
func (m *ReverseMux) Open(ctx context.Context, capability string) (net.Conn, error) {
	conn, err := OpenYamuxStream(ctx, m.session)
	if err != nil {
		return nil, err
	}
	if err := authenticateReverseStream(ctx, conn, capability); err != nil {
		_ = conn.Close()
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
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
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
		_ = mux.Stream.Close()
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
	return &ReverseMux{session: session}, nil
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
	session, err := yamux.Client(conn, ReverseMuxConfig(), nil)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("start reverse session: %w", err)
	}
	return &ReverseMux{session: session}, nil
}

// ReverseMuxConfig keeps both reverse carriers on the original yamux window.
func ReverseMuxConfig() *yamux.Config {
	config := yamux.DefaultConfig()
	config.LogOutput = io.Discard
	config.MaxStreamWindowSize = config.InitialStreamWindowSize
	return config
}
