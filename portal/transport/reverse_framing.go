package transport

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

const defaultSessionWriteLimit = 5 * time.Second

// ReadStart skips keepalives and returns the TLS binding, or nil for raw
// traffic. The caller retains conn; invalid or interrupted framing closes it.
func ReadStart(ctx context.Context, conn net.Conn, timeout time.Duration) (binding []byte, err error) {
	if conn == nil {
		return nil, net.ErrClosed
	}
	stop := context.AfterFunc(ctx, func() { AbortReverseStream(conn) })
	defer func() {
		stop()
		if err != nil {
			AbortReverseStream(conn)
		}
	}()
	marker, markerErr := nextReverseMarker(ctx, conn, timeout)
	if markerErr != nil {
		return nil, markerErr
	}
	startBinding, bindingErr := decodeReverseBinding(conn, marker)
	if bindingErr != nil {
		return nil, bindingErr
	}
	if deadlineErr := conn.SetReadDeadline(time.Time{}); deadlineErr != nil {
		return nil, deadlineErr
	}
	return startBinding, nil
}

func nextReverseMarker(ctx context.Context, conn net.Conn, timeout time.Duration) (byte, error) {
	for {
		marker, err := readReverseMarker(ctx, conn, timeout)
		if err != nil {
			return 0, err
		}
		if marker == types.ReverseMarkerKeepalive {
			continue
		}
		return marker, nil
	}
}

func decodeReverseBinding(conn net.Conn, marker byte) ([]byte, error) {
	switch marker {
	case types.ReverseMarkerTLSStart:
		binding := make([]byte, types.TLSBindingSize)
		if _, err := io.ReadFull(conn, binding); err != nil {
			return nil, err
		}
		return binding, nil
	case types.ReverseMarkerRawStart:
		return nil, nil
	default:
		return nil, fmt.Errorf("unexpected reverse marker: 0x%02x", marker)
	}
}

func readReverseMarker(ctx context.Context, conn net.Conn, timeout time.Duration) (byte, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * timeout)); err != nil {
		return 0, err
	}
	var marker [1]byte
	if _, err := io.ReadFull(conn, marker[:]); err != nil {
		return 0, err
	}
	return marker[0], nil
}

// WriteTLSStart bounds framing by both the caller's deadline and the five-second
// session write limit. A zero deadline uses only the session write limit.
func WriteTLSStart(conn net.Conn, binding [types.TLSBindingSize]byte, deadline time.Time) error {
	frame := [1 + types.TLSBindingSize]byte{types.ReverseMarkerTLSStart}
	copy(frame[1:], binding[:])
	return writeStartFrame(conn, frame[:], deadline)
}

func WriteRawStart(conn net.Conn) error {
	return writeStartFrame(conn, []byte{types.ReverseMarkerRawStart}, time.Time{})
}

func WriteKeepalive(conn net.Conn) error {
	return writeStartFrame(conn, []byte{types.ReverseMarkerKeepalive}, time.Time{})
}

func writeStartFrame(conn net.Conn, frame []byte, deadline time.Time) error {
	now := time.Now()
	if !deadline.IsZero() && !now.Before(deadline) {
		return context.DeadlineExceeded
	}
	writeDeadline := now.Add(defaultSessionWriteLimit)
	if !deadline.IsZero() && deadline.Before(writeDeadline) {
		writeDeadline = deadline
	}
	if err := conn.SetWriteDeadline(writeDeadline); err != nil {
		return err
	}
	defer conn.SetWriteDeadline(time.Time{})
	return writeReverseStreamFrame(conn, frame)
}

func writeReverseStreamFrame(w io.Writer, parts ...[]byte) error {
	for _, part := range parts {
		for len(part) != 0 {
			n, err := w.Write(part)
			if err != nil {
				return err
			}
			if n == 0 {
				return io.ErrUnexpectedEOF
			}
			part = part[n:]
		}
	}
	return nil
}

// HijackRawUpgrade hijacks w and completes an HTTP/1.1 101 Switching Protocols
// Upgrade: raw handshake. Once Hijack succeeds, ResponseWriter is never touched.
func HijackRawUpgrade(w http.ResponseWriter) (net.Conn, *bufio.ReadWriter, bool) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		utils.WriteAPIError(w, http.StatusInternalServerError, types.APIErrorCodeHijackUnsupported, "hijacking is not supported")
		return nil, nil, false
	}
	conn, rw, err := hijacker.Hijack()
	if err != nil {
		if !errors.Is(err, http.ErrHijacked) {
			utils.WriteAPIError(w, http.StatusInternalServerError, types.APIErrorCodeHijackFailed, err.Error())
		}
		return nil, nil, false
	}
	_ = conn.SetWriteDeadline(time.Now().Add(defaultSessionWriteLimit))
	if _, err := rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: raw\r\nConnection: Upgrade\r\n\r\n"); err != nil {
		_ = conn.Close()
		return nil, nil, false
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return nil, nil, false
	}
	_ = conn.SetWriteDeadline(time.Time{})
	return conn, rw, true
}
