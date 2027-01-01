//go:build js && wasm

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"syscall/js"
	"testing"
	"time"

	"github.com/libp2p/go-yamux/v5"

	"github.com/gosuda/portal-tunnel/v2/portal/transport"
)

func TestSocketTransportWriteFailure(t *testing.T) {
	for _, order := range []string{"before_EOF", "after_EOF"} {
		t.Run(order, func(t *testing.T) {
			local, peer := net.Pipe()
			defer peer.Close()
			if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			conn := acceptPipeSocket(t, local)
			reader := conn.Get("readable").Call("getReader")
			writer := conn.Get("writable").Call("getWriter")
			write := func(want error) {
				t.Helper()
				chunk := js.Global().Get("Uint8Array").New(1)
				awaitSocket(t, writer.Call("write", chunk), want)
			}

			if order == "before_EOF" {
				if err := local.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
					t.Fatal(err)
				}
				write(os.ErrDeadlineExceeded)
				if _, err := peer.Write([]byte{42}); err != nil {
					t.Fatal(err)
				}
				chunk := awaitSocket(t, reader.Call("read"), nil)
				if chunk.Get("done").Bool() || chunk.Get("value").Index(0).Int() != 42 {
					t.Fatal("write failure discarded the peer's final byte")
				}
			}
			if err := peer.Close(); err != nil {
				t.Fatal(err)
			}
			awaitSocket(t, reader.Get("closed"), nil)
			if order == "after_EOF" {
				write(io.ErrClosedPipe)
			}
			awaitSocket(t, conn.Get("closed"), nil)
			if !conn.Get("isClosed").Bool() {
				t.Fatal("socket remained open after EOF and transport write failure")
			}
		})
	}
}

type pipeCarrier struct {
	net.Conn
	done <-chan struct{}
}

func (c pipeCarrier) TransportDone() <-chan struct{} { return c.done }

func TestSocketCarrierLossAtFullReadWindow(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	lost := make(chan struct{})
	conn := acceptPipeSocket(t, pipeCarrier{local, lost})
	if err := peer.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Write(make([]byte, maxConnReadWindow)); err != nil {
		t.Fatal(err)
	}
	close(lost)
	awaitSocket(t, conn.Get("closed"), nil)
	if _, err := peer.Write([]byte{1}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write after carrier loss = %v, want closed pipe", err)
	}
}

func TestSocketStreamResetAtFullReadWindow(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()
	server, err := yamux.Server(serverConn, transport.ReverseMuxConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := yamux.Client(clientConn, transport.ReverseMuxConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	stream, peer := openWasmYamuxStream(t, client, server)
	defer peer.Close()
	listener, queue := pipeListener(t)
	queue(transport.WrapYamuxStream(stream))
	conn := awaitSocket(t, listener.Call("accept"), nil)
	if err := peer.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Write(make([]byte, maxConnReadWindow)); err != nil {
		t.Fatal(err)
	}

	if err := peer.Reset(); err != nil {
		t.Fatal(err)
	}
	awaitSocket(t, conn.Get("closed"), nil)
	awaitSocket(t, conn.Get("readable").Call("getReader").Call("read"), errSocketStreamReset)

	sibling, siblingPeer := openWasmYamuxStream(t, client, server)
	defer sibling.Close()
	defer siblingPeer.Close()
	if _, err := sibling.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	if err := siblingPeer.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var got [2]byte
	if _, err := io.ReadFull(siblingPeer, got[:]); err != nil || string(got[:]) != "ok" {
		t.Fatalf("sibling stream after reset = %q, %v", got, err)
	}
}

func openWasmYamuxStream(t *testing.T, client, server *yamux.Session) (*yamux.Stream, *yamux.Stream) {
	t.Helper()
	type openResult struct {
		stream *yamux.Stream
		err    error
	}
	opened := make(chan openResult, 1)
	go func() {
		stream, err := client.OpenStream(t.Context())
		opened <- openResult{stream: stream, err: err}
	}()
	peer, err := server.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	result := <-opened
	if result.err != nil {
		t.Fatal(result.err)
	}
	return result.stream, peer
}

type drainingCarrier struct {
	net.Conn
	lost chan struct{}
}

func (c drainingCarrier) TransportDone() <-chan struct{} { return c.lost }

func (c drainingCarrier) Close() error {
	// Drop the carrier as soon as both FINs release the Go connection.
	close(c.lost)
	return c.Conn.Close()
}

func TestSocketBufferedEOFOutlivesCarrier(t *testing.T) {
	for _, order := range []string{"drain", "listener_close_before_drain"} {
		t.Run(order, func(t *testing.T) {
			listener, queue := pipeListener(t)
			local, peer := net.Pipe()
			defer peer.Close()
			lost := make(chan struct{})
			queue(drainingCarrier{local, lost})
			conn := awaitSocket(t, listener.Call("accept"), nil)
			finishBufferedSocket(t, peer, conn, lost)
			if order == "listener_close_before_drain" {
				awaitSocket(t, listener.Call("close"), nil)
				awaitSocket(t, conn.Get("closed"), nil)
			}
			reader := conn.Get("readable").Call("getReader")
			chunk := awaitSocket(t, reader.Call("read"), nil)
			var payload [10]byte
			if chunk.Get("done").Bool() || js.CopyBytesToGo(payload[:], chunk.Get("value")) != len(payload) || string(payload[:]) != "last bytes" {
				t.Fatal("lost buffered data after both halves finished")
			}
			if !awaitSocket(t, reader.Call("read"), nil).Get("done").Bool() {
				t.Fatal("expected clean EOF")
			}
			awaitSocket(t, conn.Get("closed"), nil)
		})
	}
}

func finishBufferedSocket(t *testing.T, peer net.Conn, conn js.Value, lost <-chan struct{}) {
	t.Helper()
	if err := peer.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Write([]byte("last bytes")); err != nil {
		t.Fatal(err)
	}
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	awaitSocket(t, conn.Get("writable").Call("close"), nil)
	select {
	case <-lost:
	case <-time.After(3 * time.Second):
		t.Fatal("finished socket retained its transport until the first read")
	}
}

func TestListenerCloseReleasesQueuedSocket(t *testing.T) {
	listener, queue := pipeListener(t)
	local, peer := net.Pipe()
	defer peer.Close()
	if err := peer.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	queue(local)
	if _, err := peer.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
	awaitSocket(t, listener.Call("close"), nil)
	if !awaitSocket(t, listener.Call("accept"), nil).IsNull() {
		t.Fatal("closed listener delivered a queued socket")
	}
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("queued peer read after listener shutdown = %v, want EOF", err)
	}
}

func TestSocketCarrierLossBeforeAccept(t *testing.T) {
	listener, queue := pipeListener(t)
	local, peer := net.Pipe()
	lost := make(chan struct{})
	queue(pipeCarrier{local, lost})
	close(lost)
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}

	// A dead, undelivered stream must not consume the sole backlog slot.
	next, client := net.Pipe()
	defer client.Close()
	queue(next)
	if err := client.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	conn := awaitSocket(t, listener.Call("accept"), nil)
	reader := conn.Get("readable").Call("getReader")
	chunk := awaitSocket(t, reader.Call("read"), nil)
	if chunk.Get("done").Bool() || chunk.Get("value").Index(0).Int() != 42 {
		t.Fatal("accept did not preserve the next stream's buffered data")
	}
}

func TestSocketReadWindowPartialCredit(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	conn := acceptPipeSocket(t, local)
	if err := peer.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Write(make([]byte, maxConnReadWindow-1)); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetWriteDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := peer.Write([]byte{1, 2}); n != 1 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write with one byte of credit = (%d, %v), want (1, deadline exceeded)", n, err)
	}
	reader := conn.Get("readable").Call("getReader")
	awaitSocket(t, reader.Call("read"), nil)
	if err := peer.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Write([]byte{2}); err != nil {
		t.Fatalf("read did not restore credit: %v", err)
	}
}

func TestSocketWriteAdmission(t *testing.T) {
	for _, tc := range []struct {
		name  string
		count int
		size  int
	}{
		{"requests", 64, 1},
		{"bytes", 1, 256 * 1024},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, peer := net.Pipe()
			defer peer.Close()
			if err := peer.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			conn := acceptPipeSocket(t, local)
			// Bypass WritableStream's serialization to exercise concurrent bridge callers.
			bridge := conn.Get("_bridge")
			listenerID, id := conn.Get("_listener").Get("id"), conn.Get("id")
			chunk := js.Global().Get("Uint8Array").New(tc.size)
			var writes []any
			for i := range tc.count {
				chunk.SetIndex(0, i+1)
				writes = append(writes, bridge.Call("writeConn", listenerID, id, chunk))
			}
			// A partial read leaves the last request in flight. Its entire
			// reservation counts against the limit until Write returns.
			if tc.size > 1 {
				if _, err := peer.Read(make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
			}
			one := js.Global().Get("Uint8Array").New(1)
			awaitSocket(t, bridge.Call("writeConn", listenerID, id, one), errWriteBufferFull)
			writes = append(writes, bridge.Call("closeWriteConn", listenerID, id))
			awaitSocket(t, bridge.Call("writeConn", listenerID, id, one), errSocketWriteClosed)
			if tc.size == 1 {
				data := make([]byte, tc.count)
				if _, err := io.ReadFull(peer, data); err != nil {
					t.Fatal(err)
				}
				for i, b := range data {
					if int(b) != i+1 {
						t.Fatalf("byte %d = %d, want %d", i, b, i+1)
					}
				}
			} else if _, err := io.CopyN(io.Discard, peer, int64(tc.size-1)); err != nil {
				t.Fatal(err)
			}
			awaitSocket(t, js.Global().Get("Promise").Call("all", writes), nil)
		})
	}
}

func TestSocketAbortBlockedWrite(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	conn := acceptPipeSocket(t, local)
	writer := conn.Get("writable").Call("getWriter")
	write := writer.Call("write", js.Global().Get("Uint8Array").New(2))
	results := js.Global().Get("Promise").Call("allSettled", []any{write})
	if err := peer.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// Reading just the first byte leaves the transport write in flight.
	if _, err := io.ReadFull(peer, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	awaitSocket(t, writer.Call("abort"), nil)
	if awaitSocket(t, results, nil).Index(0).Get("status").String() != "rejected" {
		t.Fatal("blocked write succeeded after abort")
	}
	awaitSocket(t, conn.Get("closed"), nil)
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("read after abort = %v, want EOF", err)
	}
}

func acceptPipeSocket(t *testing.T, transport net.Conn) js.Value {
	t.Helper()
	l, queue := pipeListener(t)
	queue(transport)
	return awaitSocket(t, l.Call("accept"), nil)
}

func pipeListener(t *testing.T) (js.Value, func(net.Conn)) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	listener := &socketListener{
		ctx: ctx, cancel: cancel, acceptSlots: make(chan struct{}, 1), conns: make(map[uint64]*socketConn),
	}
	c := &browserConnector{listeners: make(map[uint64]*socketListener)}
	bridge := map[string]any{
		"openListener": js.FuncOf(func(_ js.Value, args []js.Value) any {
			listener.id = uint64(args[0].Int())
			c.listeners[listener.id] = listener
			listener.callbacks = args[2]
			return nil
		}),
		"closeListener":  js.FuncOf(c.closeListener),
		"acceptAck":      js.FuncOf(c.acceptAck),
		"readCredit":     js.FuncOf(c.readCredit),
		"writeConn":      js.FuncOf(c.writeConn),
		"closeWriteConn": js.FuncOf(c.closeWriteConn),
		"closeConn":      js.FuncOf(c.closeConn),
	}
	t.Cleanup(func() {
		c.shutdownListener(listener, "")
		js.Global().Delete("portalTunnel")
		for _, fn := range bridge {
			fn.(js.Func).Release()
		}
	})
	installPortalSockets(bridge)
	options := map[string]any{"relayURL": "https://localhost"}
	l := awaitSocket(t, js.Global().Get("portalTunnel").Call("listen", options), nil)
	return l, func(transport net.Conn) {
		t.Helper()
		select {
		case listener.acceptSlots <- struct{}{}:
		case <-time.After(3 * time.Second):
			t.Fatal("accept backlog remained full")
		}
		if !c.acceptSocket(listener, transport) {
			t.Fatal("pipe listener closed before accept")
		}
	}
}

func awaitSocket(t *testing.T, promise js.Value, wantErr error) js.Value {
	t.Helper()
	settled := make(chan js.Value, 1)
	result := js.FuncOf(func(_ js.Value, args []js.Value) any {
		settled <- args[0].Index(0)
		return nil
	})
	defer result.Release()
	js.Global().Get("Promise").Call("allSettled", []any{promise}).Call("then", result)
	select {
	case outcome := <-settled:
		if outcome.Get("status").String() == "rejected" {
			message := outcome.Get("reason").Get("message").String()
			if wantErr == nil || !strings.Contains(message, wantErr.Error()) {
				t.Fatalf("socket promise rejected with %q, want %v", message, wantErr)
			}
		} else if wantErr != nil {
			t.Fatalf("socket promise fulfilled, want %v", wantErr)
		}
		return outcome.Get("value")
	case <-time.After(3 * time.Second):
		t.Fatal("socket promise did not settle")
		return js.Undefined()
	}
}
