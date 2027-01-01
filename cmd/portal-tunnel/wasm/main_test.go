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
		"closeListener": js.FuncOf(c.closeListener),
		"acceptAck":     js.FuncOf(c.acceptAck),
		"readCredit":    js.FuncOf(c.readCredit),
		"writeConn":     js.FuncOf(c.writeConn),
		"closeConn":     js.FuncOf(c.closeConn),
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
		ctx, cancel := context.WithCancel(listener.ctx)
		sc := &socketConn{
			id: c.nextConnID.Add(1), listener: listener, conn: transport, ctx: ctx, cancel: cancel,
			creditSignal: make(chan struct{}, 1), writeSignal: make(chan struct{}, 1),
		}
		if !c.registerSocketConn(sc) {
			cancel()
			t.Fatal("pipe listener closed before accept")
		}
		listener.callbacks.Call("onAccept", float64(sc.id), sc.useTLS)
		go c.runConnReadLoop(sc)
		go c.runConnWriteLoop(sc)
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
