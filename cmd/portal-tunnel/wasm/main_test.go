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

func acceptPipeSocket(t *testing.T, transport net.Conn) js.Value {
	t.Helper()
	c := &browserConnector{conns: make(map[uint64]*socketConn)}
	listener := &socketListener{conns: make(map[uint64]*socketConn)}
	bridge := map[string]any{
		"openListener": js.FuncOf(func(_ js.Value, args []js.Value) any {
			listener.callbacks = args[2]
			return map[string]any{}
		}),
		"acceptAck":  js.FuncOf(c.acceptAck),
		"readCredit": js.FuncOf(c.readCredit),
		"writeConn":  js.FuncOf(c.writeConn),
		"closeConn":  js.FuncOf(c.closeConn),
	}
	t.Cleanup(func() {
		js.Global().Delete("portalTunnel")
		for _, fn := range bridge {
			fn.(js.Func).Release()
		}
	})
	installPortalSockets(bridge)
	options := map[string]any{"relayURL": "https://localhost"}
	l := awaitSocket(t, js.Global().Get("portalTunnel").Call("listen", options), nil)
	ctx, cancel := context.WithCancel(t.Context())
	sc := &socketConn{
		id: 1, listener: listener, conn: transport, ctx: ctx, cancel: cancel,
		creditSignal: make(chan struct{}, 1), writeSignal: make(chan struct{}, 1),
	}
	if !c.registerSocketConn(listener, sc) {
		cancel()
		t.Fatal("pipe listener closed before accept")
	}
	t.Cleanup(func() { c.closeSocketConn(sc, false) })
	listener.callbacks.Call("onAccept", 1, "", "", sc.useTLS)
	go c.runConnReadLoop(sc)
	go c.runConnWriteLoop(sc)
	return awaitSocket(t, l.Call("accept"), nil)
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
