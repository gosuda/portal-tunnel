package sdk

import (
	"bufio"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestProxyConnectionAnswers503WhenOriginIsDown(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for a free origin port: %v", err)
	}
	closedOrigin := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatalf("close origin listener: %v", err)
	}

	visitor, relay := net.Pipe()
	defer visitor.Close()
	proxied := make(chan error, 1)
	go func() { proxied <- proxyConnection(t.Context(), closedOrigin, relay) }()

	response, err := http.ReadResponse(bufio.NewReader(visitor), nil)
	if err != nil {
		t.Fatalf("read response for a down origin: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusServiceUnavailable)
	}
	if err := <-proxied; err != nil {
		t.Fatalf("proxyConnection returned %v, want nil", err)
	}
}

// The relay frees a visitor's place when the visitor is gone, so a full proxy
// must make room for a new visitor. It ends a connection whose relay side has
// ended first, a request stuck at the local service only after that, and never
// one that waits on its visitor.
func TestFullProxyEndsAbandonedConnectionsFirst(t *testing.T) {
	const limit = 3
	var active proxiedConns
	ended := make(map[*proxiedConn]bool)
	open := func() (*proxiedConn, net.Conn) {
		relay, visitor := net.Pipe()
		t.Cleanup(func() { _ = relay.Close(); _ = visitor.Close() })
		conn := newProxiedConn(relay, nil)
		conn.end = func() { ended[conn] = true }
		return conn, visitor
	}
	read := func(conn *proxiedConn) <-chan error {
		result := make(chan error, 1)
		go func() { _, err := conn.Read(make([]byte, 1)); result <- err }()
		return result
	}

	idle, _ := open()
	read(idle)
	for deadline := time.Now().Add(3 * time.Second); idle.awaySince.Load() != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a waiting read did not mark its connection as in use")
		}
	}
	uploading, sender := open()
	received := read(uploading)
	if _, err := sender.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := <-received; err != nil {
		t.Fatal(err)
	}
	gone, visitor := open()
	_ = visitor.Close()
	if err := <-read(gone); err == nil {
		t.Fatal("read from a closed relay connection succeeded")
	}
	for _, conn := range []*proxiedConn{idle, uploading, gone} {
		if !active.add(conn, limit) {
			t.Fatal("connection below the limit was refused")
		}
	}

	uploading.awaySince.Store(int64(time.Since(proxyStart) - time.Hour))
	next, _ := open()
	if !active.add(next, limit) || !ended[gone] || ended[uploading] {
		t.Fatal("a full proxy did not first end the connection whose visitor is gone")
	}
	last, _ := open()
	if !active.add(last, limit) || !ended[uploading] {
		t.Fatal("a full proxy did not end a request stuck at the local service")
	}
	if refused, _ := open(); active.add(refused, limit) {
		t.Fatal("a full proxy accepted a connection with nothing to end")
	}
	if ended[idle] || ended[next] || ended[last] {
		t.Fatal("a full proxy ended a connection that waits on its visitor or is new")
	}
}
