package e2e_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/gosuda/portal-tunnel/v2/portal"
)

func startQUICRelay(t *testing.T, ctx context.Context) (*portal.Server, string) {
	t.Helper()
	port := harnessPort(t, "127.0.0.1")
	leasePort := harnessPort(t, "127.0.0.1")
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	relay, err := portal.NewServer(portal.ServerConfig{PortalURL: "https://" + addr, StateDir: t.TempDir(), SNIListenAddr: addr, SNIPort: port, MinPort: leasePort, MaxPort: leasePort})
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.SetTransportPolicy(true, 0, false, 0); err != nil {
		t.Fatal(err)
	}
	if err := relay.Start(ctx, relayHandler(relay, nil)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := relay.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
		if err := relay.Wait(); err != nil {
			t.Error(err)
		}
	})
	return relay, addr
}

func dialQUICFrom(t *testing.T, ctx context.Context, addr, sourceIP string) *quic.Conn {
	t.Helper()
	server, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(sourceIP)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udpConn.Close() })
	dialCtx, dialCancel := context.WithTimeout(ctx, 3*time.Second)
	defer dialCancel()
	peer, err := quic.Dial(dialCtx, udpConn, server, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"portal-tunnel"}}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.CloseWithError(0, "test complete") })
	return peer
}

// Handshakes can complete out of dial order. With one peer over the limit,
// any peer can be rejected, but all the others must remain pending.
func requireOneBoundRejection(t *testing.T, peers []*quic.Conn) []*quic.Conn {
	t.Helper()
	closed := make(chan int, len(peers))
	for i, peer := range peers {
		context.AfterFunc(peer.Context(), func() { closed <- i })
	}

	var rejected int
	select {
	case rejected = <-closed:
		if !isBoundRejection(peers[rejected]) {
			t.Fatalf("connection %d closed for another reason than the pending-auth bound: %v", rejected, context.Cause(peers[rejected].Context()))
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("all %d connections remained open", len(peers))
	}
	select {
	case i := <-closed:
		t.Fatalf("connection %d also closed after rejection of %d: %v", i, rejected, context.Cause(peers[i].Context()))
	case <-time.After(500 * time.Millisecond):
	}
	return slices.Delete(peers, rejected, rejected+1)
}

// isBoundRejection reports whether the relay closed the connection for
// lack of pending-auth capacity, rather than the connection timing out or
// failing another way after admission. The busy and timeout paths share
// close code 1 (see runQUICBackhaulListener and handleQUICBackhaulConn in
// portal/server.go), so the reason has to carry the distinction. Match the
// stable concept word instead of the full sentence, so rewording the
// sentence alone cannot flip the classification without changing behavior.
func isBoundRejection(conn *quic.Conn) bool {
	_, err := conn.OpenStreamSync(context.Background())
	var appErr *quic.ApplicationError
	if !errors.As(err, &appErr) {
		return false
	}
	return appErr.Remote && appErr.ErrorCode == 1 && strings.Contains(appErr.ErrorMessage, "busy")
}

func shutdownRelayAndAssertClosed(t *testing.T, relay *portal.Server, peers []*quic.Conn) {
	t.Helper()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer shutdownCancel()
	if err := relay.Shutdown(shutdownCtx); err != nil {
		t.Fatal(err)
	}
	if err := relay.Wait(); err != nil {
		t.Fatal(err)
	}
	for i, peer := range peers {
		select {
		case <-peer.Context().Done():
		case <-shutdownCtx.Done():
			t.Fatalf("shutdown left pending connection %d open", i)
		}
	}
}

func TestQUICPendingAuthenticationBoundAndShutdown(t *testing.T) {
	requireLoopbackAlias(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	relay, addr := startQUICRelay(t, ctx)

	// Stay within the four-per-source cap so only the global bound can reject.
	peers := make([]*quic.Conn, 65)
	for i := range peers {
		peers[i] = dialQUICFrom(t, ctx, addr, fmt.Sprintf("127.0.0.%d", 1+i/4))
		if i == 1 {
			stream, err := peers[i].OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := stream.Write([]byte(`{"access_token":"`)); err != nil {
				t.Fatal(err)
			}
		}
	}
	held := requireOneBoundRejection(t, peers)
	shutdownRelayAndAssertClosed(t, relay, held)
}

func TestQUICPendingAuthPerSourceBoundAndTimeoutRelease(t *testing.T) {
	t.Parallel()
	requireLoopbackAlias(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, addr := startQUICRelay(t, ctx)

	peers := make([]*quic.Conn, 5)
	for i := range peers {
		peers[i] = dialQUICFrom(t, ctx, addr, "127.0.0.1")
	}
	held := requireOneBoundRejection(t, peers)
	other := dialQUICFrom(t, ctx, addr, "127.0.0.2")
	select {
	case <-other.Context().Done():
		t.Fatalf("another source was rejected under its own cap: %v", context.Cause(other.Context()))
	case <-time.After(500 * time.Millisecond):
	}
	for i, peer := range held {
		select {
		case <-peer.Context().Done():
		case <-time.After(6 * time.Second):
			t.Fatalf("authentication timeout left held connection %d open", i)
		}
		if isBoundRejection(peer) {
			t.Fatal("the per-source bound rejected more than one of five connections")
		}
	}
	reacquired := dialQUICFrom(t, ctx, addr, "127.0.0.1")
	select {
	case <-reacquired.Context().Done():
		t.Fatalf("released source could not reacquire a slot: %v", context.Cause(reacquired.Context()))
	case <-time.After(500 * time.Millisecond):
	}
}
