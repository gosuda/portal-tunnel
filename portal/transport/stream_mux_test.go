package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	legacy "github.com/hashicorp/yamux"
	"github.com/libp2p/go-yamux/v5"

	"github.com/gosuda/portal-tunnel/v2/types"
)

func TestReverseMuxAuthenticatesEveryStream(t *testing.T) {
	relay, connector := newReverseMuxPair(t)
	accepted := make(chan net.Conn, 1)
	authorized := make(chan string, 2)
	serverErr := make(chan error, 1)
	serveAuthenticatingMux(relay, accepted, authorized, serverErr)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if conn, err := connector.Open(ctx, "stale-capability"); conn != nil || !errors.Is(err, &types.APIRequestError{Code: types.APIErrorCodeUnauthorized}) {
		t.Fatalf("Open() with stale capability = (%v, %v), want unauthorized", conn, err)
	}
	current, err := connector.Open(ctx, "current-capability")
	if err != nil {
		t.Fatalf("Open() with current capability error = %v", err)
	}
	defer current.Close()

	serverConn := <-accepted
	defer serverConn.Close()
	if err := <-serverErr; err != nil {
		t.Fatalf("Accept() error = %v", err)
	}
	for _, want := range []string{"stale-capability", "current-capability"} {
		if got := <-authorized; got != want {
			t.Fatalf("authorized capability = %q, want %q", got, want)
		}
	}
}

func serveAuthenticatingMux(relay *ReverseMux, accepted chan<- net.Conn, authorized chan<- string, serverErr chan<- error) {
	go func() {
		for {
			conn, capability, err := relay.Accept()
			if err != nil {
				serverErr <- err
				return
			}
			authorized <- capability
			acceptedCapability := capability == "current-capability"
			if err := ConfirmReverseStream(conn, acceptedCapability); err != nil {
				_ = conn.Close()
				serverErr <- err
				return
			}
			if !acceptedCapability {
				_ = conn.Close()
				continue
			}
			accepted <- conn
			serverErr <- nil
			return
		}
	}()
}

func newReverseMuxPair(t *testing.T) (*ReverseMux, *ReverseMux) {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	server, err := yamux.Server(serverConn, ReverseMuxConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewMuxClient(clientConn, ReverseMuxConfig())
	if err != nil {
		_ = server.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = server.Close()
		_ = client.Close()
	})
	return &ReverseMux{session: &MuxSession{Session: server, opening: make(chan struct{}, 1)}}, &ReverseMux{session: client}
}

func TestOpenYamuxStreamCancellation(t *testing.T) {
	for _, tc := range []struct {
		name             string
		backlog, pending int
	}{
		{"full SYN backlog", 1, 1},
		// The initial RTT ping blocks on the pipe, leaving 64 queue slots.
		{"full send queue", 128, 64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				local, remote := net.Pipe()
				defer remote.Close()
				cfg := ReverseMuxConfig()
				cfg.AcceptBacklog = tc.backlog
				client, err := NewMuxClient(local, cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				synctest.Wait()
				var sibling *yamux.Stream
				for i := range tc.pending {
					stream, err := client.OpenStream(t.Context())
					if err != nil {
						t.Fatal(err)
					}
					if i == 0 {
						sibling = stream
					}
				}

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				result := make(chan error, 1)
				go func() {
					_, err := client.OpenYamuxStream(ctx)
					result <- err
				}()
				synctest.Wait()
				cancel()
				synctest.Wait()
				select {
				case err := <-result:
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("open returned %v, want cancellation", err)
					}
				default:
					t.Fatal("open still blocked after cancellation")
				}

				server, err := yamux.Server(remote, ReverseMuxConfig(), nil)
				if err != nil {
					t.Fatal(err)
				}
				defer server.Close()
				peer, err := server.AcceptStream()
				if err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if got := client.NumStreams(); got != tc.pending {
					t.Fatalf("after queue drained: %d streams, want %d", got, tc.pending)
				}
				if _, err := sibling.Write([]byte("x")); err != nil {
					t.Fatal(err)
				}
				var b [1]byte
				if _, err := io.ReadFull(peer, b[:]); err != nil || b[0] != 'x' {
					t.Fatalf("sibling read: %q, %v", b, err)
				}
			})
		})
	}
}

func TestReverseMuxHalfClosePreservesResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay, connector := newReverseMuxPair(t)
		conn, peer := halfClosedRequest(t, relay, connector)
		abandoned, parked := openReverseMuxStream(t.Context(), t, relay, connector)
		defer parked.Close() // Never read the FIN on the parked stream.
		if err := abandoned.(HalfCloseConn).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		for i := range 3 {
			time.Sleep(2 * time.Minute)
			if _, err := peer.Write([]byte{byte(i)}); err != nil {
				t.Fatal(err)
			}
			var got [1]byte
			if _, err := io.ReadFull(conn, got[:]); err != nil || got[0] != byte(i) {
				t.Fatalf("response chunk %d: got %v, %v", i, got, err)
			}
		}
		if connector.session.NumStreams() != 1 || relay.session.NumStreams() != 1 {
			t.Fatal("idle half-closed stream retained alongside active response")
		}
		_ = peer.Close()
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("response ended with %v, want EOF", err)
		}
	})
}

func halfClosedRequest(t *testing.T, relay, connector *ReverseMux) (net.Conn, net.Conn) {
	t.Helper()
	conn, peer := openReverseMuxStream(t.Context(), t, relay, connector)
	t.Cleanup(func() { _ = conn.Close(); _ = peer.Close() })
	if _, err := io.WriteString(conn, "request"); err != nil {
		t.Fatal(err)
	}
	if err := conn.(HalfCloseConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if data, err := io.ReadAll(peer); err != nil || string(data) != "request" {
		t.Fatalf("half-closed request: %q, %v", data, err)
	}
	return conn, peer
}

func TestReverseMuxProbeReset(t *testing.T) {
	relay, connector := newReverseMuxPair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	conn, peer := openReverseMuxStream(ctx, t, relay, connector)
	defer conn.Close()
	defer peer.Close()
	sibling, siblingPeer := openReverseMuxStream(ctx, t, relay, connector)
	defer sibling.Close()
	defer siblingPeer.Close()
	prober := conn.(interface{ ProbeReset() bool })

	const held = "held behind the probe"
	if _, err := io.WriteString(peer, held); err != nil {
		t.Fatal(err)
	}
	if prober.ProbeReset() {
		t.Fatal("probe reported a reset before the peer reset the stream")
	}
	got := make([]byte, len(held))
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != held {
		t.Fatalf("buffered data after probe = %q, %v; want %q", got, err, held)
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}

	if err := peer.(*reverseMuxConn).Reset(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !prober.ProbeReset() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !prober.ProbeReset() {
		t.Fatal("probe did not report the reset stream")
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, yamux.ErrStreamReset) {
		t.Fatalf("reset stream read error = %v, want stream reset", err)
	}

	if _, err := io.WriteString(sibling, "sibling"); err != nil {
		t.Fatal(err)
	}
	var one [7]byte
	if err := siblingPeer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(siblingPeer, one[:]); err != nil || string(one[:]) != "sibling" {
		t.Fatalf("sibling stream after reset = %q, %v", one, err)
	}
}

func TestReverseMuxClosePreservesBufferedLegacyResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, remote := net.Pipe()
		server, err := legacy.Server(remote, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		client, err := NewMuxClient(local, ReverseMuxConfig())
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		conn, err := client.OpenYamuxStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		peer, err := server.AcceptStream()
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		const reply = "response before peer FIN"
		if _, err := io.WriteString(conn, reply); err != nil {
			t.Fatal(err)
		}
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
		// Let the legacy reader process all control frames before the
		// application consumes any buffered response bytes.
		synctest.Wait()
		got, err := io.ReadAll(peer)
		if err != nil || string(got) != reply {
			t.Fatalf("legacy response = %q, %v; want %q and EOF", got, err, reply)
		}
	})
}

func TestReverseMuxPeerFINBoundsStalledUpload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay, connector := newReverseMuxPair(t)
		closed, stalled := openReverseMuxStream(t.Context(), t, relay, connector)
		defer stalled.Close()
		written := make(chan error, 1)
		go func() {
			_, err := stalled.Write(make([]byte, 1<<20))
			written <- err
		}()
		if _, err := io.ReadFull(closed, make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		if err := closed.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := stalled.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("response ended with %v, want FIN", err)
		}

		time.Sleep(6 * time.Minute)
		select {
		case err := <-written:
			if err == nil {
				t.Fatal("abandoned upload completed")
			}
		default:
			t.Fatal("writer remained blocked beyond the half-close idle timeout")
		}
	})
}

func TestReverseMuxAbortUnblocksPeerBeyondWindow(t *testing.T) {
	relay, connector := newReverseMuxPair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	conn, peer := openReverseMuxStream(ctx, t, relay, connector)
	defer peer.Close()
	written := make(chan error, 1)
	go func() {
		_, err := peer.Write(make([]byte, 1<<20))
		written <- err
	}()
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	AbortReverseStream(conn)
	select {
	case err := <-written:
		if err == nil {
			t.Fatal("peer finished an abandoned upload")
		}
	case <-ctx.Done():
		t.Fatal("peer remained blocked after stream abort")
	}
}

func TestReverseMuxFullCloseCannotBeReopenedByDeadline(t *testing.T) {
	relay, connector := newReverseMuxPair(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	conn, peer := openReverseMuxStream(ctx, t, relay, connector)
	defer conn.Close()
	defer peer.Close()
	verifyFullCloseInterruptsRead(ctx, t, conn)
}

func openReverseMuxStream(ctx context.Context, t *testing.T, relay *ReverseMux, connector *ReverseMux) (net.Conn, net.Conn) {
	t.Helper()
	accepted := make(chan net.Conn, 1)
	errs := make(chan error, 1)
	go func() {
		conn, _, err := relay.Accept()
		if err != nil {
			errs <- err
			return
		}
		accepted <- conn
		errs <- ConfirmReverseStream(conn, true)
	}()
	conn, err := connector.Open(ctx, "test")
	if err != nil {
		t.Fatal(err)
	}
	peer := <-accepted
	if err := <-errs; err != nil {
		t.Fatal(err)
	}
	return conn, peer
}

func verifyFullCloseInterruptsRead(ctx context.Context, t *testing.T, conn net.Conn) {
	t.Helper()
	readDone := make(chan error, 1)
	go func() { _, err := conn.Read(make([]byte, 1)); readDone <- err }()
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Time{})
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("closed stream read succeeded")
		}
	case <-ctx.Done():
		t.Fatal("full close failed to interrupt read")
	}
}
