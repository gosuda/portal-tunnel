package transport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gosuda/portal-tunnel/v2/types"
)

func TestReserveOfferCommitsProtocolAckBeforeClaimMarker(t *testing.T) {
	relay := NewReversePool(time.Minute, 1)
	t.Cleanup(relay.Close)
	server, client := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })

	ack := startReserveAckReader(t, client)
	reservation, err := relay.ReserveOffer(server)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	claimed := startReserveClaim(ctx, t, relay)
	commitReserveOffer(t, server, reservation)
	verifyReserveAckClaim(t, client, ack, claimed)
}

func startReserveAckReader(t *testing.T, client net.Conn) <-chan byte {
	t.Helper()
	ack := make(chan byte, 1)
	go func() {
		var value [1]byte
		_, _ = client.Read(value[:])
		ack <- value[0]
	}()
	return ack
}

func startReserveClaim(ctx context.Context, t *testing.T, relay *ReversePool) <-chan net.Conn {
	t.Helper()
	claimed := make(chan net.Conn, 1)
	go func() {
		conn, err := relay.Acquire(ctx)
		if err == nil {
			_ = WriteTLSStart(conn, [16]byte{}, time.Time{})
		}
		claimed <- conn
	}()
	return claimed
}

func commitReserveOffer(t *testing.T, server net.Conn, reservation *offerReservation) {
	t.Helper()
	if _, err := server.Write([]byte{7}); err != nil {
		t.Fatal(err)
	}
	if err := reservation.Commit(); err != nil {
		t.Fatal(err)
	}
}

func verifyReserveAckClaim(t *testing.T, client net.Conn, ack <-chan byte, claimed <-chan net.Conn) {
	t.Helper()
	if got := <-ack; got != 7 {
		t.Fatalf("protocol acknowledgement = %d", got)
	}
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	var frame [1 + types.TLSBindingSize]byte
	if _, err := io.ReadFull(client, frame[:]); err != nil {
		t.Fatalf("read claim frame: %v", err)
	}
	if frame[0] != types.ReverseMarkerTLSStart {
		t.Fatalf("claim marker = %d", frame[0])
	}
	conn := <-claimed
	if conn == nil {
		t.Fatal("accepted offer was not acquired")
	}
	_ = conn.Close()
}

func TestTLSBindingFramingRoundTrip(t *testing.T) {
	relay := NewReversePool(time.Minute, 1)
	t.Cleanup(relay.Close)
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close() })
	offerTLSBindingFramingRoundTrip(t, relay, serverConn)

	binding := [16]byte{
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
		0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
	}
	claimed, claimErr := startBindingClaim(t, relay, binding)
	verifyBindingRoundTrip(t, clientConn, binding, claimed, claimErr)
}

func offerTLSBindingFramingRoundTrip(t *testing.T, relay *ReversePool, serverConn net.Conn) {
	t.Helper()
	if err := relay.Offer(serverConn); err != nil {
		t.Fatal(err)
	}
}

func startBindingClaim(t *testing.T, relay *ReversePool, binding [16]byte) (<-chan net.Conn, <-chan error) {
	t.Helper()
	claimed := make(chan net.Conn, 1)
	claimErr := make(chan error, 1)
	go func() {
		conn, err := relay.Acquire(context.Background())
		if err != nil {
			claimErr <- err
			return
		}
		if err := WriteTLSStart(conn, binding, time.Time{}); err != nil {
			_ = conn.Close()
			claimErr <- err
			return
		}
		claimed <- conn
	}()
	return claimed, claimErr
}

func verifyBindingRoundTrip(t *testing.T, clientConn net.Conn, binding [16]byte, claimed <-chan net.Conn, claimErr <-chan error) {
	t.Helper()
	gotBinding, err := ReadStart(context.Background(), clientConn, time.Second)
	if err != nil {
		t.Fatalf("RunSession: %v", err)
	}
	if !bytes.Equal(gotBinding, binding[:]) {
		t.Fatalf("session binding = %#x, want %#x", gotBinding, binding[:])
	}
	select {
	case conn := <-claimed:
		_ = conn.Close()
	case err := <-claimErr:
		t.Fatalf("Claim: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("Claim did not complete")
	}
}

func TestReversePoolCloseReleasesAllAcquirers(t *testing.T) {
	pool := NewReversePool(time.Minute, 1)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	results := make(chan error, 8)
	for range cap(results) {
		go func() {
			_, err := pool.Acquire(ctx)
			results <- err
		}()
	}
	pool.Close()
	for range cap(results) {
		if err := <-results; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Acquire after shutdown: %v", err)
		}
	}
}

func TestReversePoolCommittedReservationSurvivesConcurrentClose(t *testing.T) {
	_, _, peer, reservation, closed := setupReservationRace(t)
	if err := reservation.Commit(); err != nil {
		t.Fatalf("acknowledged reservation could not commit: %v", err)
	}
	reservation.Cancel()
	awaitPoolClosed(t, closed)
	if _, err := peer.Read(make([]byte, 1)); err == nil {
		t.Fatal("committed connection survived pool close")
	}
}

func TestReversePoolCanceledReservationSurvivesConcurrentClose(t *testing.T) {
	_, conn, _, reservation, closed := setupReservationRace(t)
	reservation.Cancel()
	reservation.Cancel()
	awaitPoolClosed(t, closed)
	if err := conn.SetDeadline(time.Now()); err != nil {
		t.Fatalf("cancellation closed caller-owned connection: %v", err)
	}
}

func setupReservationRace(t *testing.T) (*ReversePool, net.Conn, net.Conn, *offerReservation, chan struct{}) {
	t.Helper()
	pool := NewReversePool(time.Minute, 1)
	conn, peer := net.Pipe()
	t.Cleanup(func() { _ = conn.Close() })
	t.Cleanup(func() { _ = peer.Close() })
	reservation, err := pool.ReserveOffer(conn)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() { pool.Close(); close(closed) }()
	if _, err := pool.Acquire(t.Context()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Acquire during shutdown: %v, want net.ErrClosed", err)
	}
	return pool, conn, peer, reservation, closed
}

func awaitPoolClosed(t *testing.T, closed <-chan struct{}) {
	t.Helper()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close did not finish after reservation resolution")
	}
}

func TestReversePoolAcquireTransfersUnframedConnection(t *testing.T) {
	pool := NewReversePool(time.Minute, 1)
	defer pool.Close()
	conn, peer := net.Pipe()
	defer peer.Close()
	offerUnframedConnection(t, pool, conn)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	acquired := acquireUnframedConnection(ctx, t, pool, conn)
	defer acquired.Close()
	pool.Close()
	verifyUnframedPayload(t, acquired, peer)
}

func offerUnframedConnection(t *testing.T, pool *ReversePool, conn net.Conn) {
	t.Helper()
	if err := pool.Offer(conn); err != nil {
		t.Fatal(err)
	}
}

func acquireUnframedConnection(ctx context.Context, t *testing.T, pool *ReversePool, want net.Conn) net.Conn {
	t.Helper()
	acquired, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if acquired != want {
		t.Fatal("Acquire wrapped the connection")
	}
	return acquired
}

func verifyUnframedPayload(t *testing.T, acquired net.Conn, peer net.Conn) {
	t.Helper()
	written := make(chan error, 1)
	go func() { _, err := acquired.Write([]byte("payload")); written <- err }()
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	got := make([]byte, len("payload"))
	if _, err := io.ReadFull(peer, got); err != nil || string(got) != "payload" {
		t.Fatalf("acquired data = %q, %v", got, err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
}

func TestReserveOfferLeavesRejectedConnectionWithCaller(t *testing.T) {
	relay := NewReversePool(time.Minute, 1)
	t.Cleanup(relay.Close)
	firstServer, firstClient := net.Pipe()
	t.Cleanup(func() { _ = firstClient.Close() })
	if err := relay.Offer(firstServer); err != nil {
		t.Fatal(err)
	}

	server, client := net.Pipe()
	t.Cleanup(func() { _ = server.Close(); _ = client.Close() })
	if _, err := relay.ReserveOffer(server); err == nil {
		t.Fatal("full queue accepted another connection")
	}
	written := make(chan error, 1)
	go func() {
		_, err := server.Write([]byte{9})
		written <- err
	}()
	var value [1]byte
	if _, err := client.Read(value[:]); err != nil || value[0] != 9 {
		t.Fatalf("rejected connection ownership = %d, %v", value[0], err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
}

func TestAcquireAfterCloseFailsWithNetErrClosed(t *testing.T) {
	relay := NewReversePool(time.Minute, 1)
	relay.Close()

	conn, err := relay.Acquire(context.Background())
	if conn != nil {
		t.Fatal("Claim() after Close() returned a connection")
	}
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Claim() after Close() error = %v, want net.ErrClosed", err)
	}
}

func TestReversePoolPauseDropsIdleConnectionsAndRefusesOffers(t *testing.T) {
	pool := NewReversePool(0, 2)
	t.Cleanup(pool.Close)
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = remote.Close() })
	if err := pool.Offer(local); err != nil {
		t.Fatal(err)
	}
	pauseIdleConnections(t, pool, remote)
	refuseOfferWhilePaused(t, pool)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	resumeOfferAcquire(ctx, t, pool)
}

func pauseIdleConnections(t *testing.T, pool *ReversePool, remote net.Conn) {
	t.Helper()
	closeIdle := pool.Pause()
	if closeIdle == nil || pool.ReadyCount() != 0 {
		t.Fatalf("Pause left %d idle connections", pool.ReadyCount())
	}
	closeIdle()
	if _, err := remote.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("idle connection stayed open: %v", err)
	}
}

func refuseOfferWhilePaused(t *testing.T, pool *ReversePool) {
	t.Helper()
	refused, refusedRemote := net.Pipe()
	t.Cleanup(func() { _ = refusedRemote.Close() })
	if err := pool.Offer(refused); !errors.Is(err, errPoolPaused) {
		t.Fatalf("Offer() while paused = %v", err)
	}
	if _, err := refusedRemote.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("refused connection stayed open: %v", err)
	}
}

func resumeOfferAcquire(ctx context.Context, t *testing.T, pool *ReversePool) {
	t.Helper()
	pool.Resume()
	accepted, acceptedRemote := net.Pipe()
	t.Cleanup(func() { _ = acceptedRemote.Close() })
	if err := pool.Offer(accepted); err != nil {
		t.Fatalf("Offer() after Resume = %v", err)
	}
	if conn, err := pool.Acquire(ctx); err != nil || conn != accepted {
		t.Fatalf("Acquire() after Resume = %v, %v", conn, err)
	}
}

func TestReversePoolPauseBeatsAnOutstandingReservation(t *testing.T) {
	pool := NewReversePool(0, 2)
	t.Cleanup(pool.Close)
	local, remote := net.Pipe()
	t.Cleanup(func() {
		_ = local.Close()
		_ = remote.Close()
	})
	reservation, err := pool.ReserveOffer(local)
	if err != nil {
		t.Fatal(err)
	}
	pool.Pause()
	if err := reservation.Commit(); !errors.Is(err, errPoolPaused) {
		t.Fatalf("Commit() after Pause = %v", err)
	}
	if pool.ReadyCount() != 0 {
		t.Fatal("a paused pool parked a reserved connection")
	}
	reservation.Cancel()
}

func TestReversePoolTryAcquireSkipsBusyProbes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := NewReversePool(time.Second, 2)
		defer pool.Close()
		slow, blocked := net.Pipe()
		defer blocked.Close()
		fast, peer := net.Pipe()
		defer peer.Close()
		for _, c := range []net.Conn{slow, fast} {
			if err := pool.Offer(c); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(time.Second)
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		if c, err := pool.TryAcquire(ctx); c != nil || err != nil {
			t.Fatalf("busy pool must allow immediate replica fallback: %v, %v", c, err)
		}
		if err := peer.SetReadDeadline(time.Now().Add(time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		var marker [1]byte
		if _, err := io.ReadFull(peer, marker[:]); err != nil || marker[0] != types.ReverseMarkerKeepalive {
			t.Fatalf("healthy probe blocked by slow peer: %x, %v", marker, err)
		}
		synctest.Wait()
		c, err := pool.TryAcquire(ctx)
		if err != nil || c != fast {
			t.Fatalf("healthy connection unavailable: %v, %v", c, err)
		}
		_ = c.Close()
	})
}

func TestReversePoolKeepaliveReparksHealthyAndEvictsBroken(t *testing.T) {
	pool := NewReversePool(20*time.Millisecond, 2)
	t.Cleanup(pool.Close)

	goodLocal, goodRemote := net.Pipe()
	t.Cleanup(func() { _ = goodRemote.Close() })
	badLocal, badRemote := net.Pipe()
	_ = badRemote.Close()

	if err := pool.Offer(badLocal); err != nil {
		t.Fatal(err)
	}
	if err := pool.Offer(goodLocal); err != nil {
		t.Fatal(err)
	}

	seenKeepalive := make(chan byte, 1)
	go func() {
		var buf [1]byte
		if _, err := io.ReadFull(goodRemote, buf[:]); err == nil {
			seenKeepalive <- buf[0]
		}
	}()

	select {
	case marker := <-seenKeepalive:
		if marker != types.ReverseMarkerKeepalive {
			t.Fatalf("keepalive marker = %#x, want %#x", marker, types.ReverseMarkerKeepalive)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("did not observe idle keepalive frame")
	}

	for deadline := time.Now().Add(2 * time.Second); pool.ReadyCount() != 1; time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("ready count = %d, want 1 healthy connection after evicting broken peer", pool.ReadyCount())
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	acquired, err := pool.Acquire(ctx)
	if err != nil || acquired != goodLocal {
		t.Fatalf("Acquire() = %v, %v; want goodLocal", acquired, err)
	}
	_ = acquired.Close()
}

func TestReversePoolQUICStreamAcquirePauseAndFallback(t *testing.T) {
	t.Parallel()
	pool := NewReversePool(0, 8)
	t.Cleanup(pool.Close)

	server, client := newAuthTestConnections(t, quicBackhaulClientConfig(true))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	// Waiter parked before QUIC attaches must wake immediately on AttachQUIC.
	waiterDone := make(chan net.Conn, 1)
	go func() {
		conn, err := pool.Acquire(ctx)
		if err == nil {
			waiterDone <- conn
		}
	}()
	time.Sleep(10 * time.Millisecond)

	if err := pool.AttachQUIC(server); err != nil {
		t.Fatalf("AttachQUIC: %v", err)
	}
	if pool.ReadyCount() == 0 {
		t.Fatal("ReadyCount() = 0 with active QUIC connection")
	}

	var first net.Conn
	select {
	case first = <-waiterDone:
	case <-time.After(2 * time.Second):
		t.Fatal("parked Acquire waiter did not wake on AttachQUIC")
	}
	if err := WriteRawStart(first); err != nil {
		t.Fatal(err)
	}

	// Open 20 concurrent streams (> readyLimit 8) via Acquire and TryAcquire
	// with zero pre-offered TCP sockets.
	const burst = 20
	opened := make([]net.Conn, 0, burst+1)
	opened = append(opened, first)
	for i := range burst {
		var conn net.Conn
		var err error
		if i%2 == 0 {
			conn, err = pool.TryAcquire(ctx)
		} else {
			conn, err = pool.Acquire(ctx)
		}
		if err != nil || conn == nil {
			t.Fatalf("stream %d acquire = %v, %v", i, conn, err)
		}
		if err := WriteRawStart(conn); err != nil {
			t.Fatal(err)
		}
		opened = append(opened, conn)
	}

	for i := range burst + 1 {
		stream, err := client.AcceptStream(ctx)
		if err != nil {
			t.Fatalf("AcceptStream %d: %v", i, err)
		}
		peer := WrapQUICStream(client, stream)
		binding, err := ReadStart(ctx, peer, time.Second)
		if err != nil || binding != nil {
			t.Fatalf("ReadStart %d = %v, %v", i, binding, err)
		}
		_ = peer.Close()
		_ = opened[i].Close()
	}

	// Pause detaches and closes the QUIC connection and drops ReadyCount to 0.
	closeIdle := pool.Pause()
	if closeIdle == nil || pool.ReadyCount() != 0 {
		t.Fatalf("Pause() closeIdle=%v ReadyCount=%d, want non-nil and 0", closeIdle != nil, pool.ReadyCount())
	}
	closeIdle()
	select {
	case <-client.Context().Done():
	case <-time.After(2 * time.Second):
		t.Fatal("Pause closeIdle did not close attached QUIC connection")
	}

	// Resume allows fallback to standard TCP Offer/Acquire.
	pool.Resume()
	tcpServer, tcpClient := net.Pipe()
	t.Cleanup(func() { _ = tcpClient.Close() })
	if err := pool.Offer(tcpServer); err != nil {
		t.Fatalf("Offer after Resume: %v", err)
	}
	fallbackConn, err := pool.Acquire(ctx)
	if err != nil || fallbackConn != tcpServer {
		t.Fatalf("Acquire fallback = %v, %v; want tcpServer", fallbackConn, err)
	}
	_ = fallbackConn.Close()
}

func TestReversePoolAttachQUICInvalidatesInFlightOffersAndProbes(t *testing.T) {
	t.Parallel()
	pool := NewReversePool(10*time.Millisecond, 8)
	t.Cleanup(pool.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	// 1. An already-acquired TCP stream must remain alive across QUIC handoff.
	activeServer, activeClient := net.Pipe()
	t.Cleanup(func() { _ = activeServer.Close(); _ = activeClient.Close() })
	if err := pool.Offer(activeServer); err != nil {
		t.Fatal(err)
	}
	inUse, err := pool.Acquire(ctx)
	if err != nil || inUse != activeServer {
		t.Fatalf("initial TCP Acquire = %v, %v", inUse, err)
	}

	// 2. Put one idle TCP connection into an in-flight keepalive probe (blocked
	// writing on an unbuffered net.Pipe) and hold one uncommitted ReserveOffer.
	probingServer, probingClient := net.Pipe()
	t.Cleanup(func() { _ = probingClient.Close() })
	if err := pool.Offer(probingServer); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(time.Second); pool.ReadyCount() != 0; time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("idle TCP connection did not enter keepalive probe")
		}
	}

	reservedServer, reservedClient := net.Pipe()
	t.Cleanup(func() { _ = reservedServer.Close(); _ = reservedClient.Close() })
	res, err := pool.ReserveOffer(reservedServer)
	if err != nil {
		t.Fatalf("ReserveOffer before AttachQUIC: %v", err)
	}

	// 3. Attach QUIC while both the probe and the reservation are in flight.
	serverQUIC, clientQUIC := newAuthTestConnections(t, quicBackhaulClientConfig(true))
	if err := pool.AttachQUIC(serverQUIC); err != nil {
		t.Fatalf("AttachQUIC: %v", err)
	}

	// 4. Unblock WriteKeepalive on the probing TCP connection; probeIdle must
	// close it rather than reparking it into p.ready.
	_ = probingClient.SetReadDeadline(time.Now().Add(time.Second))
	var marker [1]byte
	if _, err := io.ReadFull(probingClient, marker[:]); err != nil || marker[0] != types.ReverseMarkerKeepalive {
		t.Fatalf("read in-flight keepalive = %x, %v", marker, err)
	}
	if _, err := probingClient.Read(marker[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("probed pre-QUIC TCP connection was not closed after AttachQUIC: %v", err)
	}

	// 5. Committing the pre-QUIC reservation and offering a new TCP socket while
	// QUIC is active must both be rejected.
	if err := res.Commit(); err == nil {
		t.Fatal("pre-QUIC reservation Commit succeeded after AttachQUIC")
	}
	_ = reservedServer.Close()

	lateServer, lateClient := net.Pipe()
	t.Cleanup(func() { _ = lateClient.Close() })
	if err := pool.Offer(lateServer); err == nil {
		t.Fatal("Offer of TCP fallback socket succeeded while QUIC was active")
	}
	_ = lateClient.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := lateClient.Read(marker[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("rejected post-QUIC TCP offer stayed open: %v", err)
	}

	// 6. Acquire must open a live QUIC stream rather than returning any TCP socket,
	// while the already-acquired TCP connection continues carrying data.
	quicStream, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("Acquire after AttachQUIC: %v", err)
	}
	defer quicStream.Close()
	if err := WriteRawStart(quicStream); err != nil {
		t.Fatalf("WriteRawStart on QUIC stream: %v", err)
	}
	acceptedRaw, err := clientQUIC.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("clientQUIC.AcceptStream: %v (Acquire did not use QUIC)", err)
	}
	accepted := WrapQUICStream(clientQUIC, acceptedRaw)
	defer accepted.Close()
	if binding, err := ReadStart(ctx, accepted, time.Second); err != nil || binding != nil {
		t.Fatalf("ReadStart on QUIC stream = %v, %v", binding, err)
	}

	verifyUnframedPayload(t, inUse, activeClient)
}

func TestReversePoolQUICSupportsOver128ConcurrentStreams(t *testing.T) {
	t.Parallel()
	pool := NewReversePool(0, 8)
	t.Cleanup(pool.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	serverQUIC, clientQUIC := newAuthTestConnections(t, quicBackhaulClientConfig(true))
	if err := pool.AttachQUIC(serverQUIC); err != nil {
		t.Fatalf("AttachQUIC: %v", err)
	}

	const streamCount = 160
	serverStreams := make([]net.Conn, 0, streamCount)
	for i := range streamCount {
		conn, err := pool.TryAcquire(ctx)
		if err != nil || conn == nil {
			t.Fatalf("TryAcquire stream %d/%d = %v, %v; want non-nil stream above 128", i+1, streamCount, conn, err)
		}
		if err := WriteRawStart(conn); err != nil {
			t.Fatalf("WriteRawStart %d: %v", i+1, err)
		}
		serverStreams = append(serverStreams, conn)
	}
	t.Cleanup(func() {
		for _, c := range serverStreams {
			_ = c.Close()
		}
	})

	for i := range streamCount {
		raw, err := clientQUIC.AcceptStream(ctx)
		if err != nil {
			t.Fatalf("AcceptStream %d/%d: %v", i+1, streamCount, err)
		}
		peer := WrapQUICStream(clientQUIC, raw)
		binding, err := ReadStart(ctx, peer, time.Second)
		if err != nil || binding != nil {
			_ = peer.Close()
			t.Fatalf("ReadStart %d/%d = %v, %v", i+1, streamCount, binding, err)
		}
		_ = peer.Close()
	}
}
