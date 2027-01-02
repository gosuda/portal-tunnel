package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/types"
)

func TestBackhaulSignInStopsWhenCanceled(t *testing.T) {
	server, client := newAuthTestConnections(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := authorizeBackhaulControl(ctx, client, "token", "")
		done <- err
	}()

	// The server receives the sign-in and never answers it.
	acceptCtx, acceptCancel := context.WithTimeout(ctx, 5*time.Second)
	defer acceptCancel()
	stream, err := server.AcceptStream(acceptCtx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a canceled sign-in succeeded")
		}
	case <-time.After(quicBackhaulControlTimeout / 2):
		t.Fatal("a canceled sign-in kept waiting for the relay")
	}
}

func TestQUICBackhaulControlStreamCapabilityNegotiation(t *testing.T) {
	t.Parallel()

	t.Run("unified streams negotiated when both peers opt in", func(t *testing.T) {
		key, der := generateAuthCertificate(t)
		listener := openAuthListener(t, key, der)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		serverDone := make(chan error, 1)
		go func() {
			conn, err := listener.Accept(ctx)
			if err != nil {
				serverDone <- err
				return
			}
			t.Cleanup(func() { _ = conn.CloseWithError(0, "test complete") })
			ctrl, err := AcceptQUICBackhaulControl(ctx, conn)
			if err != nil {
				serverDone <- err
				return
			}
			if ctrl.AccessToken != "tok-1" || ctrl.ReverseCapability != "cap-1" || !ctrl.Streams {
				serverDone <- errors.New("unexpected control fields")
				return
			}
			serverDone <- ctrl.Accept(true)
		}()

		client, streams, err := DialQUICBackhaul(ctx, listener.Addr().String(), &tls.Config{InsecureSkipVerify: true}, "tok-1", "cap-1")
		if err != nil {
			t.Fatalf("DialQUICBackhaul: %v", err)
		}
		defer client.CloseWithError(0, "test complete")
		if !streams {
			t.Fatal("DialQUICBackhaul reported streams=false when relay accepted streams")
		}
		if err := <-serverDone; err != nil {
			t.Fatalf("server control: %v", err)
		}
	})

	t.Run("legacy relay omitting streams flag downgrades to datagram-only", func(t *testing.T) {
		key, der := generateAuthCertificate(t)
		listener := openAuthListener(t, key, der)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		go func() {
			conn, err := listener.Accept(ctx)
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.CloseWithError(0, "test complete") })
			ctrl, err := AcceptQUICBackhaulControl(ctx, conn)
			if err != nil {
				return
			}
			_ = ctrl.Accept(false)
		}()

		client, streams, err := DialQUICBackhaul(ctx, listener.Addr().String(), &tls.Config{InsecureSkipVerify: true}, "tok-1", "cap-1")
		if err != nil {
			t.Fatalf("DialQUICBackhaul: %v", err)
		}
		defer client.CloseWithError(0, "test complete")
		if streams {
			t.Fatal("DialQUICBackhaul reported streams=true when relay declined streams")
		}
	})

	t.Run("lease_denied rejection maps to APIRequestError", func(t *testing.T) {
		key, der := generateAuthCertificate(t)
		listener := openAuthListener(t, key, der)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		go func() {
			conn, err := listener.Accept(ctx)
			if err != nil {
				return
			}
			ctrl, err := AcceptQUICBackhaulControl(ctx, conn)
			if err != nil {
				return
			}
			_ = ctrl.Reject(types.APIErrorCodeLeaseDenied)
		}()

		_, _, err := DialQUICBackhaul(ctx, listener.Addr().String(), &tls.Config{InsecureSkipVerify: true}, "tok-1", "cap-1")
		if !errors.Is(err, &types.APIRequestError{Code: types.APIErrorCodeLeaseDenied}) {
			t.Fatalf("rejection error = %v, want APIErrorCodeLeaseDenied", err)
		}
	})

	t.Run("legacy relay space-separated close reasons map to APIRequestError", func(t *testing.T) {
		for _, tc := range []struct {
			reason   string
			wantCode string
		}{
			{"transport mismatch", types.APIErrorCodeTransportMismatch},
			{"lease not found", types.APIErrorCodeLeaseNotFound},
			{"lease rejected", types.APIErrorCodeLeaseRejected},
			{"invalid control message", types.APIErrorCodeInvalidRequest},
		} {
			key, der := generateAuthCertificate(t)
			listener := openAuthListener(t, key, der)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			go func(reason string) {
				conn, err := listener.Accept(ctx)
				if err != nil {
					return
				}
				if _, err := AcceptQUICBackhaulControl(ctx, conn); err != nil {
					return
				}
				_ = conn.CloseWithError(1, reason)
			}(tc.reason)

			_, _, err := DialQUICBackhaul(ctx, listener.Addr().String(), &tls.Config{InsecureSkipVerify: true}, "tok-1", "cap-1")
			if !errors.Is(err, &types.APIRequestError{Code: tc.wantCode}) {
				t.Fatalf("legacy close reason %q mapped to %v, want %s", tc.reason, err, tc.wantCode)
			}
		}
	})
}

func TestQUICStreamConnHalfCloseAndAbort(t *testing.T) {
	t.Parallel()
	server, client := newAuthTestConnections(t, quicBackhaulClientConfig(true))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	// 1. Half-close (CloseWrite) sends FIN in one direction while the reverse
	// direction remains writable and readable until its own Close.
	serverRaw, err := server.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	serverConn := WrapQUICStream(server, serverRaw)
	if _, err := serverConn.Write([]byte("request-half")); err != nil {
		t.Fatal(err)
	}
	if err := serverConn.CloseWrite(); err != nil {
		t.Fatal(err)
	}

	clientRaw, err := client.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	clientConn := WrapQUICStream(client, clientRaw)

	gotReq, err := io.ReadAll(clientConn)
	if err != nil || string(gotReq) != "request-half" {
		t.Fatalf("client read after server CloseWrite = %q, %v", gotReq, err)
	}
	if _, err := clientConn.Write([]byte("response-after-fin")); err != nil {
		t.Fatal(err)
	}
	if err := clientConn.Close(); err != nil {
		t.Fatal(err)
	}
	gotResp, err := io.ReadAll(serverConn)
	if err != nil || string(gotResp) != "response-after-fin" {
		t.Fatalf("server read after client Close = %q, %v", gotResp, err)
	}
	_ = serverConn.Close()

	// 2. AbortReverseStream interrupts a blocked reader on one stream without
	// breaking a sibling stream on the same QUIC connection.
	abortedServerRaw, err := server.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	abortedServer := WrapQUICStream(server, abortedServerRaw)
	if _, err := abortedServer.Write([]byte{types.ReverseMarkerRawStart}); err != nil {
		t.Fatal(err)
	}
	abortedClientRaw, err := client.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	abortedClient := WrapQUICStream(client, abortedClientRaw)
	var marker [1]byte
	if _, err := io.ReadFull(abortedClient, marker[:]); err != nil {
		t.Fatal(err)
	}

	siblingServerRaw, err := server.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	siblingServer := WrapQUICStream(server, siblingServerRaw)
	if _, err := siblingServer.Write([]byte("sibling-ok")); err != nil {
		t.Fatal(err)
	}
	_ = siblingServer.CloseWrite()

	readErr := make(chan error, 1)
	go func() {
		_, err := abortedClient.Read(make([]byte, 16))
		readErr <- err
	}()
	AbortReverseStream(abortedServer)
	select {
	case err := <-readErr:
		if err == nil || errors.Is(err, io.EOF) {
			t.Fatalf("aborted stream read error = %v, want stream reset error (not clean EOF)", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("AbortReverseStream did not unblock peer reader")
	}
	_ = abortedClient.Close()

	siblingClientRaw, err := client.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	siblingClient := WrapQUICStream(client, siblingClientRaw)
	defer siblingClient.Close()
	gotSibling, err := io.ReadAll(siblingClient)
	if err != nil || string(gotSibling) != "sibling-ok" {
		t.Fatalf("sibling stream after abort = %q, %v", gotSibling, err)
	}
}

func TestQUICStreamConnCloseUnblocksFlowControlBlockedWrite(t *testing.T) {
	t.Parallel()
	tightCfg := quicBackhaulClientConfig(true)
	tightCfg.InitialStreamReceiveWindow = 1024
	tightCfg.MaxStreamReceiveWindow = 1024
	server, _ := newAuthTestConnections(t, tightCfg)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	serverRaw, err := server.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	serverConn := WrapQUICStream(server, serverRaw)

	writeErr := make(chan error, 1)
	go func() {
		_, err := serverConn.Write(make([]byte, 64<<10))
		writeErr <- err
	}()

	select {
	case err := <-writeErr:
		t.Fatalf("64 KiB write returned before Close despite 1 KiB stream receive window: %v", err)
	case <-time.After(30 * time.Millisecond):
	}

	if err := serverConn.Close(); err != nil {
		t.Fatalf("Close() while Write blocked: %v", err)
	}

	select {
	case err := <-writeErr:
		if err == nil {
			t.Fatal("blocked Write succeeded after Close()")
		}
	case <-time.After(time.Second):
		_ = server.CloseWithError(1, "unblock hung writer")
		<-writeErr
		t.Fatal("Close() did not unblock concurrent flow-control-blocked Write()")
	}

	// AbortReverseStream followed by Close() (as in defer conn.Close()) must
	// also remain safe without calling Stream.Close() after CancelWrite.
	secondRaw, err := server.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	secondConn := WrapQUICStream(server, secondRaw)
	AbortReverseStream(secondConn)
	if err := secondConn.Close(); err != nil {
		t.Fatalf("Close() after AbortReverseStream: %v", err)
	}
}
