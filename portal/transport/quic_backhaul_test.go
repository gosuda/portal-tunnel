package transport

import (
	"context"
	"testing"
	"time"
)

func TestBackhaulSignInStopsWhenCanceled(t *testing.T) {
	server, client := newAuthTestConnections(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- authorizeBackhaulControl(ctx, client, "token") }()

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
