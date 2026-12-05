//go:build !js

package tunnel

import (
	"context"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal/direct"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
)

func TestRuntimeRunDirectReturnsNilOnCancel(t *testing.T) {
	serviceID, err := identity.Generate("direct-exit")
	if err != nil {
		t.Fatal(err)
	}
	disableLAN := false
	ln, err := direct.Listen(t.Context(), direct.ListenerConfig{
		Identity:          serviceID,
		StateDir:          t.TempDir(),
		Listen:            "127.0.0.1:0",
		Advertise:         "127.0.0.1:0",
		DisableAutoNAT:    true,
		Participation:     ivnpnet.ParticipationContributor,
		LAN:               &disableLAN,
		EnableUDP:         true,
		AllowPrivatePeers: true,
		DisableReseed:     true,
	})
	if err != nil {
		t.Fatalf("direct.Listen(): %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	runtime := &Runtime{Direct: ln, target: "127.0.0.1:9", udpTarget: "127.0.0.1:9"}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- runtime.Run(ctx) }()
	time.Sleep(200 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run() after cancel = %v, want nil so the CLI exits 0", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run() did not return after cancel")
	}
}
