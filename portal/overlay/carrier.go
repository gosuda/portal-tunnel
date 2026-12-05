package overlay

import (
	"context"
	"net"

	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
)

// Carrier abstracts the underlying overlay network transport (IVNP today;
// extensible to Tor Onion Services in #841) behind thin stream/lifecycle edges.
type Carrier interface {
	Destination() string
	Networks() []string
	Ready() bool
	WaitReady(context.Context) error
	ListenStream(ctx context.Context, port string) (net.Listener, error)
	DialStream(ctx context.Context, destination, port string) (net.Conn, error)
	Stats() ivnpnet.Stats
	Drain(context.Context) error
	Close() error
}

// CarrierFactory constructs a Carrier for a relay overlay runtime.
type CarrierFactory func(context.Context, ivnpnet.Config) (Carrier, error)

func defaultCarrierFactory(ctx context.Context, cfg ivnpnet.Config) (Carrier, error) {
	return ivnpnet.New(ctx, cfg)
}
