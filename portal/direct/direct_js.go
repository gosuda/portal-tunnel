//go:build js

package direct

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/types"
)

// ListenerConfig configures a Portal Direct Connect server listener (unavailable on js/wasm).
type ListenerConfig struct {
	Identity          types.Identity
	StateDir          string
	Listen            string
	Advertise         string
	DisableAutoNAT    bool
	Participation     ivnpnet.Participation
	PrivateOnly       bool
	LAN               *bool
	RelayedOnly       bool
	I2PFallback       bool
	Hops              int
	Mesh              *ivnpnet.MeshConfig
	MeshConfigPath    string
	StreamPort        string
	EnableUDP         bool
	PacketPort        string
	StatementTTL      time.Duration
	AllowPrivatePeers bool
	DisableReseed     bool
}

// Listener stub for js/wasm.
type Listener struct{}

// Listen returns ivnpnet.ErrUnsupportedPlatform on js/wasm.
func Listen(context.Context, ListenerConfig) (*Listener, error) {
	return nil, ivnpnet.ErrUnsupportedPlatform
}

func (*Listener) Accept() (net.Conn, error)    { return nil, ivnpnet.ErrUnsupportedPlatform }
func (*Listener) Addr() net.Addr               { return nil }
func (*Listener) StreamListener() net.Listener { return nil }
func (*Listener) Destination() string          { return "" }
func (*Listener) StreamPort() string           { return "" }
func (*Listener) PacketPort() string           { return "" }
func (*Listener) ProxyUDP(context.Context, string) error {
	return ivnpnet.ErrUnsupportedPlatform
}
func (*Listener) Statement() (Statement, error) { return Statement{}, ivnpnet.ErrUnsupportedPlatform }
func (*Listener) StatementToken() (string, error) {
	return "", ivnpnet.ErrUnsupportedPlatform
}
func (*Listener) Node() *ivnpnet.Node             { return nil }
func (*Listener) Stats() ivnpnet.Stats            { return ivnpnet.Stats{} }
func (*Listener) WaitReady(context.Context) error { return ivnpnet.ErrUnsupportedPlatform }
func (*Listener) Drain(context.Context) error     { return nil }
func (*Listener) Close() error                    { return nil }

// DialerConfig configures a Portal Direct Connect client (unavailable on js/wasm).
type DialerConfig struct {
	StateDir            string
	Listen              string
	Advertise           string
	DisableAutoNAT      bool
	Participation       ivnpnet.Participation
	LAN                 bool
	RelayedOnly         bool
	PrivateOnly         bool
	EnableInboundDirect bool
	I2PFallback         bool
	Hops                int
	Mesh                *ivnpnet.MeshConfig
	MeshConfigPath      string
	AllowPrivatePeers   bool
	DisableReseed       bool
}

// Dialer stub for js/wasm.
type Dialer struct{}

// NewDialer returns ivnpnet.ErrUnsupportedPlatform on js/wasm.
func NewDialer(context.Context, DialerConfig) (*Dialer, error) {
	return nil, ivnpnet.ErrUnsupportedPlatform
}

func (*Dialer) Destination() string  { return "" }
func (*Dialer) Node() *ivnpnet.Node  { return nil }
func (*Dialer) Stats() ivnpnet.Stats { return ivnpnet.Stats{} }
func (*Dialer) WaitReady(context.Context) error {
	return ivnpnet.ErrUnsupportedPlatform
}
func (*Dialer) DialTarget(context.Context, string) (net.Conn, Target, error) {
	return nil, Target{}, ivnpnet.ErrUnsupportedPlatform
}
func (*Dialer) DialDestination(context.Context, string, string) (net.Conn, error) {
	return nil, ivnpnet.ErrUnsupportedPlatform
}
func (*Dialer) ServeTCPForward(context.Context, net.Listener, Target) error {
	return ivnpnet.ErrUnsupportedPlatform
}
func (*Dialer) ServeUDPForward(context.Context, net.PacketConn, Target) error {
	return ivnpnet.ErrUnsupportedPlatform
}
func ResolvePacketPort(Target) (string, error) {
	return "", ivnpnet.ErrUnsupportedPlatform
}
func (*Dialer) Drain(context.Context) error { return nil }
func (*Dialer) Close() error                { return nil }

func ServeHTTP(context.Context, net.Listener, http.Handler) error {
	return ivnpnet.ErrUnsupportedPlatform
}

func ProxyTCP(context.Context, net.Listener, string) error {
	return ivnpnet.ErrUnsupportedPlatform
}
