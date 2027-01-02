//go:build js

package ivnpnet

import (
	"context"
	"net"
)

// Node is unavailable on js/wasm; browser SDKs continue using HTTPS/WebSocket ReverseMux.
type Node struct{}

// New returns ErrUnsupportedPlatform on js/wasm.
func New(context.Context, Config) (*Node, error) {
	return nil, ErrUnsupportedPlatform
}

func (*Node) Destination() string                            { return "" }
func (*Node) Networks() []string                             { return nil }
func (*Node) Ready() bool                                    { return false }
func (*Node) WaitReady(context.Context) error                { return ErrUnsupportedPlatform }
func (*Node) WaitReadyNetwork(context.Context, string) error { return ErrUnsupportedPlatform }
func (*Node) ExportLocalRouterInfo(string) ([]byte, error)   { return nil, ErrUnsupportedPlatform }
func (*Node) ListenStream(context.Context, string) (net.Listener, error) {
	return nil, ErrUnsupportedPlatform
}
func (*Node) DialStream(context.Context, string, string) (net.Conn, error) {
	return nil, ErrUnsupportedPlatform
}
func (*Node) ListenPacket(context.Context, string) (net.PacketConn, error) {
	return nil, ErrUnsupportedPlatform
}
func (*Node) ListenPacketNetwork(context.Context, string, string) (net.PacketConn, error) {
	return nil, ErrUnsupportedPlatform
}
func (*Node) Stats() Stats                { return Stats{} }
func (*Node) Drain(context.Context) error { return nil }
func (*Node) Close() error                { return nil }

// PeerDestination returns ErrUnsupportedPlatform on js/wasm.
func PeerDestination(net.Conn) (string, error) {
	return "", ErrUnsupportedPlatform
}

// ParsePacketAddr returns ErrUnsupportedPlatform on js/wasm.
func ParsePacketAddr(string, string) (net.Addr, error) {
	return nil, ErrUnsupportedPlatform
}

// PacketAddrEqual reports false on js/wasm.
func PacketAddrEqual(net.Addr, net.Addr) bool { return false }

// PacketSourceDestination returns ErrUnsupportedPlatform on js/wasm.
func PacketSourceDestination(net.Addr) (string, error) {
	return "", ErrUnsupportedPlatform
}

// StreamNetwork returns an empty network name on js/wasm.
func StreamNetwork(net.Conn) string { return "" }

// IsMessageTruncated reports false on js/wasm.
func IsMessageTruncated(error) bool { return false }

// IsAddressInUse reports false on js/wasm.
func IsAddressInUse(error) bool { return false }
