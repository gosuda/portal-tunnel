//go:build js

package ivnpnet

import (
	"context"
	"net"
	"time"
)

// UnauthPacketConn is unavailable on js/wasm.
type UnauthPacketConn struct{}

func (*UnauthPacketConn) ReadPacket([]byte) (int, error)        { return 0, ErrUnsupportedPlatform }
func (*UnauthPacketConn) WriteTo([]byte, net.Addr) (int, error) { return 0, ErrUnsupportedPlatform }
func (*UnauthPacketConn) LocalPort() uint16                     { return 0 }
func (*UnauthPacketConn) MaxPayloadSize() int                   { return 0 }
func (*UnauthPacketConn) SetDeadline(time.Time) error           { return ErrUnsupportedPlatform }
func (*UnauthPacketConn) SetReadDeadline(time.Time) error       { return ErrUnsupportedPlatform }
func (*UnauthPacketConn) SetWriteDeadline(time.Time) error      { return ErrUnsupportedPlatform }
func (*UnauthPacketConn) Close() error                          { return nil }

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
func (*Node) ListenDatagram3(context.Context, string) (*UnauthPacketConn, error) {
	return nil, ErrUnsupportedPlatform
}
func (*Node) ListenDatagram3Network(context.Context, string, string) (*UnauthPacketConn, error) {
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

// PacketSourceDestination returns ErrUnsupportedPlatform on js/wasm.
func PacketSourceDestination(net.Addr) (string, error) {
	return "", ErrUnsupportedPlatform
}

// StreamNetwork returns an empty network name on js/wasm.
func StreamNetwork(net.Conn) string { return "" }

// IsMessageTruncated reports false on js/wasm.
func IsMessageTruncated(error) bool { return false }
