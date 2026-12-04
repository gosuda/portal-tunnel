//go:build js

package ivnpnet

import (
	"context"
	"net"
	"time"
)

// RawPacketConn is unavailable on js/wasm.
type RawPacketConn struct{}

func (*RawPacketConn) ReadPacket([]byte) (int, error)        { return 0, ErrUnsupportedPlatform }
func (*RawPacketConn) WriteTo([]byte, net.Addr) (int, error) { return 0, ErrUnsupportedPlatform }
func (*RawPacketConn) LocalPort() uint16                     { return 0 }
func (*RawPacketConn) MaxPayloadSize() int                   { return 0 }
func (*RawPacketConn) SetDeadline(time.Time) error           { return ErrUnsupportedPlatform }
func (*RawPacketConn) SetReadDeadline(time.Time) error       { return ErrUnsupportedPlatform }
func (*RawPacketConn) SetWriteDeadline(time.Time) error      { return ErrUnsupportedPlatform }
func (*RawPacketConn) Close() error                          { return nil }

// Node is unavailable on js/wasm; browser SDKs continue using HTTPS/WebSocket ReverseMux.
type Node struct{}

// New returns ErrUnsupportedPlatform on js/wasm.
func New(context.Context, Config) (*Node, error) {
	return nil, ErrUnsupportedPlatform
}

func (*Node) Destination() string             { return "" }
func (*Node) Networks() []string              { return nil }
func (*Node) Ready() bool                     { return false }
func (*Node) WaitReady(context.Context) error { return ErrUnsupportedPlatform }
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
func (*Node) ListenRawPacket(context.Context, string) (*RawPacketConn, error) {
	return nil, ErrUnsupportedPlatform
}
func (*Node) ListenRawPacketNetwork(context.Context, string, string) (*RawPacketConn, error) {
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
