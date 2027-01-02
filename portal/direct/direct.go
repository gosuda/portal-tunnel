//go:build !js

package direct

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/internal/directstatement"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

const (
	defaultDirectDialTimeout = 20 * time.Second
	defaultTargetDialTimeout = 10 * time.Second
)

// ListenerConfig configures a Portal Direct Connect server listener backed by IVNP.
// It operates completely in parallel with Portal's HTTPS relay path.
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

// Listener accepts end-to-end encrypted, peer-authenticated IVNP Direct Connect streams
// and implements net.Listener.
type Listener struct {
	node            *ivnpnet.Node
	ln              net.Listener
	packetConns     map[string]net.PacketConn
	fastPacketConns map[string]*ivnpnet.UnauthPacketConn
	authority       identity.Authority
	streamPort      string
	packetPort      string
	relayedOnly     bool
	statementTTL    time.Duration
	closeOnce       sync.Once
	closeErr        error
}

// Listen starts an embedded IVNP node and listens for Direct Connect streams on StreamPort.
func Listen(ctx context.Context, cfg ListenerConfig) (*Listener, error) {
	streamPort, err := directstatement.NormalizePort(cfg.StreamPort, types.DirectConnectStreamPort)
	if err != nil {
		return nil, fmt.Errorf("direct: %w", err)
	}
	var packetPort string
	if cfg.EnableUDP || strings.TrimSpace(cfg.PacketPort) != "" {
		packetPort, err = directstatement.NormalizePort(cfg.PacketPort, types.DirectConnectPacketPort)
		if err != nil {
			return nil, fmt.Errorf("direct: packet port: %w", err)
		}
	}
	statementTTL := cfg.StatementTTL
	if statementTTL <= 0 {
		statementTTL = DefaultStatementTTL
	}
	var authority identity.Authority
	if cfg.Identity.PrivateKey != "" || cfg.Identity.Address != "" {
		authority = identity.NewLocalAuthority(cfg.Identity)
	}

	enableLAN := !cfg.PrivateOnly
	if cfg.LAN != nil {
		enableLAN = *cfg.LAN
	}
	nodeCfg := ivnpnet.Config{
		Role:              ivnpnet.RoleAgent,
		PrivateOnly:       cfg.PrivateOnly,
		StateDir:          cfg.StateDir,
		Listen:            cfg.Listen,
		Advertise:         cfg.Advertise,
		DisableAutoNAT:    cfg.DisableAutoNAT,
		Participation:     cfg.Participation,
		Hops:              cfg.Hops,
		I2PFallback:       cfg.I2PFallback,
		LAN:               enableLAN && !cfg.RelayedOnly,
		RelayedOnly:       cfg.RelayedOnly,
		Mesh:              cfg.Mesh,
		MeshConfigPath:    cfg.MeshConfigPath,
		AllowPrivatePeers: cfg.AllowPrivatePeers,
		DisableReseed:     cfg.DisableReseed,
	}
	node, err := ivnpnet.New(ctx, nodeCfg)
	if err != nil {
		return nil, fmt.Errorf("direct: start ivnp node: %w", err)
	}
	ln, err := node.ListenStream(ctx, streamPort)
	if err != nil {
		_ = node.Close()
		return nil, fmt.Errorf("direct: listen stream %s: %w", streamPort, err)
	}
	var (
		packetConns     map[string]net.PacketConn
		fastPacketConns map[string]*ivnpnet.UnauthPacketConn
	)
	if packetPort != "" {
		nets := node.Networks()
		packetConns = make(map[string]net.PacketConn, len(nets))
		fastPacketConns = make(map[string]*ivnpnet.UnauthPacketConn, len(nets))
		closePacketListeners := func() {
			for _, opened := range packetConns {
				_ = opened.Close()
			}
			for _, opened := range fastPacketConns {
				_ = opened.Close()
			}
		}
		for _, netName := range nets {
			pc, pktErr := node.ListenPacketNetwork(ctx, netName, packetPort)
			if pktErr != nil {
				closePacketListeners()
				_ = ln.Close()
				_ = node.Close()
				return nil, fmt.Errorf("direct: listen datagram2 %s on %s: %w", packetPort, netName, pktErr)
			}
			packetConns[netName] = pc
			fc, fastErr := node.ListenDatagram3Network(ctx, netName, packetPort)
			if fastErr != nil {
				closePacketListeners()
				_ = ln.Close()
				_ = node.Close()
				return nil, fmt.Errorf("direct: listen datagram3 %s on %s: %w", packetPort, netName, fastErr)
			}
			fastPacketConns[netName] = fc
		}
	}
	return &Listener{
		node:            node,
		ln:              ln,
		packetConns:     packetConns,
		fastPacketConns: fastPacketConns,
		authority:       authority,
		streamPort:      streamPort,
		packetPort:      packetPort,
		relayedOnly:     cfg.RelayedOnly,
		statementTTL:    statementTTL,
	}, nil
}

// Accept waits for and returns the next authenticated IVNP Direct Connect stream.
func (l *Listener) Accept() (net.Conn, error) {
	if l == nil || l.ln == nil {
		return nil, net.ErrClosed
	}
	return l.ln.Accept()
}

// Addr returns the listener's IVNP address.
func (l *Listener) Addr() net.Addr {
	if l == nil || l.ln == nil {
		return nil
	}
	return l.ln.Addr()
}

// Destination returns the listener's canonical .b32.i2p address.
func (l *Listener) Destination() string {
	if l == nil || l.node == nil {
		return ""
	}
	return l.node.Destination()
}

// StreamPort returns the virtual IVNP stream port bound by this listener.
func (l *Listener) StreamPort() string {
	if l == nil {
		return ""
	}
	return l.streamPort
}

// PacketPort returns the virtual IVNP Datagram2 port bound by this listener,
// or "" when Direct Connect UDP is disabled.
func (l *Listener) PacketPort() string {
	if l == nil {
		return ""
	}
	return l.packetPort
}

// Statement issues a newly signed DirectStatement binding the Portal service
// secp256k1 identity to this listener's IVNP destination.
func (l *Listener) Statement() (Statement, error) {
	if l == nil || l.node == nil {
		return Statement{}, net.ErrClosed
	}
	if l.authority == nil {
		return Statement{}, directstatement.ErrAuthorityRequired
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	return SignStatement(Statement{
		Version:         StatementVersion,
		Address:         l.authority.Identity().Address,
		Name:            l.authority.Identity().Name,
		IVNPDestination: l.node.Destination(),
		StreamPort:      l.streamPort,
		PacketPort:      l.packetPort,
		RelayedOnly:     l.relayedOnly,
		IssuedAt:        now,
		ExpiresAt:       now.Add(l.statementTTL),
	}, l.authority)
}

// StatementToken returns a compact single-line signed DirectStatement token.
func (l *Listener) StatementToken() (string, error) {
	stmt, err := l.Statement()
	if err != nil {
		return "", err
	}
	return EncodeStatement(stmt)
}

// Node exposes the underlying embedded IVNP node (for tests and telemetry).
func (l *Listener) Node() *ivnpnet.Node {
	if l == nil {
		return nil
	}
	return l.node
}

// Stats returns point-in-time IVNP observability metrics for this listener.
func (l *Listener) Stats() ivnpnet.Stats {
	if l == nil || l.node == nil {
		return ivnpnet.Stats{}
	}
	return l.node.Stats()
}

// WaitReady blocks until the default IVNP network converges or ctx expires.
func (l *Listener) WaitReady(ctx context.Context) error {
	if l == nil || l.node == nil {
		return net.ErrClosed
	}
	return l.node.WaitReady(ctx)
}

// StreamListener returns a net.Listener view over the stream accept socket
// whose Close stops accepting new streams without closing the underlying IVNP
// node or UDP packet listeners. Use this with ServeHTTP or ProxyTCP so
// Listener.Drain can run before Listener.Close during graceful shutdown.
func (l *Listener) StreamListener() net.Listener {
	if l == nil || l.ln == nil {
		return nil
	}
	return l.ln
}

// Drain gracefully drains active transit tunnels before closing.
func (l *Listener) Drain(ctx context.Context) error {
	if l == nil || l.node == nil {
		return nil
	}
	return l.node.Drain(ctx)
}

// Close closes the stream listener and embedded IVNP router.
// Call Drain(ctx) before Close() on long-lived nodes with transit enabled.
func (l *Listener) Close() error {
	if l == nil {
		return nil
	}
	l.closeOnce.Do(func() {
		var errs []error
		if l.ln != nil {
			if err := l.ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		for _, pc := range l.packetConns {
			if err := pc.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		for _, fc := range l.fastPacketConns {
			if err := fc.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		if l.node != nil {
			if err := l.node.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		l.closeErr = errors.Join(errs...)
	})
	return l.closeErr
}

// DialerConfig configures a Portal Direct Connect client backed by IVNP.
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

// Dialer dials Portal Direct Connect targets over IVNP (LAN 0-hop -> ivnp_net DirectFirst -> 1-hop fallback).
type Dialer struct {
	node      *ivnpnet.Node
	closeOnce sync.Once
	closeErr  error
}

// NewDialer starts an embedded IVNP node configured for Direct Connect dialing.
func NewDialer(ctx context.Context, cfg DialerConfig) (*Dialer, error) {
	role := ivnpnet.RoleEphemeralCLI
	enableLAN := cfg.LAN && !cfg.RelayedOnly
	if enableLAN || cfg.EnableInboundDirect || (cfg.Participation != "" && cfg.Participation != ivnpnet.ParticipationClient) {
		role = ivnpnet.RoleAgent
	}
	nodeCfg := ivnpnet.Config{
		Role:                role,
		PrivateOnly:         cfg.PrivateOnly,
		StateDir:            cfg.StateDir,
		Listen:              cfg.Listen,
		Advertise:           cfg.Advertise,
		DisableAutoNAT:      cfg.DisableAutoNAT,
		Participation:       cfg.Participation,
		Hops:                cfg.Hops,
		I2PFallback:         cfg.I2PFallback,
		LAN:                 enableLAN,
		RelayedOnly:         cfg.RelayedOnly,
		EnableInboundDirect: cfg.EnableInboundDirect,
		Mesh:                cfg.Mesh,
		MeshConfigPath:      cfg.MeshConfigPath,
		AllowPrivatePeers:   cfg.AllowPrivatePeers,
		DisableReseed:       cfg.DisableReseed,
	}
	node, err := ivnpnet.New(ctx, nodeCfg)
	if err != nil {
		return nil, fmt.Errorf("direct: start ivnp dialer: %w", err)
	}
	return &Dialer{node: node}, nil
}

// Destination returns the dialer's local .b32.i2p address.
func (d *Dialer) Destination() string {
	if d == nil || d.node == nil {
		return ""
	}
	return d.node.Destination()
}

// Node exposes the underlying embedded IVNP node (for tests and telemetry).
func (d *Dialer) Node() *ivnpnet.Node {
	if d == nil {
		return nil
	}
	return d.node
}

// Stats returns point-in-time IVNP observability metrics for this dialer.
func (d *Dialer) Stats() ivnpnet.Stats {
	if d == nil || d.node == nil {
		return ivnpnet.Stats{}
	}
	return d.node.Stats()
}

// WaitReady blocks until the default IVNP network converges or ctx expires.
func (d *Dialer) WaitReady(ctx context.Context) error {
	if d == nil || d.node == nil {
		return net.ErrClosed
	}
	return d.node.WaitReady(ctx)
}

// DialTarget parses and verifies rawTarget (signed DirectStatement or .b32.i2p[:port])
// and opens an authenticated IVNP stream to it.
func (d *Dialer) DialTarget(ctx context.Context, rawTarget string) (net.Conn, Target, error) {
	if d == nil || d.node == nil {
		return nil, Target{}, net.ErrClosed
	}
	target, err := ParseTarget(rawTarget, time.Now().UTC())
	if err != nil {
		return nil, Target{}, err
	}
	conn, err := d.node.DialStream(ctx, target.Destination, target.StreamPort)
	if err != nil {
		return nil, target, err
	}
	return conn, target, nil
}

// DialDestination dials a validated .b32.i2p destination on streamPort (defaults to 4019).
func (d *Dialer) DialDestination(ctx context.Context, destination, streamPort string) (net.Conn, error) {
	if d == nil || d.node == nil {
		return nil, net.ErrClosed
	}
	port, err := directstatement.NormalizePort(streamPort, types.DirectConnectStreamPort)
	if err != nil {
		return nil, err
	}
	return d.node.DialStream(ctx, destination, port)
}

// ServeTCPForward accepts local TCP connections on ln and forwards each over IVNP to target.
func (d *Dialer) ServeTCPForward(ctx context.Context, ln net.Listener, target Target) error {
	if d == nil || d.node == nil {
		return net.ErrClosed
	}
	if ln == nil {
		return errors.New("direct: local TCP listener is required")
	}
	if target.Destination == "" {
		return errInvalidTarget
	}
	port, err := directstatement.NormalizePort(target.StreamPort, types.DirectConnectStreamPort)
	if err != nil {
		return err
	}

	var wg sync.WaitGroup
	stopClose := context.AfterFunc(ctx, func() {
		_ = ln.Close()
	})
	defer stopClose()

	const maxDirectTCPStreams = 512
	sem := make(chan struct{}, maxDirectTCPStreams)
	for {
		localConn, err := ln.Accept()
		if err != nil {
			wg.Wait()
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			select {
			case <-ctx.Done():
				return nil
			default:
				return err
			}
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = localConn.Close()
			continue
		}
		wg.Add(1)
		go func(client net.Conn) {
			defer func() {
				<-sem
				wg.Done()
			}()
			defer client.Close()
			dialCtx, cancel := context.WithTimeout(ctx, defaultDirectDialTimeout)
			remote, err := d.node.DialStream(dialCtx, target.Destination, port)
			cancel()
			if err != nil {
				log.Warn().Err(err).Str("destination", target.Destination).Msg("direct connect stream dial failed")
				return
			}
			defer remote.Close()
			proxyBidirectional(ctx, client, remote)
		}(localConn)
	}
}

// Drain gracefully drains active transit tunnels before closing.
func (d *Dialer) Drain(ctx context.Context) error {
	if d == nil || d.node == nil {
		return nil
	}
	return d.node.Drain(ctx)
}

// Close shuts down the embedded IVNP dialer node.
// Call Drain(ctx) before Close() on long-lived nodes with transit enabled.
func (d *Dialer) Close() error {
	if d == nil {
		return nil
	}
	d.closeOnce.Do(func() {
		if d.node != nil {
			d.closeErr = d.node.Close()
		}
	})
	return d.closeErr
}

// ServeHTTP serves an http.Handler over a Direct Connect net.Listener until ctx is canceled.
func ServeHTTP(ctx context.Context, ln net.Listener, handler http.Handler) error {
	if ln == nil {
		return errors.New("direct: listener is required")
	}
	if handler == nil {
		return errors.New("direct: http handler is required")
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	done := make(chan struct{})
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := srv.Shutdown(shutdownCtx); err != nil {
				_ = srv.Close()
			}
			cancel()
		case <-done:
		}
	}()
	err := srv.Serve(ln)
	close(done)
	<-shutdownDone
	if err == nil || errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	select {
	case <-ctx.Done():
		return nil
	default:
		return err
	}
}

// ProxyTCP accepts incoming Direct Connect streams from ln and forwards them to local targetAddr.
func ProxyTCP(ctx context.Context, ln net.Listener, targetAddr string) error {
	if ln == nil {
		return errors.New("direct: listener is required")
	}
	target, err := utils.NormalizeLoopbackTarget(targetAddr)
	if err != nil {
		return fmt.Errorf("direct: invalid tcp target: %w", err)
	}
	if target == "" {
		return errors.New("direct: tcp target is required")
	}

	var wg sync.WaitGroup
	stopClose := context.AfterFunc(ctx, func() {
		_ = ln.Close()
	})
	defer stopClose()

	const maxDirectTCPStreams = 512
	sem := make(chan struct{}, maxDirectTCPStreams)
	dialer := &net.Dialer{Timeout: defaultTargetDialTimeout}
	for {
		stream, err := ln.Accept()
		if err != nil {
			wg.Wait()
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			select {
			case <-ctx.Done():
				return nil
			default:
				return err
			}
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = stream.Close()
			continue
		}
		wg.Add(1)
		go func(remote net.Conn) {
			defer func() {
				<-sem
				wg.Done()
			}()
			defer remote.Close()
			dialCtx, cancel := context.WithTimeout(ctx, defaultTargetDialTimeout)
			upstream, err := dialer.DialContext(dialCtx, "tcp", target)
			cancel()
			if err != nil {
				log.Warn().Err(err).Str("target", target).Msg("direct connect local upstream dial failed")
				return
			}
			defer upstream.Close()
			proxyBidirectional(ctx, remote, upstream)
		}(stream)
	}
}

type closeWriter interface {
	CloseWrite() error
}

var directBufferPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

func proxyBidirectional(ctx context.Context, a, b net.Conn) {
	stopClose := context.AfterFunc(ctx, func() {
		_ = a.Close()
		_ = b.Close()
	})
	defer stopClose()

	var wg sync.WaitGroup
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		bufPtr := directBufferPool.Get().(*[]byte)
		defer directBufferPool.Put(bufPtr)
		if _, err := io.CopyBuffer(dst, src, *bufPtr); err != nil {
			_ = dst.Close()
			_ = src.Close()
			return
		}
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	wg.Add(2)
	go copyHalf(a, b)
	go copyHalf(b, a)
	wg.Wait()
}
