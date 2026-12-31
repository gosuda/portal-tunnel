//go:build !js

package ivnpnet

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp"

	"github.com/gosuda/portal-tunnel/v2/utils"
)

const (
	ivnpStateSubdir     = "ivnp"
	destinationKeyFile  = "destination.key"
	i2pFallbackStagger  = 100 * time.Millisecond
	desktopTCPKeepalive = 45 * time.Second
	desktopUDPKeepalive = 22 * time.Second
	defaultDrainTimeout = 15 * time.Second
)

// Node owns one embedded IVNP v0.11+ Router and one multi-network Destination
// sharing a single cryptographic .b32.i2p identity across all active networks.
type Node struct {
	cfg      Config
	router   *ivnp.Router
	dest     *ivnp.Destination
	networks []string
	destB32  string
	ready    atomic.Bool
	closed   atomic.Bool

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
}

// New builds and starts an embedded IVNP router and destination according to cfg.
// Destination convergence runs asynchronously (ReadyAsync) so callers never block
// startup while tunnels or reseed converge.
func New(ctx context.Context, cfg Config) (*Node, error) {
	normalized, err := cfg.Normalize()
	if err != nil {
		return nil, err
	}
	ident, err := loadOrCreateIdentity(normalized.StateDir)
	if err != nil {
		return nil, err
	}
	defer ident.ReleaseSensitive()

	routerCfg, destOpts, err := buildRouterAndDestination(normalized, ident)
	if err != nil {
		return nil, err
	}
	router, err := ivnp.NewRouter(ctx, routerCfg)
	if err != nil {
		return nil, fmt.Errorf("ivnpnet: start router: %w", err)
	}
	dest, err := router.NewDestination(ctx, ivnp.DefaultDestinationConfig(destOpts...))
	if err != nil {
		_ = router.Close()
		return nil, fmt.Errorf("ivnpnet: create destination: %w", err)
	}
	destB32, err := ParseDestination(dest.B32())
	if err != nil {
		_ = dest.Close()
		_ = router.Close()
		return nil, fmt.Errorf("ivnpnet: invalid local destination %q: %w", dest.B32(), err)
	}

	nodeCtx, nodeCancel := context.WithCancel(context.Background())
	node := &Node{
		cfg:      normalized,
		router:   router,
		dest:     dest,
		networks: router.Networks(),
		destB32:  destB32,
		ctx:      nodeCtx,
		cancel:   nodeCancel,
	}
	node.startReadinessTrackers()
	return node, nil
}

func (n *Node) startReadinessTrackers() {
	if n == nil || n.router == nil {
		return
	}
	// Mark ready once any configured network converges.
	for _, netName := range n.networks {
		n.wg.Add(1)
		go func(name string) {
			defer n.wg.Done()
			if err := n.router.WaitReadyNetwork(n.ctx, name); err == nil && !n.closed.Load() {
				n.ready.Store(true)
			}
		}(netName)
	}
}

// Destination returns the node's canonical .b32.i2p address.
func (n *Node) Destination() string {
	if n == nil {
		return ""
	}
	return n.destB32
}

// Networks returns configured IVNP network names in dial priority order.
func (n *Node) Networks() []string {
	if n == nil {
		return nil
	}
	return slices.Clone(n.networks)
}

// Ready reports whether at least one configured IVNP network has converged.
func (n *Node) Ready() bool {
	return n != nil && !n.closed.Load() && n.ready.Load()
}

// WaitReady blocks until every bound IVNP network converges, the destination
// has usable tunnels, and its LeaseSet publications are confirmed or ctx expires.
func (n *Node) WaitReady(ctx context.Context) error {
	if n == nil || n.router == nil || n.dest == nil || n.closed.Load() {
		return net.ErrClosed
	}
	if err := n.router.WaitReady(ctx); err != nil {
		return err
	}
	if err := n.dest.WaitReady(ctx); err != nil {
		return err
	}
	if !n.closed.Load() {
		n.ready.Store(true)
	}
	return nil
}

// WaitReadyNetwork blocks until the named IVNP network converges or ctx expires.
func (n *Node) WaitReadyNetwork(ctx context.Context, network string) error {
	if n == nil || n.router == nil || n.closed.Load() {
		return net.ErrClosed
	}
	if err := n.router.WaitReadyNetwork(ctx, network); err != nil {
		return err
	}
	if !n.closed.Load() {
		n.ready.Store(true)
	}
	return nil
}

// ListenStream opens a merged multi-network streaming listener on virtual port.
func (n *Node) ListenStream(ctx context.Context, port string) (net.Listener, error) {
	if n == nil || n.dest == nil {
		return nil, net.ErrClosed
	}
	addr := strings.TrimSpace(port)
	if !strings.HasPrefix(addr, ":") {
		addr = ":" + addr
	}
	return n.dest.ListenStream(ctx, addr)
}

// DialStream dials a peer .b32.i2p destination on virtual port across bound networks
// using the node's configured DialAdvanceFastFail schedule.
func (n *Node) DialStream(ctx context.Context, destination, port string) (net.Conn, error) {
	if n == nil || n.dest == nil {
		return nil, net.ErrClosed
	}
	dest, err := ParseDestination(destination)
	if err != nil {
		return nil, err
	}
	conn, err := n.dest.DialStream(ctx, net.JoinHostPort(dest, strings.TrimPrefix(strings.TrimSpace(port), ":")))
	if err != nil {
		return nil, err
	}
	peer, err := PeerDestination(conn)
	if err != nil || peer != dest {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: remote peer mismatch", ErrMissingPeerIdentity)
	}
	return conn, nil
}

// ListenPacket opens an authenticated Datagram2 listener on the node's primary
// overlay network (preferring a dedicated mesh or ivnp_net over lan).
func (n *Node) ListenPacket(ctx context.Context, port string) (net.PacketConn, error) {
	if n == nil || n.dest == nil {
		return nil, net.ErrClosed
	}
	netName := n.primaryPacketNetwork()
	if netName == "" {
		return nil, errors.New("ivnpnet: no IVNP network available for packet listener")
	}
	return n.ListenPacketNetwork(ctx, netName, port)
}

// ListenPacketNetwork opens an authenticated Datagram2 (protocol 19) listener
// on a specific configured IVNP network handle (e.g. "ivnp_net", "lan", "mesh_200").
func (n *Node) ListenPacketNetwork(ctx context.Context, network, port string) (net.PacketConn, error) {
	if n == nil || n.dest == nil {
		return nil, net.ErrClosed
	}
	netName := strings.TrimSpace(network)
	if netName == "" {
		return nil, errors.New("ivnpnet: network name is required for packet listener")
	}
	addr := strings.TrimSpace(port)
	if !strings.HasPrefix(addr, ":") {
		addr = ":" + addr
	}
	return n.dest.ListenPacketContext(ctx, netName+"-datagram2", addr)
}

// UnauthPacketConn wraps an IVNP claimed-source datagram socket (Datagram3,
// protocol 20) with zero per-packet identity signing/verification while reusing
// IVNP's established ECIES-X25519 ExistingSession ratchet (unlike Raw proto 18,
// which forces an unbound NewSession handshake on every packet).
// Callers must provide their own end-to-end session authentication and anti-replay layer.
type UnauthPacketConn struct {
	conn *ivnp.UnauthPacketConn
}

// ReadPacket reads one datagram payload into p.
func (c *UnauthPacketConn) ReadPacket(p []byte) (int, error) {
	if c == nil || c.conn == nil {
		return 0, net.ErrClosed
	}
	n, _, err := c.conn.ReadPacket(p)
	return n, err
}

// WriteTo sends one datagram payload to addr (created via ParsePacketAddr).
func (c *UnauthPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c == nil || c.conn == nil {
		return 0, net.ErrClosed
	}
	var target ivnp.Addr
	switch v := addr.(type) {
	case ivnp.Addr:
		target = v
	case *ivnp.Addr:
		if v != nil {
			target = *v
		}
	default:
		return 0, ErrMissingPeerIdentity
	}
	if target.Hash == (ivnp.Hash{}) || target.Port == 0 {
		return 0, ErrMissingPeerIdentity
	}
	return c.conn.WriteTo(p, target)
}

// LocalPort returns the local virtual IVNP port bound by this socket.
func (c *UnauthPacketConn) LocalPort() uint16 {
	if c == nil || c.conn == nil {
		return 0
	}
	return c.conn.LocalAddr().Port
}

// MaxPayloadSize returns the maximum payload size accepted by WriteTo.
func (c *UnauthPacketConn) MaxPayloadSize() int {
	if c == nil || c.conn == nil {
		return 0
	}
	return c.conn.MaxPayloadSize()
}

// SetDeadline sets both read and write deadlines on the underlying socket.
func (c *UnauthPacketConn) SetDeadline(t time.Time) error {
	if c == nil || c.conn == nil {
		return net.ErrClosed
	}
	return c.conn.SetDeadline(t)
}

// SetReadDeadline sets the read deadline on the underlying socket.
func (c *UnauthPacketConn) SetReadDeadline(t time.Time) error {
	if c == nil || c.conn == nil {
		return net.ErrClosed
	}
	return c.conn.SetReadDeadline(t)
}

// SetWriteDeadline sets the write deadline on the underlying socket.
func (c *UnauthPacketConn) SetWriteDeadline(t time.Time) error {
	if c == nil || c.conn == nil {
		return net.ErrClosed
	}
	return c.conn.SetWriteDeadline(t)
}

// Close closes the underlying packet socket.
func (c *UnauthPacketConn) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// ListenDatagram3 opens an IVNP Datagram3 (protocol 20) packet socket on the
// node's primary overlay network, matching ListenPacket's network selection.
func (n *Node) ListenDatagram3(ctx context.Context, port string) (*UnauthPacketConn, error) {
	if n == nil || n.dest == nil {
		return nil, net.ErrClosed
	}
	netName := n.primaryPacketNetwork()
	if netName == "" {
		return nil, errors.New("ivnpnet: no IVNP network available for datagram3 listener")
	}
	return n.ListenDatagram3Network(ctx, netName, port)
}

// ListenDatagram3Network opens an IVNP Datagram3 (protocol 20) packet socket on
// a specific configured IVNP network handle (e.g. "ivnp_net", "lan", "mesh_200").
func (n *Node) ListenDatagram3Network(ctx context.Context, network, port string) (*UnauthPacketConn, error) {
	if n == nil || n.dest == nil {
		return nil, net.ErrClosed
	}
	netName := strings.TrimSpace(network)
	if netName == "" {
		return nil, errors.New("ivnpnet: network name is required for datagram3 listener")
	}
	addr := strings.TrimSpace(port)
	if !strings.HasPrefix(addr, ":") {
		addr = ":" + addr
	}
	conn, err := n.dest.ListenUnauthPacketContext(ctx, netName+"-datagram3", addr)
	if err != nil {
		return nil, err
	}
	return &UnauthPacketConn{conn: conn}, nil
}

func (n *Node) primaryPacketNetwork() string {
	if n == nil || len(n.networks) == 0 {
		return ""
	}
	for _, netName := range n.networks {
		if netName != NetworkNameLAN && netName != NetworkNamePublicI2P {
			return netName
		}
	}
	for _, netName := range n.networks {
		if netName == NetworkNameIVNP {
			return netName
		}
	}
	return n.networks[0]
}

// ParsePacketAddr converts a canonical .b32.i2p destination and virtual port
// into an IVNP packet net.Addr suitable for PacketConn.WriteTo.
func ParsePacketAddr(destination, port string) (net.Addr, error) {
	dest, err := ParseDestination(destination)
	if err != nil {
		return nil, err
	}
	portStr := strings.TrimPrefix(strings.TrimSpace(port), ":")
	if portStr == "" {
		return nil, errors.New("ivnpnet: packet port is required")
	}
	return ivnp.ParseAddr(net.JoinHostPort(dest, portStr))
}

// PacketSourceDestination extracts the cryptographically authenticated sender
// .b32.i2p address from a Datagram2 net.Addr returned by PacketConn.ReadFrom.
func PacketSourceDestination(addr net.Addr) (string, error) {
	var peer ivnp.Addr
	switch v := addr.(type) {
	case ivnp.Addr:
		peer = v
	case *ivnp.Addr:
		if v != nil {
			peer = *v
		}
	default:
		return "", ErrMissingPeerIdentity
	}
	if peer.Hash == (ivnp.Hash{}) || peer.Port == 0 {
		return "", ErrMissingPeerIdentity
	}
	host, _, err := net.SplitHostPort(peer.String())
	if err != nil {
		return "", ErrMissingPeerIdentity
	}
	return ParseDestination(host)
}

// ListenAddrs returns the active transport endpoints bound for network.
func (n *Node) ListenAddrs(network string) ([]ivnp.TransportAddr, error) {
	if n == nil || n.router == nil {
		return nil, net.ErrClosed
	}
	return n.router.ListenAddrs(network)
}

// ExportLocalRouterInfo returns the signed RouterInfo wire bytes for network.
func (n *Node) ExportLocalRouterInfo(network string) ([]byte, error) {
	if n == nil || n.router == nil {
		return nil, net.ErrClosed
	}
	return n.router.ExportLocalRouterInfo(network)
}

// ImportRouterInfo admits one signed peer RouterInfo into network's NetDB.
func (n *Node) ImportRouterInfo(ctx context.Context, network string, wire []byte) (ivnp.Hash, error) {
	if n == nil || n.router == nil {
		return ivnp.Hash{}, net.ErrClosed
	}
	return n.router.ImportRouterInfo(ctx, network, wire)
}

// NotifyNetworkChange informs the embedded IVNP router of OS link/topology changes.
func (n *Node) NotifyNetworkChange(ctx context.Context, event ivnp.NetworkChangeEvent) error {
	if n == nil || n.router == nil {
		return net.ErrClosed
	}
	return n.router.NotifyNetworkChange(ctx, event)
}

// UpdateAdvertisedAddrs updates the advertised transport endpoints for network.
func (n *Node) UpdateAdvertisedAddrs(ctx context.Context, network string, addrs []ivnp.TransportAddr) error {
	if n == nil || n.router == nil {
		return net.ErrClosed
	}
	return n.router.UpdateAdvertisedAddrs(ctx, network, addrs)
}

// Stats returns a point-in-time observability snapshot across all configured networks.
func (n *Node) Stats() Stats {
	if n == nil || n.router == nil {
		return Stats{}
	}
	out := Stats{
		Destination:   n.destB32,
		Ready:         n.ready.Load(),
		Participation: n.cfg.Participation,
		Floodfill:     n.cfg.Participation == ParticipationContributor || (n.cfg.Mesh != nil && n.cfg.Role != RoleEphemeralCLI),
		Networks:      make([]NetworkMetrics, 0, len(n.networks)),
	}
	for _, netName := range n.networks {
		snap, err := n.router.Metrics(netName)
		if err != nil {
			continue
		}
		out.Networks = append(out.Networks, NetworkMetrics{
			Network:                netName,
			Running:                snap.Lifecycle.Running != 0,
			Draining:               snap.Lifecycle.Draining != 0,
			Reachable:              snap.Bootstrap.RouterReachable != 0,
			NetDBRouters:           snap.NetDB.Routers,
			NetDBFloodfills:        snap.NetDB.Floodfills,
			Sessions:               snap.Transport.Sessions,
			NTCP2Sessions:          snap.Transport.NTCP2Sessions,
			SSU2Sessions:           snap.Transport.SSU2Sessions,
			VTLSSessions:           snap.Transport.VTLSSessions,
			VQUICSessions:          snap.Transport.VQUICSessions,
			SentBytes:              snap.Transport.SentBytes,
			ReceivedBytes:          snap.Transport.ReceivedBytes,
			ActiveTunnels:          snap.Tunnel.Active,
			ParticipatingTunnels:   snap.Tunnel.ParticipatingActive,
			ParticipatingForwarded: snap.Tunnel.ParticipatingForwarded,
			RouteMigrations:        snap.Route.Migrations,
			RouteFailovers:         snap.Route.Failovers,
			RouteUpgrades:          snap.Route.Upgrades,
		})
	}
	return out
}

// Drain gracefully drains active transit tunnels before shutdown.
// It is a fast no-op when transit participation is disabled.
func (n *Node) Drain(ctx context.Context) error {
	if n == nil || n.router == nil || !n.cfg.EffectiveTransit() {
		return nil
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), defaultDrainTimeout)
		defer cancel()
	}
	err := n.router.Drain(ctx)
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// Close shuts down the destination and router. Call Drain before Close on long-lived nodes.
func (n *Node) Close() error {
	if n == nil {
		return nil
	}
	n.closeOnce.Do(func() {
		n.closed.Store(true)
		n.ready.Store(false)
		if n.cancel != nil {
			n.cancel()
		}
		var errs []error
		if n.dest != nil {
			if err := n.dest.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		if n.router != nil {
			if err := n.router.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		n.wg.Wait()
		n.ready.Store(false)
		n.closeErr = errors.Join(errs...)
	})
	return n.closeErr
}

// IsMessageTruncated reports whether err indicates an incoming IVNP datagram
// exceeded the caller's read buffer and was truncated.
func IsMessageTruncated(err error) bool {
	return errors.Is(err, ivnp.ErrMessageTruncated)
}

// PeerDestination extracts the cryptographically authenticated peer .b32.i2p address
// from an IVNP stream connection using only the root ivnp facade (ConnInfo / ivnp.Addr).
func PeerDestination(conn net.Conn) (string, error) {
	if conn == nil {
		return "", ErrMissingPeerIdentity
	}
	if info, ok := ivnp.ConnInfo(conn); ok && info.RemoteAddr.Hash != (ivnp.Hash{}) && info.RemoteAddr.Port != 0 {
		host, _, err := net.SplitHostPort(info.RemoteAddr.String())
		if err == nil {
			return ParseDestination(host)
		}
	}
	peer, ok := conn.RemoteAddr().(ivnp.Addr)
	if !ok || peer.Hash == (ivnp.Hash{}) || peer.Port == 0 {
		return "", ErrMissingPeerIdentity
	}
	host, _, err := net.SplitHostPort(peer.String())
	if err != nil {
		return "", ErrMissingPeerIdentity
	}
	return ParseDestination(host)
}

// StreamNetwork returns the IVNP overlay network handle carrying conn, or "" if unavailable.
func StreamNetwork(conn net.Conn) string {
	if conn == nil {
		return ""
	}
	if info, ok := ivnp.ConnInfo(conn); ok {
		return info.Network
	}
	return ""
}

func buildRouterAndDestination(cfg Config, ident *ivnp.Identity) (ivnp.RouterConfig, []ivnp.DestinationOption, error) {
	bindAddr, advAddr, err := resolveListenAdvertise(cfg)
	if err != nil {
		return ivnp.RouterConfig{}, nil, err
	}

	var nets []ivnp.NetworkConfig
	var dialLegs []ivnp.DialLeg
	var roamNets []string

	// 1. Optional local direct LAN network (RoleAgent only).
	// Bind to an ephemeral port by default so multiple local nodes (e.g.
	// portal expose --direct + portal connect --lan, or multi-tunnel agents)
	// never collide on a hardcoded port.
	if cfg.Role == RoleAgent && cfg.LAN {
		lanBind := netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
		if cfg.Listen != "" {
			lanBind = bindAddr
		}
		lanOpts := []ivnp.NetworkOption{
			ivnp.WithVTLS(ivnp.VeilTransportConfig{Enabled: true, DisableAutoPin: true}),
			ivnp.WithVQUIC(ivnp.VeilTransportConfig{Enabled: true, DisableAutoPin: true}),
			ivnp.WithListen(lanBind),
			ivnp.WithDisableReseed(),
			ivnp.WithParticipation(ivnp.ParticipationContributor),
		}
		if cfg.Listen == "" {
			lanOpts = append(lanOpts, ivnp.WithSharedPort())
		}
		lanNet := ivnp.NewDirectNetwork(NetworkNameLAN, NetworkIDLAN, lanOpts...)
		nets = append(nets, lanNet)
		dialLegs = append(dialLegs, ivnp.DialLeg{Network: NetworkNameLAN, After: 0})
		if !cfg.RelayedOnly {
			roamNets = append(roamNets, NetworkNameLAN)
		}
	}

	// 2. Optional dedicated self-hosted mesh.
	if cfg.Mesh != nil {
		meshNet, err := buildMeshNetwork(cfg, cfg.Mesh, bindAddr, advAddr)
		if err != nil {
			return ivnp.RouterConfig{}, nil, err
		}
		meshName := cfg.Mesh.NetworkName()
		nets = append(nets, meshNet)
		dialLegs = append(dialLegs, ivnp.DialLeg{Network: meshName, After: 0})
		if !cfg.RelayedOnly {
			roamNets = append(roamNets, meshName)
		}
	}

	includePublic := cfg.Mesh == nil || !cfg.Mesh.ExclusiveEffective()

	// 3. Official IVNP dedicated overlay (ivnp_net, netId=105).
	if includePublic {
		ivnpNet := buildIVNPNetwork(cfg, bindAddr, advAddr)
		nets = append(nets, ivnpNet)
		dialLegs = append(dialLegs, ivnp.DialLeg{Network: NetworkNameIVNP, After: 0})
		if !cfg.RelayedOnly {
			roamNets = append(roamNets, NetworkNameIVNP)
		}

		// 4. Optional public I2P fallback (netId=2), always non-contributing.
		if cfg.I2PFallback {
			i2pNet := buildI2PFallbackNetwork(cfg, bindAddr, advAddr)
			nets = append(nets, i2pNet)
			dialLegs = append(dialLegs, ivnp.DialLeg{Network: NetworkNamePublicI2P, After: i2pFallbackStagger})
		}
	}

	if len(nets) == 0 {
		return ivnp.RouterConfig{}, nil, errors.New("ivnpnet: no IVNP networks configured")
	}

	routerCfg := ivnp.NewRouterConfig(nets[0], nets[1:]...)
	routerCfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	if !isOutboundOnly(cfg) && cfg.Listen != "" {
		routerCfg.SharedPorts = true
	}
	if cfg.StateDir != "" {
		ivnpDir := filepath.Join(cfg.StateDir, ivnpStateSubdir)
		tmpDir := filepath.Join(ivnpDir, ".tmp")
		if err := os.MkdirAll(tmpDir, 0o700); err != nil {
			return ivnp.RouterConfig{}, nil, fmt.Errorf("ivnpnet: prepare state dir: %w", err)
		}
		routerCfg.Persistence = &ivnp.PersistenceConfig{
			Directory: ivnpDir,
			TempDir:   tmpDir,
			LockMode:  ivnp.PersistenceTaintedCopy,
		}
	}

	destOpts := []ivnp.DestinationOption{
		ivnp.WithIdentity(ident),
		ivnp.WithCryptoTypes(ivnp.CryptoMLKEM1024X25519, ivnp.CryptoMLKEM768X25519, ivnp.CryptoX25519),
		ivnp.WithReadyMode(ivnp.ReadyAsync),
		ivnp.WithDialSchedule(ivnp.DialAdvanceFastFail, dialLegs...),
	}
	if cfg.Role == RoleAgent && cfg.LAN {
		destOpts = append(destOpts, ivnp.WithTunnelsOn(NetworkNameLAN, ivnp.TunnelPoolConfig{
			Inbound:  ivnp.TunnelDirectionConfig{ZeroHop: true, Count: 1, Backup: 2},
			Outbound: ivnp.TunnelDirectionConfig{ZeroHop: true, Count: 1, Backup: 2},
		}))
	}
	if cfg.Mesh != nil {
		destOpts = append(destOpts, overlayTunnelOptions(cfg, cfg.Mesh.NetworkName())...)
	}
	if includePublic {
		destOpts = append(destOpts, overlayTunnelOptions(cfg, NetworkNameIVNP)...)
		if cfg.I2PFallback {
			destOpts = append(destOpts, ivnp.WithTunnelsOn(NetworkNamePublicI2P, ivnp.TunnelPoolConfig{
				Inbound:  ivnp.TunnelDirectionConfig{Count: 2, Backup: 1},
				Outbound: ivnp.TunnelDirectionConfig{Count: 2, Backup: 1},
			}))
		}
	}
	if !cfg.RelayedOnly && len(roamNets) >= 2 {
		destOpts = append(destOpts, ivnp.WithMigrationDomain(ivnp.MigrationDomain{
			Name:     MigrationDomainName,
			Networks: roamNets,
			Policy:   ivnp.BalancedRoutePolicy(ivnp.DefaultBalancedRoutePolicyConfig()),
		}))
	}
	return routerCfg, destOpts, nil
}

func resolveListenAdvertise(cfg Config) (bindAddr, advAddr netip.AddrPort, err error) {
	if cfg.Advertise != "" {
		advAddr, err = parseHostPort(cfg.Advertise, true)
		if err != nil {
			return netip.AddrPort{}, netip.AddrPort{}, err
		}
	}
	if cfg.Listen != "" {
		bindAddr, err = parseHostPort(cfg.Listen, true)
		if err != nil {
			return netip.AddrPort{}, netip.AddrPort{}, err
		}
	} else if advAddr.IsValid() && advAddr.Addr().Is6() {
		bindAddr = netip.AddrPortFrom(netip.IPv6Unspecified(), 0)
	} else {
		bindAddr = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
	}
	if advAddr.IsValid() && advAddr.Port() == 0 && bindAddr.Port() != 0 {
		advAddr = netip.AddrPortFrom(advAddr.Addr(), bindAddr.Port())
	}
	return bindAddr, advAddr, nil
}

func isOutboundOnly(cfg Config) bool {
	return cfg.Role == RoleEphemeralCLI && !cfg.EnableInboundDirect
}

func overlayListenOptions(cfg Config, bindAddr netip.AddrPort) []ivnp.NetworkOption {
	if cfg.Listen != "" {
		return []ivnp.NetworkOption{ivnp.WithListen(bindAddr)}
	}
	return []ivnp.NetworkOption{ivnp.WithListen(bindAddr), ivnp.WithPortGroup("overlay")}
}

func buildIVNPNetwork(cfg Config, bindAddr, advAddr netip.AddrPort) ivnp.NetworkConfig {
	part := mapParticipation(cfg.Participation)
	opts := []ivnp.NetworkOption{
		ivnp.WithParticipation(part),
	}
	if cfg.AllowPrivatePeers {
		opts = append(opts,
			ivnp.WithPeerAddressPolicy(ivnp.PeerAddressPolicyAny),
			ivnp.WithBucketSubnetQuota(0),
			ivnp.WithIPRestriction(0),
			ivnp.WithNetDBConfig(ivnp.NetDBConfig{
				MinRouters:           1,
				RouterInfoFloodfillK: 1,
				LeaseSetFloodfillK:   1,
			}),
		)
	} else {
		// Explicit SSRF defense on public internet overlays (defense-in-depth alongside
		// IVNP v0.14.0's default PeerAddressPolicyPublicOnly on IVNPNetwork()).
		opts = append(opts, ivnp.WithPeerAddressPolicy(ivnp.PeerAddressPolicyPublicOnly))
	}
	if cfg.DisableReseed {
		opts = append(opts, ivnp.WithDisableReseed())
	}
	if cfg.MaxTransitTunnels > 0 || cfg.MaxTransitBPS > 0 {
		opts = append(opts, ivnp.WithTransitLimits(ivnp.TransitLimits{
			MaxTunnels:         cfg.MaxTransitTunnels,
			MaxBandwidthBytesS: cfg.MaxTransitBPS,
		}))
	}
	if isOutboundOnly(cfg) {
		opts = append(opts,
			ivnp.WithNetworkProfile(ivnp.NetworkProfileClient),
			ivnp.WithParticipation(ivnp.ParticipationClient),
			ivnp.WithOutboundOnly(),
		)
	} else {
		opts = append(opts, overlayListenOptions(cfg, bindAddr)...)
		if advAddr.IsValid() {
			opts = append(opts, ivnp.WithAdvertise(advAddr))
		} else if !cfg.DisableAutoNAT && !cfg.AllowPrivatePeers {
			opts = append(opts, ivnp.WithAutoNAT())
		}
	}
	netCfg := ivnp.IVNPNetwork(opts...)
	applyKeepalives(&netCfg)
	return netCfg
}

func buildI2PFallbackNetwork(cfg Config, bindAddr, advAddr netip.AddrPort) ivnp.NetworkConfig {
	// Public I2P (netId=2) never inherits ivnp_net transit contribution.
	part := ivnp.ParticipationOnDemand
	if isOutboundOnly(cfg) {
		part = ivnp.ParticipationClient
	}
	opts := []ivnp.NetworkOption{
		ivnp.WithParticipation(part),
	}
	if cfg.AllowPrivatePeers {
		opts = append(opts, ivnp.WithPeerAddressPolicy(ivnp.PeerAddressPolicyAny))
	} else {
		opts = append(opts, ivnp.WithPeerAddressPolicy(ivnp.PeerAddressPolicyPublicOnly))
	}
	if cfg.DisableReseed {
		opts = append(opts, ivnp.WithDisableReseed())
	}
	if isOutboundOnly(cfg) {
		opts = append(opts, ivnp.WithOutboundOnly())
	} else {
		opts = append(opts, overlayListenOptions(cfg, bindAddr)...)
		if advAddr.IsValid() {
			opts = append(opts, ivnp.WithAdvertise(advAddr))
		} else if !cfg.DisableAutoNAT && !cfg.AllowPrivatePeers {
			opts = append(opts, ivnp.WithAutoNAT())
		}
	}
	netCfg := ivnp.I2PNetwork(opts...)
	applyKeepalives(&netCfg)
	return netCfg
}

func buildMeshNetwork(cfg Config, mesh *MeshConfig, bindAddr, advAddr netip.AddrPort) (ivnp.NetworkConfig, error) {
	opts := []ivnp.NetworkOption{
		ivnp.WithNetDBConfig(ivnp.NetDBConfig{MinRouters: 1, RouterInfoFloodfillK: 1, LeaseSetFloodfillK: 1}),
		ivnp.WithVTLS(ivnp.VeilTransportConfig{Enabled: true, DisableAutoPin: true}),
		ivnp.WithVQUIC(ivnp.VeilTransportConfig{Enabled: true, DisableAutoPin: true}),
	}
	isAllowlistMesh := strings.EqualFold(strings.TrimSpace(mesh.Admission), MeshAdmissionAllowlist) || len(mesh.AllowRouters) > 0
	if cfg.AllowPrivatePeers {
		opts = append(opts, ivnp.WithPeerAddressPolicy(ivnp.PeerAddressPolicyAny), ivnp.WithBucketSubnetQuota(0), ivnp.WithIPRestriction(0))
	} else if !isAllowlistMesh {
		// Open-admission dedicated meshes must not dial private/loopback/metadata
		// IPs advertised by arbitrary peers (SSRF defense).
		opts = append(opts, ivnp.WithPeerAddressPolicy(ivnp.PeerAddressPolicyPublicOnly))
	}
	if isOutboundOnly(cfg) {
		opts = append(opts,
			ivnp.WithNetworkProfile(ivnp.NetworkProfileClient),
			ivnp.WithParticipation(ivnp.ParticipationClient),
			ivnp.WithOutboundOnly(),
		)
	} else {
		// Every non-ephemeral node in a closed mesh contributes floodfill + transit.
		opts = append(opts, ivnp.WithParticipation(ivnp.ParticipationContributor))
		opts = append(opts, overlayListenOptions(cfg, bindAddr)...)
		meshAdv := advAddr
		if strings.TrimSpace(mesh.Advertise) != "" {
			parsed, err := parseHostPort(mesh.Advertise, true)
			if err != nil {
				return ivnp.NetworkConfig{}, fmt.Errorf("%w: invalid mesh advertise: %w", ErrInvalidMeshConfig, err)
			}
			meshAdv = parsed
		}
		if meshAdv.IsValid() {
			opts = append(opts, ivnp.WithAdvertise(meshAdv))
		} else if !cfg.DisableAutoNAT && !cfg.AllowPrivatePeers {
			opts = append(opts, ivnp.WithAutoNAT())
		}
	}

	if len(mesh.ReseedURLs) > 0 {
		certs, err := loadMeshCerts(mesh.ReseedCerts)
		if err != nil {
			return ivnp.NetworkConfig{}, err
		}
		opts = append(opts,
			ivnp.WithReseedURLs(mesh.ReseedURLs...),
			ivnp.WithTrustedReseedCerts(certs...),
		)
	} else {
		opts = append(opts, ivnp.WithDisableReseed())
	}

	if len(mesh.Floodfills) > 0 {
		seeds, err := loadMeshRouterInfos(mesh.Floodfills)
		if err != nil {
			return ivnp.NetworkConfig{}, err
		}
		if len(seeds) > 0 {
			opts = append(opts, ivnp.WithPeerSeeds(seeds...))
		}
	}

	if strings.EqualFold(strings.TrimSpace(mesh.Admission), MeshAdmissionAllowlist) || len(mesh.AllowRouters) > 0 {
		allowed := make([]ivnp.Hash, 0, len(mesh.AllowRouters))
		for _, entry := range mesh.AllowRouters {
			h, err := decodeI2PHash(entry)
			if err != nil {
				return ivnp.NetworkConfig{}, fmt.Errorf("%w: %w", ErrInvalidMeshConfig, err)
			}
			allowed = append(allowed, h)
		}
		opts = append(opts, ivnp.WithPeerAdmission(ivnp.AdmitPeers(allowed...)))
	}

	netCfg := ivnp.NewDedicatedNetwork(mesh.NetworkName(), mesh.NetID, opts...)
	applyKeepalives(&netCfg)
	return netCfg, nil
}

func overlayTunnelOptions(cfg Config, network string) []ivnp.DestinationOption {
	hops := cfg.Hops
	if hops <= 0 {
		hops = DefaultOverlayHops
	}
	inCnt, outCnt := 2, 2
	if !cfg.RelayedOnly {
		outCnt = 1
	}
	pool := ivnp.WithTunnelsOn(network, ivnp.TunnelPoolConfig{
		Inbound:  ivnp.TunnelDirectionConfig{Count: inCnt, Backup: 2},
		Outbound: ivnp.TunnelDirectionConfig{Count: outCnt, Backup: 2},
	})
	switch {
	case cfg.RelayedOnly:
		return []ivnp.DestinationOption{ivnp.WithHopsOn(network, hops, hops), pool}
	case isOutboundOnly(cfg):
		return []ivnp.DestinationOption{ivnp.WithHopsOn(network, hops, 0), ivnp.WithDirectOutboundOn(network), pool}
	default:
		return []ivnp.DestinationOption{ivnp.WithHopsOn(network, hops, 0), ivnp.WithDirectFirstOn(network), pool}
	}
}

func mapParticipation(mode Participation) ivnp.Participation {
	switch mode {
	case ParticipationClient:
		return ivnp.ParticipationClient
	case ParticipationLight:
		return ivnp.ParticipationLight
	case ParticipationWarm:
		return ivnp.ParticipationWarm
	case ParticipationContributor:
		return ivnp.ParticipationContributor
	default:
		return ivnp.ParticipationOnDemand
	}
}

func applyKeepalives(netCfg *ivnp.NetworkConfig) {
	if netCfg.NTCP2.Enabled {
		netCfg.NTCP2.Keepalive = desktopTCPKeepalive
	}
	if netCfg.VTLS.Enabled {
		netCfg.VTLS.Keepalive = desktopTCPKeepalive
	}
	if netCfg.SSU2.Enabled {
		netCfg.SSU2.Keepalive = desktopUDPKeepalive
	}
	if netCfg.VQUIC.Enabled {
		netCfg.VQUIC.Keepalive = desktopUDPKeepalive
	}
}

func loadOrCreateIdentity(stateDir string) (*ivnp.Identity, error) {
	if stateDir == "" {
		return ivnp.GenerateP384Identity()
	}
	ivnpDir := filepath.Join(stateDir, ivnpStateSubdir)
	if err := utils.EnsurePrivateDir(ivnpDir); err != nil {
		return nil, fmt.Errorf("ivnpnet: prepare identity dir: %w", err)
	}
	keyPath := filepath.Join(ivnpDir, destinationKeyFile)
	if ident, ok, err := readPersistedIdentity(keyPath); err != nil {
		return nil, err
	} else if ok {
		return ident, nil
	}

	ident, err := ivnp.GenerateP384Identity()
	if err != nil {
		return nil, fmt.Errorf("ivnpnet: generate identity: %w", err)
	}
	raw, err := ivnp.ExportIdentity(ident)
	if err != nil {
		ident.ReleaseSensitive()
		return nil, fmt.Errorf("ivnpnet: export identity: %w", err)
	}
	defer clear(raw)

	created, err := persistIdentityExclusive(ivnpDir, keyPath, raw)
	if err != nil {
		ident.ReleaseSensitive()
		return nil, err
	}
	if !created {
		// Another process persisted destination.key concurrently; adopt it.
		ident.ReleaseSensitive()
		loaded, ok, loadErr := readPersistedIdentity(keyPath)
		if loadErr != nil {
			return nil, loadErr
		}
		if !ok {
			return nil, fmt.Errorf("ivnpnet: %s disappeared after concurrent creation", keyPath)
		}
		return loaded, nil
	}
	return ident, nil
}

func readPersistedIdentity(keyPath string) (*ivnp.Identity, bool, error) {
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("ivnpnet: read %s: %w", keyPath, err)
	}
	ident, importErr := ivnp.ImportIdentity(raw)
	clear(raw)
	if importErr != nil {
		return nil, false, fmt.Errorf("ivnpnet: load %s: %w", keyPath, importErr)
	}
	return ident, true, nil
}

func persistIdentityExclusive(ivnpDir, keyPath string, raw []byte) (bool, error) {
	tmpFile, err := os.CreateTemp(ivnpDir, destinationKeyFile+".tmp.*")
	if err != nil {
		return false, fmt.Errorf("ivnpnet: create temp identity file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := utils.EnsurePrivateFile(tmpPath); err != nil {
		_ = tmpFile.Close()
		return false, fmt.Errorf("ivnpnet: secure %s: %w", tmpPath, err)
	}
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		return false, fmt.Errorf("ivnpnet: write %s: %w", tmpPath, err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return false, fmt.Errorf("ivnpnet: sync %s: %w", tmpPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return false, fmt.Errorf("ivnpnet: close %s: %w", tmpPath, err)
	}
	if err := os.Link(tmpPath, keyPath); err == nil {
		return true, nil
	} else if errors.Is(err, os.ErrExist) {
		return false, nil
	}
	// Filesystems without hard-link support fall back to atomic rename.
	if err := os.Rename(tmpPath, keyPath); err != nil {
		return false, fmt.Errorf("ivnpnet: persist %s: %w", keyPath, err)
	}
	cleanupTmp = false
	return true, nil
}

func loadMeshCerts(entries []string) ([][]byte, error) {
	out := make([][]byte, 0, len(entries))
	for i, entry := range entries {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "-----BEGIN ") {
			out = append(out, []byte(trimmed))
			continue
		}
		info, err := os.Stat(trimmed)
		if err != nil {
			return nil, fmt.Errorf("%w: reseed_certs[%d]: %w", ErrInvalidMeshConfig, i, err)
		}
		if info.Size() > maxMeshCertBytes {
			return nil, fmt.Errorf("%w: reseed_certs[%d] exceeds %d bytes", ErrInvalidMeshConfig, i, maxMeshCertBytes)
		}
		data, err := os.ReadFile(trimmed)
		if err != nil {
			return nil, fmt.Errorf("%w: reseed_certs[%d]: %w", ErrInvalidMeshConfig, i, err)
		}
		out = append(out, data)
	}
	return out, nil
}

type meshRouterRecord struct {
	RouterInfo string `json:"router_info"`
}

func loadMeshRouterInfos(entries []string) ([][]byte, error) {
	out := make([][]byte, 0, len(entries))
	for i, entry := range entries {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		data, err := readMeshSeedEntry(trimmed)
		if err != nil {
			return nil, fmt.Errorf("%w: floodfills[%d]: %w", ErrInvalidMeshConfig, i, err)
		}
		out = append(out, data)
	}
	return out, nil
}

func readMeshSeedEntry(entry string) ([]byte, error) {
	if info, err := os.Stat(entry); err == nil {
		if info.Size() > maxMeshSeedBytes {
			return nil, fmt.Errorf("seed file exceeds %d bytes", maxMeshSeedBytes)
		}
		raw, err := os.ReadFile(entry)
		if err != nil {
			return nil, err
		}
		if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
			var rec meshRouterRecord
			if err := json.Unmarshal(raw, &rec); err != nil {
				return nil, fmt.Errorf("decode mesh router JSON: %w", err)
			}
			return decodeSeedBytes(rec.RouterInfo)
		}
		return raw, nil
	}
	return decodeSeedBytes(entry)
}

func decodeSeedBytes(encoded string) ([]byte, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return nil, errors.New("empty router_info")
	}
	if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(decoded) > 0 {
		return decoded, nil
	}
	if decoded, err := i2pBase64.DecodeString(trimmed); err == nil && len(decoded) > 0 {
		return decoded, nil
	}
	return nil, errors.New("invalid base64 router_info")
}
