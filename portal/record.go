package portal

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/portal/acme"
	"github.com/gosuda/portal-tunnel/v2/portal/cache"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/transport"
	"github.com/gosuda/portal-tunnel/v2/types"
)

type leaseRecord struct {
	types.Identity
	id                string
	ExpiresAt         time.Time
	FirstSeenAt       time.Time
	LastSeenAt        time.Time
	sourceAddr        netip.Addr
	registerSource    netip.Addr
	ReportedIP        string
	Hostname          string
	AliasEpoch        string
	Namespace         string
	CanonicalHostname string
	localTLSNotAfter  time.Time
	Metadata          types.LeaseMetadata
	Overlay           bool
	OverlayRequire    bool
	replica           bool
	lastSelected      uint64
	pinnedChain       []byte
	verifiedChain     []byte

	registerChallenge *identity.RegisterChallenge

	datagram    *transport.RelayDatagram
	tcpPort     int
	tcpListener *net.TCPListener
	tcpServing  bool
	reverse     *transport.ReversePool

	mu         sync.Mutex
	closed     bool
	closeDone  chan struct{}
	reverseMux *transport.ReverseMux
	bridges    map[*leaseBridge]struct{}
	sourceWarn time.Time
}

func (r *leaseRecord) cacheLeaseLocked() cache.Lease {
	return cache.Lease{ID: r.id, Owner: r.ServiceKey(), Hostname: r.Hostname, ExpiresAt: r.ExpiresAt, LastSeenAt: r.LastSeenAt}
}

func (r *leaseRecord) isPublicEntry() bool {
	return r != nil && (r.CanonicalHostname != "" || r.Hostname != "" || r.tcpPort > 0 || r.datagram != nil)
}

func (r *leaseRecord) hostnames() []string {
	if !r.isPublicEntry() {
		return nil
	}
	var hostnames []string
	if r.CanonicalHostname != "" {
		hostnames = append(hostnames, r.CanonicalHostname)
	}
	if r.Hostname != "" {
		hostnames = append(hostnames, r.Hostname)
	}
	return hostnames
}

func (r *leaseRecord) isExpired(now time.Time) bool {
	return r != nil && ((!now.IsZero() && !now.Before(r.ExpiresAt)) || (r.datagram != nil && r.datagram.Stopped()))
}

// Only newly reserved ports are bound here, before publication. Existing
// sockets stay with their live lease until the registry commits the handoff.
func (r *leaseRecord) bindPorts() error {
	addressInUse := syscall.EADDRINUSE
	if runtime.GOOS == "windows" {
		addressInUse = syscall.Errno(10048) // WSAEADDRINUSE
	}
	if r.datagram != nil {
		if err := r.datagram.Start(); err != nil {
			if errors.Is(err, addressInUse) {
				return errUDPPortExhausted
			}
			return err
		}
	}
	if r.tcpPort > 0 {
		listener, err := net.ListenTCP("tcp", &net.TCPAddr{Port: r.tcpPort})
		if errors.Is(err, addressInUse) {
			return errTCPPortExhausted
		}
		if err != nil {
			return err
		}
		r.tcpListener = listener
	}
	return nil
}

func (r *leaseRecord) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	if r.closed {
		done := r.closeDone
		r.mu.Unlock()
		if done != nil {
			<-done
		}
		return
	}
	r.closed = true
	r.closeDone = make(chan struct{})
	r.revokeBridgesLocked()
	bridges := make([]*leaseBridge, 0, len(r.bridges))
	for bridge := range r.bridges {
		bridges = append(bridges, bridge)
	}
	mux := r.reverseMux
	r.reverseMux = nil
	listener := r.tcpListener
	r.mu.Unlock()
	// Socket shutdown must not hold the registry or record mutex. Concurrent
	// Close callers wait for completion before the registry reuses the ports.
	if listener != nil {
		_ = listener.Close()
	}
	if mux != nil {
		_ = mux.Close()
	}
	if r.reverse != nil {
		r.reverse.Close()
	}
	if r.datagram != nil {
		r.datagram.Close()
	}
	for _, bridge := range bridges {
		r.releaseBridge(bridge)
	}
	close(r.closeDone)
}

type leaseBridge struct {
	ctx     context.Context
	cancel  context.CancelFunc
	source  netip.Prefix
	inbound net.Conn
	reverse net.Conn
}

// sourceAtLimitLocked bounds what one visitor source holds, and what it has
// waiting for a reverse session, where it competes with every other visitor.
func (r *leaseRecord) sourceAtLimitLocked(source netip.Prefix) bool {
	if !source.IsValid() {
		return false
	}
	held, waiting := 0, 0
	for bridge := range r.bridges {
		if bridge.source != source {
			continue
		}
		held++
		if bridge.reverse == nil {
			waiting++
		}
	}
	return held >= defaultLeaseBridgesPerSource || waiting >= defaultLeaseWaitersPerSource
}

func (r *leaseRecord) abortBridge(bridge *leaseBridge) {
	r.mu.Lock()
	aborted := bridge.ctx.Err() != nil
	bridge.cancel()
	inbound, reverse := bridge.inbound, bridge.reverse
	r.mu.Unlock()
	if inbound != nil {
		_ = inbound.SetDeadline(time.Now())
		_ = inbound.Close()
	}
	if reverse != nil {
		_ = reverse.SetDeadline(time.Now())
		if aborted {
			transport.AbortReverseStream(reverse)
		} else {
			_ = reverse.Close()
		}
	}
}

func (r *leaseRecord) releaseBridge(bridge *leaseBridge) {
	r.abortBridge(bridge)
	r.mu.Lock()
	delete(r.bridges, bridge)
	r.mu.Unlock()
}

func (r *leaseRecord) revokeBridgesLocked() {
	for bridge := range r.bridges {
		bridge.cancel()
		if bridge.inbound != nil {
			_ = bridge.inbound.SetDeadline(time.Now())
		}
		if bridge.reverse != nil {
			_ = bridge.reverse.SetDeadline(time.Now())
		}
	}
}

func (r *leaseRecord) attachReverseMux(mux *transport.ReverseMux) error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return net.ErrClosed
	}
	previous := r.reverseMux
	r.reverseMux = mux
	r.mu.Unlock()
	if previous != nil && previous != mux {
		_ = previous.Close()
	}
	return nil
}

func (r *leaseRecord) detachReverseMux(mux *transport.ReverseMux) {
	r.mu.Lock()
	if r.reverseMux == mux {
		r.reverseMux = nil
	}
	r.mu.Unlock()
	_ = mux.Close()
}

func (r *leaseRecord) syncENSGaslessDNS(ctx context.Context, manager *acme.Manager) error {
	if r == nil || manager == nil {
		return nil
	}
	for _, hostname := range r.hostnames() {
		if err := manager.SyncLeaseHostname(ctx, hostname, r.Address); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) syncLeaseDNS(ctx context.Context, record *leaseRecord) error {
	if s == nil || record == nil || s.registry == nil {
		return nil
	}
	registry := s.registry
	registry.mu.RLock()
	defer registry.mu.RUnlock()

	if registry.recordByLease(record.ServiceKey(), record.id, time.Now()) != record {
		return errRegistrationStale
	}
	return record.syncENSGaslessDNS(ctx, s.acmeManager)
}

func (s *Server) isDNSHostnameOwnedLocked(hostname string, now time.Time) bool {
	for _, current := range s.registry.records {
		if current == nil || current.isExpired(now) {
			continue
		}
		for _, currentHostname := range current.hostnames() {
			if currentHostname == hostname {
				return true
			}
		}
	}
	return false
}

func (s *Server) deleteLeaseDNS(ctx context.Context, record *leaseRecord) {
	if s == nil || record == nil || s.acmeManager == nil || s.registry == nil {
		return
	}
	registry := s.registry
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	now := time.Now()

	hostnames := record.hostnames()
	for _, hostname := range hostnames {
		if s.isDNSHostnameOwnedLocked(hostname, now) {
			continue
		}
		// Delete only records intent; the DNS worker performs provider I/O.
		// Keeping the registry read lock through admission orders withdrawal
		// against registration's write lock and its later DNS publication.
		err := s.acmeManager.DeleteLeaseHostname(ctx, hostname)
		if err != nil {
			log.Warn().
				Err(err).
				Str("hostname", hostname).
				Str("address", record.Address).
				Msg("delete ens gasless hostname")
		}
	}
}
