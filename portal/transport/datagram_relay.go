package transport

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/rs/zerolog/log"
	"golang.org/x/time/rate"

	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

const (
	defaultFlowCleanupInterval  = 30 * time.Second
	defaultUDPNewFlowsPerSecond = 64
	defaultUDPNewFlowBurst      = 128
)

type flowState struct {
	addr     netip.AddrPort
	lastSeen time.Time
}

// One socket has one reader, even across lease replacements. QUIC sessions,
// flow IDs and policy gates belong to the individual lease, not the socket.
type relayUDPSocket struct {
	*net.UDPConn
	owner atomic.Pointer[RelayDatagram]
	done  chan struct{}
}

// RelayDatagram owns the UDP flows and QUIC backhaul binding for one lease.
type RelayDatagram struct {
	identityKey types.ServiceIdentityKey
	port        int
	session     *DatagramSession
	flowTable   map[uint32]*flowState
	addrIndex   map[netip.AddrPort]uint32
	nextFlow    uint32
	enabled     atomic.Bool
	newFlows    *rate.Limiter
	dropLogs    *rate.Limiter

	socket  *relayUDPSocket
	writeMu sync.Mutex

	started bool
	mu      sync.Mutex
}

func NewRelayDatagram(identityKey types.ServiceIdentityKey, port int) *RelayDatagram {
	return &RelayDatagram{
		identityKey: identityKey,
		port:        port,
		session:     NewDatagramSession(256, true),
		flowTable:   make(map[uint32]*flowState),
		addrIndex:   make(map[netip.AddrPort]uint32),
		nextFlow:    1,
		newFlows:    rate.NewLimiter(defaultUDPNewFlowsPerSecond, defaultUDPNewFlowBurst),
		dropLogs:    rate.NewLimiter(rate.Every(time.Second), 1),
	}
}

// Start acquires UDP ingress and starts the owned workers once. Construction
// and failed starts leave no goroutines running; a closed endpoint cannot restart.
func (d *RelayDatagram) Start() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	select {
	case <-d.session.Done():
		return net.ErrClosed
	default:
	}
	if d.started {
		return nil
	}
	if d.port > 0 {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: d.port})
		if err != nil {
			return fmt.Errorf("listen udp :%d: %w", d.port, err)
		}
		d.socket = &relayUDPSocket{UDPConn: conn, done: make(chan struct{})}
		d.socket.owner.Store(d)
		go d.socket.readLoop()
	}
	d.startWorkers()

	log.Info().
		Str("component", "udp-relay").
		Str("identity_key", d.identityKey.String()).
		Int("port", d.port).
		Msg("udp relay started")

	return nil
}

func (d *RelayDatagram) startWorkers() {
	d.started = true
	go d.runDispatchLoop()
	go d.runCleanupLoop()
}

// PauseWrites drains in-flight replies before a registry transaction. Resume
// after committing or rejecting the transfer, never wait for I/O under the registry lock.
func (d *RelayDatagram) PauseWrites() func() {
	d.writeMu.Lock()
	return d.writeMu.Unlock
}

// Stopped distinguishes a terminal ingress failure from a backhaul reconnect.
func (d *RelayDatagram) Stopped() bool {
	select {
	case <-d.session.Done():
		return true
	default:
		return false
	}
}

// Handoff transfers ingress to a fresh, initially disabled lease. The caller
// pauses writes before the transfer and closes the previous backhaul afterward.
func (d *RelayDatagram) Handoff() (*RelayDatagram, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	next := NewRelayDatagram(d.identityKey, d.port)
	next.socket = d.socket
	if d.socket == nil || !d.socket.owner.CompareAndSwap(d, next) {
		return nil, net.ErrClosed
	}
	d.enabled.Store(false)
	next.startWorkers()
	return next, nil
}

func (d *RelayDatagram) Close() {
	if d == nil {
		return
	}
	d.enabled.Store(false)
	d.session.Close("lease stopped")
	d.mu.Lock()
	socket := d.socket
	clear(d.flowTable)
	clear(d.addrIndex)
	d.mu.Unlock()
	if socket != nil && socket.owner.CompareAndSwap(d, nil) {
		close(socket.done)
		_ = socket.Close()
	}
}

func (d *RelayDatagram) BindBackhaul(conn *quic.Conn) error {
	recvDone, err := d.session.Bind(conn)
	if err != nil {
		return err
	}
	go func() {
		if err := <-recvDone; err != nil {
			log.Warn().
				Err(err).
				Str("component", "quic-backhaul").
				Str("identity_key", d.identityKey.String()).
				Msg("quic backhaul receive loop ended")
		}
	}()

	log.Info().
		Str("component", "quic-backhaul").
		Str("identity_key", d.identityKey.String()).
		Str("remote_addr", conn.RemoteAddr().String()).
		Msg("quic backhaul connection registered")
	return nil
}

func (d *RelayDatagram) touchFlow(addr netip.AddrPort, now time.Time) (id uint32, fresh, admitted bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	select {
	case <-d.session.Done():
		return 0, false, false
	default:
	}

	if id, ok := d.addrIndex[addr]; ok {
		if flow, exists := d.flowTable[id]; exists && flow != nil {
			flow.lastSeen = now
			return id, false, true
		}
		delete(d.addrIndex, addr)
	}

	if len(d.flowTable) >= types.DefaultUDPMaxFlows || !d.newFlows.AllowN(now, 1) {
		return 0, false, false
	}

	for {
		id = d.nextFlow
		d.nextFlow++
		if _, exists := d.flowTable[id]; !exists {
			break
		}
	}
	d.flowTable[id] = &flowState{
		addr:     addr,
		lastSeen: now,
	}
	d.addrIndex[addr] = id
	return id, true, true
}

func (d *RelayDatagram) UDPPort() int {
	if d == nil {
		return 0
	}
	return d.port
}

// ActiveFlowCount returns the number of currently tracked UDP flows.
func (d *RelayDatagram) ActiveFlowCount() int64 {
	if d == nil {
		return 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return int64(len(d.flowTable))
}

// SetEnabled gates traffic in both directions while keeping the socket bound.
func (d *RelayDatagram) SetEnabled(enabled bool) {
	if d == nil {
		return
	}
	d.enabled.Store(enabled)
}

func (d *RelayDatagram) runDispatchLoop() {
	for {
		select {
		case <-d.session.Done():
			return
		case frame := <-d.session.incoming:
			d.dispatch(frame)
		}
	}
}

func (d *RelayDatagram) dispatch(frame types.DatagramFrame) {
	if !d.enabled.Load() || len(frame.Payload) > types.MaxUDPPayloadSize {
		return
	}
	d.mu.Lock()
	flow, ok := d.flowTable[frame.FlowID]
	if !ok || flow == nil || d.socket == nil {
		d.mu.Unlock()
		return
	}

	flow.lastSeen = time.Now()
	addr := flow.addr
	conn := d.socket
	d.mu.Unlock()

	d.writeMu.Lock()
	if !d.enabled.Load() || conn.owner.Load() != d {
		d.writeMu.Unlock()
		return
	}
	_, err := conn.WriteToUDPAddrPort(frame.Payload, addr)
	d.writeMu.Unlock()
	if err != nil {
		if d.dropLogs.Allow() {
			log.Warn().Err(err).Str("component", "udp-relay").
				Str("identity_key", d.identityKey.String()).
				Msg("flow writeback failed; further packet drops may be suppressed")
		}
		d.forgetFlow(frame.FlowID)
	}
}

func (d *RelayDatagram) runCleanupLoop() {
	ticker := time.NewTicker(defaultFlowCleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-d.session.Done():
			return
		case now := <-ticker.C:
			d.expireIdleFlows(now)
		}
	}
}

func (d *RelayDatagram) expireIdleFlows(now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()

	for flowID, flow := range d.flowTable {
		if flow == nil || now.Sub(flow.lastSeen) > types.DefaultUDPFlowIdleTimeout {
			if flow != nil {
				delete(d.addrIndex, flow.addr)
			}
			delete(d.flowTable, flowID)
		}
	}
}

func (d *RelayDatagram) forgetFlow(flowID uint32) {
	d.mu.Lock()
	defer d.mu.Unlock()

	flow, ok := d.flowTable[flowID]
	if !ok {
		return
	}
	if flow != nil {
		delete(d.addrIndex, flow.addr)
	}
	delete(d.flowTable, flowID)
}

func (s *relayUDPSocket) readLoop() {
	buf := make([]byte, 65535)
	failures := 0
	for {
		n, clientAddr, err := s.ReadFromUDPAddrPort(buf)
		if err != nil {
			failures++
			if utils.RetryUDPRead(err, failures, s.done) {
				continue
			}
			if owner := s.owner.Swap(nil); owner != nil {
				_ = s.Close()
				owner.Close()
				log.Warn().Err(err).Str("component", "udp-relay").
					Str("identity_key", owner.identityKey.String()).Msg("udp ingress stopped")
			}
			return
		}
		failures = 0
		if owner := s.owner.Load(); owner != nil {
			owner.forwardDatagram(clientAddr, buf[:n])
		}
	}
}

func (d *RelayDatagram) forwardDatagram(addr netip.AddrPort, payload []byte) {
	if !d.enabled.Load() || len(payload) > types.MaxUDPPayloadSize || !d.session.Connected() {
		return
	}
	flowID, fresh, admitted := d.touchFlow(addr, time.Now())
	if !admitted {
		return
	}
	if !d.enabled.Load() {
		if fresh {
			d.forgetFlow(flowID)
		}
		return
	}
	if err := d.session.Send(flowID, payload); err != nil {
		if fresh {
			d.forgetFlow(flowID)
		}
		if d.dropLogs.Allow() {
			log.Warn().Err(err).Str("component", "udp-relay").
				Str("identity_key", d.identityKey.String()).
				Msg("send to quic backhaul failed; further packet drops may be suppressed")
		}
	}
}
