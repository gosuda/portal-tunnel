//go:build !js

package direct

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/portal/internal/directstatement"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

const (
	maxDirectUDPSessions        = 1024
	maxDirectUDPSessionsPerPeer = 16
	directUDPSessionIdle        = 2 * time.Minute
	directUDPUnansweredIdle     = 30 * time.Second
	directUDPReapPeriod         = 30 * time.Second
	directUDPWriteTimeout       = 10 * time.Second
	directUDPBufSize            = 65536
	directUDPEphemeralPortBase  = 49152
	directUDPEphemeralPortSpan  = 65535 - directUDPEphemeralPortBase + 1
	// Quarantine released client virtual ports past the server's worst-case
	// idle retention (2m idle + two 30s reaper intervals) so a new local UDP
	// client never inherits an earlier client's server session or late replies.
	directUDPPortQuarantine = directUDPSessionIdle + 2*directUDPReapPeriod
)

var (
	errDirectUDPDisabled      = errors.New("direct: UDP listener is not enabled on this listener")
	errDirectUDPNotAdvertised = errors.New("direct: remote service did not advertise Direct Connect UDP (enable --udp alongside --direct)")
	errNoUDPVirtualPorts      = errors.New("direct: no ephemeral IVNP UDP virtual ports available")
)

type directServerUDPSession struct {
	key        string
	clientDest string
	peerAddr   net.Addr
	packetConn net.PacketConn
	localConn  net.Conn
	lastActive atomic.Int64
	closeOnce  sync.Once
}

func (s *directServerUDPSession) touch() {
	s.lastActive.Store(time.Now().UnixNano())
}

func (s *directServerUDPSession) close() {
	s.closeOnce.Do(func() {
		_ = s.localConn.Close()
	})
}

// ProxyUDP serves Direct Connect UDP sessions for l over IVNP session datagrams
// (protocol 241), relying directly on IVNP's post-quantum ECIES session ratchet
// for peer authentication, anti-replay, and VQUIC unreliable datagram transport.
func (l *Listener) ProxyUDP(ctx context.Context, targetAddr string) error {
	if l == nil || len(l.packetConns) == 0 {
		return errDirectUDPDisabled
	}
	target, err := utils.NormalizeLoopbackTarget(targetAddr)
	if err != nil {
		return fmt.Errorf("direct: invalid udp target: %w", err)
	}
	if target == "" {
		return errors.New("direct: udp target is required")
	}
	if _, err := net.ResolveUDPAddr("udp", target); err != nil {
		return fmt.Errorf("direct: invalid udp target %q: %w", target, err)
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	var (
		mu           sync.Mutex
		shuttingDown bool
		sessions     = make(map[string]*directServerUDPSession)
		peerCount    = make(map[string]int)
		wg           sync.WaitGroup
		errMu        sync.Mutex
		firstErr     error
	)

	recordErr := func(err error) {
		if err == nil || errors.Is(err, net.ErrClosed) || runCtx.Err() != nil {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
		cancelRun()
	}

	decrementPeerCountLocked := func(dest string) {
		if n := peerCount[dest]; n <= 1 {
			delete(peerCount, dest)
		} else {
			peerCount[dest] = n - 1
		}
	}

	closeAllSessions := func(markShutdown bool) {
		mu.Lock()
		if markShutdown {
			shuttingDown = true
		}
		active := make([]*directServerUDPSession, 0, len(sessions))
		for k, s := range sessions {
			active = append(active, s)
			delete(sessions, k)
		}
		clear(peerCount)
		mu.Unlock()
		for _, s := range active {
			s.close()
		}
	}

	removeSession := func(s *directServerUDPSession) {
		mu.Lock()
		if cur, ok := sessions[s.key]; ok && cur == s {
			delete(sessions, s.key)
			decrementPeerCountLocked(s.clientDest)
		}
		mu.Unlock()
		s.close()
	}

	reapDone := make(chan struct{})
	wg.Go(func() {
		ticker := time.NewTicker(directUDPReapPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-reapDone:
				return
			case <-ticker.C:
				cutoff := time.Now().Add(-directUDPSessionIdle).UnixNano()
				var stale []*directServerUDPSession
				mu.Lock()
				for k, s := range sessions {
					if s.lastActive.Load() < cutoff {
						stale = append(stale, s)
						delete(sessions, k)
						decrementPeerCountLocked(s.clientDest)
					}
				}
				mu.Unlock()
				for _, s := range stale {
					s.close()
				}
			}
		}
	})

	dialer := &net.Dialer{Timeout: defaultTargetDialTimeout}

	getOrCreateSession := func(netName string, pc net.PacketConn, peerAddr net.Addr, clientDest string) *directServerUDPSession {
		key := netName + "\x00" + peerAddr.String()
		mu.Lock()
		if shuttingDown {
			mu.Unlock()
			return nil
		}
		if existing, ok := sessions[key]; ok {
			existing.touch()
			mu.Unlock()
			return existing
		}
		if len(sessions) >= maxDirectUDPSessions || peerCount[clientDest] >= maxDirectUDPSessionsPerPeer {
			mu.Unlock()
			return nil
		}
		mu.Unlock()

		localConn, dialErr := dialer.DialContext(runCtx, "udp", target)
		if dialErr != nil {
			if runCtx.Err() == nil {
				log.Warn().Err(dialErr).Str("target", target).Msg("direct connect local udp dial failed")
			}
			return nil
		}
		sess := &directServerUDPSession{
			key:        key,
			clientDest: clientDest,
			peerAddr:   peerAddr,
			packetConn: pc,
			localConn:  localConn,
		}
		sess.touch()

		mu.Lock()
		if shuttingDown || runCtx.Err() != nil {
			mu.Unlock()
			_ = localConn.Close()
			return nil
		}
		if existing, ok := sessions[key]; ok {
			existing.touch()
			mu.Unlock()
			_ = localConn.Close()
			return existing
		}
		if len(sessions) >= maxDirectUDPSessions || peerCount[clientDest] >= maxDirectUDPSessionsPerPeer {
			mu.Unlock()
			_ = localConn.Close()
			return nil
		}
		sessions[key] = sess
		peerCount[clientDest]++
		mu.Unlock()

		wg.Go(func() {
			defer removeSession(sess)
			replyBuf := make([]byte, directUDPBufSize)
			for {
				rn, rerr := sess.localConn.Read(replyBuf)
				if rerr != nil {
					return
				}
				if rn == 0 || rn > ivnpnet.MaxPacketSize {
					continue
				}
				sess.touch()
				_ = sess.packetConn.SetWriteDeadline(time.Now().Add(directUDPWriteTimeout))
				if _, werr := sess.packetConn.WriteTo(replyBuf[:rn], sess.peerAddr); werr != nil {
					if errors.Is(werr, net.ErrClosed) || runCtx.Err() != nil {
						return
					}
					log.Debug().Err(werr).Str("network", netName).Str("peer", clientDest).Msg("direct connect udp reply write failed")
				}
			}
		})
		return sess
	}

	stopWatcher := context.AfterFunc(runCtx, func() {
		for _, pc := range l.packetConns {
			_ = pc.Close()
		}
		closeAllSessions(true)
	})
	defer stopWatcher()

	var readers sync.WaitGroup
	for netName, pc := range l.packetConns {
		readers.Go(func() {
			buf := make([]byte, directUDPBufSize)
			for {
				n, peerAddr, rerr := pc.ReadFrom(buf)
				if rerr != nil {
					if ivnpnet.IsMessageTruncated(rerr) {
						continue
					}
					recordErr(rerr)
					return
				}
				if n == 0 || peerAddr == nil {
					continue
				}
				clientDest, derr := ivnpnet.PacketSourceDestination(peerAddr)
				if derr != nil {
					continue
				}
				sess := getOrCreateSession(netName, pc, peerAddr, clientDest)
				if sess == nil {
					continue
				}
				if _, werr := sess.localConn.Write(buf[:n]); werr != nil {
					removeSession(sess)
				}
			}
		})
	}

	readers.Wait()
	cancelRun()
	stopWatcher()
	close(reapDone)
	closeAllSessions(true)
	wg.Wait()
	if ctx.Err() != nil {
		return nil
	}
	return firstErr
}

type directClientUDPSession struct {
	key             string
	localAddr       net.Addr
	virtualPort     uint16
	remoteConn      net.PacketConn
	lastActive      atomic.Int64
	unansweredSince atomic.Int64
	closeOnce       sync.Once
}

type udpPortAllocator struct {
	cursor     uint32
	active     map[uint16]struct{}
	quarantine map[uint16]int64
}

func newUDPPortAllocator() udpPortAllocator {
	var seed [4]byte
	_, _ = rand.Read(seed[:])
	return udpPortAllocator{
		cursor:     binary.BigEndian.Uint32(seed[:]) % directUDPEphemeralPortSpan,
		active:     make(map[uint16]struct{}),
		quarantine: make(map[uint16]int64),
	}
}

func (a *udpPortAllocator) reserveLocked(nowNano int64) (uint16, error) {
	for i := range uint32(directUDPEphemeralPortSpan) {
		idx := (a.cursor + i) % directUDPEphemeralPortSpan
		port := uint16(directUDPEphemeralPortBase + idx)
		if _, busy := a.active[port]; busy {
			continue
		}
		if until, quarantined := a.quarantine[port]; quarantined {
			if nowNano < until {
				continue
			}
			delete(a.quarantine, port)
		}
		a.active[port] = struct{}{}
		a.cursor = (idx + 1) % directUDPEphemeralPortSpan
		return port, nil
	}
	return 0, errNoUDPVirtualPorts
}

func (a *udpPortAllocator) releaseLocked(port uint16, quarantineUntilNano int64) {
	if port == 0 {
		return
	}
	delete(a.active, port)
	if quarantineUntilNano > 0 {
		a.quarantine[port] = quarantineUntilNano
	}
}

func (a *udpPortAllocator) pruneLocked(nowNano int64) {
	for port, until := range a.quarantine {
		if nowNano >= until {
			delete(a.quarantine, port)
		}
	}
}

func (s *directClientUDPSession) touch() {
	s.lastActive.Store(time.Now().UnixNano())
}

func (s *directClientUDPSession) noteSend() {
	now := time.Now().UnixNano()
	s.lastActive.Store(now)
	s.unansweredSince.CompareAndSwap(0, now)
}

func (s *directClientUDPSession) noteRecv() {
	s.lastActive.Store(time.Now().UnixNano())
	s.unansweredSince.Store(0)
}

func (s *directClientUDPSession) close() {
	s.closeOnce.Do(func() {
		if s.remoteConn != nil {
			_ = s.remoteConn.Close()
		}
	})
}

// ResolvePacketPort determines the target IVNP UDP port for target.
// Signed DirectStatements must explicitly advertise PacketPort; bare .b32.i2p
// targets default to types.DirectConnectPacketPort (4020).
func ResolvePacketPort(target Target) (string, error) {
	if strings.TrimSpace(target.PacketPort) != "" {
		return directstatement.NormalizePort(target.PacketPort, types.DirectConnectPacketPort)
	}
	if target.Statement != nil {
		return "", errDirectUDPNotAdvertised
	}
	return types.DirectConnectPacketPort, nil
}

// ServeUDPForward receives UDP datagrams on localConn and forwards each local
// client flow over an authenticated IVNP session datagram virtual port (protocol 241).
func (d *Dialer) ServeUDPForward(ctx context.Context, localConn net.PacketConn, target Target) error {
	if d == nil || d.node == nil {
		return net.ErrClosed
	}
	if localConn == nil {
		return errors.New("direct: local UDP packet conn is required")
	}
	if target.Destination == "" {
		return errInvalidTarget
	}
	packetPort, err := ResolvePacketPort(target)
	if err != nil {
		return err
	}
	remoteAddr, err := ivnpnet.ParsePacketAddr(target.Destination, packetPort)
	if err != nil {
		return fmt.Errorf("direct: parse ivnp packet destination: %w", err)
	}

	var (
		mu       sync.Mutex
		sessions = make(map[string]*directClientUDPSession)
		ports    = newUDPPortAllocator()
		wg       sync.WaitGroup
	)

	closeAllSessions := func() {
		mu.Lock()
		active := make([]*directClientUDPSession, 0, len(sessions))
		for k, s := range sessions {
			active = append(active, s)
			delete(sessions, k)
			ports.releaseLocked(s.virtualPort, 0)
		}
		mu.Unlock()
		for _, s := range active {
			s.close()
		}
	}

	removeSession := func(s *directClientUDPSession) {
		mu.Lock()
		if cur, ok := sessions[s.key]; ok && cur == s {
			delete(sessions, s.key)
			ports.releaseLocked(s.virtualPort, time.Now().Add(directUDPPortQuarantine).UnixNano())
		}
		mu.Unlock()
		s.close()
	}

	reapDone := make(chan struct{})
	wg.Go(func() {
		ticker := time.NewTicker(directUDPReapPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-reapDone:
				return
			case <-ticker.C:
				now := time.Now()
				nowNano := now.UnixNano()
				cutoff := now.Add(-directUDPSessionIdle).UnixNano()
				unansweredCutoff := now.Add(-directUDPUnansweredIdle).UnixNano()
				quarantineUntil := now.Add(directUDPPortQuarantine).UnixNano()
				var stale []*directClientUDPSession
				mu.Lock()
				ports.pruneLocked(nowNano)
				for k, s := range sessions {
					unanswered := s.unansweredSince.Load()
					blackholed := unanswered > 0 && unanswered < unansweredCutoff
					if s.lastActive.Load() < cutoff || blackholed {
						stale = append(stale, s)
						delete(sessions, k)
						ports.releaseLocked(s.virtualPort, quarantineUntil)
					}
				}
				mu.Unlock()
				for _, s := range stale {
					s.close()
				}
			}
		}
	})

	getOrCreateSession := func(clientAddr net.Addr) (*directClientUDPSession, error) {
		key := clientAddr.String()
		var (
			port       uint16
			remoteConn net.PacketConn
		)
		for range directUDPEphemeralPortSpan {
			mu.Lock()
			if existing, ok := sessions[key]; ok {
				existing.touch()
				mu.Unlock()
				return existing, nil
			}
			if len(sessions) >= maxDirectUDPSessions {
				mu.Unlock()
				return nil, nil
			}
			reserved, perr := ports.reserveLocked(time.Now().UnixNano())
			mu.Unlock()
			if perr != nil {
				return nil, perr
			}
			conn, listenErr := d.node.ListenPacket(ctx, strconv.Itoa(int(reserved)))
			if listenErr != nil {
				mu.Lock()
				if ivnpnet.IsAddressInUse(listenErr) {
					ports.releaseLocked(reserved, time.Now().Add(directUDPReapPeriod).UnixNano())
					mu.Unlock()
					continue
				}
				ports.releaseLocked(reserved, 0)
				mu.Unlock()
				return nil, listenErr
			}
			port = reserved
			remoteConn = conn
			break
		}
		if remoteConn == nil {
			return nil, errNoUDPVirtualPorts
		}

		sess := &directClientUDPSession{
			key:         key,
			localAddr:   clientAddr,
			virtualPort: port,
			remoteConn:  remoteConn,
		}
		sess.touch()

		mu.Lock()
		if ctx.Err() != nil {
			ports.releaseLocked(port, 0)
			mu.Unlock()
			sess.close()
			return nil, ctx.Err()
		}
		if existing, ok := sessions[key]; ok {
			existing.touch()
			ports.releaseLocked(port, 0)
			mu.Unlock()
			sess.close()
			return existing, nil
		}
		if len(sessions) >= maxDirectUDPSessions {
			ports.releaseLocked(port, 0)
			mu.Unlock()
			sess.close()
			return nil, nil
		}
		sessions[key] = sess
		mu.Unlock()

		wg.Go(func() {
			defer removeSession(sess)
			replyBuf := make([]byte, directUDPBufSize)
			for {
				rn, fromAddr, rerr := sess.remoteConn.ReadFrom(replyBuf)
				if rerr != nil {
					if ivnpnet.IsMessageTruncated(rerr) {
						continue
					}
					return
				}
				if rn == 0 || !ivnpnet.PacketAddrEqual(fromAddr, remoteAddr) {
					continue
				}
				sess.noteRecv()
				if _, werr := localConn.WriteTo(replyBuf[:rn], sess.localAddr); werr != nil {
					if errors.Is(werr, net.ErrClosed) || ctx.Err() != nil {
						return
					}
				}
			}
		})
		return sess, nil
	}

	stopWatcher := context.AfterFunc(ctx, func() {
		_ = localConn.Close()
		closeAllSessions()
	})
	defer stopWatcher()

	buf := make([]byte, directUDPBufSize)
	var readErr error
	failures := 0
	for {
		n, clientAddr, rerr := localConn.ReadFrom(buf)
		if rerr != nil {
			failures++
			if utils.RetryUDPRead(rerr, failures, ctx.Done()) {
				continue
			}
			readErr = rerr
			break
		}
		failures = 0
		if n == 0 || clientAddr == nil {
			continue
		}
		if n > ivnpnet.MaxPacketSize {
			log.Debug().Int("bytes", n).Int("max", ivnpnet.MaxPacketSize).Msg("direct connect udp local datagram exceeds max payload, dropping")
			continue
		}
		sess, serr := getOrCreateSession(clientAddr)
		if serr != nil {
			if ctx.Err() != nil {
				break
			}
			log.Warn().Err(serr).Str("destination", target.Destination).Msg("direct connect udp session open failed")
			continue
		}
		if sess == nil {
			continue
		}
		sess.noteSend()
		_ = sess.remoteConn.SetWriteDeadline(time.Now().Add(directUDPWriteTimeout))
		if _, werr := sess.remoteConn.WriteTo(buf[:n], remoteAddr); werr != nil {
			if ctx.Err() != nil {
				break
			}
			if errors.Is(werr, net.ErrClosed) {
				removeSession(sess)
				continue
			}
			log.Debug().Err(werr).Str("destination", target.Destination).Msg("direct connect udp send failed")
		}
	}

	stopWatcher()
	close(reapDone)
	closeAllSessions()
	wg.Wait()
	if readErr == nil || errors.Is(readErr, net.ErrClosed) || ctx.Err() != nil {
		return nil
	}
	return readErr
}
