//go:build !js

package direct

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/types"
)

const (
	maxDirectUDPSessions = 1024
	directUDPSessionIdle = 2 * time.Minute
	directUDPReapPeriod  = 30 * time.Second
	directUDPBufSize     = 65536
)

var (
	errDirectUDPDisabled      = errors.New("direct: UDP Datagram2 listener is not enabled on this listener")
	errDirectUDPNotAdvertised = errors.New("direct: remote service did not advertise Direct Connect UDP (enable --udp alongside --direct)")
)

type directServerUDPSession struct {
	key        string
	localConn  net.Conn
	peerAddr   net.Addr
	packetConn net.PacketConn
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

// ProxyUDP forwards authenticated IVNP Datagram2 packets received by l to a
// local UDP upstream (targetAddr) with bounded per-peer session tracking, and
// returns upstream replies back over the originating IVNP network.
func (l *Listener) ProxyUDP(ctx context.Context, targetAddr string) error {
	if l == nil || len(l.packetConns) == 0 {
		return errDirectUDPDisabled
	}
	target := normalizeTCPTarget(targetAddr)
	if target == "" {
		return errors.New("direct: udp target is required")
	}
	if _, err := net.ResolveUDPAddr("udp", target); err != nil {
		return fmt.Errorf("direct: invalid udp target %q: %w", target, err)
	}

	var (
		mu       sync.Mutex
		sessions = make(map[string]*directServerUDPSession)
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
	)
	recordErr := func(err error) {
		if err == nil || errors.Is(err, net.ErrClosed) {
			return
		}
		select {
		case <-ctx.Done():
			return
		default:
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
	}

	closeAllSessions := func() {
		mu.Lock()
		active := make([]*directServerUDPSession, 0, len(sessions))
		for k, s := range sessions {
			active = append(active, s)
			delete(sessions, k)
		}
		mu.Unlock()
		for _, s := range active {
			s.close()
		}
	}

	removeSession := func(s *directServerUDPSession) {
		mu.Lock()
		if cur, ok := sessions[s.key]; ok && cur == s {
			delete(sessions, s.key)
		}
		mu.Unlock()
		s.close()
	}

	reapDone := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(directUDPReapPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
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
					}
				}
				mu.Unlock()
				for _, s := range stale {
					s.close()
				}
			}
		}
	}()

	dialer := &net.Dialer{Timeout: defaultTargetDialTimeout}
	getOrCreateSession := func(netName string, pc net.PacketConn, peerAddr net.Addr) (*directServerUDPSession, error) {
		key := netName + "\x00" + peerAddr.String()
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
		mu.Unlock()

		localConn, err := dialer.DialContext(ctx, "udp", target)
		if err != nil {
			return nil, err
		}
		sess := &directServerUDPSession{
			key:        key,
			localConn:  localConn,
			peerAddr:   peerAddr,
			packetConn: pc,
		}
		sess.touch()

		mu.Lock()
		if existing, ok := sessions[key]; ok {
			existing.touch()
			mu.Unlock()
			sess.close()
			return existing, nil
		}
		if len(sessions) >= maxDirectUDPSessions {
			mu.Unlock()
			sess.close()
			return nil, nil
		}
		sessions[key] = sess
		mu.Unlock()

		wg.Add(1)
		go func() {
			defer wg.Done()
			defer removeSession(sess)
			replyBuf := make([]byte, directUDPBufSize)
			for {
				rn, err := sess.localConn.Read(replyBuf)
				if err != nil {
					return
				}
				if rn == 0 {
					continue
				}
				sess.touch()
				if _, werr := sess.packetConn.WriteTo(replyBuf[:rn], sess.peerAddr); werr != nil {
					if errors.Is(werr, net.ErrClosed) || ctx.Err() != nil {
						return
					}
					log.Debug().Err(werr).Str("network", netName).Str("peer", sess.peerAddr.String()).Msg("direct connect udp reply write failed")
				}
			}
		}()
		return sess, nil
	}

	stopDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			for _, pc := range l.packetConns {
				_ = pc.Close()
			}
			closeAllSessions()
		case <-stopDone:
		}
	}()

	var readers sync.WaitGroup
	for netName, pc := range l.packetConns {
		readers.Add(1)
		go func(name string, conn net.PacketConn) {
			defer readers.Done()
			buf := make([]byte, directUDPBufSize)
			for {
				n, peerAddr, err := conn.ReadFrom(buf)
				if err != nil {
					recordErr(err)
					return
				}
				if n == 0 || peerAddr == nil {
					continue
				}
				sess, err := getOrCreateSession(name, conn, peerAddr)
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					log.Warn().Err(err).Str("target", target).Msg("direct connect local udp dial failed")
					continue
				}
				if sess == nil {
					continue
				}
				if _, err := sess.localConn.Write(buf[:n]); err != nil {
					removeSession(sess)
				}
			}
		}(netName, pc)
	}

	readers.Wait()
	close(reapDone)
	close(stopDone)
	closeAllSessions()
	wg.Wait()
	return firstErr
}

type directClientUDPSession struct {
	key        string
	localAddr  net.Addr
	ivnpConn   net.PacketConn
	lastActive atomic.Int64
	closeOnce  sync.Once
}

func (s *directClientUDPSession) touch() {
	s.lastActive.Store(time.Now().UnixNano())
}

func (s *directClientUDPSession) close() {
	s.closeOnce.Do(func() {
		_ = s.ivnpConn.Close()
	})
}

// ResolvePacketPort determines the target IVNP Datagram2 port for target.
// Signed DirectStatements must explicitly advertise PacketPort; bare .b32.i2p
// targets default to types.DirectConnectPacketPort (4020).
func ResolvePacketPort(target Target) (string, error) {
	if strings.TrimSpace(target.PacketPort) != "" {
		return normalizePort(target.PacketPort, types.DirectConnectPacketPort)
	}
	if target.Statement != nil {
		return "", errDirectUDPNotAdvertised
	}
	return types.DirectConnectPacketPort, nil
}

// ServeUDPForward receives UDP datagrams on localConn and forwards each local
// client flow over authenticated IVNP Datagram2 to target, dropping any reply
// whose authenticated IVNP sender does not match target.Destination.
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
	expectedDest, err := ivnpnet.ParseDestination(target.Destination)
	if err != nil {
		return err
	}

	var (
		mu       sync.Mutex
		sessions = make(map[string]*directClientUDPSession)
		wg       sync.WaitGroup
	)

	closeAllSessions := func() {
		mu.Lock()
		active := make([]*directClientUDPSession, 0, len(sessions))
		for k, s := range sessions {
			active = append(active, s)
			delete(sessions, k)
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
		}
		mu.Unlock()
		s.close()
	}

	reapDone := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(directUDPReapPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-reapDone:
				return
			case <-ticker.C:
				cutoff := time.Now().Add(-directUDPSessionIdle).UnixNano()
				var stale []*directClientUDPSession
				mu.Lock()
				for k, s := range sessions {
					if s.lastActive.Load() < cutoff {
						stale = append(stale, s)
						delete(sessions, k)
					}
				}
				mu.Unlock()
				for _, s := range stale {
					s.close()
				}
			}
		}
	}()

	getOrCreateSession := func(clientAddr net.Addr) (*directClientUDPSession, error) {
		key := clientAddr.String()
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
		mu.Unlock()

		ivnpConn, err := d.node.ListenPacket(ctx, ":0")
		if err != nil {
			return nil, err
		}
		sess := &directClientUDPSession{
			key:       key,
			localAddr: clientAddr,
			ivnpConn:  ivnpConn,
		}
		sess.touch()

		mu.Lock()
		if existing, ok := sessions[key]; ok {
			existing.touch()
			mu.Unlock()
			sess.close()
			return existing, nil
		}
		if len(sessions) >= maxDirectUDPSessions {
			mu.Unlock()
			sess.close()
			return nil, nil
		}
		sessions[key] = sess
		mu.Unlock()

		wg.Add(1)
		go func() {
			defer wg.Done()
			defer removeSession(sess)
			replyBuf := make([]byte, directUDPBufSize)
			for {
				rn, fromAddr, err := sess.ivnpConn.ReadFrom(replyBuf)
				if err != nil {
					return
				}
				if rn == 0 || fromAddr == nil {
					continue
				}
				peerDest, err := ivnpnet.PacketSourceDestination(fromAddr)
				if err != nil || peerDest != expectedDest {
					continue
				}
				sess.touch()
				if _, werr := localConn.WriteTo(replyBuf[:rn], sess.localAddr); werr != nil {
					if errors.Is(werr, net.ErrClosed) || ctx.Err() != nil {
						return
					}
				}
			}
		}()
		return sess, nil
	}

	stopDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = localConn.Close()
			closeAllSessions()
		case <-stopDone:
		}
	}()

	buf := make([]byte, directUDPBufSize)
	var readErr error
	for {
		n, clientAddr, err := localConn.ReadFrom(buf)
		if err != nil {
			readErr = err
			break
		}
		if n == 0 || clientAddr == nil {
			continue
		}
		sess, err := getOrCreateSession(clientAddr)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			log.Warn().Err(err).Str("destination", target.Destination).Msg("direct connect udp session open failed")
			continue
		}
		if sess == nil {
			continue
		}
		if _, err := sess.ivnpConn.WriteTo(buf[:n], remoteAddr); err != nil {
			if ctx.Err() != nil {
				break
			}
			log.Debug().Err(err).Str("destination", target.Destination).Msg("direct connect udp send failed")
		}
	}

	close(reapDone)
	close(stopDone)
	closeAllSessions()
	wg.Wait()
	if readErr == nil || errors.Is(readErr, net.ErrClosed) {
		return nil
	}
	select {
	case <-ctx.Done():
		return nil
	default:
		return readErr
	}
}
