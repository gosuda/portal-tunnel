//go:build !js

package direct

import (
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/time/rate"

	"github.com/gosuda/portal-tunnel/v2/portal/internal/directstatement"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

const (
	maxDirectUDPSessions         = 1024
	maxDirectUDPSessionsPerPeer  = 16
	maxClientPendingDatagrams    = 64
	directUDPSessionIdle         = 2 * time.Minute
	directUDPUnansweredIdle      = 30 * time.Second
	directUDPUnconfirmedIdle     = 15 * time.Second
	directUDPReapPeriod          = 30 * time.Second
	directUDPHandshakeTimeout    = 10 * time.Second
	directUDPControlWriteTimeout = 2 * time.Second
	directUDPBufSize             = 65536
	directUDPHelloWorkers        = 16
	directUDPHelloRatePerSec     = 20
	directUDPHelloBurst          = 32
	directUDPHelloOverflowRate   = 40
	directUDPHelloOverflowBurst  = 64
	directUDPHelloPruneInterval  = 5 * time.Second
	maxDirectUDPHelloLimiters    = 4096
	directUDPMaxFlushRounds      = 8
	// NIST SP 800-38D recommends rekeying AES-GCM well before 2^32 invocations.
	directUDPMaxSessionPackets = uint64(1) << 32
)

var (
	directUDPHandshakeBackoffs = [...]time.Duration{
		250 * time.Millisecond,
		500 * time.Millisecond,
		1 * time.Second,
		1500 * time.Millisecond,
		2 * time.Second,
	}
	errDirectUDPDisabled      = errors.New("direct: UDP listener is not enabled on this listener")
	errDirectUDPNotAdvertised = errors.New("direct: remote service did not advertise Direct Connect UDP (enable --udp alongside --direct)")
	errUDPCounterExhausted    = errors.New("direct: UDP session counter exhausted")
)

type directServerUDPSession struct {
	id                udpSessionID
	netName           string
	peerKey           string
	clientDest        string
	clientNonce       [udpNonceSize]byte
	clientPub         [udpPubKeySize]byte
	clientMLKEMEKHash [32]byte
	helloAckBytes     [udpHelloAckSize]byte
	localConn         net.Conn
	clientRawAddr     net.Addr
	fastConn          *ivnpnet.UnauthPacketConn
	c2s               *udpCipher
	s2c               *udpCipher
	replay            replayWindow
	sendCounter       atomic.Uint64
	confirmed         atomic.Bool
	lastActive        atomic.Int64
	closeOnce         sync.Once
}

func nextUDPCounter(counter *atomic.Uint64) (uint64, bool) {
	for {
		cur := counter.Load()
		if cur >= directUDPMaxSessionPackets {
			return 0, false
		}
		next := cur + 1
		if counter.CompareAndSwap(cur, next) {
			return next, true
		}
	}
}

type udpHelloPeerLimiter struct {
	mu         sync.Mutex
	limiters   map[string]*udpHelloPeerEntry
	overflow   *rate.Limiter
	lastPruned time.Time
}

type udpHelloPeerEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

func newUDPHelloPeerLimiter() *udpHelloPeerLimiter {
	return &udpHelloPeerLimiter{
		limiters: make(map[string]*udpHelloPeerEntry),
		overflow: rate.NewLimiter(rate.Limit(directUDPHelloOverflowRate), directUDPHelloOverflowBurst),
	}
}

func (l *udpHelloPeerLimiter) allow(peer string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if entry, ok := l.limiters[peer]; ok {
		entry.lastSeen = now
		return entry.limiter.Allow()
	}
	if len(l.limiters) >= maxDirectUDPHelloLimiters {
		if l.lastPruned.IsZero() || now.Sub(l.lastPruned) >= directUDPHelloPruneInterval {
			l.lastPruned = now
			cutoff := now.Add(-directUDPSessionIdle)
			for k, e := range l.limiters {
				if e.lastSeen.Before(cutoff) {
					delete(l.limiters, k)
				}
			}
		}
		if len(l.limiters) >= maxDirectUDPHelloLimiters {
			// Fall back to a shared overflow limiter instead of hard-blocking
			// all unseen legitimate peers when ephemeral-destination churn fills the map.
			return l.overflow.Allow()
		}
	}
	entry := &udpHelloPeerEntry{
		limiter:  rate.NewLimiter(rate.Limit(directUDPHelloRatePerSec), directUDPHelloBurst),
		lastSeen: now,
	}
	l.limiters[peer] = entry
	return entry.limiter.Allow()
}

func (s *directServerUDPSession) touch() {
	s.lastActive.Store(time.Now().UnixNano())
}

func (s *directServerUDPSession) close() {
	s.closeOnce.Do(func() {
		_ = s.localConn.Close()
	})
}

// ProxyUDP serves Direct Connect UDP sessions for l by authenticating each peer
// once over IVNP Datagram2 (protocol 19) with a hybrid ephemeral X25519 +
// ML-KEM-1024 handshake and forwarding all data packets over IVNP Datagram3
// (protocol 20) with 32-byte AES-256-GCM framing and a 64-packet sliding
// anti-replay window.
func (l *Listener) ProxyUDP(ctx context.Context, targetAddr string) error {
	if l == nil || len(l.packetConns) == 0 || len(l.fastPacketConns) == 0 {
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
	serverDest := l.Destination()

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	var (
		mu            sync.RWMutex
		shuttingDown  bool
		byID          = make(map[udpSessionID]*directServerUDPSession)
		byPeer        = make(map[string]*directServerUDPSession)
		peerCount     = make(map[string]int)
		inFlightMu    sync.Mutex
		inFlightHello = make(map[string]struct{})
		helloLimiter  = newUDPHelloPeerLimiter()
		helloWG       sync.WaitGroup
		wg            sync.WaitGroup
		errMu         sync.Mutex
		firstErr      error
	)
	recordErr := func(err error) {
		if err == nil || errors.Is(err, net.ErrClosed) {
			return
		}
		select {
		case <-runCtx.Done():
			return
		default:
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
		active := make([]*directServerUDPSession, 0, len(byID))
		for id, s := range byID {
			active = append(active, s)
			delete(byID, id)
		}
		clear(byPeer)
		clear(peerCount)
		mu.Unlock()
		for _, s := range active {
			s.close()
		}
	}

	removeSession := func(s *directServerUDPSession) {
		mu.Lock()
		if cur, ok := byID[s.id]; ok && cur == s {
			delete(byID, s.id)
			decrementPeerCountLocked(s.clientDest)
		}
		if cur, ok := byPeer[s.peerKey]; ok && cur == s {
			delete(byPeer, s.peerKey)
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
			case <-runCtx.Done():
				return
			case <-reapDone:
				return
			case <-ticker.C:
				now := time.Now()
				confirmedCutoff := now.Add(-directUDPSessionIdle).UnixNano()
				unconfirmedCutoff := now.Add(-directUDPUnconfirmedIdle).UnixNano()
				var stale []*directServerUDPSession
				mu.Lock()
				for id, s := range byID {
					cutoff := unconfirmedCutoff
					if s.confirmed.Load() {
						cutoff = confirmedCutoff
					}
					if s.lastActive.Load() < cutoff {
						stale = append(stale, s)
						delete(byID, id)
						decrementPeerCountLocked(s.clientDest)
						if cur, ok := byPeer[s.peerKey]; ok && cur == s {
							delete(byPeer, s.peerKey)
						}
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

	generateRandomSessionID := func() (udpSessionID, error) {
		for range 8 {
			var id udpSessionID
			if _, err := rand.Read(id[:]); err != nil {
				return udpSessionID{}, err
			}
			if !id.isZero() {
				return id, nil
			}
		}
		return udpSessionID{}, errors.New("direct: failed to allocate non-zero UDP session ID")
	}

	sendCtrlAck := func(ctrlConn net.PacketConn, ack []byte, peerAddr net.Addr, netName, clientDest string) {
		// IVNP PacketConn.WriteTo is concurrent-safe; never serialize across a
		// potentially blocking LeaseSet lookup so one unpublished peer cannot
		// stall control-plane ACKs for healthy peers.
		_ = ctrlConn.SetWriteDeadline(time.Now().Add(directUDPControlWriteTimeout))
		if _, werr := ctrlConn.WriteTo(ack, peerAddr); werr != nil && runCtx.Err() == nil {
			log.Debug().Err(werr).Str("network", netName).Str("peer", clientDest).Msg("direct connect udp hello ack send failed")
		}
	}

	handleHello := func(netName string, ctrlConn net.PacketConn, fastConn *ivnpnet.UnauthPacketConn, peerAddr net.Addr, clientDest string, hello udpHello) {
		serverRawPort := fastConn.LocalPort()
		if serverRawPort == 0 {
			return
		}
		peerKey := netName + "\x00" + clientDest + ":" + strconv.Itoa(int(hello.ClientRawPort))
		clientEKHash := sha256.Sum256(hello.ClientMLKEMEK[:])

		// Check idempotent retry AND enforce global / per-peer caps BEFORE expensive
		// ML-KEM-1024, X25519, or local UDP dial work.
		mu.RLock()
		if shuttingDown {
			mu.RUnlock()
			return
		}
		existing := byPeer[peerKey]
		atPeerCap := existing == nil && peerCount[clientDest] >= maxDirectUDPSessionsPerPeer
		atGlobalCap := false
		if existing == nil && len(byID) >= maxDirectUDPSessions {
			hasEvictable := false
			for _, s := range byID {
				if !s.confirmed.Load() {
					hasEvictable = true
					break
				}
			}
			atGlobalCap = !hasEvictable
		}
		mu.RUnlock()
		if existing != nil && existing.clientNonce == hello.ClientNonce && existing.clientPub == hello.ClientPub && existing.clientMLKEMEKHash == clientEKHash {
			if existing.confirmed.Load() {
				existing.touch()
			}
			sendCtrlAck(ctrlConn, existing.helloAckBytes[:], peerAddr, netName, clientDest)
			return
		}
		if atGlobalCap || atPeerCap {
			return
		}

		clientRawAddr, err := ivnpnet.ParsePacketAddr(clientDest, strconv.Itoa(int(hello.ClientRawPort)))
		if err != nil {
			return
		}
		clientMLKEMEK, err := mlkem.NewEncapsulationKey1024(hello.ClientMLKEMEK[:])
		if err != nil {
			return
		}
		mlkemShared, mlkemCT := clientMLKEMEK.Encapsulate()
		defer clear(mlkemShared)
		var serverMLKEMCT [udpMLKEMCTSize]byte
		copy(serverMLKEMCT[:], mlkemCT)

		serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			log.Warn().Err(err).Msg("direct connect udp keygen failed")
			return
		}
		var serverPub [udpPubKeySize]byte
		copy(serverPub[:], serverPriv.PublicKey().Bytes())

		localConn, err := dialer.DialContext(runCtx, "udp", target)
		if err != nil {
			if runCtx.Err() == nil {
				log.Warn().Err(err).Str("target", target).Msg("direct connect local udp dial failed")
			}
			return
		}

		// Allocate sessionID and derive session ciphers outside mu.Lock() so fast-path
		// Datagram3 packet lookups never contend with handshake crypto.
		var (
			replaced *directServerUDPSession
			sess     *directServerUDPSession
			inserted bool
		)
		for range 8 {
			sessionID, idErr := generateRandomSessionID()
			if idErr != nil {
				_ = localConn.Close()
				return
			}
			c2s, s2c, kdfErr := deriveUDPSessionCiphers(serverPriv, hello.ClientPub, mlkemShared, udpSessionParams{
				SessionID:     sessionID,
				ClientNonce:   hello.ClientNonce,
				ClientPub:     hello.ClientPub,
				ServerPub:     serverPub,
				ClientMLKEMEK: hello.ClientMLKEMEK,
				ServerMLKEMCT: serverMLKEMCT,
				ClientRawPort: hello.ClientRawPort,
				ServerRawPort: serverRawPort,
				ClientDest:    clientDest,
				ServerDest:    serverDest,
			})
			if kdfErr != nil {
				_ = localConn.Close()
				return
			}
			ack := encodeUDPHelloAck(udpHelloAck{
				ServerRawPort: serverRawPort,
				ClientNonce:   hello.ClientNonce,
				SessionID:     sessionID,
				ServerPub:     serverPub,
				ServerMLKEMCT: serverMLKEMCT,
			})
			candidate := &directServerUDPSession{
				id:                sessionID,
				netName:           netName,
				peerKey:           peerKey,
				clientDest:        clientDest,
				clientNonce:       hello.ClientNonce,
				clientPub:         hello.ClientPub,
				clientMLKEMEKHash: clientEKHash,
				helloAckBytes:     ack,
				localConn:         localConn,
				clientRawAddr:     clientRawAddr,
				fastConn:          fastConn,
				c2s:               c2s,
				s2c:               s2c,
			}
			candidate.touch()

			mu.Lock()
			if shuttingDown || runCtx.Err() != nil {
				mu.Unlock()
				_ = localConn.Close()
				return
			}
			if cur, exists := byPeer[peerKey]; exists {
				if cur.clientNonce == hello.ClientNonce && cur.clientPub == hello.ClientPub && cur.clientMLKEMEKHash == clientEKHash {
					if cur.confirmed.Load() {
						cur.touch()
					}
					cachedAck := cur.helloAckBytes
					mu.Unlock()
					_ = localConn.Close()
					sendCtrlAck(ctrlConn, cachedAck[:], peerAddr, netName, clientDest)
					return
				}
				replaced = cur
			} else if peerCount[clientDest] >= maxDirectUDPSessionsPerPeer {
				mu.Unlock()
				_ = localConn.Close()
				return
			} else if len(byID) >= maxDirectUDPSessions {
				var oldestUnconfirmed *directServerUDPSession
				for _, s := range byID {
					if s.confirmed.Load() {
						continue
					}
					if oldestUnconfirmed == nil || s.lastActive.Load() < oldestUnconfirmed.lastActive.Load() {
						oldestUnconfirmed = s
					}
				}
				if oldestUnconfirmed == nil {
					mu.Unlock()
					_ = localConn.Close()
					return
				}
				replaced = oldestUnconfirmed
			}
			if _, collision := byID[sessionID]; collision {
				replaced = nil
				mu.Unlock()
				continue
			}
			if replaced != nil {
				delete(byID, replaced.id)
				decrementPeerCountLocked(replaced.clientDest)
				if cur, ok := byPeer[replaced.peerKey]; ok && cur == replaced {
					delete(byPeer, replaced.peerKey)
				}
			}
			byID[sessionID] = candidate
			byPeer[peerKey] = candidate
			peerCount[clientDest]++
			sess = candidate
			inserted = true
			mu.Unlock()
			break
		}
		if !inserted {
			_ = localConn.Close()
			return
		}

		if replaced != nil {
			replaced.close()
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			defer removeSession(sess)
			replyBuf := make([]byte, directUDPBufSize)
			frameBuf := make([]byte, ivnpnet.MaxDatagram3Size)
			var nonce udpNonceBuf
			for {
				rn, rerr := sess.localConn.Read(replyBuf)
				if rerr != nil {
					return
				}
				if rn == 0 {
					continue
				}
				if rn > DirectUDPMaxPayload {
					log.Debug().Int("bytes", rn).Int("max", DirectUDPMaxPayload).Msg("direct connect udp upstream reply exceeds max payload, dropping")
					continue
				}
				counter, ok := nextUDPCounter(&sess.sendCounter)
				if !ok {
					return
				}
				frame, serr := sess.s2c.seal(frameBuf, &nonce, sess.id, counter, replyBuf[:rn])
				if serr != nil {
					continue
				}
				sess.touch()
				if _, werr := sess.fastConn.WriteTo(frame, sess.clientRawAddr); werr != nil {
					if errors.Is(werr, net.ErrClosed) || runCtx.Err() != nil {
						return
					}
					log.Debug().Err(werr).Str("network", netName).Str("peer", clientDest).Msg("direct connect udp fast reply write failed")
				}
			}
		}()

		sendCtrlAck(ctrlConn, sess.helloAckBytes[:], peerAddr, netName, clientDest)
	}

	stopDone := make(chan struct{})
	stopExited := make(chan struct{})
	go func() {
		defer close(stopExited)
		select {
		case <-runCtx.Done():
			for _, pc := range l.packetConns {
				_ = pc.Close()
			}
			for _, fc := range l.fastPacketConns {
				_ = fc.Close()
			}
			closeAllSessions(true)
		case <-stopDone:
		}
	}()

	var readers sync.WaitGroup
	for netName, pc := range l.packetConns {
		fc := l.fastPacketConns[netName]
		if fc == nil {
			continue
		}
		netHelloSem := make(chan struct{}, directUDPHelloWorkers)

		// Control path: 1-RTT authenticated Datagram2 (proto 19) HELLO/HELLO_ACK.
		// Sized to directUDPBufSize and ignoring ErrMessageTruncated so a single
		// oversized Datagram2 from any peer never terminates the control loop.
		readers.Add(1)
		go func(name string, ctrlConn net.PacketConn, fastConn *ivnpnet.UnauthPacketConn, helloSem chan struct{}) {
			defer readers.Done()
			buf := make([]byte, directUDPBufSize)
			for {
				n, peerAddr, err := ctrlConn.ReadFrom(buf)
				if err != nil {
					if ivnpnet.IsMessageTruncated(err) {
						continue
					}
					recordErr(err)
					return
				}
				if n == 0 || peerAddr == nil {
					continue
				}
				if n != udpHelloSize {
					continue
				}
				// Validate HELLO magic/framing and peer identity before mutating
				// rate-limiter tables or acquiring a handshake worker slot.
				hello, ok := decodeUDPHello(buf[:n])
				if !ok {
					continue
				}
				clientDest, derr := ivnpnet.PacketSourceDestination(peerAddr)
				if derr != nil {
					continue
				}
				if !helloLimiter.allow(clientDest) {
					continue
				}
				// Cap each peer to 1 concurrent in-flight handshake so a single
				// unpublished/unreachable peer cannot occupy all worker slots.
				inFlightKey := name + "\x00" + clientDest
				inFlightMu.Lock()
				if _, busy := inFlightHello[inFlightKey]; busy {
					inFlightMu.Unlock()
					continue
				}
				inFlightHello[inFlightKey] = struct{}{}
				inFlightMu.Unlock()

				select {
				case helloSem <- struct{}{}:
				default:
					inFlightMu.Lock()
					delete(inFlightHello, inFlightKey)
					inFlightMu.Unlock()
					continue
				}
				helloWG.Add(1)
				go func(addr net.Addr, dest, flightKey string, msg udpHello) {
					defer func() {
						inFlightMu.Lock()
						delete(inFlightHello, flightKey)
						inFlightMu.Unlock()
						<-helloSem
						helloWG.Done()
					}()
					handleHello(name, ctrlConn, fastConn, addr, dest, msg)
				}(peerAddr, clientDest, inFlightKey, hello)
			}
		}(netName, pc, fc, netHelloSem)

		// Data fast path: IVNP Datagram3 (proto 20) reusing ECIES ExistingSession
		// ratchet with O(1) session lookup + AES-256-GCM + 64-slot replay window.
		readers.Add(1)
		go func(name string, fastConn *ivnpnet.UnauthPacketConn) {
			defer readers.Done()
			buf := make([]byte, directUDPBufSize)
			var nonce udpNonceBuf
			for {
				n, err := fastConn.ReadPacket(buf)
				if err != nil {
					if ivnpnet.IsMessageTruncated(err) {
						continue
					}
					recordErr(err)
					return
				}
				if n < DirectUDPFrameOverhead || n > ivnpnet.MaxDatagram3Size {
					continue
				}
				var id udpSessionID
				copy(id[:], buf[:udpSessionIDSize])
				counter := binary.BigEndian.Uint64(buf[udpSessionIDSize:udpFrameHeaderSize])
				if counter == 0 {
					continue
				}

				mu.RLock()
				sess := byID[id]
				mu.RUnlock()
				if sess == nil || sess.netName != name {
					continue
				}
				if !sess.replay.allow(counter) {
					continue
				}
				plain, ok := sess.c2s.openInPlace(buf[:n], &nonce)
				if !ok {
					continue
				}
				if !sess.replay.accept(counter) {
					continue
				}
				if len(plain) == 0 {
					continue
				}
				sess.confirmed.Store(true)
				sess.touch()
				if _, err := sess.localConn.Write(plain); err != nil {
					removeSession(sess)
				}
			}
		}(netName, fc)
	}

	readers.Wait()
	cancelRun()
	helloWG.Wait()
	close(reapDone)
	close(stopDone)
	<-stopExited
	closeAllSessions(true)
	wg.Wait()
	return firstErr
}

type directClientUDPSession struct {
	key       string
	localAddr net.Addr
	fastConn  *ivnpnet.UnauthPacketConn

	ctrlMu   sync.Mutex
	ctrlConn net.PacketConn

	// Immutable once ready.Load() is true.
	id            udpSessionID
	serverRawAddr net.Addr
	c2s           *udpCipher
	s2c           *udpCipher

	replay          replayWindow
	sendCounter     atomic.Uint64
	lastActive      atomic.Int64
	unansweredSince atomic.Int64
	ready           atomic.Bool

	stateMu     sync.Mutex
	established bool
	closed      bool
	pending     [][]byte

	closeOnce sync.Once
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

func (s *directClientUDPSession) closeCtrl() {
	s.ctrlMu.Lock()
	cc := s.ctrlConn
	s.ctrlConn = nil
	s.ctrlMu.Unlock()
	if cc != nil {
		_ = cc.Close()
	}
}

func (s *directClientUDPSession) close() {
	s.closeOnce.Do(func() {
		s.stateMu.Lock()
		s.closed = true
		s.pending = nil
		s.stateMu.Unlock()
		s.closeCtrl()
		if s.fastConn != nil {
			_ = s.fastConn.Close()
		}
	})
}

func (s *directClientUDPSession) sendSealed(payload, scratch []byte, nonce *udpNonceBuf) error {
	counter, ok := nextUDPCounter(&s.sendCounter)
	if !ok {
		return errUDPCounterExhausted
	}
	frame, err := s.c2s.seal(scratch, nonce, s.id, counter, payload)
	if err != nil {
		return err
	}
	s.noteSend()
	_, err = s.fastConn.WriteTo(frame, s.serverRawAddr)
	return err
}

func (s *directClientUDPSession) enqueueOrSend(payload, scratch []byte, nonce *udpNonceBuf) error {
	if s.ready.Load() {
		return s.sendSealed(payload, scratch, nonce)
	}
	s.stateMu.Lock()
	if s.closed {
		s.stateMu.Unlock()
		return net.ErrClosed
	}
	if s.established {
		s.stateMu.Unlock()
		return s.sendSealed(payload, scratch, nonce)
	}
	if len(s.pending) < maxClientPendingDatagrams {
		cp := make([]byte, len(payload))
		copy(cp, payload)
		s.pending = append(s.pending, cp)
	}
	s.touch()
	s.stateMu.Unlock()
	return nil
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
// client flow over IVNP Direct Connect UDP: a 1-RTT authenticated Datagram2
// hybrid X25519 + ML-KEM-1024 handshake establishes directional AES-256-GCM
// session keys, after which all datagrams flow over IVNP Datagram3 (protocol 20)
// reusing the established ECIES ExistingSession ratchet with 32-byte AEAD
// framing and 64-packet anti-replay protection.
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
	remoteCtrlAddr, err := ivnpnet.ParsePacketAddr(target.Destination, packetPort)
	if err != nil {
		return fmt.Errorf("direct: parse ivnp packet destination: %w", err)
	}
	expectedDest, err := ivnpnet.ParseDestination(target.Destination)
	if err != nil {
		return err
	}
	clientDest := d.Destination()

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
				now := time.Now()
				cutoff := now.Add(-directUDPSessionIdle).UnixNano()
				unansweredCutoff := now.Add(-directUDPUnansweredIdle).UnixNano()
				var stale []*directClientUDPSession
				mu.Lock()
				for k, s := range sessions {
					unanswered := s.unansweredSince.Load()
					blackholed := s.ready.Load() && unanswered > 0 && unanswered < unansweredCutoff
					if s.lastActive.Load() < cutoff || blackholed {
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

	runHandshake := func(sess *directClientUDPSession, ctrlConn net.PacketConn) {
		defer wg.Done()
		defer sess.closeCtrl()

		clientRawPort := sess.fastConn.LocalPort()
		if clientRawPort == 0 {
			removeSession(sess)
			return
		}
		clientPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			log.Warn().Err(err).Msg("direct connect udp client keygen failed")
			removeSession(sess)
			return
		}
		clientMLKEMDK, err := mlkem.GenerateKey1024()
		if err != nil {
			log.Warn().Err(err).Msg("direct connect udp client mlkem keygen failed")
			removeSession(sess)
			return
		}
		var (
			clientNonce   [udpNonceSize]byte
			clientPub     [udpPubKeySize]byte
			clientMLKEMEK [udpMLKEMEKSize]byte
		)
		if _, err := rand.Read(clientNonce[:]); err != nil {
			removeSession(sess)
			return
		}
		copy(clientPub[:], clientPriv.PublicKey().Bytes())
		copy(clientMLKEMEK[:], clientMLKEMDK.EncapsulationKey().Bytes())

		helloBytes := encodeUDPHello(udpHello{
			ClientRawPort: clientRawPort,
			ClientNonce:   clientNonce,
			ClientPub:     clientPub,
			ClientMLKEMEK: clientMLKEMEK,
		})

		deadline := time.Now().Add(directUDPHandshakeTimeout)
		if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
			deadline = ctxDeadline
		}
		_ = ctrlConn.SetWriteDeadline(deadline)

		var ack udpHelloAck
		ackBuf := make([]byte, directUDPBufSize)
		attempt := 0
		established := false
		for !established {
			if ctx.Err() != nil || !time.Now().Before(deadline) {
				break
			}
			if _, werr := ctrlConn.WriteTo(helloBytes[:], remoteCtrlAddr); werr != nil {
				if errors.Is(werr, net.ErrClosed) || ctx.Err() != nil {
					break
				}
				log.Debug().Err(werr).Str("destination", expectedDest).Msg("direct connect udp hello write failed")
			}

			backoff := directUDPHandshakeBackoffs[min(attempt, len(directUDPHandshakeBackoffs)-1)]
			attempt++
			readUntil := time.Now().Add(backoff)
			if readUntil.After(deadline) {
				readUntil = deadline
			}
			_ = ctrlConn.SetReadDeadline(readUntil)

			for {
				rn, fromAddr, rerr := ctrlConn.ReadFrom(ackBuf)
				if rerr != nil {
					if ivnpnet.IsMessageTruncated(rerr) {
						continue
					}
					if errors.Is(rerr, os.ErrDeadlineExceeded) {
						break
					}
					var netErr net.Error
					if errors.As(rerr, &netErr) && netErr.Timeout() {
						break
					}
					removeSession(sess)
					return
				}
				if rn == 0 || fromAddr == nil {
					continue
				}
				peerDest, perr := ivnpnet.PacketSourceDestination(fromAddr)
				if perr != nil || peerDest != expectedDest {
					continue
				}
				parsed, ok := decodeUDPHelloAck(ackBuf[:rn])
				if !ok || parsed.ClientNonce != clientNonce {
					continue
				}
				ack = parsed
				established = true
				break
			}
		}

		if !established {
			if ctx.Err() == nil {
				log.Warn().Str("destination", expectedDest).Msg("direct connect udp handshake timed out")
			}
			removeSession(sess)
			return
		}

		mlkemShared, err := clientMLKEMDK.Decapsulate(ack.ServerMLKEMCT[:])
		if err != nil {
			log.Warn().Err(err).Str("destination", expectedDest).Msg("direct connect udp mlkem decapsulation failed")
			removeSession(sess)
			return
		}
		defer clear(mlkemShared)

		c2s, s2c, err := deriveUDPSessionCiphers(clientPriv, ack.ServerPub, mlkemShared, udpSessionParams{
			SessionID:     ack.SessionID,
			ClientNonce:   clientNonce,
			ClientPub:     clientPub,
			ServerPub:     ack.ServerPub,
			ClientMLKEMEK: clientMLKEMEK,
			ServerMLKEMCT: ack.ServerMLKEMCT,
			ClientRawPort: clientRawPort,
			ServerRawPort: ack.ServerRawPort,
			ClientDest:    clientDest,
			ServerDest:    expectedDest,
		})
		if err != nil {
			log.Warn().Err(err).Str("destination", expectedDest).Msg("direct connect udp key derivation failed")
			removeSession(sess)
			return
		}
		serverRawAddr, err := ivnpnet.ParsePacketAddr(expectedDest, strconv.Itoa(int(ack.ServerRawPort)))
		if err != nil {
			removeSession(sess)
			return
		}

		sess.id = ack.SessionID
		sess.serverRawAddr = serverRawAddr
		sess.c2s = c2s
		sess.s2c = s2c
		sess.closeCtrl()

		// Start Datagram3 fast-path reply reader before flushing queued cold-start datagrams.
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer removeSession(sess)
			replyBuf := make([]byte, directUDPBufSize)
			var nonce udpNonceBuf
			for {
				rn, rerr := sess.fastConn.ReadPacket(replyBuf)
				if rerr != nil {
					if ivnpnet.IsMessageTruncated(rerr) {
						continue
					}
					return
				}
				if rn < DirectUDPFrameOverhead || rn > ivnpnet.MaxDatagram3Size {
					continue
				}
				var id udpSessionID
				copy(id[:], replyBuf[:udpSessionIDSize])
				if id != sess.id {
					continue
				}
				counter := binary.BigEndian.Uint64(replyBuf[udpSessionIDSize:udpFrameHeaderSize])
				if counter == 0 || !sess.replay.allow(counter) {
					continue
				}
				plain, ok := sess.s2c.openInPlace(replyBuf[:rn], &nonce)
				if !ok {
					continue
				}
				if !sess.replay.accept(counter) {
					continue
				}
				if len(plain) == 0 {
					continue
				}
				sess.noteRecv()
				if _, werr := localConn.WriteTo(plain, sess.localAddr); werr != nil {
					if errors.Is(werr, net.ErrClosed) || ctx.Err() != nil {
						return
					}
				}
			}
		}()

		flushBuf := make([]byte, ivnpnet.MaxDatagram3Size)
		var flushNonce udpNonceBuf
		for round := 0; ; round++ {
			sess.stateMu.Lock()
			if sess.closed {
				sess.pending = nil
				sess.stateMu.Unlock()
				return
			}
			if len(sess.pending) == 0 || round >= directUDPMaxFlushRounds {
				batch := sess.pending
				sess.pending = nil
				sess.established = true
				sess.ready.Store(true)
				sess.stateMu.Unlock()
				for _, payload := range batch {
					if serr := sess.sendSealed(payload, flushBuf, &flushNonce); serr != nil {
						if errors.Is(serr, errUDPCounterExhausted) {
							removeSession(sess)
							return
						}
						if errors.Is(serr, net.ErrClosed) || ctx.Err() != nil {
							return
						}
					}
				}
				return
			}
			batch := sess.pending
			sess.pending = nil
			sess.stateMu.Unlock()
			for _, payload := range batch {
				if serr := sess.sendSealed(payload, flushBuf, &flushNonce); serr != nil {
					if errors.Is(serr, errUDPCounterExhausted) {
						removeSession(sess)
						return
					}
					if errors.Is(serr, net.ErrClosed) || ctx.Err() != nil {
						return
					}
					log.Debug().Err(serr).Str("destination", expectedDest).Msg("direct connect udp queued send failed")
				}
			}
		}
	}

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

		fastConn, err := d.node.ListenDatagram3(ctx, ":0")
		if err != nil {
			return nil, err
		}
		ctrlConn, err := d.node.ListenPacket(ctx, ":0")
		if err != nil {
			_ = fastConn.Close()
			return nil, err
		}
		sess := &directClientUDPSession{
			key:       key,
			localAddr: clientAddr,
			fastConn:  fastConn,
			ctrlConn:  ctrlConn,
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
		go runHandshake(sess, ctrlConn)
		return sess, nil
	}

	stopDone := make(chan struct{})
	stopExited := make(chan struct{})
	go func() {
		defer close(stopExited)
		select {
		case <-ctx.Done():
			_ = localConn.Close()
			closeAllSessions()
		case <-stopDone:
		}
	}()

	buf := make([]byte, directUDPBufSize)
	scratch := make([]byte, ivnpnet.MaxDatagram3Size)
	var sendNonce udpNonceBuf
	var readErr error
	for {
		n, clientAddr, err := localConn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				readErr = err
				break
			}
			log.Debug().Err(err).Msg("direct connect udp transient local read error")
			continue
		}
		if n == 0 || clientAddr == nil {
			continue
		}
		if n > DirectUDPMaxPayload {
			log.Debug().Int("bytes", n).Int("max", DirectUDPMaxPayload).Msg("direct connect udp local datagram exceeds max payload, dropping")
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
		if err := sess.enqueueOrSend(buf[:n], scratch, &sendNonce); err != nil {
			if errors.Is(err, errUDPCounterExhausted) {
				removeSession(sess)
				continue
			}
			if ctx.Err() != nil {
				break
			}
			if errors.Is(err, net.ErrClosed) {
				continue
			}
			log.Debug().Err(err).Str("destination", target.Destination).Msg("direct connect udp send failed")
		}
	}

	close(reapDone)
	close(stopDone)
	<-stopExited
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
