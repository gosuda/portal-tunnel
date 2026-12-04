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
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/types"
)

const (
	maxDirectUDPSessions      = 1024
	maxClientPendingDatagrams = 64
	directUDPSessionIdle      = 2 * time.Minute
	directUDPReapPeriod       = 30 * time.Second
	directUDPHandshakeTimeout = 10 * time.Second
	directUDPBufSize          = 65536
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
)

type directServerUDPSession struct {
	id                udpSessionID
	netName           string
	peerKey           string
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
	lastActive        atomic.Int64
	closeOnce         sync.Once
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
	target := normalizeTCPTarget(targetAddr)
	if target == "" {
		return errors.New("direct: udp target is required")
	}
	if _, err := net.ResolveUDPAddr("udp", target); err != nil {
		return fmt.Errorf("direct: invalid udp target %q: %w", target, err)
	}
	serverDest := l.Destination()

	var (
		mu       sync.RWMutex
		byID     = make(map[udpSessionID]*directServerUDPSession)
		byPeer   = make(map[string]*directServerUDPSession)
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
		active := make([]*directServerUDPSession, 0, len(byID))
		for id, s := range byID {
			active = append(active, s)
			delete(byID, id)
		}
		clear(byPeer)
		mu.Unlock()
		for _, s := range active {
			s.close()
		}
	}

	removeSession := func(s *directServerUDPSession) {
		mu.Lock()
		if cur, ok := byID[s.id]; ok && cur == s {
			delete(byID, s.id)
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
			case <-ctx.Done():
				return
			case <-reapDone:
				return
			case <-ticker.C:
				cutoff := time.Now().Add(-directUDPSessionIdle).UnixNano()
				var stale []*directServerUDPSession
				mu.Lock()
				for id, s := range byID {
					if s.lastActive.Load() < cutoff {
						stale = append(stale, s)
						delete(byID, id)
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

	allocateSessionIDLocked := func() (udpSessionID, error) {
		for range 8 {
			var id udpSessionID
			if _, err := rand.Read(id[:]); err != nil {
				return udpSessionID{}, err
			}
			if !id.isZero() {
				if _, exists := byID[id]; !exists {
					return id, nil
				}
			}
		}
		return udpSessionID{}, errors.New("direct: failed to allocate unique UDP session ID")
	}

	handleHello := func(netName string, ctrlConn net.PacketConn, fastConn *ivnpnet.UnauthPacketConn, peerAddr net.Addr, payload []byte) {
		clientDest, err := ivnpnet.PacketSourceDestination(peerAddr)
		if err != nil {
			return
		}
		hello, ok := decodeUDPHello(payload)
		if !ok {
			return
		}
		serverRawPort := fastConn.LocalPort()
		if serverRawPort == 0 {
			return
		}
		peerKey := netName + "\x00" + clientDest + ":" + strconv.Itoa(int(hello.ClientRawPort))
		clientEKHash := sha256.Sum256(hello.ClientMLKEMEK[:])

		// Idempotent HELLO retry: resend the cached HELLO_ACK without disturbing the active session.
		mu.RLock()
		existing := byPeer[peerKey]
		mu.RUnlock()
		if existing != nil && existing.clientNonce == hello.ClientNonce && existing.clientPub == hello.ClientPub && existing.clientMLKEMEKHash == clientEKHash {
			existing.touch()
			if _, werr := ctrlConn.WriteTo(existing.helloAckBytes[:], peerAddr); werr != nil && ctx.Err() == nil {
				log.Debug().Err(werr).Str("network", netName).Str("peer", clientDest).Msg("direct connect udp hello ack resend failed")
			}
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

		localConn, err := dialer.DialContext(ctx, "udp", target)
		if err != nil {
			if ctx.Err() == nil {
				log.Warn().Err(err).Str("target", target).Msg("direct connect local udp dial failed")
			}
			return
		}

		var (
			replaced *directServerUDPSession
			sess     *directServerUDPSession
		)
		mu.Lock()
		if cur, exists := byPeer[peerKey]; exists {
			if cur.clientNonce == hello.ClientNonce && cur.clientPub == hello.ClientPub && cur.clientMLKEMEKHash == clientEKHash {
				cur.touch()
				ack := cur.helloAckBytes
				mu.Unlock()
				_ = localConn.Close()
				_, _ = ctrlConn.WriteTo(ack[:], peerAddr)
				return
			}
			replaced = cur
		} else if len(byID) >= maxDirectUDPSessions {
			mu.Unlock()
			_ = localConn.Close()
			return
		}

		sessionID, err := allocateSessionIDLocked()
		if err != nil {
			mu.Unlock()
			_ = localConn.Close()
			return
		}
		c2s, s2c, err := deriveUDPSessionCiphers(serverPriv, hello.ClientPub, mlkemShared, udpSessionParams{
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
		if err != nil {
			mu.Unlock()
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
		sess = &directServerUDPSession{
			id:                sessionID,
			netName:           netName,
			peerKey:           peerKey,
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
		sess.touch()
		if replaced != nil {
			delete(byID, replaced.id)
		}
		byID[sessionID] = sess
		byPeer[peerKey] = sess
		mu.Unlock()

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
				counter := sess.sendCounter.Add(1)
				if counter == 0 || counter >= math.MaxUint64-1 {
					return
				}
				frame, serr := sess.s2c.seal(frameBuf, &nonce, sess.id, counter, replyBuf[:rn])
				if serr != nil {
					continue
				}
				sess.touch()
				if _, werr := sess.fastConn.WriteTo(frame, sess.clientRawAddr); werr != nil {
					if errors.Is(werr, net.ErrClosed) || ctx.Err() != nil {
						return
					}
					log.Debug().Err(werr).Str("network", netName).Str("peer", clientDest).Msg("direct connect udp fast reply write failed")
				}
			}
		}()

		if _, werr := ctrlConn.WriteTo(sess.helloAckBytes[:], peerAddr); werr != nil && ctx.Err() == nil {
			log.Debug().Err(werr).Str("network", netName).Str("peer", clientDest).Msg("direct connect udp hello ack send failed")
		}
	}

	stopDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			for _, pc := range l.packetConns {
				_ = pc.Close()
			}
			for _, fc := range l.fastPacketConns {
				_ = fc.Close()
			}
			closeAllSessions()
		case <-stopDone:
		}
	}()

	var readers sync.WaitGroup
	for netName, pc := range l.packetConns {
		fc := l.fastPacketConns[netName]
		if fc == nil {
			continue
		}

		// Control path: 1-RTT authenticated Datagram2 (proto 19) HELLO/HELLO_ACK.
		readers.Add(1)
		go func(name string, ctrlConn net.PacketConn, fastConn *ivnpnet.UnauthPacketConn) {
			defer readers.Done()
			buf := make([]byte, 4096)
			for {
				n, peerAddr, err := ctrlConn.ReadFrom(buf)
				if err != nil {
					recordErr(err)
					return
				}
				if n == 0 || peerAddr == nil {
					continue
				}
				handleHello(name, ctrlConn, fastConn, peerAddr, buf[:n])
			}
		}(netName, pc, fc)

		// Data fast path: IVNP Datagram3 (proto 20) reusing ECIES ExistingSession
		// ratchet with O(1) session lookup + AES-128-GCM + 64-slot replay window.
		readers.Add(1)
		go func(name string, fastConn *ivnpnet.UnauthPacketConn) {
			defer readers.Done()
			buf := make([]byte, directUDPBufSize)
			var nonce udpNonceBuf
			for {
				n, err := fastConn.ReadPacket(buf)
				if err != nil {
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
				sess.touch()
				if _, err := sess.localConn.Write(plain); err != nil {
					removeSession(sess)
				}
			}
		}(netName, fc)
	}

	readers.Wait()
	close(reapDone)
	close(stopDone)
	closeAllSessions()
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

	replay      replayWindow
	sendCounter atomic.Uint64
	lastActive  atomic.Int64
	ready       atomic.Bool

	stateMu     sync.Mutex
	established bool
	closed      bool
	pending     [][]byte

	closeOnce sync.Once
}

func (s *directClientUDPSession) touch() {
	s.lastActive.Store(time.Now().UnixNano())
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
	counter := s.sendCounter.Add(1)
	if counter == 0 || counter >= math.MaxUint64-1 {
		return errors.New("direct: UDP session counter exhausted")
	}
	frame, err := s.c2s.seal(scratch, nonce, s.id, counter, payload)
	if err != nil {
		return err
	}
	s.touch()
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
		return normalizePort(target.PacketPort, types.DirectConnectPacketPort)
	}
	if target.Statement != nil {
		return "", errDirectUDPNotAdvertised
	}
	return types.DirectConnectPacketPort, nil
}

// ServeUDPForward receives UDP datagrams on localConn and forwards each local
// client flow over IVNP Direct Connect UDP: a 1-RTT authenticated Datagram2
// X25519 handshake establishes a directional AES-128-GCM session key, after
// which all datagrams flow over IVNP Datagram3 (protocol 20) reusing the
// established ECIES ExistingSession ratchet with 32-byte AEAD framing and
// 64-packet anti-replay protection.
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
		ackBuf := make([]byte, 4096)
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
				sess.touch()
				if _, werr := localConn.WriteTo(plain, sess.localAddr); werr != nil {
					if errors.Is(werr, net.ErrClosed) || ctx.Err() != nil {
						return
					}
				}
			}
		}()

		flushBuf := make([]byte, ivnpnet.MaxDatagram3Size)
		var flushNonce udpNonceBuf
		for {
			sess.stateMu.Lock()
			if sess.closed {
				sess.pending = nil
				sess.stateMu.Unlock()
				return
			}
			if len(sess.pending) == 0 {
				sess.established = true
				sess.ready.Store(true)
				sess.stateMu.Unlock()
				return
			}
			batch := sess.pending
			sess.pending = nil
			sess.stateMu.Unlock()
			for _, payload := range batch {
				if serr := sess.sendSealed(payload, flushBuf, &flushNonce); serr != nil {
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
	go func() {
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
			readErr = err
			break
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
