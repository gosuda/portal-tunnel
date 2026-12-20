package direct

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"sync"

	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
)

const (
	// DirectUDPFrameOverhead is the per-packet framing and AEAD tag overhead on
	// the IVNP Datagram3 (protocol 20) fast path: 8-byte SessionID + 8-byte
	// Counter + 16-byte AES-256-GCM authentication tag = 32 bytes (combined
	// with Datagram3's 34-byte header = 66 bytes total, down from 457+ bytes for
	// per-packet Datagram2 identity signatures).
	DirectUDPFrameOverhead = udpFrameHeaderSize + udpGCMTagSize

	// DirectUDPMaxPayload is the maximum application UDP payload carried in one
	// Direct Connect Datagram3 frame (32,734 - 32 = 32,702 bytes).
	DirectUDPMaxPayload = ivnpnet.MaxDatagram3Size - DirectUDPFrameOverhead

	udpSessionIDSize   = 8
	udpCounterSize     = 8
	udpFrameHeaderSize = udpSessionIDSize + udpCounterSize
	udpGCMKeySize      = 32
	udpGCMNonceSalt    = 4
	udpGCMNonceSize    = udpGCMNonceSalt + udpCounterSize
	udpGCMTagSize      = 16

	udpNonceSize       = 16
	udpPubKeySize      = 32
	udpMLKEMEKSize     = mlkem.EncapsulationKeySize1024
	udpMLKEMCTSize     = mlkem.CiphertextSize1024
	udpMLKEMSharedSize = mlkem.SharedKeySize
	udpMsgHello        = 0x01
	udpMsgHelloAck     = 0x02
	udpHelloSize       = 4 + 1 + 2 + udpNonceSize + udpPubKeySize + udpMLKEMEKSize
	udpHelloAckSize    = 4 + 1 + 2 + udpNonceSize + udpSessionIDSize + udpPubKeySize + udpMLKEMCTSize

	udpC2SKeyLabel = "portal-direct-udp-v1:pq-c2s\x00"
	udpS2CKeyLabel = "portal-direct-udp-v1:pq-s2c\x00"
)

var (
	udpProtoMagic      = [4]byte{'P', 'D', 'U', '1'}
	errUDPPayloadLarge = errors.New("direct: UDP payload exceeds DirectUDPMaxPayload")
	errUDPCounterZero  = errors.New("direct: UDP frame counter must be non-zero")
)

type udpSessionID [udpSessionIDSize]byte

func (id udpSessionID) isZero() bool {
	return id == (udpSessionID{})
}

// udpHello is sent once per session over authenticated IVNP Datagram2 (protocol 19).
// Wire layout (1623 bytes):
// Magic(4) | Type=0x01(1) | ClientRawPort(2 BE) | ClientNonce(16) | ClientX25519Pub(32) | ClientMLKEM1024EK(1568).
type udpHello struct {
	ClientRawPort uint16
	ClientNonce   [udpNonceSize]byte
	ClientPub     [udpPubKeySize]byte
	ClientMLKEMEK [udpMLKEMEKSize]byte
}

// udpHelloAck is sent once per session over authenticated IVNP Datagram2 (protocol 19).
// Wire layout (1631 bytes):
// Magic(4) | Type=0x02(1) | ServerRawPort(2 BE) | ClientNonce(16) | SessionID(8) | ServerX25519Pub(32) | ServerMLKEM1024CT(1568).
type udpHelloAck struct {
	ServerRawPort uint16
	ClientNonce   [udpNonceSize]byte
	SessionID     udpSessionID
	ServerPub     [udpPubKeySize]byte
	ServerMLKEMCT [udpMLKEMCTSize]byte
}

func encodeUDPHello(h udpHello) [udpHelloSize]byte {
	var out [udpHelloSize]byte
	copy(out[0:4], udpProtoMagic[:])
	out[4] = udpMsgHello
	binary.BigEndian.PutUint16(out[5:7], h.ClientRawPort)
	copy(out[7:23], h.ClientNonce[:])
	copy(out[23:55], h.ClientPub[:])
	copy(out[55:udpHelloSize], h.ClientMLKEMEK[:])
	return out
}

func decodeUDPHello(b []byte) (udpHello, bool) {
	if len(b) != udpHelloSize {
		return udpHello{}, false
	}
	if b[0] != udpProtoMagic[0] || b[1] != udpProtoMagic[1] || b[2] != udpProtoMagic[2] || b[3] != udpProtoMagic[3] || b[4] != udpMsgHello {
		return udpHello{}, false
	}
	port := binary.BigEndian.Uint16(b[5:7])
	if port == 0 {
		return udpHello{}, false
	}
	var out udpHello
	out.ClientRawPort = port
	copy(out.ClientNonce[:], b[7:23])
	copy(out.ClientPub[:], b[23:55])
	copy(out.ClientMLKEMEK[:], b[55:udpHelloSize])
	return out, true
}

func encodeUDPHelloAck(a udpHelloAck) [udpHelloAckSize]byte {
	var out [udpHelloAckSize]byte
	copy(out[0:4], udpProtoMagic[:])
	out[4] = udpMsgHelloAck
	binary.BigEndian.PutUint16(out[5:7], a.ServerRawPort)
	copy(out[7:23], a.ClientNonce[:])
	copy(out[23:31], a.SessionID[:])
	copy(out[31:63], a.ServerPub[:])
	copy(out[63:udpHelloAckSize], a.ServerMLKEMCT[:])
	return out
}

func decodeUDPHelloAck(b []byte) (udpHelloAck, bool) {
	if len(b) != udpHelloAckSize {
		return udpHelloAck{}, false
	}
	if b[0] != udpProtoMagic[0] || b[1] != udpProtoMagic[1] || b[2] != udpProtoMagic[2] || b[3] != udpProtoMagic[3] || b[4] != udpMsgHelloAck {
		return udpHelloAck{}, false
	}
	port := binary.BigEndian.Uint16(b[5:7])
	if port == 0 {
		return udpHelloAck{}, false
	}
	var out udpHelloAck
	out.ServerRawPort = port
	copy(out.ClientNonce[:], b[7:23])
	copy(out.SessionID[:], b[23:31])
	copy(out.ServerPub[:], b[31:63])
	copy(out.ServerMLKEMCT[:], b[63:udpHelloAckSize])
	if out.SessionID.isZero() {
		return udpHelloAck{}, false
	}
	return out, true
}

type udpSessionParams struct {
	SessionID     udpSessionID
	ClientNonce   [udpNonceSize]byte
	ClientPub     [udpPubKeySize]byte
	ServerPub     [udpPubKeySize]byte
	ClientMLKEMEK [udpMLKEMEKSize]byte
	ServerMLKEMCT [udpMLKEMCTSize]byte
	ClientRawPort uint16
	ServerRawPort uint16
	ClientDest    string
	ServerDest    string
}

type udpCipher struct {
	aead      cipher.AEAD
	nonceSalt [udpGCMNonceSalt]byte
}

func newUDPCipher(key, salt []byte) (*udpCipher, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	c := &udpCipher{aead: aead}
	copy(c.nonceSalt[:], salt)
	return c, nil
}

// deriveUDPSessionCiphers performs a hybrid ephemeral X25519 + FIPS 203
// ML-KEM-1024 key agreement and derives independent directional AES-256-GCM
// keys and 4-byte nonce salts bound to the complete handshake transcript and
// both authenticated .b32.i2p identities.
func deriveUDPSessionCiphers(localPriv *ecdh.PrivateKey, remotePubBytes [udpPubKeySize]byte, mlkemShared []byte, params udpSessionParams) (c2s, s2c *udpCipher, err error) {
	if localPriv == nil {
		return nil, nil, errors.New("direct: ephemeral X25519 private key is required")
	}
	if len(mlkemShared) != udpMLKEMSharedSize {
		return nil, nil, errors.New("direct: ML-KEM-1024 shared secret is required")
	}
	if params.SessionID.isZero() {
		return nil, nil, errors.New("direct: session ID must be non-zero")
	}
	if params.ClientDest == "" || params.ServerDest == "" {
		return nil, nil, errors.New("direct: peer destinations are required")
	}
	remotePub, err := ecdh.X25519().NewPublicKey(remotePubBytes[:])
	if err != nil {
		return nil, nil, err
	}
	shared, err := localPriv.ECDH(remotePub)
	if err != nil {
		return nil, nil, err
	}
	defer clear(shared)

	derive := func(label string) (*udpCipher, error) {
		h := sha512.New()
		_, _ = h.Write([]byte(label))
		_, _ = h.Write(shared)
		_, _ = h.Write(mlkemShared)
		_, _ = h.Write(params.SessionID[:])
		_, _ = h.Write(params.ClientNonce[:])
		_, _ = h.Write(params.ClientPub[:])
		_, _ = h.Write(params.ServerPub[:])
		_, _ = h.Write(params.ClientMLKEMEK[:])
		_, _ = h.Write(params.ServerMLKEMCT[:])
		var ports [4]byte
		binary.BigEndian.PutUint16(ports[0:2], params.ClientRawPort)
		binary.BigEndian.PutUint16(ports[2:4], params.ServerRawPort)
		_, _ = h.Write(ports[:])
		_, _ = h.Write([]byte(params.ClientDest))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(params.ServerDest))
		digest := h.Sum(nil)
		defer clear(digest)
		return newUDPCipher(digest[:udpGCMKeySize], digest[udpGCMKeySize:udpGCMKeySize+udpGCMNonceSalt])
	}

	c2s, err = derive(udpC2SKeyLabel)
	if err != nil {
		return nil, nil, err
	}
	s2c, err = derive(udpS2CKeyLabel)
	if err != nil {
		return nil, nil, err
	}
	return c2s, s2c, nil
}

// udpNonceBuf is a reusable 12-byte GCM nonce buffer owned by a single goroutine
// loop so passing it to cipher.AEAD avoids per-packet heap escapes.
type udpNonceBuf [udpGCMNonceSize]byte

// seal writes one authenticated Datagram3 frame into dst (reusing dst's backing
// array when its capacity is at least len(plaintext)+DirectUDPFrameOverhead):
// [SessionID: 8 B][Counter: 8 B BE][AES-256-GCM ciphertext + 16 B tag].
func (c *udpCipher) seal(dst []byte, nonce *udpNonceBuf, sessionID udpSessionID, counter uint64, plaintext []byte) ([]byte, error) {
	if counter == 0 {
		return nil, errUDPCounterZero
	}
	if len(plaintext) > DirectUDPMaxPayload {
		return nil, errUDPPayloadLarge
	}
	total := len(plaintext) + DirectUDPFrameOverhead
	var frame []byte
	if cap(dst) >= total {
		frame = dst[:udpFrameHeaderSize]
	} else {
		frame = make([]byte, udpFrameHeaderSize, total)
	}
	copy(frame[0:udpSessionIDSize], sessionID[:])
	binary.BigEndian.PutUint64(frame[udpSessionIDSize:udpFrameHeaderSize], counter)

	if nonce == nil {
		nonce = new(udpNonceBuf)
	}
	copy(nonce[0:udpGCMNonceSalt], c.nonceSalt[:])
	copy(nonce[udpGCMNonceSalt:udpGCMNonceSize], frame[udpSessionIDSize:udpFrameHeaderSize])

	return c.aead.Seal(frame, nonce[:], plaintext, frame), nil
}

// openInPlace authenticates and decrypts frame in place without heap allocation.
// The returned plaintext aliases frame[udpFrameHeaderSize:].
func (c *udpCipher) openInPlace(frame []byte, nonce *udpNonceBuf) ([]byte, bool) {
	if len(frame) < DirectUDPFrameOverhead || len(frame) > ivnpnet.MaxDatagram3Size {
		return nil, false
	}
	if binary.BigEndian.Uint64(frame[udpSessionIDSize:udpFrameHeaderSize]) == 0 {
		return nil, false
	}
	if nonce == nil {
		nonce = new(udpNonceBuf)
	}
	copy(nonce[0:udpGCMNonceSalt], c.nonceSalt[:])
	copy(nonce[udpGCMNonceSalt:udpGCMNonceSize], frame[udpSessionIDSize:udpFrameHeaderSize])

	plain, err := c.aead.Open(frame[udpFrameHeaderSize:udpFrameHeaderSize], nonce[:], frame[udpFrameHeaderSize:], frame[:udpFrameHeaderSize])
	if err != nil {
		return nil, false
	}
	return plain, true
}

// replayWindow implements a 64-packet sliding anti-replay window.
// Callers must check allow(counter) before AEAD decryption and only commit via
// accept(counter) AFTER AEAD authentication succeeds, preventing unauthenticated
// forged high counters from advancing the window.
type replayWindow struct {
	mu      sync.Mutex
	highest uint64
	bitmap  uint64
}

func (w *replayWindow) allow(counter uint64) bool {
	if counter == 0 {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.highest == 0 || counter > w.highest {
		return true
	}
	diff := w.highest - counter
	if diff >= 64 {
		return false
	}
	return (w.bitmap & (uint64(1) << diff)) == 0
}

func (w *replayWindow) accept(counter uint64) bool {
	if counter == 0 {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.highest == 0 {
		w.highest = counter
		w.bitmap = 1
		return true
	}
	if counter > w.highest {
		shift := counter - w.highest
		if shift >= 64 {
			w.bitmap = 1
		} else {
			w.bitmap = (w.bitmap << shift) | 1
		}
		w.highest = counter
		return true
	}
	diff := w.highest - counter
	if diff >= 64 {
		return false
	}
	mask := uint64(1) << diff
	if (w.bitmap & mask) != 0 {
		return false
	}
	w.bitmap |= mask
	return true
}
