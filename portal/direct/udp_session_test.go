package direct

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"testing"
)

func TestUDPHelloAndAckCodec(t *testing.T) {
	t.Parallel()

	var (
		nonce [udpNonceSize]byte
		pub   [udpPubKeySize]byte
		ek    [udpMLKEMEKSize]byte
		ct    [udpMLKEMCTSize]byte
		id    udpSessionID
	)
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}
	for i := range pub {
		pub[i] = byte(i + 0x20)
	}
	for i := range ek {
		ek[i] = byte((i * 7) & 0xff)
	}
	for i := range ct {
		ct[i] = byte((i * 11) & 0xff)
	}
	for i := range id {
		id[i] = byte(i + 0x80)
	}

	hello := udpHello{ClientRawPort: 51234, ClientNonce: nonce, ClientPub: pub, ClientMLKEMEK: ek}
	encodedHello := encodeUDPHello(hello)
	if len(encodedHello) != udpHelloSize {
		t.Fatalf("encoded hello len = %d, want %d", len(encodedHello), udpHelloSize)
	}
	gotHello, ok := decodeUDPHello(encodedHello[:])
	if !ok || gotHello != hello {
		t.Fatalf("decodeUDPHello() = (%+v, %v), want match", gotHello, ok)
	}
	if _, ok := decodeUDPHello(encodedHello[:len(encodedHello)-1]); ok {
		t.Fatal("truncated HELLO unexpectedly decoded")
	}
	badMagic := encodedHello
	badMagic[0] = 'X'
	if _, ok := decodeUDPHello(badMagic[:]); ok {
		t.Fatal("wrong-magic HELLO unexpectedly decoded")
	}
	zeroPort := encodeUDPHello(udpHello{ClientRawPort: 0, ClientNonce: nonce, ClientPub: pub, ClientMLKEMEK: ek})
	if _, ok := decodeUDPHello(zeroPort[:]); ok {
		t.Fatal("zero-port HELLO unexpectedly decoded")
	}

	ack := udpHelloAck{ServerRawPort: 4020, ClientNonce: nonce, SessionID: id, ServerPub: pub, ServerMLKEMCT: ct}
	encodedAck := encodeUDPHelloAck(ack)
	if len(encodedAck) != udpHelloAckSize {
		t.Fatalf("encoded ack len = %d, want %d", len(encodedAck), udpHelloAckSize)
	}
	gotAck, ok := decodeUDPHelloAck(encodedAck[:])
	if !ok || gotAck != ack {
		t.Fatalf("decodeUDPHelloAck() = (%+v, %v), want match", gotAck, ok)
	}
	zeroID := encodeUDPHelloAck(udpHelloAck{ServerRawPort: 4020, ClientNonce: nonce, ServerPub: pub, ServerMLKEMCT: ct})
	if _, ok := decodeUDPHelloAck(zeroID[:]); ok {
		t.Fatal("zero-sessionID HELLO_ACK unexpectedly decoded")
	}
	if _, ok := decodeUDPHelloAck(encodedHello[:]); ok {
		t.Fatal("HELLO unexpectedly decoded as HELLO_ACK")
	}
}

func TestUDPSessionCiphersTranscriptBindingAndTamperRejection(t *testing.T) {
	t.Parallel()

	clientPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientDK, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	serverMLKEMShared, serverCT := clientDK.EncapsulationKey().Encapsulate()
	clientMLKEMShared, err := clientDK.Decapsulate(serverCT)
	if err != nil {
		t.Fatal(err)
	}

	var params udpSessionParams
	copy(params.ClientPub[:], clientPriv.PublicKey().Bytes())
	copy(params.ServerPub[:], serverPriv.PublicKey().Bytes())
	copy(params.ClientMLKEMEK[:], clientDK.EncapsulationKey().Bytes())
	copy(params.ServerMLKEMCT[:], serverCT)
	if _, err := rand.Read(params.SessionID[:]); err != nil {
		t.Fatal(err)
	}
	params.SessionID[0] |= 1
	if _, err := rand.Read(params.ClientNonce[:]); err != nil {
		t.Fatal(err)
	}
	params.ClientRawPort = 54321
	params.ServerRawPort = 4020
	params.ClientDest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p"
	params.ServerDest = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbba.b32.i2p"

	cliC2S, cliS2C, err := deriveUDPSessionCiphers(clientPriv, params.ServerPub, clientMLKEMShared, params)
	if err != nil {
		t.Fatalf("client deriveUDPSessionCiphers: %v", err)
	}
	srvC2S, srvS2C, err := deriveUDPSessionCiphers(serverPriv, params.ClientPub, serverMLKEMShared, params)
	if err != nil {
		t.Fatalf("server deriveUDPSessionCiphers: %v", err)
	}

	// Verify 0-byte, typical, and exact DirectUDPMaxPayload frames round-trip with 32-byte overhead.
	scratch := make([]byte, DirectUDPMaxPayload+DirectUDPFrameOverhead)
	var nonce udpNonceBuf
	for i, size := range []int{0, 1, 512, 1400, DirectUDPMaxPayload} {
		payload := bytes.Repeat([]byte{byte(i + 0x31)}, size)
		frame, err := cliC2S.seal(scratch, &nonce, params.SessionID, uint64(i+1), payload)
		if err != nil {
			t.Fatalf("seal(size=%d): %v", size, err)
		}
		if len(frame) != size+DirectUDPFrameOverhead {
			t.Fatalf("sealed len(size=%d) = %d, want %d", size, len(frame), size+DirectUDPFrameOverhead)
		}
		// Directional key separation: server's s2c must NOT open a c2s frame.
		copyForWrongDir := append([]byte(nil), frame...)
		if _, ok := srvS2C.openInPlace(copyForWrongDir, &nonce); ok {
			t.Fatalf("wrong direction cipher unexpectedly opened size=%d frame", size)
		}

		// Server's c2s opens the frame in place.
		plain, ok := srvC2S.openInPlace(frame, &nonce)
		if !ok || !bytes.Equal(plain, payload) {
			t.Fatalf("openInPlace(size=%d) = (len=%d, %v), want len=%d", size, len(plain), ok, size)
		}

		// Server -> Client direction also round-trips cleanly.
		replyFrame, err := srvS2C.seal(scratch, &nonce, params.SessionID, uint64(i+1), payload)
		if err != nil {
			t.Fatalf("s2c seal(size=%d): %v", size, err)
		}
		replyPlain, ok := cliS2C.openInPlace(replyFrame, &nonce)
		if !ok || !bytes.Equal(replyPlain, payload) {
			t.Fatalf("s2c openInPlace(size=%d) failed", size)
		}
	}

	// Oversized payload and zero counter must be rejected.
	if _, err := cliC2S.seal(nil, &nonce, params.SessionID, 1, make([]byte, DirectUDPMaxPayload+1)); !errors.Is(err, errUDPPayloadLarge) {
		t.Fatalf("oversized seal error = %v, want %v", err, errUDPPayloadLarge)
	}
	if _, err := cliC2S.seal(nil, &nonce, params.SessionID, 0, []byte("x")); !errors.Is(err, errUDPCounterZero) {
		t.Fatalf("zero-counter seal error = %v, want %v", err, errUDPCounterZero)
	}

	// Flipping any byte in SessionID, Counter, ciphertext, or GCM tag must fail openInPlace.
	goodFrame, err := cliC2S.seal(nil, &nonce, params.SessionID, 42, []byte("authenticated-udp-payload"))
	if err != nil {
		t.Fatal(err)
	}
	for _, idx := range []int{0, 7, 8, 15, 16, len(goodFrame) - 1} {
		tampered := append([]byte(nil), goodFrame...)
		tampered[idx] ^= 0x01
		if _, ok := srvC2S.openInPlace(tampered, &nonce); ok {
			t.Fatalf("tampered byte at offset %d unexpectedly passed AEAD verification", idx)
		}
	}

	// Transcript binding: mutating ClientRawPort or ML-KEM ciphertext produces incompatible keys.
	badParams := params
	badParams.ClientRawPort++
	badC2S, _, err := deriveUDPSessionCiphers(serverPriv, params.ClientPub, serverMLKEMShared, badParams)
	if err != nil {
		t.Fatal(err)
	}
	copyFrame := append([]byte(nil), goodFrame...)
	if _, ok := badC2S.openInPlace(copyFrame, &nonce); ok {
		t.Fatal("mismatched transcript cipher unexpectedly opened frame")
	}

	// Tampered ML-KEM-1024 ciphertext triggers implicit rejection and incompatible session keys.
	tamperedCT := append([]byte(nil), serverCT...)
	tamperedCT[0] ^= 0xff
	tamperedShared, err := clientDK.Decapsulate(tamperedCT)
	if err != nil {
		t.Fatal(err)
	}
	tamperedParams := params
	copy(tamperedParams.ServerMLKEMCT[:], tamperedCT)
	tamperedC2S, _, err := deriveUDPSessionCiphers(clientPriv, params.ServerPub, tamperedShared, tamperedParams)
	if err != nil {
		t.Fatal(err)
	}
	copyFrame2 := append([]byte(nil), goodFrame...)
	if _, ok := tamperedC2S.openInPlace(copyFrame2, &nonce); ok {
		t.Fatal("tampered ML-KEM-1024 ciphertext unexpectedly derived compatible session keys")
	}
}

func TestUDPReplayWindowAndForgeResistance(t *testing.T) {
	t.Parallel()

	var w replayWindow

	// Counter 0 is always invalid.
	if w.allow(0) || w.accept(0) {
		t.Fatal("counter 0 must be rejected")
	}

	// Forged high counter pre-check via allow() must NOT mutate window state.
	if !w.allow(1 << 60) {
		t.Fatal("allow(high) should return true before AEAD verification")
	}
	if !w.accept(1) {
		t.Fatal("counter 1 should be accepted after forged allow()")
	}
	if w.allow(1) || w.accept(1) {
		t.Fatal("duplicate counter 1 must be rejected")
	}

	// Out-of-order within the 64-slot window.
	if !w.accept(5) {
		t.Fatal("counter 5 should be accepted")
	}
	for _, c := range []uint64{2, 4, 3} {
		if !w.allow(c) || !w.accept(c) {
			t.Fatalf("in-window out-of-order counter %d should be accepted", c)
		}
		if w.allow(c) || w.accept(c) {
			t.Fatalf("replayed counter %d must be rejected", c)
		}
	}

	// Advance past window size 64: highest=70 -> valid window is [7..70], 6 is too old.
	if !w.accept(70) {
		t.Fatal("counter 70 should be accepted")
	}
	if w.allow(6) || w.accept(6) {
		t.Fatal("counter 6 (< highest-63) must be rejected")
	}
	if !w.allow(7) || !w.accept(7) {
		t.Fatal("counter 7 (== highest-63) should be accepted once")
	}
	if w.allow(7) || w.accept(7) {
		t.Fatal("replayed counter 7 must be rejected")
	}

	// Large jump (> 64) resets bitmap cleanly.
	if !w.accept(500) {
		t.Fatal("counter 500 should be accepted")
	}
	if w.allow(436) || w.accept(436) {
		t.Fatal("counter 436 (< 500-63) must be rejected")
	}
	if !w.accept(437) {
		t.Fatal("counter 437 (== 500-63) should be accepted")
	}
}

func TestUDPSealOpenZeroAllocations(t *testing.T) {
	clientPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientDK, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	mlkemShared, serverCT := clientDK.EncapsulationKey().Encapsulate()
	var params udpSessionParams
	copy(params.ClientPub[:], clientPriv.PublicKey().Bytes())
	copy(params.ServerPub[:], serverPriv.PublicKey().Bytes())
	copy(params.ClientMLKEMEK[:], clientDK.EncapsulationKey().Bytes())
	copy(params.ServerMLKEMCT[:], serverCT)
	params.SessionID = udpSessionID{1, 2, 3, 4, 5, 6, 7, 8}
	params.ClientRawPort = 50000
	params.ServerRawPort = 4020
	params.ClientDest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p"
	params.ServerDest = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbba.b32.i2p"

	c2s, _, err := deriveUDPSessionCiphers(clientPriv, params.ServerPub, mlkemShared, params)
	if err != nil {
		t.Fatal(err)
	}

	payload := bytes.Repeat([]byte("A"), 1200)
	scratch := make([]byte, DirectUDPMaxPayload+DirectUDPFrameOverhead)
	var nonce udpNonceBuf
	var counter uint64 = 1

	allocs := testing.AllocsPerRun(200, func() {
		counter++
		frame, serr := c2s.seal(scratch, &nonce, params.SessionID, counter, payload)
		if serr != nil {
			t.Fatal(serr)
		}
		if binary.BigEndian.Uint64(frame[udpSessionIDSize:udpFrameHeaderSize]) != counter {
			t.Fatal("counter mismatch")
		}
		plain, ok := c2s.openInPlace(frame, &nonce)
		if !ok || len(plain) != len(payload) {
			t.Fatal("openInPlace failed")
		}
	})
	if allocs != 0 {
		t.Fatalf("seal+openInPlace allocs/op = %v, want 0", allocs)
	}
}
