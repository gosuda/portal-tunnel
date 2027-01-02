package sdk

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal/cache"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/localtls"
	"github.com/gosuda/portal-tunnel/v2/portal/namespace"
	"github.com/gosuda/portal-tunnel/v2/portal/transport"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

type probeExporterVerdictFixture struct {
	listener *listener
}

func newProbeExporterVerdictFixture() *probeExporterVerdictFixture {
	listener := &listener{}
	listener.mitmManager = newMITMManager(listener, false)
	return &probeExporterVerdictFixture{listener: listener}
}

func checkProbeExporterVerdictMatch(t *testing.T, fx *probeExporterVerdictFixture) {
	t.Helper()
	nonce := mitmProbeNonce{1}
	resultCh := fx.listener.mitmManager.reserveProbe(nonce)
	defer fx.listener.mitmManager.releaseProbe(nonce)
	fx.listener.mitmManager.attachExpected(nonce, bytes.Repeat([]byte{0xAB}, 32))
	fx.listener.mitmManager.completeProbe(nonce, bytes.Repeat([]byte{0xAB}, 32))
	select {
	case reason := <-resultCh:
		if reason != "" {
			t.Fatalf("probe reason = %q, want empty", reason)
		}
	default:
		t.Fatal("matching probe completion produced no result")
	}
}

func checkProbeExporterVerdictMismatch(t *testing.T, fx *probeExporterVerdictFixture) {
	t.Helper()
	nonce := mitmProbeNonce{2}
	resultCh := fx.listener.mitmManager.reserveProbe(nonce)
	defer fx.listener.mitmManager.releaseProbe(nonce)
	fx.listener.mitmManager.attachExpected(nonce, bytes.Repeat([]byte{0xAB}, 32))
	fx.listener.mitmManager.completeProbe(nonce, bytes.Repeat([]byte{0xCD}, 32))
	select {
	case reason := <-resultCh:
		if reason != types.MITMProbeReasonExporterMismatch {
			t.Fatalf("probe reason = %q, want %q", reason, types.MITMProbeReasonExporterMismatch)
		}
	default:
		t.Fatal("mismatched probe completion produced no result")
	}
}

func checkProbeExporterVerdictUnarmed(t *testing.T, fx *probeExporterVerdictFixture) {
	t.Helper()
	nonce := mitmProbeNonce{3}
	resultCh := fx.listener.mitmManager.reserveProbe(nonce)
	defer fx.listener.mitmManager.releaseProbe(nonce)
	fx.listener.mitmManager.completeProbe(nonce, bytes.Repeat([]byte{0xAB}, 32))
	select {
	case reason := <-resultCh:
		if reason != types.MITMProbeReasonExporterMismatch {
			t.Fatalf("unarmed probe reason = %q, want %q", reason, types.MITMProbeReasonExporterMismatch)
		}
	default:
		t.Fatal("unarmed probe completion produced no result")
	}
}

func checkProbeIgnoresUnknownNonce(t *testing.T, fx *probeExporterVerdictFixture) {
	t.Helper()
	armed := bytes.Repeat([]byte{0xAB}, 32)
	nonce := mitmProbeNonce{4}
	resultCh := fx.listener.mitmManager.reserveProbe(nonce)
	defer fx.listener.mitmManager.releaseProbe(nonce)
	fx.listener.mitmManager.attachExpected(nonce, armed)
	fx.listener.mitmManager.completeProbe(mitmProbeNonce{5}, armed)
	fx.listener.mitmManager.completeProbe(nonce, armed)
	select {
	case reason := <-resultCh:
		if reason != "" {
			t.Fatalf("live probe reason = %q, want empty after an unknown nonce was dropped", reason)
		}
	default:
		t.Fatal("live probe completion produced no result")
	}
}

func TestMITMProbeCompletionClassifiesExporter(t *testing.T) {
	fx := newProbeExporterVerdictFixture()
	checkProbeExporterVerdictMatch(t, fx)
	checkProbeExporterVerdictMismatch(t, fx)
	checkProbeExporterVerdictUnarmed(t, fx)
	checkProbeIgnoresUnknownNonce(t, fx)
}

type bufferedConnPeekFixture struct {
	passthrough net.Conn
	payload     []byte
	peeked      []byte
	frameSize   int
	writeErr    chan error
}

func peekBufferedConnFrame(t *testing.T, reader *bufio.Reader, frameSize int) []byte {
	t.Helper()
	peeked, err := reader.Peek(frameSize)
	if err != nil {
		t.Fatalf("Peek() error = %v", err)
	}
	return peeked
}

func checkBufferedConnPassthrough(t *testing.T, fx *bufferedConnPeekFixture) {
	t.Helper()
	got := make([]byte, len(fx.payload))
	if _, err := io.ReadFull(fx.passthrough, got); err != nil {
		t.Fatalf("ReadFull() error = %v", err)
	}
	if !bytes.Equal(got, fx.payload) {
		t.Fatalf("passthrough payload = % x, want % x", got, fx.payload)
	}
	if !bytes.Equal(fx.peeked, fx.payload[:fx.frameSize]) {
		t.Fatalf("peeked frame = % x, want the probe nonce frame % x", fx.peeked, fx.payload[:fx.frameSize])
	}
	if err := <-fx.writeErr; err != nil {
		t.Fatalf("client Write() error = %v", err)
	}
}

func TestWrapBufferedConnRedeliversPeekedBytes(t *testing.T) {
	const frameSize = 16
	payload := append(bytes.Repeat([]byte{0x00}, frameSize), bytes.Repeat([]byte{0xAB}, 8)...)

	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	if err := server.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline() error = %v", err)
	}
	writeErr := make(chan error, 1)
	go func() {
		_, err := client.Write(payload)
		writeErr <- err
	}()

	reader := bufio.NewReaderSize(server, frameSize)
	peeked := peekBufferedConnFrame(t, reader, frameSize)
	passthrough := wrapBufferedConn(server, reader)
	t.Cleanup(func() { _ = passthrough.Close() })

	checkBufferedConnPassthrough(t, &bufferedConnPeekFixture{
		passthrough: passthrough,
		payload:     payload,
		peeked:      peeked,
		frameSize:   frameSize,
		writeErr:    writeErr,
	})
}

func TestMITMProbeDetectionBansListener(t *testing.T) {
	doneCh := make(chan struct{})
	entryURL, err := url.Parse("https://entry.example")
	if err != nil {
		t.Fatalf("url.Parse() error = %v", err)
	}
	listener := &listener{
		api: &apiClient{relayURL: entryURL},
		cancel: func() {
			select {
			case <-doneCh:
			default:
				close(doneCh)
			}
		},
		doneCh: doneCh,
	}
	listener.mitmManager = newMITMManager(listener, true)

	listener.mitmManager.logResult(mitmProbeReport{
		RelayURL: entryURL.String(),
		Detected: true,
		Reason:   types.MITMProbeReasonExporterMismatch,
	}, nil)

	select {
	case <-listener.doneCh:
	default:
		t.Fatal("listener.doneCh is open, want closed")
	}
}

// The failure is the reason people see for a banned relay. Sessions still open
// and close at that moment, and none of their reports may replace it.
func TestMITMBanIsTheLastReport(t *testing.T) {
	for range 200 {
		l, _, _ := newRefusalListener(t)
		ctx, cancel := context.WithCancel(t.Context())
		l.cancel, l.doneCh = cancel, ctx.Done()
		l.statusUpdates = make(chan listenerStatus)
		var last listenerStatus
		var running sync.WaitGroup
		running.Go(func() {
			for {
				select {
				case last = <-l.statusUpdates:
				case <-l.doneCh:
					return
				}
			}
		})
		for range 8 {
			running.Go(func() {
				for ctx.Err() == nil {
					l.reportStreamReady()
					l.reportStreamClosed()
				}
			})
		}
		newMITMManager(l, true).logResult(mitmProbeReport{Detected: true}, nil)
		running.Wait()
		if last.state != RelayFailed || !errors.Is(last.err, errMITMDetected) {
			t.Fatalf("last report = %+v, want the ban", last)
		}
	}
}

func TestMITMProbeDetectionWarnsWithoutBanningListener(t *testing.T) {
	doneCh := make(chan struct{})
	relayURL, err := url.Parse("https://relay.example")
	if err != nil {
		t.Fatalf("url.Parse() error = %v", err)
	}

	listener := &listener{
		api:    &apiClient{relayURL: relayURL},
		doneCh: doneCh,
	}
	listener.mitmManager = newMITMManager(listener, false)
	listener.mitmManager.logResult(mitmProbeReport{
		RelayURL: relayURL.String(),
		Detected: true,
		Reason:   types.MITMProbeReasonExporterMismatch,
	}, nil)

	select {
	case <-listener.doneCh:
		t.Fatal("listener.doneCh is closed, want open")
	default:
	}
}

type probeLoopCancelFixture struct {
	cancel       context.CancelFunc
	reverseReady chan struct{}
	done         chan struct{}
}

func newProbeLoopCancelFixture(t *testing.T) *probeLoopCancelFixture {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	l := &listener{}
	l.readySessions.Store(1)
	manager := newMITMManager(l, false)
	reverseReady := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		manager.run(ctx, reverseReady)
	}()
	return &probeLoopCancelFixture{
		cancel:       cancel,
		reverseReady: reverseReady,
		done:         done,
	}
}

func (fx *probeLoopCancelFixture) signalProbeLoopCancelReady() {
	fx.reverseReady <- struct{}{}
}

func (fx *probeLoopCancelFixture) checkProbeLoopCancelRetained(t *testing.T) {
	t.Helper()
	synctest.Wait()
	synctest.Sleep(3 * defaultMITMProbeInterval)
	synctest.Wait()
	select {
	case <-fx.done:
		t.Fatal("probe loop exited before lease cancellation")
	default:
	}
}

func (fx *probeLoopCancelFixture) cancelProbeLoopAndCheckStopped(t *testing.T) {
	t.Helper()
	fx.cancel()
	synctest.Wait()
	select {
	case <-fx.done:
	default:
		t.Fatal("canceled lease retained its probe loop")
	}
}

func TestMITMProbeLoopLeaseCancellation(t *testing.T) {
	for _, ready := range []bool{false, true} {
		name := "before-reverse-ready"
		if ready {
			name = "after-failed-attempts"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				fx := newProbeLoopCancelFixture(t)
				defer fx.cancel()
				if ready {
					fx.signalProbeLoopCancelReady()
				}
				fx.checkProbeLoopCancelRetained(t)
				fx.cancelProbeLoopAndCheckStopped(t)
			})
		})
	}
}

func TestMITMProbeDialAddress(t *testing.T) {
	testCases := []struct {
		name     string
		relayURL string
		input    string
		want     string
	}{
		{name: "local relay uses relay host", relayURL: "https://localhost:4017", input: "https://bravo-gecko-disco.localhost:4017", want: "localhost:4017"},
		{name: "remote relay uses public URL", relayURL: "https://relay.example", input: "https://bravo-gecko-disco.example", want: "bravo-gecko-disco.example:443"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			relayURL, err := url.Parse(tc.relayURL)
			if err != nil {
				t.Fatalf("url.Parse() error = %v", err)
			}

			listener := &listener{
				api: &apiClient{relayURL: relayURL},
			}
			listener.mitmManager = newMITMManager(listener, false)

			got, err := listener.mitmManager.probeDialAddress(tc.input)
			if err != nil {
				t.Fatalf("probeDialAddress() error = %v", err)
			}
			if got != tc.want {
				t.Fatalf("probeDialAddress() = %q, want %q", got, tc.want)
			}
		})
	}
}

type stalledAdmissionFixture struct {
	listener *listener
	exporter []byte
}

func newStalledClientFixture(t *testing.T) *stalledAdmissionFixture {
	t.Helper()
	l := newChannelBindingListener(t, "9", "")
	l.accepted = make(chan net.Conn, 4)
	l.admitting = make(chan struct{}, 4)
	l.doneCh = make(chan struct{})
	l.api = &apiClient{relayURL: &url.URL{Scheme: "https", Host: "relay.example"}}
	return &stalledAdmissionFixture{
		listener: l,
		exporter: bytes.Repeat([]byte{0x42}, 32),
	}
}

func TestCanceledLocalTLSPeekDoesNotWaitForCloseNotify(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const host = "tenant.example.com"
		cert, roots := generateSelfSignedTenantCert(t, host, 1)
		key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		cfg := localtls.ClientConfig{RelayURL: "https://relay.example", Hostname: host,
			CertFile: filepath.Join(dir, "cert.pem"), KeyFile: filepath.Join(dir, "key.pem")}
		if err := os.WriteFile(cfg.CertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfg.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
			t.Fatal(err)
		}
		local, err := localtls.NewClient(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer local.Close()
		l := newStalledClientFixture(t).listener
		client, server := net.Pipe()
		defer client.Close()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		l.admitting <- struct{}{}
		go l.admit(ctx, server, &namespaceTLS{local: local, hostname: host}, make([]byte, types.TLSBindingSize))
		peer := tls.Client(client, &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS13})
		if err := peer.HandshakeContext(ctx); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if len(l.admitting) == 0 {
			t.Fatal("TLS connection did not reach the pending probe")
		}
		cancel()
		synctest.Wait()
		if len(l.admitting) != 0 || len(l.accepted) != 0 {
			t.Fatal("canceled TLS admission waited for a non-reading peer or delivered the stream")
		}
	})
}

func TestLeaseCancellationInterruptsStalledAdmission(t *testing.T) {
	for _, tc := range []struct {
		name    string
		binding []byte
	}{
		{"probe peek", nil},
		{"local TLS ClientHello", make([]byte, types.TLSBindingSize)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				fx := newStalledClientFixture(t)
				client, server := net.Pipe()
				defer client.Close()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				l := fx.listener
				l.admitting <- struct{}{}
				done := make(chan struct{})
				go func() {
					defer close(done)
					l.admit(ctx, &testExporterConn{Conn: server, exported: fx.exporter}, &namespaceTLS{}, tc.binding)
				}()
				synctest.Wait()
				cancel()
				synctest.Wait()
				select {
				case <-done:
				default:
					t.Fatal("canceled admission still waiting for the client")
				}
				if len(l.accepted) != 0 {
					t.Fatal("canceled admission delivered a connection")
				}
				if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					t.Fatalf("client read = %v, want EOF", err)
				}
			})
		})
	}
}

func (fx *stalledAdmissionFixture) admitStalledClient(t *testing.T, first []byte) net.Conn {
	t.Helper()
	clientRaw, serverRaw := net.Pipe()
	if len(first) > 0 {
		go func() { _, _ = clientRaw.Write(first) }()
	}
	fx.listener.admitting <- struct{}{}
	go fx.listener.admit(t.Context(), &testExporterConn{Conn: serverRaw, exported: fx.exporter}, nil, nil)
	return clientRaw
}

func (fx *stalledAdmissionFixture) checkStalledClientAccept(t *testing.T, stalled, ordinary net.Conn) {
	t.Helper()
	start := time.Now()
	conn, err := fx.listener.Accept()
	if err != nil {
		t.Fatalf("Accept() error = %v", err)
	}
	if elapsed := time.Since(start); elapsed >= mitmProbePeekTimeout {
		t.Fatalf("Accept() took %v behind a client that stalled; want it unaffected", elapsed)
	}
	first := make([]byte, len("GET /"))
	if _, err := io.ReadFull(conn, first); err != nil || string(first) != "GET /" {
		t.Fatalf("Accept() returned a connection that read %q, %v; want the ordinary client's request", first, err)
	}
	_ = conn.Close()
	_ = ordinary.Close()
	_ = stalled.Close()
}

func verifyStalledClientCase(t *testing.T, prefix []byte) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		fx := newStalledClientFixture(t)
		stalled := fx.admitStalledClient(t, prefix)
		synctest.Wait()
		ordinary := fx.admitStalledClient(t, []byte("GET / HTTP/1.1\r\n\r\n"))
		fx.checkStalledClientAccept(t, stalled, ordinary)
	})
}

func TestAcceptIsNotHeldUpByClientsThatStallDuringAdmission(t *testing.T) {
	for _, tc := range []struct {
		name   string
		prefix []byte
	}{
		{"stalled channel binding request", []byte(types.TLSChannelBindingRequestMagic)},
		{"silent client", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifyStalledClientCase(t, tc.prefix)
		})
	}
}

func (fx *stalledAdmissionFixture) claimRawSession(t *testing.T) net.Conn {
	t.Helper()
	relay, tunnel := net.Pipe()
	var admitWG sync.WaitGroup
	t.Cleanup(admitWG.Wait)
	go func() {
		if err := fx.listener.claimReverseSession(t.Context(), t.Context(), &testExporterConn{Conn: tunnel, exported: fx.exporter}, nil, &admitWG); err != nil {
			t.Errorf("claimReverseSession() error = %v", err)
		}
	}()
	if err := transport.WriteRawStart(relay); err != nil {
		t.Fatal(err)
	}
	return relay
}

func TestRawTCPClientThatWaitsForTheServerIsAcceptedAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fx := newStalledClientFixture(t)
		fx.listener.tcpEnabled = true
		start := time.Now()
		defer fx.claimRawSession(t).Close()
		conn, err := fx.listener.Accept()
		if err != nil {
			t.Fatalf("Accept() error = %v", err)
		}
		defer conn.Close()
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("Accept() took %v for a raw TCP client that waits for the server to speak; want no wait", elapsed)
		}
	})
}

// A relay that ends TLS itself can pass a self-probe on as raw TCP.
func TestSelfProbePassedOnAsRawTCPIsDetected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fx := newStalledClientFixture(t)
		nonce := mitmProbeNonce{6}
		result := fx.listener.mitmManager.reserveProbe(nonce)
		fx.listener.mitmManager.attachExpected(nonce, bytes.Repeat([]byte{0xAA}, 32))
		relay := fx.claimRawSession(t)
		defer relay.Close()
		go func() { _, _ = relay.Write(nonce[:]) }()
		select {
		case reason := <-result:
			if reason != types.MITMProbeReasonExporterMismatch {
				t.Fatalf("probe reason = %q, want %q", reason, types.MITMProbeReasonExporterMismatch)
			}
		case <-time.After(defaultMITMProbeTimeout):
			t.Fatal("the probe was not recognized")
		}
	})
}

type testExporterConn struct {
	net.Conn
	exported []byte
}

func (c *testExporterConn) ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error) {
	out := make([]byte, length)
	copy(out, c.exported)
	return out, nil
}

type fragmentingConn struct {
	*testExporterConn
	splitAt int
	pause   time.Duration
}

func (c *fragmentingConn) Write(p []byte) (int, error) {
	if c.splitAt <= 0 || c.splitAt >= len(p) {
		return c.testExporterConn.Write(p)
	}
	n, err := c.testExporterConn.Write(p[:c.splitAt])
	if err != nil {
		return n, err
	}
	synctest.Sleep(c.pause)
	m, err := c.testExporterConn.Write(p[c.splitAt:])
	return n + m, err
}

func newChannelBindingListener(t *testing.T, seed, hostname string) *listener {
	t.Helper()
	tunnelIdentity, err := identity.ResolveSecp256k1Identity(strings.Repeat(seed, 64))
	if err != nil {
		t.Fatal(err)
	}
	hostname = cmp.Or(hostname, canonicalTestHostname(t, tunnelIdentity.Address))
	l := &listener{
		identity: tunnelIdentity,
		lease:    utils.NewSnapshot(listenerSnapshot{hostname: hostname, accessToken: "test-access-token"}),
	}
	l.mitmManager = newMITMManager(l, true)
	return l
}

func canonicalTestHostname(t *testing.T, address string) string {
	t.Helper()
	hostname, err := namespace.LocalTLSHostname("myapp", address, "relay.example")
	if err != nil {
		t.Fatal(err)
	}
	return hostname
}

type honestRelayBindingFixture struct {
	listener      *listener
	canonicalHost string
	clientConn    *testExporterConn
	serverDone    chan error
}

func startHonestRelayServer(t *testing.T, l *listener, serverConn *testExporterConn) chan error {
	t.Helper()
	serverDone := make(chan error, 1)
	go func() {
		nextConn, handled, err := l.mitmManager.maybeHandleConn(serverConn)
		if err != nil {
			serverDone <- err
			return
		}
		if handled {
			serverDone <- errors.New("channel binding conn was consumed instead of passed to application")
			return
		}
		defer nextConn.Close()
		var buf [4]byte
		if _, err := io.ReadFull(nextConn, buf[:]); err != nil {
			serverDone <- err
			return
		}
		if string(buf[:]) != "ping" {
			serverDone <- errors.New("unexpected application payload")
			return
		}
		_, err = nextConn.Write([]byte("pong"))
		serverDone <- err
	}()
	return serverDone
}

func newHonestRelayFixture(t *testing.T, exporter []byte) *honestRelayBindingFixture {
	t.Helper()
	l := newChannelBindingListener(t, "1", "")
	canonicalHost := canonicalTestHostname(t, l.identity.Address)
	clientRaw, serverRaw := net.Pipe()
	clientConn := &testExporterConn{Conn: clientRaw, exported: exporter}
	serverDone := startHonestRelayServer(t, l, &testExporterConn{Conn: serverRaw, exported: exporter})
	return &honestRelayBindingFixture{
		listener:      l,
		canonicalHost: canonicalHost,
		clientConn:    clientConn,
		serverDone:    serverDone,
	}
}

func (fx *honestRelayBindingFixture) verifyHonestRelayBinding(t *testing.T) {
	t.Helper()
	if err := VerifyTLSChannelBinding(context.Background(), fx.clientConn, fx.canonicalHost); err != nil {
		t.Fatalf("VerifyTLSChannelBinding() error = %v", err)
	}
}

func (fx *honestRelayBindingFixture) exchangeHonestRelayAppTraffic(t *testing.T) {
	t.Helper()
	if _, err := fx.clientConn.Write([]byte("ping")); err != nil {
		t.Fatalf("client application write failed: %v", err)
	}
	var reply [4]byte
	if _, err := io.ReadFull(fx.clientConn, reply[:]); err != nil {
		t.Fatalf("client application read failed: %v", err)
	}
	if string(reply[:]) != "pong" {
		t.Fatalf("application reply = %q; want pong", string(reply[:]))
	}
	_ = fx.clientConn.Close()
	if err := <-fx.serverDone; err != nil {
		t.Fatalf("server error = %v", err)
	}
}

func TestTLSChannelBindingPassesOnHonestRelayAndPreservesAppTraffic(t *testing.T) {
	exporter := bytes.Repeat([]byte{0x42}, 32)
	fx := newHonestRelayFixture(t, exporter)
	fx.verifyHonestRelayBinding(t)
	fx.exchangeHonestRelayAppTraffic(t)
}

func TestTLSChannelBindingAbortsOnSelectiveRelayMITM(t *testing.T) {
	l := newChannelBindingListener(t, "2", "")
	canonicalHost := canonicalTestHostname(t, l.identity.Address)

	clientRaw, serverRaw := net.Pipe()
	clientConn := &testExporterConn{Conn: clientRaw, exported: bytes.Repeat([]byte{0xAA}, 32)}
	serverConn := &testExporterConn{Conn: serverRaw, exported: bytes.Repeat([]byte{0xBB}, 32)}

	go func() {
		nextConn, _, _ := l.mitmManager.maybeHandleConn(serverConn)
		if nextConn != nil {
			_ = nextConn.Close()
		}
	}()

	err := VerifyTLSChannelBinding(context.Background(), clientConn, canonicalHost)
	if err == nil || !strings.Contains(err.Error(), "exporter mismatch") {
		t.Fatalf("VerifyTLSChannelBinding() = %v; want exporter mismatch error", err)
	}

	if _, writeErr := clientConn.Write([]byte("secret")); writeErr == nil {
		t.Fatal("client connection remained writable after MITM abort")
	}
}

type splitRequestBindingFixture struct {
	listener      *listener
	canonicalHost string
	client        *fragmentingConn
	serverDone    chan error
}

func startSplitRequestServer(t *testing.T, l *listener, server *testExporterConn) chan error {
	t.Helper()
	serverDone := make(chan error, 1)
	go func() {
		nextConn, handled, err := l.mitmManager.maybeHandleConn(server)
		if err == nil && handled {
			err = errors.New("channel binding conn was consumed instead of passed to application")
		}
		if err == nil {
			_ = nextConn.Close()
		}
		serverDone <- err
	}()
	return serverDone
}

func newSplitRequestFixture(t *testing.T, splitAt int, pause time.Duration) *splitRequestBindingFixture {
	t.Helper()
	l := newChannelBindingListener(t, "3", "")
	canonicalHost := canonicalTestHostname(t, l.identity.Address)
	exporter := bytes.Repeat([]byte{0x42}, 32)
	clientRaw, serverRaw := net.Pipe()
	client := &fragmentingConn{
		testExporterConn: &testExporterConn{Conn: clientRaw, exported: exporter},
		splitAt:          splitAt,
		pause:            pause,
	}
	serverDone := startSplitRequestServer(t, l, &testExporterConn{Conn: serverRaw, exported: exporter})
	return &splitRequestBindingFixture{
		listener:      l,
		canonicalHost: canonicalHost,
		client:        client,
		serverDone:    serverDone,
	}
}

func checkSplitRequestExchange(t *testing.T, fx *splitRequestBindingFixture) {
	t.Helper()
	if err := VerifyTLSChannelBinding(t.Context(), fx.client, fx.canonicalHost); err != nil {
		t.Fatalf("VerifyTLSChannelBinding() error = %v", err)
	}
	_ = fx.client.Close()
	if err := <-fx.serverDone; err != nil {
		t.Fatalf("server error = %v", err)
	}
}

func verifySplitRequestCase(t *testing.T, splitAt int, pause time.Duration) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		fx := newSplitRequestFixture(t, splitAt, pause)
		checkSplitRequestExchange(t, fx)
	})
}

func TestTLSChannelBindingToleratesSplitRequest(t *testing.T) {
	for _, tc := range []struct {
		name    string
		splitAt int
		pause   time.Duration
	}{
		{"magic split across records", 2, mitmProbePeekTimeout / 2},
		{"request body after the sniff window", len(types.TLSChannelBindingRequestMagic), 3 * mitmProbePeekTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifySplitRequestCase(t, tc.splitAt, tc.pause)
		})
	}
}

func verifyFailsClosedCase(t *testing.T, exporter []byte, respond func(t *testing.T, server net.Conn), wantErr string) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		l := newChannelBindingListener(t, "4", "")
		canonicalHost := canonicalTestHostname(t, l.identity.Address)
		clientRaw, serverRaw := net.Pipe()
		client := &testExporterConn{Conn: clientRaw, exported: exporter}
		go func() {
			var request [types.TLSChannelBindingRequestSize]byte
			_, _ = io.ReadFull(serverRaw, request[:])
			respond(t, serverRaw)
		}()

		if err := VerifyTLSChannelBinding(t.Context(), client, canonicalHost); err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Fatalf("VerifyTLSChannelBinding() = %v; want error containing %q", err, wantErr)
		}
		if _, writeErr := client.Write([]byte("secret")); writeErr == nil {
			t.Fatal("client connection remained writable after the aborted exchange")
		}
	})
}

func verifyFailsClosedForeignSigner(t *testing.T, exporter []byte) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		owner := newChannelBindingListener(t, "5", "")
		canonicalHost := canonicalTestHostname(t, owner.identity.Address)

		impostor := newChannelBindingListener(t, "6", canonicalHost)
		clientRaw, serverRaw := net.Pipe()
		client := &testExporterConn{Conn: clientRaw, exported: exporter}
		server := &testExporterConn{Conn: serverRaw, exported: exporter}
		go func() {
			nextConn, _, _ := impostor.mitmManager.maybeHandleConn(server)
			if nextConn != nil {
				_ = nextConn.Close()
			}
		}()

		if err := VerifyTLSChannelBinding(t.Context(), client, canonicalHost); err == nil || !strings.Contains(err.Error(), "does not match canonical hostname identity") {
			t.Fatalf("VerifyTLSChannelBinding() = %v; want signer identity mismatch", err)
		}
	})
}

func verifyFailsClosedReplayedAnswer(t *testing.T, exporter []byte) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		l := newChannelBindingListener(t, "8", "")
		canonicalHost := canonicalTestHostname(t, l.identity.Address)
		recorded := recordChannelBindingAnswer(t, l, bytes.Repeat([]byte{0x11}, 32))

		clientRaw, serverRaw := net.Pipe()
		client := &testExporterConn{Conn: clientRaw, exported: exporter}
		go func() {
			var request [types.TLSChannelBindingRequestSize]byte
			_, _ = io.ReadFull(serverRaw, request[:])
			_, _ = serverRaw.Write(recorded)
		}()

		if err := VerifyTLSChannelBinding(t.Context(), client, canonicalHost); err == nil || !strings.Contains(err.Error(), "exporter mismatch") || strings.Contains(err.Error(), "signer") {
			t.Fatalf("VerifyTLSChannelBinding() = %v; want an exporter mismatch, not a signature error", err)
		}
	})
}

func TestTLSChannelBindingFailsClosed(t *testing.T) {
	exporter := bytes.Repeat([]byte{0x42}, 32)
	for _, tc := range []struct {
		name    string
		respond func(t *testing.T, server net.Conn)
		wantErr string
	}{
		{
			name:    "suppressed answer",
			respond: func(t *testing.T, server net.Conn) { _ = server.Close() },
			wantErr: "read channel binding answer",
		},
		{
			name: "garbled signature",
			respond: func(t *testing.T, server net.Conn) {
				answer := append([]byte(types.TLSChannelBindingAnswerTag), exporter...)
				_, _ = server.Write(append(answer, make([]byte, types.TLSChannelBindingSignatureSize)...))
			},
			wantErr: "recover channel binding signer",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifyFailsClosedCase(t, exporter, tc.respond, tc.wantErr)
		})
	}

	t.Run("signed by another identity", func(t *testing.T) {
		verifyFailsClosedForeignSigner(t, exporter)
	})

	t.Run("replayed answer from an earlier session", func(t *testing.T) {
		verifyFailsClosedReplayedAnswer(t, exporter)
	})
}

func verifyUnansweredTunnelCase(t *testing.T, reply func(request []byte) []byte) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		hostname := canonicalTestHostname(t, "0x1234567890abcdef1234567890abcdef12345678")
		clientRaw, serverRaw := net.Pipe()
		client := &testExporterConn{Conn: clientRaw, exported: bytes.Repeat([]byte{0x42}, 32)}
		go func() {
			request := make([]byte, types.TLSChannelBindingRequestSize)
			if _, err := io.ReadFull(serverRaw, request); err == nil {
				_, _ = serverRaw.Write(reply(request))
			}
		}()

		if err := VerifyTLSChannelBinding(t.Context(), client, hostname); err == nil || !strings.Contains(err.Error(), "tunnel did not answer channel binding") || strings.Contains(err.Error(), "mismatch") {
			t.Fatalf("VerifyTLSChannelBinding() = %v; want a tunnel that did not answer, not a mismatch", err)
		}
		if _, writeErr := client.Write([]byte("secret")); writeErr == nil {
			t.Fatal("client connection remained writable after the unanswered exchange")
		}
		_ = serverRaw.Close()
	})
}

func TestTLSChannelBindingReportsATunnelThatDoesNotAnswer(t *testing.T) {
	const httpBadRequest = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request"
	for _, tc := range []struct {
		name  string
		reply func(request []byte) []byte
	}{
		{"HTTP server rejecting the request", func([]byte) []byte { return []byte(httpBadRequest) }},
		{"application echoing the request", func(request []byte) []byte { return request }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifyUnansweredTunnelCase(t, tc.reply)
		})
	}
}

func TestTLSChannelBindingReturnsWhenContextIsCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hostname := canonicalTestHostname(t, "0x1234567890abcdef1234567890abcdef12345678")
		clientRaw, serverRaw := net.Pipe()
		client := &testExporterConn{Conn: clientRaw, exported: bytes.Repeat([]byte{0x42}, 32)}

		go func() { _, _ = io.Copy(io.Discard, serverRaw) }()
		const cancelAfter = 50 * time.Millisecond
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(cancelAfter, cancel)

		start := time.Now()
		err := VerifyTLSChannelBinding(ctx, client, hostname)
		if elapsed := time.Since(start); elapsed > cancelAfter {
			t.Fatalf("VerifyTLSChannelBinding() returned %v after the context was canceled", elapsed-cancelAfter)
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("VerifyTLSChannelBinding() = %v; want context.Canceled", err)
		}
		if _, writeErr := client.Write([]byte("secret")); writeErr == nil {
			t.Fatal("client connection remained writable after the canceled exchange")
		}
	})
}

func recordChannelBindingAnswer(t *testing.T, l *listener, exporter []byte) []byte {
	t.Helper()
	clientRaw, serverRaw := net.Pipe()
	go func() {
		nextConn, _, _ := l.mitmManager.maybeHandleConn(&testExporterConn{Conn: serverRaw, exported: exporter})
		if nextConn != nil {
			_ = nextConn.Close()
		}
	}()
	request := append([]byte(types.TLSChannelBindingRequestMagic), bytes.Repeat([]byte{9}, types.TLSChannelBindingNonceSize)...)
	if _, err := clientRaw.Write(request); err != nil {
		t.Fatalf("write earlier request: %v", err)
	}
	answer := make([]byte, types.TLSChannelBindingAnswerSize)
	if _, err := io.ReadFull(clientRaw, answer); err != nil {
		t.Fatalf("read earlier answer: %v", err)
	}
	_ = clientRaw.Close()
	return answer
}

func TestAdmissionOfAWithheldBindingNonceEndsQuickly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newChannelBindingListener(t, "a", "")
		clientRaw, serverRaw := net.Pipe()
		defer clientRaw.Close()
		go func() {
			_, _, _ = l.mitmManager.maybeHandleConn(&testExporterConn{Conn: serverRaw, exported: bytes.Repeat([]byte{0x42}, 32)})
		}()
		go func() { _, _ = clientRaw.Write([]byte(types.TLSChannelBindingRequestMagic)) }()

		const budget = 2 * time.Second
		_ = clientRaw.SetReadDeadline(time.Now().Add(budget))
		if _, err := clientRaw.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("client read = %v; want the tunnel to close a withheld request within %v", err, budget)
		}
	})
}

func TestAdmissionOfAClientThatNeverReadsTheAnswerEndsQuickly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newChannelBindingListener(t, "b", "")
		clientRaw, serverRaw := net.Pipe()
		defer clientRaw.Close()
		go func() {
			_, _, _ = l.mitmManager.maybeHandleConn(&testExporterConn{Conn: serverRaw, exported: bytes.Repeat([]byte{0x42}, 32)})
		}()
		request := append([]byte(types.TLSChannelBindingRequestMagic), bytes.Repeat([]byte{7}, types.TLSChannelBindingNonceSize)...)
		go func() { _, _ = clientRaw.Write(request) }()

		const budget = 2 * time.Second
		synctest.Sleep(budget)
		if n, err := clientRaw.Read(make([]byte, types.TLSChannelBindingAnswerSize)); !errors.Is(err, io.EOF) {
			t.Fatalf("client read after %v = %d bytes, %v; want the tunnel to have closed the connection", budget, n, err)
		}
	})
}

func openOutsideResponderServer(t *testing.T, request []byte) net.Conn {
	t.Helper()
	clientRaw, serverRaw := net.Pipe()
	go func() { _, _ = clientRaw.Write(request) }()
	return serverRaw
}

func checkOutsideResponderPassthrough(t *testing.T, l *listener, request []byte, serverConn net.Conn) {
	t.Helper()
	nextConn, handled, err := l.mitmManager.maybeHandleConn(serverConn)
	if err != nil || handled {
		t.Fatalf("maybeHandleConn() = (handled %v, err %v); want the connection passed to the application", handled, err)
	}
	got := make([]byte, len(request))
	if _, err := io.ReadFull(nextConn, got); err != nil {
		t.Fatalf("read application bytes: %v", err)
	}
	if !bytes.Equal(got, request) {
		t.Fatalf("application received %x; want the untouched request %x", got, request)
	}
	_ = nextConn.Close()
}

func TestTLSChannelBindingIsNotServedOutsideResponderBoundary(t *testing.T) {
	for _, tc := range []struct {
		name     string
		exporter bool
		cache    bool
	}{
		{name: "connection without exporter"},
		{name: "cache exposure", exporter: true, cache: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newChannelBindingListener(t, "7", "")
				if tc.cache {
					l.cache = &cache.Source{}
				}
				request := append([]byte(types.TLSChannelBindingRequestMagic), bytes.Repeat([]byte{7}, types.TLSChannelBindingNonceSize)...)
				serverRaw := openOutsideResponderServer(t, request)
				serverConn := serverRaw
				if tc.exporter {
					serverConn = &testExporterConn{Conn: serverRaw, exported: bytes.Repeat([]byte{0x42}, 32)}
				}
				checkOutsideResponderPassthrough(t, l, request, serverConn)
			})
		})
	}
}

func TestCanonicalBindingCoversSiblingNonceAndExporter(t *testing.T) {
	id, err := identity.Generate("blog")
	if err != nil {
		t.Fatal(err)
	}
	host, err := namespace.LocalTLSHostname("blog", id.Address, "relay.example")
	if err != nil {
		t.Fatal(err)
	}
	sibling, err := namespace.LocalTLSHostname("api", id.Address, "relay.example")
	if err != nil {
		t.Fatal(err)
	}
	nonce, exporter := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	sig, err := signChannelBindingPayload(host, nonce, exporter, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyChannelBindingSigner(host, nonce, exporter, id.Address, sig); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, host      string
		nonce, exporter []byte
	}{
		{"sibling service", sibling, nonce, exporter},
		{"different nonce", host, bytes.Repeat([]byte{3}, 32), exporter},
		{"different TLS session", host, nonce, bytes.Repeat([]byte{4}, 32)},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := verifyChannelBindingSigner(test.host, test.nonce, test.exporter, id.Address, sig); err == nil {
				t.Fatal("substituted binding accepted")
			}
		})
	}
}

func TestClaimReverseSessionPreservesInFlightStartAcrossFallbackCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fx := newStalledClientFixture(t)
		fx.listener.tcpEnabled = true

		// 1. A TCP fallback socket already acquired on the relay right before
		// QUIC activates must still admit its in-flight start frame after
		// waitCtx (tcpCtx) is canceled.
		waitCtx, cancelWait := context.WithCancel(t.Context())
		relay, tunnel := net.Pipe()
		defer relay.Close()
		var admitWG sync.WaitGroup
		defer admitWG.Wait()

		claimErr := make(chan error, 1)
		go func() {
			claimErr <- fx.listener.claimReverseSession(waitCtx, t.Context(), tunnel, nil, &admitWG)
		}()
		synctest.Wait()

		cancelWait()
		synctest.Wait()
		time.Sleep(100 * time.Millisecond)

		if err := transport.WriteRawStart(relay); err != nil {
			t.Fatalf("in-flight WriteRawStart after fallback cancel failed: %v", err)
		}
		if err := <-claimErr; err != nil {
			t.Fatalf("claimReverseSession aborted in-flight visitor stream: %v", err)
		}
		accepted, err := fx.listener.Accept()
		if err != nil {
			t.Fatalf("Accept() error = %v", err)
		}
		defer accepted.Close()

		// 2. A half-open blackholed TCP socket whose relay FIN never arrives
		// still drains within tcpFallbackDrainGrace instead of hanging 60 s.
		deadWaitCtx, cancelDeadWait := context.WithCancel(t.Context())
		deadRelay, deadTunnel := net.Pipe()
		defer deadRelay.Close()
		deadErr := make(chan error, 1)
		go func() {
			deadErr <- fx.listener.claimReverseSession(deadWaitCtx, t.Context(), deadTunnel, nil, &admitWG)
		}()
		synctest.Wait()
		cancelDeadWait()
		time.Sleep(10 * time.Second)
		synctest.Wait()
		select {
		case err := <-deadErr:
			if err == nil {
				t.Fatal("blackholed idle fallback socket succeeded without start frame")
			}
		default:
			t.Fatal("blackholed idle fallback socket did not drain after fallback cancel")
		}
	})
}
