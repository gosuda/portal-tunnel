package e2e_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/transport"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/types"
)

func newCountingRelayHandler(relay *portal.Server, tcpConnects *atomic.Int64) http.Handler {
	base := relayHandler(relay, nil)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == types.PathSDKConnect {
			tcpConnects.Add(1)
		}
		base.ServeHTTP(w, r)
	})
}

func newLoopbackTenantHTTPClient(sniAddr string) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		ForceAttemptHTTP2: false,
		MaxConnsPerHost:   32,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, sniAddr)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func TestUnifiedQUICBackhaulCarriesHTTPAndRawTCPWithoutTCPConnect(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	sniPort := harnessPort(t, "127.0.0.1")
	tcpLeasePort := harnessPort(t, "127.0.0.1")
	udpLeasePort := harnessPort(t, "127.0.0.1")
	minPort, maxPort := min(tcpLeasePort, udpLeasePort), max(tcpLeasePort, udpLeasePort)
	sniAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(sniPort))
	relayURL := "https://" + sniAddr

	// 1. Even with UDP leases disabled on the relay, HTTPS exposures use the
	// unified QUIC stream backhaul and open zero /sdk/connect TCP upgrades.
	relay, err := portal.NewServer(portal.ServerConfig{
		PortalURL:     relayURL,
		StateDir:      t.TempDir(),
		SNIListenAddr: sniAddr,
		SNIPort:       sniPort,
		MinPort:       minPort,
		MaxPort:       maxPort,
	})
	if err != nil {
		t.Fatal(err)
	}
	var tcpConnects atomic.Int64
	if err := relay.Start(ctx, newCountingRelayHandler(relay, &tcpConnects)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = relay.Shutdown(shutdownCtx)
		_ = relay.Wait()
	})

	httpID, err := identity.Generate("quic-http")
	if err != nil {
		t.Fatal(err)
	}
	httpExp, err := sdk.Expose(ctx, httpID, []string{relayURL})
	if err != nil {
		t.Fatal(err)
	}
	defer httpExp.Close()
	go func() {
		_ = sdk.RunHTTP(ctx, httpExp, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "quic-ok:"+r.URL.Query().Get("i"))
		}), "")
	}()

	readyCtx, readyCancel := context.WithTimeout(ctx, 10*time.Second)
	defer readyCancel()
	statuses, err := httpExp.WaitReady(readyCtx)
	if err != nil || len(statuses) != 1 {
		t.Fatalf("WaitReady: %v, %+v", err, statuses)
	}
	publicURL := statuses[0].PublicURL

	// Fire 20 concurrent HTTP/1.1 requests (> defaultReadyTarget 8) to prove
	// on-demand 0-RTT QUIC stream multiplexing handles bursts without TCP pool churn.
	client := newLoopbackTenantHTTPClient(sniAddr)
	defer client.CloseIdleConnections()

	const burst = 20
	errs := make(chan error, burst)
	var wg sync.WaitGroup
	for i := range burst {
		wg.Go(func() {
			resp, err := client.Get(fmt.Sprintf("%s/?i=%d", publicURL, i))
			if err != nil {
				errs <- err
				return
			}
			body, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if readErr != nil {
				errs <- readErr
				return
			}
			want := fmt.Sprintf("quic-ok:%d", i)
			if resp.StatusCode != http.StatusOK || string(body) != want {
				errs <- fmt.Errorf("status=%d body=%q, want %q", resp.StatusCode, body, want)
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent HTTPS request over QUIC backhaul failed: %v", err)
	}
	if got := tcpConnects.Load(); got != 0 {
		t.Fatalf("relay saw %d /sdk/connect TCP requests while QUIC backhaul was reachable, want 0", got)
	}

	// 2. Enable raw TCP + UDP on the relay and verify a single lease carries
	// both raw TCP streams and UDP datagrams over QUIC with zero /sdk/connect calls.
	if err := relay.SetTransportPolicy(true, 0, true, 0); err != nil {
		t.Fatalf("SetTransportPolicy(UDP+TCP): %v", err)
	}
	dualID, err := identity.Generate("quic-dual")
	if err != nil {
		t.Fatal(err)
	}
	dualExp, err := sdk.Expose(ctx, dualID, []string{relayURL},
		sdk.WithTCP(),
		sdk.WithUDP(),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer dualExp.Close()

	go func() {
		for {
			frame, err := dualExp.AcceptDatagram()
			if err != nil {
				return
			}
			_ = dualExp.SendDatagram(types.DatagramFrame{
				FlowID:    frame.FlowID,
				Payload:   append([]byte("echo:"), frame.Payload...),
				Address:   frame.Address,
				RelayURL:  frame.RelayURL,
				LeaseDone: frame.LeaseDone,
			})
		}
	}()

	go func() {
		for {
			conn, err := dualExp.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	var dualReady sdk.RelayStatus
	deadline := time.After(10 * time.Second)
	for {
		relays := dualExp.Relays()
		if len(relays) == 1 && relays[0].State == sdk.RelayReady && relays[0].TCPAddr != "" && relays[0].UDPAddr != "" {
			dualReady = relays[0]
			break
		}
		select {
		case <-deadline:
			t.Fatalf("dual TCP+UDP exposure did not become ready: %+v", relays)
		case <-time.After(20 * time.Millisecond):
		}
	}

	_, tcpPortStr, err := net.SplitHostPort(dualReady.TCPAddr)
	if err != nil {
		t.Fatal(err)
	}
	assertRawTCPEchoRoundTrip(t, net.JoinHostPort("127.0.0.1", tcpPortStr), 1)

	_, udpPortStr, err := net.SplitHostPort(dualReady.UDPAddr)
	if err != nil {
		t.Fatal(err)
	}
	udpPort, err := strconv.Atoi(udpPortStr)
	if err != nil {
		t.Fatal(err)
	}
	udpConn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: udpPort})
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	_ = udpConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := udpConn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	var udpBuf [64]byte
	n, err := udpConn.Read(udpBuf[:])
	if err != nil || string(udpBuf[:n]) != "echo:ping" {
		t.Fatalf("UDP datagram over unified QUIC backhaul = %q, %v; want %q", udpBuf[:n], err, "echo:ping")
	}
	if got := tcpConnects.Load(); got != 0 {
		t.Fatalf("dual TCP+UDP exposure made %d /sdk/connect calls, want 0", got)
	}
}

func TestUnifiedQUICBackhaulFallsBackToTCPWhenUDPBlocked(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	sniPort := harnessPort(t, "127.0.0.1")
	sniAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(sniPort))
	relayURL := "https://" + sniAddr

	// Occupy the UDP port with a silent socket that drops packets without
	// replying, simulating a firewall blackholing UDP :443.
	blackhole, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: sniPort})
	if err != nil {
		t.Fatal(err)
	}
	defer blackhole.Close()
	go func() {
		var discard [2048]byte
		for {
			if _, _, err := blackhole.ReadFromUDP(discard[:]); err != nil {
				return
			}
		}
	}()

	relay, err := portal.NewServer(portal.ServerConfig{
		PortalURL:     relayURL,
		StateDir:      t.TempDir(),
		SNIListenAddr: sniAddr,
		SNIPort:       sniPort,
	})
	if err != nil {
		t.Fatal(err)
	}
	var tcpConnects atomic.Int64
	if err := relay.Start(ctx, newCountingRelayHandler(relay, &tcpConnects)); err != nil {
		t.Fatalf("relay Start failed when UDP port was occupied and UDP leases disabled: %v", err)
	}
	t.Cleanup(func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = relay.Shutdown(shutdownCtx)
		_ = relay.Wait()
	})

	id, err := identity.Generate("tcp-fallback")
	if err != nil {
		t.Fatal(err)
	}
	exp, err := sdk.Expose(ctx, id, []string{relayURL})
	if err != nil {
		t.Fatal(err)
	}
	defer exp.Close()
	go func() {
		_ = sdk.RunHTTP(ctx, exp, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "tcp-fallback-ok")
		}), "")
	}()

	readyCtx, readyCancel := context.WithTimeout(ctx, 5*time.Second)
	defer readyCancel()
	statuses, err := exp.WaitReady(readyCtx)
	if err != nil || len(statuses) != 1 {
		t.Fatalf("WaitReady under UDP blackhole: %v, %+v", err, statuses)
	}

	client := newLoopbackTenantHTTPClient(sniAddr)
	defer client.CloseIdleConnections()
	resp, err := client.Get(statuses[0].PublicURL)
	if err != nil {
		t.Fatalf("HTTPS GET over TCP fallback: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "tcp-fallback-ok" {
		t.Fatalf("fallback response = %d %q, want 200 tcp-fallback-ok", resp.StatusCode, body)
	}
	if tcpConnects.Load() == 0 {
		t.Fatal("expected TCP /sdk/connect fallback calls when UDP was blackholed")
	}
}

func TestLegacyDatagramOnlyQUICClientDoesNotCaptureTCPStreams(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	sniPort := harnessPort(t, "127.0.0.1")
	rawPort := harnessPort(t, "127.0.0.1")
	udpPort := harnessPort(t, "127.0.0.1")
	minPort, maxPort := min(rawPort, udpPort), max(rawPort, udpPort)
	sniAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(sniPort))
	relayURL := "https://" + sniAddr

	relay, err := portal.NewServer(portal.ServerConfig{
		PortalURL:     relayURL,
		StateDir:      t.TempDir(),
		SNIListenAddr: sniAddr,
		SNIPort:       sniPort,
		MinPort:       minPort,
		MaxPort:       maxPort,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.SetTransportPolicy(true, 0, true, 0); err != nil {
		t.Fatal(err)
	}
	if err := relay.Start(ctx, relayHandler(relay, nil)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = relay.Shutdown(shutdownCtx)
		_ = relay.Wait()
	})

	base, err := url.Parse(relayURL)
	if err != nil {
		t.Fatal(err)
	}
	apiClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		Timeout:   5 * time.Second,
	}
	defer apiClient.CloseIdleConnections()

	id, err := identity.Generate("legacy-quic")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := tryRegisterLease(ctx, apiClient, base, types.RegisterChallengeRequest{
		Identity:   id,
		UDPEnabled: true,
		TCPEnabled: true,
	})
	if err != nil {
		t.Fatalf("register lease: %v", err)
	}

	// Simulate a legacy SDK that dials QUIC without reverse stream opt-in
	// (empty reverseCapability -> Streams=false) and never calls AcceptStream,
	// while offering one TCP reverse socket on /sdk/connect.
	quicConn, streamsAccepted, err := transport.DialQUICBackhaul(ctx, sniAddr, &tls.Config{InsecureSkipVerify: true}, reg.AccessToken, "")
	if err != nil {
		t.Fatalf("legacy DialQUICBackhaul: %v", err)
	}
	defer quicConn.CloseWithError(0, "done")
	if streamsAccepted {
		t.Fatal("relay enabled reverse streams for legacy datagram-only QUIC client")
	}

	rawConn, err := tls.Dial("tcp", sniAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reg.ReverseEndpoint.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(types.HeaderReverseCapability, reg.ReverseEndpoint.Capability)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "raw")
	if err := req.Write(rawConn); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(rawConn)
	resp, err := http.ReadResponse(reader, req)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("Upgrade: raw = %v, %v", resp, err)
	}

	reverseServed := make(chan error, 1)
	go func() {
		binding, err := transport.ReadStart(ctx, rawConn, 5*time.Second)
		if err != nil {
			reverseServed <- err
			return
		}
		if binding != nil {
			reverseServed <- fmt.Errorf("unexpected TLS binding on raw TCP port: %x", binding)
			return
		}
		var buf [4]byte
		if _, err := io.ReadFull(rawConn, buf[:]); err != nil {
			reverseServed <- err
			return
		}
		_, err = rawConn.Write(buf[:])
		reverseServed <- err
	}()

	_, tcpPortStr, err := net.SplitHostPort(reg.TCPAddr)
	if err != nil {
		t.Fatal(err)
	}
	visitor, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", tcpPortStr), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer visitor.Close()
	_ = visitor.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := visitor.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	var got [4]byte
	if _, err := io.ReadFull(visitor, got[:]); err != nil || string(got[:]) != "ping" {
		t.Fatalf("visitor TCP echo = %q, %v; want ping", got, err)
	}
	if err := <-reverseServed; err != nil {
		t.Fatalf("reverse TCP worker: %v", err)
	}
}

func TestUnifiedQUICBackhaulOverlaySkipsDirectQUIC(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	sniPort := harnessPort(t, "127.0.0.1")
	sniAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(sniPort))
	relayURL := "https://" + sniAddr

	relay, err := portal.NewServer(portal.ServerConfig{
		PortalURL:     relayURL,
		StateDir:      t.TempDir(),
		SNIListenAddr: sniAddr,
		SNIPort:       sniPort,
	})
	if err != nil {
		t.Fatal(err)
	}
	var tcpConnects atomic.Int64
	if err := relay.Start(ctx, newCountingRelayHandler(relay, &tcpConnects)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = relay.Shutdown(shutdownCtx)
		_ = relay.Wait()
	})

	id, err := identity.Generate("overlay-skips-quic")
	if err != nil {
		t.Fatal(err)
	}
	exp, err := sdk.Expose(ctx, id, []string{relayURL}, sdk.WithOverlay())
	if err != nil {
		t.Fatal(err)
	}
	defer exp.Close()
	go func() {
		_ = sdk.RunHTTP(ctx, exp, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "overlay-stream-ok")
		}), "")
	}()

	readyCtx, readyCancel := context.WithTimeout(ctx, 5*time.Second)
	defer readyCancel()
	statuses, err := exp.WaitReady(readyCtx)
	if err != nil || len(statuses) != 1 {
		t.Fatalf("WaitReady with WithOverlay: %v, %+v", err, statuses)
	}

	client := newLoopbackTenantHTTPClient(sniAddr)
	defer client.CloseIdleConnections()
	resp, err := client.Get(statuses[0].PublicURL)
	if err != nil {
		t.Fatalf("HTTPS GET with WithOverlay: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "overlay-stream-ok" {
		t.Fatalf("overlay stream response = %d %q, want 200 overlay-stream-ok", resp.StatusCode, body)
	}
	if tcpConnects.Load() == 0 {
		t.Fatal("WithOverlay exposure did not use /sdk/connect reverse streams; direct QUIC stream backhaul must stay disabled")
	}
}

func TestUnifiedQUICBackhaulLoadOver128Streams(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	sniPort := harnessPort(t, "127.0.0.1")
	rawPort := harnessPort(t, "127.0.0.1")
	sniAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(sniPort))
	relayURL := "https://" + sniAddr

	// Disable per-source 96-bridge sharing cap (proxy mode: InspectionsPerSource=0)
	// so loopback traffic exercises the full 128-bridge per-lease policy and >128 load.
	relay, err := portal.NewServer(portal.ServerConfig{
		PortalURL:            relayURL,
		StateDir:             t.TempDir(),
		SNIListenAddr:        sniAddr,
		SNIPort:              sniPort,
		MinPort:              rawPort,
		MaxPort:              rawPort,
		InspectionsPerSource: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.SetTransportPolicy(false, 0, true, 0); err != nil {
		t.Fatal(err)
	}
	var tcpConnects atomic.Int64
	if err := relay.Start(ctx, newCountingRelayHandler(relay, &tcpConnects)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = relay.Shutdown(shutdownCtx)
		_ = relay.Wait()
	})

	id, err := identity.Generate("quic-128-load")
	if err != nil {
		t.Fatal(err)
	}
	exp, err := sdk.Expose(ctx, id, []string{relayURL}, sdk.WithTCP())
	if err != nil {
		t.Fatal(err)
	}
	defer exp.Close()

	go func() {
		for {
			conn, err := exp.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	var tcpAddr string
	deadline := time.After(10 * time.Second)
	for {
		relays := exp.Relays()
		if len(relays) == 1 && relays[0].State == sdk.RelayReady && relays[0].TCPAddr != "" {
			_, portStr, splitErr := net.SplitHostPort(relays[0].TCPAddr)
			if splitErr != nil {
				t.Fatal(splitErr)
			}
			tcpAddr = net.JoinHostPort("127.0.0.1", portStr)
			break
		}
		select {
		case <-deadline:
			t.Fatalf("TCP exposure did not become ready: %+v", relays)
		case <-time.After(20 * time.Millisecond):
		}
	}

	// 1. Hold 128 concurrent long-lived streams open up to the per-lease bridge limit.
	const leaseBridgeCap = 128
	held := make([]net.Conn, leaseBridgeCap)
	var openWG sync.WaitGroup
	openErrs := make(chan error, leaseBridgeCap)
	for i := range leaseBridgeCap {
		openWG.Go(func() {
			c, dialErr := net.DialTimeout("tcp", tcpAddr, 5*time.Second)
			if dialErr != nil {
				openErrs <- fmt.Errorf("dial %d: %w", i, dialErr)
				return
			}
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			msg := fmt.Sprintf("hold-%03d\n", i)
			if _, wErr := c.Write([]byte(msg)); wErr != nil {
				_ = c.Close()
				openErrs <- fmt.Errorf("write %d: %w", i, wErr)
				return
			}
			buf := make([]byte, len(msg))
			if _, rErr := io.ReadFull(c, buf); rErr != nil {
				_ = c.Close()
				openErrs <- fmt.Errorf("read %d: %w", i, rErr)
				return
			}
			if string(buf) != msg {
				_ = c.Close()
				openErrs <- fmt.Errorf("echo %d = %q, want %q", i, buf, msg)
				return
			}
			_ = c.SetDeadline(time.Time{})
			held[i] = c
		})
	}
	openWG.Wait()
	close(openErrs)
	t.Cleanup(func() {
		for _, c := range held {
			if c != nil {
				_ = c.Close()
			}
		}
	})
	for err := range openErrs {
		t.Fatalf("opening 128 concurrent long-lived QUIC streams failed: %v", err)
	}
	if got := relay.Stats().ActiveConnections; got != leaseBridgeCap {
		t.Fatalf("relay ActiveConnections = %d, want %d", got, leaseBridgeCap)
	}

	// 2. Attempt 32 overflow connections (>128 concurrent total): the relay's
	// 128-bridge lease cap must reject excess bridges promptly without stalling
	// existing streams or triggering TCP /sdk/connect fallback.
	const overflow = 32
	var overWG sync.WaitGroup
	overErrs := make(chan error, overflow)
	for i := range overflow {
		overWG.Go(func() {
			c, dialErr := net.DialTimeout("tcp", tcpAddr, 2*time.Second)
			if dialErr != nil {
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = c.Write([]byte("x"))
			var one [1]byte
			if _, rErr := c.Read(one[:]); rErr == nil {
				overErrs <- fmt.Errorf("overflow connection %d above 128-bridge lease cap succeeded unexpectedly", i)
			}
		})
	}
	overWG.Wait()
	close(overErrs)
	for err := range overErrs {
		t.Fatal(err)
	}

	// Confirm the 128 held long-lived connections remain healthy after overflow rejections.
	if err := held[0].SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := held[0].Write([]byte("ok")); err != nil {
		t.Fatalf("held[0] write after overflow: %v", err)
	}
	var two [2]byte
	if _, err := io.ReadFull(held[0], two[:]); err != nil || string(two[:]) != "ok" {
		t.Fatalf("held[0] echo after overflow = %q, %v", two, err)
	}

	// 3. Turn over another 160 streams in two waves to exercise MAX_STREAMS
	// replenishment without exceeding the concurrent lease limit.
	for i, c := range held {
		_ = c.Close()
		held[i] = nil
	}
	for wave := range 2 {
		// Client Close (including the previous wave's deferred closes) can
		// return before the relay finishes tearing down those bridges.
		deadline := time.Now().Add(3 * time.Second)
		for relay.Stats().ActiveConnections != 0 {
			if time.Now().After(deadline) {
				t.Fatalf("before wave %d: %d relay connections still active", wave, relay.Stats().ActiveConnections)
			}
			time.Sleep(5 * time.Millisecond)
		}
		const waveSize = 80
		var waveWG sync.WaitGroup
		waveErrs := make(chan error, waveSize)
		for i := range waveSize {
			waveWG.Go(func() {
				c, dialErr := net.DialTimeout("tcp", tcpAddr, 5*time.Second)
				if dialErr != nil {
					waveErrs <- fmt.Errorf("wave %d dial %d: %w", wave, i, dialErr)
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				msg := fmt.Sprintf("w%d-%03d", wave, i)
				if _, wErr := c.Write([]byte(msg)); wErr != nil {
					waveErrs <- fmt.Errorf("wave %d write %d: %w", wave, i, wErr)
					return
				}
				buf := make([]byte, len(msg))
				if _, rErr := io.ReadFull(c, buf); rErr != nil {
					waveErrs <- fmt.Errorf("wave %d read %d: %w", wave, i, rErr)
					return
				}
				if string(buf) != msg {
					waveErrs <- fmt.Errorf("wave %d echo %d = %q, want %q", wave, i, buf, msg)
				}
			})
		}
		waveWG.Wait()
		close(waveErrs)
		for err := range waveErrs {
			t.Fatal(err)
		}
	}

	if got := tcpConnects.Load(); got != 0 {
		t.Fatalf("relay saw %d /sdk/connect fallback calls during >128 stream load, want 0", got)
	}
}
