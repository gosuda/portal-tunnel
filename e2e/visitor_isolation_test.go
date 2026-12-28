package e2e_test

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/sdk"
)

// leaseConnections is how many connections the relay admits for one lease.
const leaseConnections = 128

// defaultInspections is the relay server's default INSPECTIONS_PER_SOURCE.
const defaultInspections = 32

// visitorTunnel is one tunnel that two visitors reach from different addresses.
type visitorTunnel struct {
	publicURL   string
	certificate string
	greedy      string
	ordinary    string
	rawPort     string
	// slow receives once for each /slow request that reaches the service.
	slow <-chan struct{}
}

// newVisitorTunnel exposes one service through the given number of relays and
// returns its tunnel on each. The service never answers /slow.
func newVisitorTunnel(t *testing.T, greedyHost string, relays, inspectionsPerSource int, opts ...sdk.Option) []visitorTunnel {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	origin := http.NewServeMux()
	slow := make(chan struct{}, leaseConnections)
	origin.HandleFunc("/slow", func(http.ResponseWriter, *http.Request) {
		slow <- struct{}{}
		<-ctx.Done()
	})
	origin.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, marker) })
	service := httptest.NewServer(origin)
	t.Cleanup(service.Close)
	t.Cleanup(cancel)
	tunnels := make([]visitorTunnel, relays)
	relayURLs := make([]string, relays)
	for i := range tunnels {
		sniPort, rawPort := harnessPort(t, ""), harnessPort(t, "")
		port := strconv.Itoa(sniPort)
		stateDir := t.TempDir()
		tunnels[i] = visitorTunnel{
			greedy: net.JoinHostPort(greedyHost, port), ordinary: net.JoinHostPort("127.0.0.1", port),
			certificate: filepath.Join(stateDir, "fullchain.pem"), slow: slow, rawPort: strconv.Itoa(rawPort),
		}
		relayURLs[i] = "https://" + tunnels[i].ordinary
		relay, err := portal.NewServer(portal.ServerConfig{
			TenantCertificates: true, PortalURL: relayURLs[i], StateDir: stateDir,
			SNIListenAddr: net.JoinHostPort("", port), SNIPort: sniPort, InspectionsPerSource: inspectionsPerSource,
			MinPort: rawPort, MaxPort: rawPort,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := relay.SetTransportPolicy(false, 0, true, 0); err != nil {
			t.Fatal(err)
		}
		if err := relay.Start(ctx, relayHandler(relay, nil)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cancel(); _ = relay.Shutdown(context.Background()); _ = relay.Wait() })
	}
	owner, err := identity.Generate("visitors")
	if err != nil {
		t.Fatal(err)
	}
	exposure, err := sdk.Expose(ctx, owner, relayURLs, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exposure.Close() })
	go func() { _ = sdk.Proxy(ctx, exposure, service.Listener.Addr().String()) }()
	deadline := time.Now().Add(15 * time.Second)
	for i := range tunnels {
		for tunnels[i].publicURL == "" {
			if time.Now().After(deadline) {
				t.Fatalf("tunnel on relay %d did not become ready", i+1)
			}
			time.Sleep(20 * time.Millisecond)
			for _, status := range exposure.Relays() {
				if status.RelayURL == relayURLs[i] && status.State == sdk.RelayReady {
					tunnels[i].publicURL = status.PublicURL
				}
			}
		}
	}
	return tunnels
}

// secondLoopback returns a local address that the relay does not count as
// 127.0.0.1. A connection to 127.0.0.2 would still come from 127.0.0.1.
func secondLoopback(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback is unavailable: %v", err)
	}
	_ = listener.Close()
	return "::1"
}

func (v visitorTunnel) answered(addr string, n int) int {
	var served int
	for range n {
		if body, ok := tenantGet(addr, v.certificate, v.publicURL); ok && body == marker {
			served++
		}
	}
	return served
}

// holdAfterHello opens a connection that stops once the tunnel has answered its
// ClientHello. It reports whether the tunnel answered or closed the connection.
func (v visitorTunnel) holdAfterHello(t *testing.T, addr string) bool {
	t.Helper()
	public, err := url.Parse(v.publicURL)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	answered := make(chan error, 1)
	client := tls.Client(&helloOnlyConn{Conn: conn, answered: answered}, &tls.Config{ServerName: public.Hostname(), InsecureSkipVerify: true})
	go func() { _ = client.Handshake() }()
	select {
	case err := <-answered:
		return err == nil
	case <-time.After(3 * time.Second):
		t.Fatal("stalled handshakes keep the tunnel from answering a new connection")
		return false
	}
}

// holdRawConnection keeps a connection open after one answered request. It
// reports whether the service answered.
func holdRawConnection(t *testing.T, addr string) bool {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return false
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: raw\r\n\r\n"); err != nil {
		return false
	}
	_, err = conn.Read(make([]byte, 1))
	return err == nil
}

type helloOnlyConn struct {
	net.Conn
	answered chan<- error
}

func (c *helloOnlyConn) Read(p []byte) (int, error) {
	_, err := c.Conn.Read(p[:1])
	c.answered <- err
	return 0, net.ErrClosed
}

func TestOneVisitorCannotLockOutOthers(t *testing.T) {
	greedyHost := secondLoopback(t)
	t.Run("connection burst", func(t *testing.T) {
		v := newVisitorTunnel(t, greedyHost, 1, defaultInspections)[0]
		var burst sync.WaitGroup
		for range 100 {
			burst.Go(func() { v.answered(v.greedy, 1) })
		}
		burst.Wait()
		if served := v.answered(v.ordinary, 10); served != 10 {
			t.Fatalf("another visitor's burst left %d of 10 requests answered", served)
		}
	})
	for _, tc := range []struct {
		name string
		opts []sdk.Option
	}{
		{"stalled handshakes on a relay certificate", nil},
		{"stalled handshakes on a local certificate", []sdk.Option{sdk.WithAutomaticTLS(t.TempDir(), true)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := newVisitorTunnel(t, greedyHost, 1, defaultInspections, tc.opts...)[0]
			for range leaseConnections {
				v.holdAfterHello(t, v.greedy)
			}
			if served := v.answered(v.ordinary, 10); served != 10 {
				t.Fatalf("another visitor's stalled handshakes left %d of 10 requests answered", served)
			}
		})
	}
	t.Run("abandoned requests to a slow endpoint", func(t *testing.T) {
		v := newVisitorTunnel(t, greedyHost, 1, defaultInspections)[0]
		public, err := url.Parse(v.publicURL)
		if err != nil {
			t.Fatal(err)
		}
		for i := range leaseConnections {
			conn, err := tls.Dial("tcp", v.greedy, &tls.Config{ServerName: public.Hostname(), InsecureSkipVerify: true})
			if err != nil {
				t.Fatalf("connection %d: %v", i+1, err)
			}
			if _, err := io.WriteString(conn, "GET /slow HTTP/1.1\r\nHost: "+public.Host+"\r\n\r\n"); err != nil {
				t.Fatalf("request %d: %v", i+1, err)
			}
			select {
			case <-v.slow:
			case <-time.After(3 * time.Second):
				t.Fatalf("request %d did not reach the service", i+1)
			}
			// Reset the connection: a TLS close would tell the tunnel client.
			tcp := conn.NetConn().(*net.TCPConn)
			_ = tcp.SetLinger(0)
			_ = tcp.Close()
		}
		if served := v.answered(v.ordinary, 10); served != 10 {
			t.Fatalf("another visitor's abandoned requests left %d of 10 requests answered", served)
		}
	})
	t.Run("open connections to a raw TCP port", func(t *testing.T) {
		v := newVisitorTunnel(t, greedyHost, 1, defaultInspections, sdk.WithTCP())[0]
		held := 0
		for held < leaseConnections && holdRawConnection(t, net.JoinHostPort(greedyHost, v.rawPort)) {
			held++
		}
		if held < leaseConnections/2 {
			t.Fatalf("one visitor could hold only %d connections", held)
		}
		for i := range 10 {
			if !holdRawConnection(t, net.JoinHostPort("127.0.0.1", v.rawPort)) {
				t.Fatalf("another visitor's open connections left %d of 10 connections answered", i)
			}
		}
	})
	t.Run("open connections through two relays", func(t *testing.T) {
		tunnels := newVisitorTunnel(t, greedyHost, 2, defaultInspections)
		for _, v := range tunnels {
			public, err := url.Parse(v.publicURL)
			if err != nil {
				t.Fatal(err)
			}
			held := 0
			for ; held < leaseConnections; held++ {
				conn, err := tls.Dial("tcp", v.greedy, &tls.Config{ServerName: public.Hostname(), InsecureSkipVerify: true})
				if err != nil {
					break
				}
				t.Cleanup(func() { _ = conn.Close() })
			}
			if held < leaseConnections/2 {
				t.Fatalf("one visitor could hold only %d connections", held)
			}
		}
		for i, v := range tunnels {
			if served := v.answered(v.ordinary, 10); served != 10 {
				t.Fatalf("another visitor's open connections left %d of 10 requests answered on relay %d", served, i+1)
			}
		}
	})
}

// Behind a TCP proxy every visitor has the proxy's address, so an operator who
// disables per-source budgets gives that address more than one visitor's share.
func TestSharedProxyAddressIsNotOneVisitor(t *testing.T) {
	v := newVisitorTunnel(t, "127.0.0.1", 1, 0)[0]
	// Leave a few connections of the lease to the client's own probes.
	for i := range leaseConnections - 8 {
		if !v.holdAfterHello(t, v.ordinary) {
			t.Fatalf("connection %d from the shared address was refused below the lease limit", i+1)
		}
	}
}
