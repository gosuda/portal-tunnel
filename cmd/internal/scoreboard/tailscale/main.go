// Tailscale only serves a certificate that the system trusts. This makes it
// trust the one that serveFunnel gives it instead.
//go:debug x509usefallbackroots=1

// Command tailscale does the work of a Portal tunnel through Tailscale, so that
// the scoreboard can compare the two on one machine. It is a module of its own
// to keep Tailscale out of Portal's dependencies.
//
// It runs a private Tailscale network of two nodes on this machine, with the
// control server from Tailscale's own tests. No account and no server of
// Tailscale is involved. It prints the address that a visitor connects to and
// runs until its standard input closes.
package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/net/netns"
	"tailscale.com/net/stunserver"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// The relay's development certificate is valid for names in this domain.
const domain = "localhost"

func main() {
	app := flag.String("funnel", "", "address of the app that Tailscale Funnel publishes")
	certs := flag.String("certs", "", "directory with the fullchain.pem and privatekey.pem that Funnel serves")
	forward := flag.String("forward", "", "address of the TCP service that the other node reaches")
	flag.Parse()
	log.SetOutput(io.Discard)   // or it ends up between the results
	signal.Ignore(os.Interrupt) // the end of the input follows and cleans up
	if err := run(*app, *certs, *forward); err != nil {
		fmt.Fprintln(os.Stderr, "tailscale:", err)
		os.Exit(1)
	}
}

func run(app, certs, forward string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	state, err := os.MkdirTemp("", "scoreboard-tailscale-")
	if err != nil {
		return err
	}
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		_ = os.RemoveAll(state)
		os.Exit(0)
	}()

	control, err := startControl()
	if err != nil {
		return err
	}
	server, visitor := newNode(state, "server", control.BaseURL()), newNode(state, "visitor", control.BaseURL())
	if err := connect(ctx, visitor, server); err != nil {
		return err
	}
	var dial func(context.Context) (net.Conn, error)
	if forward != "" {
		dial, err = serveTCP(ctx, server, visitor, forward)
	} else {
		dial, err = serveFunnel(ctx, server, visitor, app, certs)
	}
	if err != nil {
		return err
	}
	public, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	fmt.Println(public.Addr())
	return accept(public, dial)
}

// startControl runs the servers that a Tailscale network needs: control, the
// DERP relay and STUN, which tells a node its address.
func startControl() (*testcontrol.Server, error) {
	// Without these a node opens a port on the router, asks Let's Encrypt when
	// to renew, uploads its logs, and avoids loopback. Tailscale has read its
	// environment by now, so os.Setenv would come too late.
	envknob.Setenv("TS_DISABLE_PORTMAPPER", "true")
	envknob.Setenv("TS_DEBUG_ACME_DIRECTORY_URL", "http://127.0.0.1:1/")
	envknob.SetNoLogsNoSupport()
	netns.SetEnabled(false)

	relay := httptest.NewUnstartedServer(derpserver.Handler(derpserver.New(key.NewNode(), logger.Discard)))
	relay.Config.ErrorLog = logger.StdLogger(logger.Discard) // probes that hang up
	relay.StartTLS()
	stun := stunserver.New(context.Background())
	if err := stun.Listen("127.0.0.1:0"); err != nil {
		return nil, err
	}
	go func() { _ = stun.Serve() }()
	control := &testcontrol.Server{
		Logf:           logger.Discard,
		MagicDNSDomain: domain,
		DNSConfig:      &tailcfg.DNSConfig{Proxied: true},
		DERPMap: &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: {
			RegionID: 1, RegionCode: "local",
			Nodes: []*tailcfg.DERPNode{{
				Name: "local", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none", InsecureForTests: true,
				DERPPort: relay.Listener.Addr().(*net.TCPAddr).Port, STUNPort: stun.LocalAddr().(*net.UDPAddr).Port, STUNTestIP: "127.0.0.1",
			}},
		}}},
	}
	control.HTTPTestServer = httptest.NewServer(control)
	return control, nil
}

func newNode(state, name, controlURL string) *tsnet.Server {
	return &tsnet.Server{Dir: filepath.Join(state, name), Hostname: name, ControlURL: controlURL, UserLogf: logger.Discard}
}

// connect starts both nodes and waits until they reach each other without the
// DERP relay, as devices usually do.
func connect(ctx context.Context, visitor, server *tsnet.Server) error {
	if err := visitor.Start(); err != nil { // both at once, Up waits
		return err
	}
	status, err := server.Up(ctx)
	if err != nil {
		return err
	}
	client, err := visitor.LocalClient()
	if err != nil {
		return err
	}
	for {
		attempt, cancel := context.WithTimeout(ctx, time.Second)
		pong, err := client.Ping(attempt, status.TailscaleIPs[0], tailcfg.PingDisco)
		cancel()
		if err == nil && pong.Endpoint != "" {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the nodes have no direct connection: %v, %+v", err, pong)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// serveTCP does what tailscale serve --tcp does.
func serveTCP(ctx context.Context, server, visitor *tsnet.Server, target string) (func(context.Context) (net.Conn, error), error) {
	const port = 7
	client, err := server.LocalClient()
	if err != nil {
		return nil, err
	}
	if err := client.SetServeConfig(ctx, &ipn.ServeConfig{TCP: map[uint16]*ipn.TCPPortHandler{port: {TCPForward: target}}}); err != nil {
		return nil, err
	}
	ip, _ := server.TailscaleIPs()
	return func(ctx context.Context) (net.Conn, error) {
		return visitor.Dial(ctx, "tcp", fmt.Sprintf("%s:%d", ip, port))
	}, nil
}

// serveFunnel does what tailscale funnel does. A real visitor connects to an
// ingress server of Tailscale, which is not open source. The visitor node
// stands in for it and passes connections on as Tailscale's own tests do.
func serveFunnel(ctx context.Context, server, visitor *tsnet.Server, app, certs string) (func(context.Context) (net.Conn, error), error) {
	name := server.Hostname + "." + domain
	store := filepath.Join(server.Dir, "certs")
	if err := os.MkdirAll(store, 0o700); err != nil {
		return nil, err
	}
	chain, err := os.ReadFile(filepath.Join(certs, "fullchain.pem"))
	if err != nil {
		return nil, err
	}
	private, err := os.ReadFile(filepath.Join(certs, "privatekey.pem"))
	if err != nil {
		return nil, err
	}
	if err := errors.Join(
		os.WriteFile(filepath.Join(store, name+".crt"), chain, 0o600),
		os.WriteFile(filepath.Join(store, name+".key"), private, 0o600),
	); err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(chain)
	x509.SetFallbackRoots(roots)

	client, err := server.LocalClient()
	if err != nil {
		return nil, err
	}
	target := ipn.HostPort(name + ":443")
	if err := client.SetServeConfig(ctx, &ipn.ServeConfig{
		TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
		Web: map[ipn.HostPort]*ipn.WebServerConfig{target: {Handlers: map[string]*ipn.HTTPHandler{
			"/": {Proxy: "http://" + app}, "/api": {Proxy: "http://" + app},
		}}},
		AllowFunnel: map[ipn.HostPort]bool{target: true},
	}); err != nil {
		return nil, err
	}
	status, err := client.StatusWithoutPeers(ctx)
	if err != nil {
		return nil, err
	}
	if len(status.Self.PeerAPIURL) == 0 {
		return nil, errors.New("the node has no peer API")
	}
	peerAPI := strings.TrimPrefix(status.Self.PeerAPIURL[0], "http://")
	return func(ctx context.Context) (net.Conn, error) {
		conn, err := visitor.Dial(ctx, "tcp", peerAPI)
		if err != nil {
			return nil, err
		}
		if _, err := fmt.Fprintf(conn, "POST /v0/ingress HTTP/1.1\r\nHost: %s\r\nTailscale-Ingress-Src: 127.0.0.1:1234\r\nTailscale-Ingress-Target: %s\r\n\r\n", peerAPI, target); err != nil {
			conn.Close()
			return nil, err
		}
		reader := bufio.NewReader(conn)
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			conn.Close()
			return nil, err
		}
		if response.StatusCode != http.StatusSwitchingProtocols || reader.Buffered() > 0 {
			conn.Close()
			return nil, fmt.Errorf("ingress was answered with %s", response.Status)
		}
		return conn, nil
	}, nil
}

// accept passes every connection to the listener on to a new one from dial.
func accept(listener net.Listener, dial func(context.Context) (net.Conn, error)) error {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer conn.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			upstream, err := dial(ctx)
			cancel()
			if err != nil {
				return
			}
			defer upstream.Close()
			done := make(chan struct{}, 2)
			go func() { _, _ = io.Copy(upstream, conn); done <- struct{}{} }()
			go func() { _, _ = io.Copy(conn, upstream); done <- struct{}{} }()
			<-done
		}()
	}
}
