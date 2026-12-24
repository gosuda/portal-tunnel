package e2e_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/cmd/relay-server/policy"
	"github.com/gosuda/portal-tunnel/v2/portal"
	"github.com/gosuda/portal-tunnel/v2/portal/cache"
	"github.com/gosuda/portal-tunnel/v2/portal/direct"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
	"github.com/gosuda/portal-tunnel/v2/types"
)

const (
	benchPageSize = 1 << 10
	benchFileSize = 8 << 20
)

// BenchmarkFeature measures what each feature costs. A benchmark is named
// <feature>/<scenario>/<variant>, where the feature is its id in
// cmd/internal/scoreboard/features.toml. Variant "with" does the work through
// the feature. Variant "tailscale" does it through Tailscale instead, when the
// scoreboard provides it. The remaining one does it without the feature:
// "direct" has no Portal at all and "plain-tunnel" is a tunnel that does not use
// the feature. Without that one, a scenario is a duration.
func BenchmarkFeature(b *testing.B) {
	// Logs are still written as portal does, but not into the results on the
	// same stream.
	logger := log.Logger
	log.Logger = zerolog.New(io.Discard).Level(zerolog.InfoLevel).With().Timestamp().Logger()
	stdlog.SetOutput(io.Discard)
	b.Cleanup(func() {
		log.Logger = logger
		stdlog.SetOutput(os.Stderr)
	})

	b.Run("https-tunnel", benchHTTPSTunnel)
	b.Run("keyless-tls", func(b *testing.B) {
		r := startBenchRelay(b)
		direct, tenant := r.direct(b), r.plainTunnel(b, "with")
		benchHTTP(b, "connect", newConnection, 0, direct, tenant, r.funnel(b, ""))
		benchBurst(b, direct, tenant)
	})
	b.Run("local-tls", func(b *testing.B) {
		r := startBenchRelay(b)
		benchHTTP(b, "connect", newConnection, 0, r.direct(b), r.localTLS(b), r.funnel(b, ""))
	})
	b.Run("http2", func(b *testing.B) {
		r := startBenchRelay(b)
		benchHTTP(b, "parallel", overHTTP2, 0, r.direct(b), r.localTLS(b), r.funnel(b, ""))
	})
	b.Run("routed-http", func(b *testing.B) {
		r := startBenchRelay(b)
		status, _ := r.expose(b, tunnel.Config{Name: "routed", HTTPRoutes: []tunnel.HTTPRoute{
			{Prefix: "/api", Upstream: startBenchOrigin(b)}, {Prefix: "/", Upstream: startBenchOrigin(b)},
		}})
		benchHTTP(b, "request", reuseConnection, 0, r.plainTunnel(b, "plain-tunnel"), r.endpoint("with", status.AliasURL+"/api"), r.funnel(b, "/api"))
	})
	b.Run("static-serving", func(b *testing.B) {
		r := startBenchRelay(b)
		status, _ := r.expose(b, tunnel.Config{Name: "static", Serve: writeBenchSite(b)})
		benchHTTP(b, "request", reuseConnection, 0, r.plainTunnel(b, "plain-tunnel"), r.endpoint("with", status.AliasURL))
	})
	b.Run("relay-cache", benchRelayCache)
	b.Run("app-auth", func(b *testing.B) {
		r := startBenchRelay(b)
		status, id := r.expose(b, tunnel.Config{
			Name: "signed-in", TargetAddr: startBenchOrigin(b), AuthConfig: appauth.Config{Provider: appauth.ProviderCredential},
		})
		with := r.endpoint("with", status.AliasURL)
		with.session = signInSession(b, b.Context(), newHeldSessionClient(r.config.SNIListenAddr), id, status.AliasURL)
		benchHTTP(b, "request", reuseConnection, 0, r.plainTunnel(b, "plain-tunnel"), with)
	})
	b.Run("inspector", func(b *testing.B) {
		r := startBenchRelay(b)
		status, _ := r.expose(b, tunnel.Config{Name: "inspected", TargetAddr: startBenchOrigin(b), Inspect: true})
		benchHTTP(b, "request", reuseConnection, 0, r.plainTunnel(b, "plain-tunnel"), r.endpoint("with", status.AliasURL))
	})
	b.Run("replicas", func(b *testing.B) {
		r := startBenchRelay(b)
		shared, err := identity.Generate("replicas")
		if err != nil {
			b.Fatal(err)
		}
		key, err := identity.Marshal(shared)
		if err != nil {
			b.Fatal(err)
		}
		var status sdk.RelayStatus
		for range 2 {
			status, _ = r.expose(b, tunnel.Config{IdentityJSON: string(key), TargetAddr: startBenchOrigin(b), Replica: true})
		}
		plain, tenant := r.plainTunnel(b, "plain-tunnel"), r.endpoint("with", status.AliasURL)
		benchHTTP(b, "connect", newConnection, 0, plain, tenant)
		benchBurst(b, plain, tenant)
	})
	b.Run("raw-tcp", func(b *testing.B) {
		echo, stop := startTCPEcho(b, "127.0.0.1")
		b.Cleanup(stop)
		r := startBenchRelay(b)
		status, _ := r.expose(b, tunnel.Config{Name: "tcp", TargetAddr: echo, TCPEnabled: true})
		benchTCP(b, echo, publicPortAddr(b, status.TCPAddr), "")
		benchGreeting(b)
	})
	b.Run("udp", benchUDP)
	b.Run("direct-connect", func(b *testing.B) {
		echo, stop := startTCPEcho(b, "127.0.0.1")
		b.Cleanup(stop)
		id, err := identity.Generate("direct")
		if err != nil {
			b.Fatal(err)
		}
		listener, dialer := pairDirectNodes(b, b.Context(), id)
		benchTCP(b, echo, forwardDirect(b, listener, dialer, echo), startTailscale(b, "-forward", echo))
	})
	b.Run("restart-recovery", func(b *testing.B) {
		r := startBenchRelay(b)
		tenant := r.plainTunnel(b, "with")
		client := tenant.client(newConnection)
		b.Run("outage/with", func(b *testing.B) {
			for b.Loop() {
				stopRelay(b, r.server)
				r.start(b)
				for deadline := time.Now().Add(time.Minute); ; time.Sleep(5 * time.Millisecond) {
					err := tenant.get(client, 0)
					if err == nil {
						break
					}
					if time.Now().After(deadline) {
						b.Fatalf("no answer after the relay restarted: %v", err)
					}
				}
			}
		})
	})
}

func benchHTTPSTunnel(b *testing.B) {
	r := startBenchRelay(b)
	direct, tenant, funnel := r.direct(b), r.plainTunnel(b, "with"), r.funnel(b, "")
	benchHTTP(b, "request", reuseConnection, 0, direct, tenant, funnel)
	benchHTTP(b, "download", reuseConnection, benchFileSize, direct, tenant, funnel)
	b.Run("ready/with", func(b *testing.B) {
		origin := startBenchOrigin(b)
		for b.Loop() {
			ctx, stop := context.WithCancel(b.Context())
			runtime, err := tunnel.Start(ctx, tunnel.Config{RelayURLs: []string{r.config.PortalURL}, Discovery: new(false), TargetAddr: origin})
			if err != nil {
				b.Fatal(err)
			}
			if _, err := runtime.Exposure.WaitReady(ctx); err != nil {
				b.Fatal(err)
			}
			b.StopTimer()
			_ = runtime.Close()
			stop()
			b.StartTimer()
		}
	})
}

func benchRelayCache(b *testing.B) {
	r := startBenchRelay(b)
	site := writeBenchSite(b)
	uncached, _ := r.expose(b, tunnel.Config{Name: "uncached", Serve: site})
	cached, _ := r.expose(b, tunnel.Config{Name: "cached", Serve: site, Cache: &tunnel.CacheConfig{TTL: time.Hour}})
	with := r.endpoint("with", cached.AliasURL)
	// Only a copy the relay holds carries an ETag.
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		response, err := with.client(newConnection).Get(with.url)
		if err == nil {
			response.Body.Close()
			if response.Header.Get("ETag") != "" {
				break
			}
		}
		if time.Now().After(deadline) {
			b.Fatalf("the relay did not cache the site: %v", err)
		}
	}
	benchHTTP(b, "request", reuseConnection, 0, r.endpoint("uncached", uncached.AliasURL), with)
}

// benchRelay is a relay without the default bandwidth and registration limits,
// which would otherwise be what the numbers show.
type benchRelay struct {
	config portal.ServerConfig
	server *portal.Server
}

func startBenchRelay(b *testing.B) *benchRelay {
	b.Helper()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(harnessPort(b, "127.0.0.1")))
	leasePort := harnessPort(b, "127.0.0.1")
	r := &benchRelay{config: portal.ServerConfig{
		PortalURL: "https://" + addr, SNIListenAddr: addr, StateDir: b.TempDir(),
		MinPort: leasePort, MaxPort: leasePort, TenantCertificates: true,
		Cache: cache.Config{Enabled: true, MaxBytes: 1 << 20, MaxTTL: time.Hour},
	}}
	r.start(b)
	b.Cleanup(func() { stopRelay(b, r.server) })
	return r
}

func (r *benchRelay) start(b *testing.B) {
	b.Helper()
	server, err := portal.NewServer(r.config)
	if err != nil {
		b.Fatal(err)
	}
	if err := server.SetTransportPolicy(true, 0, true, 0); err != nil {
		b.Fatal(err)
	}
	unlimited := policy.PreAuthConfig{SourcePerMinute: 1e6, SourceBurst: 1e6, GlobalPerMinute: 1e6, GlobalBurst: 1e6}
	if err := server.Start(context.Background(), policy.Mux(server, nil, nil, nil, nil, unlimited)); err != nil {
		b.Fatal(err)
	}
	r.server = server
}

// expose runs a tunnel the way portal expose does and waits for its URL.
func (r *benchRelay) expose(b *testing.B, config tunnel.Config) (sdk.RelayStatus, types.Identity) {
	b.Helper()
	config.RelayURLs, config.Discovery = []string{r.config.PortalURL}, new(false)
	if config.IdentityJSON == "" {
		config.IdentityPath = filepath.Join(b.TempDir(), "identity.json")
	}
	ctx, cancel := context.WithCancel(context.Background())
	runtime, err := tunnel.Start(ctx, config)
	if err != nil {
		cancel()
		b.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- runtime.Run(ctx) }()
	b.Cleanup(func() {
		cancel()
		_ = runtime.Close()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) {
			b.Errorf("tunnel: %v", err)
		}
	})
	readyCtx, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	wait := runtime.Exposure.WaitReady
	if config.UDPEnabled {
		wait = runtime.Exposure.WaitDatagramReady
	}
	ready, err := wait(readyCtx)
	for err == nil && config.TLSAuto && ready[0].PublicURL == "" {
		select {
		case <-runtime.Exposure.Updates():
			ready = runtime.Exposure.Relays()
		case <-readyCtx.Done():
			err = readyCtx.Err()
		}
	}
	if err != nil {
		b.Fatalf("tunnel is not ready: %v; %+v", err, runtime.Exposure.Relays())
	}
	return ready[0], runtime.Identity
}

func (r *benchRelay) plainTunnel(b *testing.B, variant string) benchEndpoint {
	b.Helper()
	status, _ := r.expose(b, tunnel.Config{Name: "plain", TargetAddr: startBenchOrigin(b)})
	return r.endpoint(variant, status.AliasURL)
}

func (r *benchRelay) localTLS(b *testing.B) benchEndpoint {
	b.Helper()
	status, _ := r.expose(b, tunnel.Config{Name: "local", TargetAddr: startBenchOrigin(b), TLSAuto: true, TLSRequireLocal: true})
	return r.endpoint("with", status.PublicURL)
}

// direct serves the same page over TLS with the relay's own key, so that the
// handshakes on both sides do the same cryptographic work.
func (r *benchRelay) direct(b *testing.B) benchEndpoint {
	b.Helper()
	pair, err := tls.LoadX509KeyPair(filepath.Join(r.config.StateDir, "fullchain.pem"), filepath.Join(r.config.StateDir, "privatekey.pem"))
	if err != nil {
		b.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(serveBenchPage))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	server.EnableHTTP2 = true
	server.StartTLS()
	b.Cleanup(server.Close)
	return benchEndpoint{variant: "direct", addr: server.Listener.Addr().String(), url: "https://direct.localhost"}
}

// funnel publishes the same page with Tailscale Funnel, on the certificate and
// key of the relay for the same reason as direct.
func (r *benchRelay) funnel(b *testing.B, path string) benchEndpoint {
	b.Helper()
	addr := startTailscale(b, "-funnel", startBenchOrigin(b), "-certs", r.config.StateDir)
	return benchEndpoint{variant: "tailscale", addr: addr, url: "https://server.localhost" + path}
}

// startTailscale runs cmd/internal/scoreboard/tailscale and returns the address
// that a visitor connects to, or nothing when the scoreboard did not build it.
func startTailscale(b *testing.B, args ...string) string {
	b.Helper()
	program := os.Getenv("PORTAL_SCOREBOARD_TAILSCALE")
	if program == "" {
		return ""
	}
	command := exec.Command(program, args...)
	command.Stderr = os.Stderr
	// Such as the key of the developer's own Tailscale network.
	command.Env = slices.DeleteFunc(os.Environ(), func(variable string) bool { return strings.HasPrefix(variable, "TS_") })
	stdin, err := command.StdinPipe()
	if err != nil {
		b.Fatal(err)
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		b.Fatal(err)
	}
	if err := command.Start(); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		_ = stdin.Close()
		_ = command.Wait()
	})
	addr, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		b.Fatalf("Tailscale did not start: %v", err)
	}
	return strings.TrimSpace(addr)
}

func (r *benchRelay) endpoint(variant, publicURL string) benchEndpoint {
	return benchEndpoint{variant: variant, addr: r.config.SNIListenAddr, url: publicURL}
}

type benchEndpoint struct {
	variant, addr, url string
	session            *http.Cookie
}

type connectionUse int

const (
	reuseConnection connectionUse = iota
	newConnection
	overHTTP2
)

func (e benchEndpoint) client(use connectionUse) *http.Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, e.addr)
		},
		// Only Local TLS has a chain to verify, which is work for the visitor.
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}},
		DisableKeepAlives: use == newConnection,
	}
	if use == overHTTP2 {
		transport.TLSClientConfig.NextProtos = []string{"h2"}
		transport.ForceAttemptHTTP2 = true
	}
	return &http.Client{Transport: transport, Timeout: 20 * time.Second}
}

var errBenchResponse = errors.New("unexpected benchmark response")

func (e benchEndpoint) get(client *http.Client, size int64) error {
	target := e.url + "/"
	if size > 0 {
		target += "?bytes=" + strconv.FormatInt(size, 10)
	}
	request, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	if e.session != nil {
		request.AddCookie(e.session)
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	n, err := io.Copy(io.Discard, response.Body)
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK || n != max(size, benchPageSize) {
		return errBenchResponse
	}
	return nil
}

func benchHTTP(b *testing.B, scenario string, use connectionUse, size int64, endpoints ...benchEndpoint) {
	b.Helper()
	for _, endpoint := range endpoints {
		if endpoint.addr == "" {
			continue // no Tailscale to compare with
		}
		b.Run(scenario+"/"+endpoint.variant, func(b *testing.B) {
			client := endpoint.client(use)
			defer client.CloseIdleConnections()
			if use == newConnection {
				benchConnect(b, endpoint, client)
				return
			}
			if err := endpoint.get(client, size); err != nil {
				b.Fatal(err)
			}
			b.SetBytes(size)
			if use == reuseConnection {
				for b.Loop() {
					if err := endpoint.get(client, size); err != nil {
						b.Fatal(err)
					}
				}
				return
			}
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					if err := endpoint.get(client, size); err != nil {
						b.Error(err)
						return
					}
				}
			})
		})
	}
}

// benchConnect reports the median time for one new connection. A tunnel accepts
// 40 at once and then 20 a second, so 30 fit and the pause after them makes room
// again. The first 10 warm up and are not counted. A pause before each one would
// measure an idle processor waking up.
func benchConnect(b *testing.B, endpoint benchEndpoint, client *http.Client) {
	b.Helper()
	var times []time.Duration
	for b.Loop() {
		for i := range 30 {
			start := time.Now()
			if err := endpoint.get(client, 0); err != nil {
				b.Fatal(err)
			}
			if i >= 10 {
				times = append(times, time.Since(start))
			}
		}
		time.Sleep(1500 * time.Millisecond)
	}
	slices.Sort(times)
	b.ReportMetric(float64(times[len(times)/2]), "ns/op")
}

// benchBurst measures the time to the next answered connection when a visitor
// opens them back to back. A refused connection is part of that time, so a
// connection rate limit shows up as the interval it allows. The attempts before
// the measurement use up the allowance for a burst, 40 for each replica.
func benchBurst(b *testing.B, endpoints ...benchEndpoint) {
	b.Helper()
	for _, endpoint := range endpoints {
		b.Run("burst/"+endpoint.variant, func(b *testing.B) {
			client := endpoint.client(newConnection)
			for range 200 {
				_ = endpoint.get(client, 0)
			}
			for b.Loop() {
				for deadline := time.Now().Add(5 * time.Second); ; {
					err := endpoint.get(client, 0)
					if err == nil {
						break
					}
					if time.Now().After(deadline) {
						b.Fatal(err)
					}
				}
			}
		})
	}
}

func serveBenchPage(w http.ResponseWriter, r *http.Request) {
	size := benchPageSize
	if requested := r.URL.Query().Get("bytes"); requested != "" {
		size, _ = strconv.Atoi(requested)
	}
	w.Header().Set("Content-Length", strconv.Itoa(size))
	_, _ = w.Write(make([]byte, size))
}

func startBenchOrigin(b *testing.B) string {
	b.Helper()
	origin := httptest.NewServer(http.HandlerFunc(serveBenchPage))
	b.Cleanup(origin.Close)
	return origin.Listener.Addr().String()
}

func writeBenchSite(b *testing.B) string {
	b.Helper()
	site := b.TempDir()
	if err := os.WriteFile(filepath.Join(site, "index.html"), make([]byte, benchPageSize), 0o600); err != nil {
		b.Fatal(err)
	}
	return site
}

func publicPortAddr(b *testing.B, advertised string) string {
	b.Helper()
	_, port, err := net.SplitHostPort(advertised)
	if err != nil {
		b.Fatalf("public address %q: %v", advertised, err)
	}
	return net.JoinHostPort("127.0.0.1", port)
}

func benchTCP(b *testing.B, echo, public, tailscale string) {
	b.Helper()
	variants := []struct{ name, addr string }{{"direct", echo}, {"with", public}}
	if tailscale != "" {
		variants = append(variants, struct{ name, addr string }{"tailscale", tailscale})
	}
	dial := func(b *testing.B, addr string) *net.TCPConn {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			b.Fatal(err)
		}
		return conn.(*net.TCPConn)
	}
	echoBytes := func(b *testing.B, conn net.Conn, payload, reply []byte) {
		sent := make(chan error, 1)
		go func() {
			_, err := conn.Write(payload)
			sent <- err
		}()
		if _, err := io.ReadFull(conn, reply); err != nil {
			b.Fatal(err)
		}
		if err := <-sent; err != nil {
			b.Fatal(err)
		}
	}
	for _, v := range variants {
		b.Run("connect/"+v.name, func(b *testing.B) {
			for b.Loop() {
				conn := dial(b, v.addr)
				echoBytes(b, conn, make([]byte, 64), make([]byte, 64))
				// A reset skips TIME_WAIT, which would use up the local ports.
				_ = conn.SetLinger(0)
				_ = conn.Close()
			}
		})
	}
	for _, size := range []struct {
		scenario string
		bytes    int
	}{{"round-trip", 64}, {"transfer", benchFileSize}} {
		for _, v := range variants {
			b.Run(size.scenario+"/"+v.name, func(b *testing.B) {
				conn := dial(b, v.addr)
				defer conn.Close()
				payload, reply := make([]byte, size.bytes), make([]byte, size.bytes)
				if size.bytes == benchFileSize {
					b.SetBytes(int64(size.bytes))
				}
				for b.Loop() {
					echoBytes(b, conn, payload, reply)
				}
			})
		}
	}
}

// benchGreeting connects to a server that speaks first, as SSH, SMTP and MySQL
// do, and waits for its greeting.
func benchGreeting(b *testing.B) {
	b.Helper()
	server, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = server.Close() })
	go func() {
		for {
			conn, err := server.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = conn.Write([]byte("ready"))
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	r := startBenchRelay(b)
	status, _ := r.expose(b, tunnel.Config{Name: "greeting", TargetAddr: server.Addr().String(), TCPEnabled: true})
	for _, v := range []struct{ name, addr string }{
		{"direct", server.Addr().String()}, {"with", publicPortAddr(b, status.TCPAddr)},
	} {
		b.Run("greeting/"+v.name, func(b *testing.B) {
			for b.Loop() {
				conn, err := net.Dial("tcp", v.addr)
				if err != nil {
					b.Fatal(err)
				}
				if _, err := io.ReadFull(conn, make([]byte, len("ready"))); err != nil {
					b.Fatal(err)
				}
				_ = conn.(*net.TCPConn).SetLinger(0)
				_ = conn.Close()
			}
		})
	}
}

func benchUDP(b *testing.B) {
	origin, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = origin.Close() })
	go runUDPEchoServer(origin, make(chan struct{}))
	r := startBenchRelay(b)
	status, _ := r.expose(b, tunnel.Config{Name: "udp", TargetAddr: origin.LocalAddr().String(), UDPEnabled: true})
	for _, v := range []struct{ name, addr string }{
		{"direct", origin.LocalAddr().String()}, {"with", publicPortAddr(b, status.UDPAddr)},
	} {
		b.Run("round-trip/"+v.name, func(b *testing.B) {
			conn, err := net.Dial("udp", v.addr)
			if err != nil {
				b.Fatal(err)
			}
			defer conn.Close()
			payload, reply := make([]byte, 64), make([]byte, 64)
			for b.Loop() {
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := conn.Write(payload); err != nil {
					b.Fatal(err)
				}
				if _, err := conn.Read(reply); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// forwardDirect serves echo over Direct Connect and returns the local address
// that portal connect would listen on.
func forwardDirect(b *testing.B, listener *direct.Listener, dialer *direct.Dialer, echo string) string {
	b.Helper()
	token, err := listener.StatementToken()
	if err != nil {
		b.Fatal(err)
	}
	target, err := direct.ParseTarget(token, time.Now().UTC())
	if err != nil {
		b.Fatal(err)
	}
	local, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	ctx, cancel := context.WithCancel(b.Context())
	b.Cleanup(cancel)
	go func() { _ = direct.ProxyTCP(ctx, listener, echo) }()
	go func() { _ = dialer.ServeTCPForward(ctx, local, target) }()
	return local.Addr().String()
}
