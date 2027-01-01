package e2e_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	x402http "github.com/gosuda/x402-facilitator/resource/http"
	suirpc "github.com/gosuda/x402-facilitator/scheme/sui/grpc/pb/sui/rpc/v2"
	x402types "github.com/gosuda/x402-facilitator/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"google.golang.org/grpc"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/gateway"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/cmd/relay-server/policy"
	"github.com/gosuda/portal-tunnel/v2/portal"
	"github.com/gosuda/portal-tunnel/v2/portal/cache"
	"github.com/gosuda/portal-tunnel/v2/portal/direct"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/portal/ivnpnet"
	"github.com/gosuda/portal-tunnel/v2/portal/keyless"
	"github.com/gosuda/portal-tunnel/v2/portal/transport"
	"github.com/gosuda/portal-tunnel/v2/sdk"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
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
		benchHTTP(b, "connect", newConnection, 0, r.direct(b), r.plainTunnel(b, "with"), r.funnel(b, ""))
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
		benchHTTP(b, "connect", newConnection, 0, r.plainTunnel(b, "plain-tunnel"), r.endpoint("with", status.AliasURL))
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
	b.Run("failover", func(b *testing.B) {
		r1, r2 := startBenchRelay(b), startBenchRelay(b)
		status, _ := r1.expose(b, tunnel.Config{
			Name:       "failover",
			TargetAddr: startBenchOrigin(b),
			RelayURLs:  []string{r1.config.PortalURL, r2.config.PortalURL},
		})
		benchHTTP(b, "request", reuseConnection, 0, r1.plainTunnel(b, "plain-tunnel"), r1.endpoint("with", status.AliasURL))
	})
	b.Run("overlay", benchOverlay)
	b.Run("service-directory", benchServiceDirectory)
	b.Run("bandwidth-limits", func(b *testing.B) {
		r := startBenchRelay(b)
		plain := r.plainTunnel(b, "plain-tunnel")
		status, id := r.expose(b, tunnel.Config{Name: "limited", TargetAddr: startBenchOrigin(b)})
		r.server.BPSManager().SetServiceIdentityBPSLimits(map[types.ServiceIdentityKey]int64{
			types.NewServiceIdentityKey(id.Name, id.Address): 10 << 30,
		})
		benchHTTP(b, "download", reuseConnection, benchFileSize, plain, r.endpoint("with", status.AliasURL))
	})
	b.Run("x402-casper", benchX402Casper)
	b.Run("x402-nano", benchX402Nano)
	b.Run("x402-sui", benchX402Sui)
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
	root := http.NewServeMux()
	root.HandleFunc("/{$}", server.HandleRoot)
	root.HandleFunc(types.PathServices, server.HandleServices)
	unlimited := policy.PreAuthConfig{SourcePerMinute: 1e6, SourceBurst: 1e6, GlobalPerMinute: 1e6, GlobalBurst: 1e6}
	if err := server.Start(context.Background(), policy.Mux(server, policy.ControlBodyHandler(root), nil, nil, nil, unlimited)); err != nil {
		b.Fatal(err)
	}
	r.server = server
}

// expose runs a tunnel the way portal expose does and waits for its URL.
func (r *benchRelay) expose(b *testing.B, config tunnel.Config) (sdk.RelayStatus, types.Identity) {
	b.Helper()
	if len(config.RelayURLs) == 0 {
		config.RelayURLs = []string{r.config.PortalURL}
	}
	config.Discovery = new(false)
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
	for err == nil && (len(ready) < len(config.RelayURLs) || (config.TLSAuto && ready[0].PublicURL == "")) {
		select {
		case <-runtime.Exposure.Updates():
			ready = nil
			for _, st := range runtime.Exposure.Relays() {
				if st.State == sdk.RelayReady {
					ready = append(ready, st)
				}
			}
		case <-readyCtx.Done():
			err = readyCtx.Err()
		}
	}
	if err != nil {
		b.Fatalf("tunnel is not ready: %v; %+v", err, runtime.Exposure.Relays())
	}
	for _, st := range ready {
		if st.RelayURL == r.config.PortalURL {
			return st, runtime.Identity
		}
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
	header             func() (string, string)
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
	if e.header != nil {
		k, v := e.header()
		request.Header.Set(k, v)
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

// benchConnect reports the median time for one new connection. The pause after
// every 30 keeps a run short of the few hundred after which the Tailscale program
// leaves new ones unanswered. The first 10 warm up and are not counted. A pause
// before each one would measure an idle processor waking up.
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

func benchServiceDirectory(b *testing.B) {
	r := startBenchRelay(b)
	_, _ = r.expose(b, tunnel.Config{Name: "listed", TargetAddr: startBenchOrigin(b)})
	endpoint := r.endpoint("with", r.config.PortalURL)
	client := endpoint.client(reuseConnection)
	defer client.CloseIdleConnections()
	target := r.config.PortalURL + types.PathServices
	fetch := func() error {
		resp, err := client.Get(target)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, err = io.Copy(io.Discard, resp.Body)
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			return errBenchResponse
		}
		return nil
	}
	if err := fetch(); err != nil {
		b.Fatal(err)
	}
	b.Run("request/with", func(b *testing.B) {
		for b.Loop() {
			if err := fetch(); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func benchOverlay(b *testing.B) {
	origBootstraps := types.BootstrapRelays
	types.BootstrapRelays = nil
	b.Cleanup(func() { types.BootstrapRelays = origBootstraps })

	ctx, cancel := context.WithCancel(b.Context())
	b.Cleanup(cancel)

	meshPath, _ := startHermeticOverlaySeedMesh(b, ctx, 214)
	overlayCfg := portal.OverlayConfig{
		Mode:              ivnpnet.ModeOn,
		Listen:            "127.0.0.1:0",
		Advertise:         "127.0.0.1:0",
		Participation:     ivnpnet.ParticipationContributor,
		MeshConfigPath:    meshPath,
		DrainTimeout:      100 * time.Millisecond,
		AllowPrivatePeers: true,
		DisableReseed:     true,
	}

	ingressPort := harnessPort(b, "127.0.0.1")
	ingressLease := harnessPort(b, "127.0.0.1")
	gatewayPort := harnessPort(b, "127.0.0.1")
	gatewayLease := harnessPort(b, "127.0.0.1")
	ingressAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(ingressPort))
	gatewayAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(gatewayPort))
	ingressURL := "https://" + ingressAddr
	gatewayURL := "https://" + gatewayAddr

	gw := &benchRelay{config: portal.ServerConfig{
		PortalURL: gatewayURL, SNIListenAddr: gatewayAddr, SNIPort: gatewayPort,
		MinPort: gatewayLease, MaxPort: gatewayLease,
		StateDir: b.TempDir(), Bootstraps: []string{ingressURL},
		DiscoveryEnabled: true, Overlay: overlayCfg,
	}}
	gw.start(b)
	b.Cleanup(func() { stopRelay(b, gw.server) })
	waitOverlayReady(b, gw.server)

	ingress := &benchRelay{config: portal.ServerConfig{
		PortalURL: ingressURL, SNIListenAddr: ingressAddr, SNIPort: ingressPort,
		MinPort: ingressLease, MaxPort: ingressLease,
		StateDir: b.TempDir(), Bootstraps: []string{gatewayURL},
		DiscoveryEnabled: true, Overlay: overlayCfg,
	}}
	ingress.start(b)
	b.Cleanup(func() { stopRelay(b, ingress.server) })
	waitOverlayReady(b, ingress.server)

	ingressCert, err := os.ReadFile(filepath.Join(ingress.config.StateDir, "fullchain.pem"))
	if err != nil {
		b.Fatal(err)
	}
	ingressRoots := x509.NewCertPool()
	ingressRoots.AppendCertsFromPEM(ingressCert)
	ctrlClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: ingressRoots, MinVersion: tls.VersionTLS12},
		},
	}
	defer ctrlClient.CloseIdleConnections()
	waitCtx, waitCancel := context.WithTimeout(ctx, 40*time.Second)
	defer waitCancel()
	waitForDiscoveryPeer(b, waitCtx, ctrlClient, ingressURL, gatewayURL, true)

	ingressBase, err := url.Parse(ingressURL)
	if err != nil {
		b.Fatal(err)
	}
	clientID, err := identity.Generate("overlay-bench")
	if err != nil {
		b.Fatal(err)
	}
	var challenge types.RegisterChallengeResponse
	if err := utils.HTTPDoAPIPath(ctx, ctrlClient, ingressBase, http.MethodPost, types.PathSDKRegisterChallenge, types.RegisterChallengeRequest{
		Identity:       clientID,
		Overlay:        true,
		OverlayRequire: true,
		TTL:            300,
	}, nil, &challenge); err != nil {
		b.Fatal(err)
	}
	sig, err := identity.NewLocalAuthority(clientID).SignEthereumPersonalMessage(challenge.SIWEMessage)
	if err != nil {
		b.Fatal(err)
	}
	var regResp types.RegisterResponse
	if err := utils.HTTPDoAPIPath(ctx, ctrlClient, ingressBase, http.MethodPost, types.PathSDKRegister, types.RegisterRequest{
		ChallengeID:   challenge.ChallengeID,
		SIWEMessage:   challenge.SIWEMessage,
		SIWESignature: sig,
	}, nil, &regResp); err != nil {
		b.Fatal(err)
	}

	tenantTLS, err := keyless.NewClient(ctx, keyless.ClientConfig{
		RelayURL:    ingressURL,
		Hostname:    regResp.Hostname,
		AccessToken: regResp.AccessToken,
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = tenantTLS.Close() })

	acceptLn := newOverlayChanListener()
	b.Cleanup(func() { _ = acceptLn.Close() })
	originSrv := &http.Server{Handler: http.HandlerFunc(serveBenchPage), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = originSrv.Serve(acceptLn) }()
	b.Cleanup(func() { _ = originSrv.Close() })

	gwCert, err := os.ReadFile(filepath.Join(gw.config.StateDir, "fullchain.pem"))
	if err != nil {
		b.Fatal(err)
	}
	gwRoots := x509.NewCertPool()
	gwRoots.AppendCertsFromPEM(gwCert)
	gwTLS := &tls.Config{RootCAs: gwRoots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	reverseURL, err := url.Parse(regResp.ReverseEndpoint.URL)
	if err != nil {
		b.Fatal(err)
	}
	readyStream := make(chan struct{}, 4)
	for range 4 {
		go func() {
			for ctx.Err() == nil {
				conn, dialErr := openGatewayReverseStream(ctx, reverseURL, regResp.ReverseEndpoint.Capability, gwTLS)
				if dialErr != nil {
					if ctx.Err() != nil {
						return
					}
					time.Sleep(20 * time.Millisecond)
					continue
				}
				select {
				case readyStream <- struct{}{}:
				default:
				}
				binding, startErr := transport.ReadStart(ctx, conn, 15*time.Second)
				if startErr != nil {
					_ = conn.Close()
					continue
				}
				tlsConn, termErr := tenantTLS.TerminateConn(ctx, conn, binding)
				if termErr != nil {
					_ = conn.Close()
					continue
				}
				select {
				case acceptLn.ch <- tlsConn:
				case <-acceptLn.done:
					_ = tlsConn.Close()
					return
				}
			}
		}()
	}
	select {
	case <-readyStream:
	case <-waitCtx.Done():
		b.Fatal("timed out waiting for overlay gateway reverse stream")
	}

	plain := ingress.plainTunnel(b, "plain-tunnel")
	with := ingress.endpoint("with", "https://"+net.JoinHostPort(regResp.Hostname, strconv.Itoa(ingressPort)))
	benchHTTP(b, "request", reuseConnection, 0, plain, with)
}

func benchX402Endpoint(b *testing.B, cfg gateway.X402Config, proofFn func(x402types.PaymentRequirements) string) (*benchRelay, benchEndpoint) {
	b.Helper()
	r := startBenchRelay(b)
	origin := startBenchOrigin(b)
	status, _ := r.expose(b, tunnel.Config{
		Name:       "paid",
		X402Config: cfg,
		HTTPRoutes: []tunnel.HTTPRoute{
			{Prefix: "/", Upstream: origin},
			{Prefix: "/paid", Upstream: origin, Amount: "0.01"},
		},
	})
	paidURL := status.AliasURL + "/paid"
	ep := r.endpoint("with", paidURL)
	probeClient := ep.client(newConnection)
	defer probeClient.CloseIdleConnections()
	resp, err := probeClient.Get(paidURL + "/")
	if err != nil {
		b.Fatal(err)
	}
	requirements := askedPrice(b, resp)
	_ = resp.Body.Close()
	ep.header = func() (string, string) {
		return x402http.HeaderPaymentSignature, proofFn(requirements)
	}
	return r, ep
}

func encodeX402Signature(b *testing.B, requirements x402types.PaymentRequirements, payload map[string]any) string {
	b.Helper()
	raw, err := json.Marshal(x402types.PaymentPayload{
		X402Version: int(x402types.X402VersionV2),
		Accepted:    requirements,
		Payload:     payload,
	})
	if err != nil {
		b.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func benchX402Casper(b *testing.B) {
	facilitator := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = json.NewEncoder(w).Encode(x402types.PaymentSettleResponse{
			Success: true, Transaction: "1", Network: "casper:casper-test",
		})
	}))
	b.Cleanup(facilitator.Close)
	var sig string
	r, with := benchX402Endpoint(b, gateway.X402Config{
		Network:          "casper:casper-test",
		Asset:            strings.Repeat("b", 64),
		PayTo:            "account-hash-" + strings.Repeat("a", 64),
		Endpoints:        []string{facilitator.URL},
		FacilitatorToken: "bench-token",
	}, func(requirements x402types.PaymentRequirements) string {
		if sig == "" {
			sig = encodeX402Signature(b, requirements, map[string]any{"signature": "good"})
		}
		return sig
	})
	benchHTTP(b, "request", reuseConnection, 0, r.plainTunnel(b, "plain-tunnel"), with)
}

func benchX402Nano(b *testing.B) {
	const (
		payTo = "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3"
		price = "10000000000000000000000000000"
	)
	nodeHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"block_account": "nano_1111111111111111111111111111111111111111111111111111hifc8npp",
			"amount":        price, "confirmed": "true", "subtype": "send",
			"contents": map[string]string{"type": "state", "link_as_account": payTo},
		})
	})
	first, second := httptest.NewServer(nodeHandler), httptest.NewServer(nodeHandler)
	b.Cleanup(first.Close)
	b.Cleanup(second.Close)
	var seq atomic.Uint64
	r, with := benchX402Endpoint(b, gateway.X402Config{
		Network:   "nano:mainnet",
		PayTo:     payTo,
		Endpoints: []string{first.URL, second.URL},
	}, func(requirements x402types.PaymentRequirements) string {
		hash := fmt.Sprintf("%064X", seq.Add(1))
		return encodeX402Signature(b, requirements, map[string]any{"blockHash": hash})
	})
	benchHTTP(b, "request", reuseConnection, 0, r.plainTunnel(b, "plain-tunnel"), with)
}

func benchX402Sui(b *testing.B) {
	const (
		network = "sui:testnet"
		amount  = "10000"
	)
	payTo := "0x" + strings.Repeat("a", 64)
	node := suiNode{ledger: map[string]suiTransfer{}}
	proof := node.sign(b, network, suiTransfer{payTo: payTo, amount: amount})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	server := grpc.NewServer()
	suirpc.RegisterTransactionExecutionServiceServer(server, node)
	go func() { _ = server.Serve(listener) }()
	b.Cleanup(server.Stop)

	var sig string
	r, with := benchX402Endpoint(b, gateway.X402Config{
		Network:   network,
		PayTo:     payTo,
		Endpoints: []string{"http://" + listener.Addr().String()},
	}, func(requirements x402types.PaymentRequirements) string {
		if sig == "" {
			sig = encodeX402Signature(b, requirements, proof)
		}
		return sig
	})
	benchHTTP(b, "request", reuseConnection, 0, r.plainTunnel(b, "plain-tunnel"), with)
}
