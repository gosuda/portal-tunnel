package e2e_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/agent"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/sdk"
)

// startedTunnel is a running tunnel as its owner sees it.
type startedTunnel struct {
	urls         map[string]string // the public URL on each relay
	inspectorURL string
}

// startTunnel starts one tunnel through one interface of Portal and returns
// when every relay of config serves it.
type startTunnel func(t *testing.T, config tunnel.Config) startedTunnel

func exposeTunnel(t *testing.T, config tunnel.Config) startedTunnel {
	t.Helper()
	if config.Discovery == nil {
		config.Discovery = new(false)
	}
	if config.IdentityPath == "" && config.IdentityJSON == "" {
		config.IdentityPath = filepath.Join(t.TempDir(), "identity.json")
	}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	runtime, err := tunnel.Start(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	runTunnel(t, ctx, runtime)
	return waitStarted(t, config, func() startedTunnel {
		started := startedTunnel{urls: make(map[string]string), inspectorURL: runtime.InspectorURL}
		for _, relay := range runtime.Exposure.Relays() {
			if relay.State == sdk.RelayReady && relay.PublicURL != "" {
				started.urls[relay.RelayURL] = relay.PublicURL
			}
		}
		return started
	})
}

func exposeAgentTunnel(t *testing.T, config tunnel.Config) startedTunnel {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	if config.Discovery == nil {
		config.Discovery = new(false)
	}
	dir := startAgentWithConfig(t, ctx, cancel, config)
	return waitStarted(t, config, func() startedTunnel {
		started := startedTunnel{urls: make(map[string]string)}
		status, err := agent.Status(ctx, dir)
		if err != nil || len(status.Tunnels) != 1 {
			return started
		}
		started.inspectorURL = status.Tunnels[0].InspectorURL
		for _, relay := range status.Tunnels[0].Relays {
			if relay.State == sdk.RelayReady && relay.PublicURL != "" {
				started.urls[relay.RelayURL] = relay.PublicURL
			}
		}
		return started
	})
}

func waitStarted(t *testing.T, config tunnel.Config, look func() startedTunnel) startedTunnel {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		started := look()
		if len(started.urls) >= len(config.RelayURLs) {
			return started
		}
		if time.Now().After(deadline) {
			t.Fatalf("relays that serve the tunnel = %v, want %v", started.urls, config.RelayURLs)
		}
		<-time.After(50 * time.Millisecond)
	}
}

// newVisitor returns a client that reaches the tunnels on relay and shows each
// answer as it came, without following redirects.
func newVisitor(t *testing.T, relay membershipRelay) *http.Client {
	t.Helper()
	client, transport, ok := tenantTLSClient(relay.sniAddr, relay.certPath)
	if !ok {
		t.Fatalf("no usable relay certificate in %s", relay.certPath)
	}
	t.Cleanup(transport.CloseIdleConnections)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client
}

func visit(t *testing.T, client *http.Client, req *http.Request) (*http.Response, string) {
	t.Helper()
	response, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	return response, string(body)
}

func visitPath(t *testing.T, client *http.Client, address string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	return visit(t, client, req)
}

type upstreamRequest struct {
	Upstream, URI, Host, ForwardedHost, ForwardedProto string
}

// startUpstream reports each request as it arrives, except for /login, which
// answers the way an app does that knows only its own address.
func startUpstream(t *testing.T, name string) string {
	t.Helper()
	upstream := httptest.NewUnstartedServer(nil)
	upstream.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "1", Path: "/"})
			http.Redirect(w, r, upstream.URL+"/home", http.StatusFound)
			return
		}
		_ = json.NewEncoder(w).Encode(upstreamRequest{name, r.URL.RequestURI(), r.Host, r.Header.Get("X-Forwarded-Host"), r.Header.Get("X-Forwarded-Proto")})
	})
	upstream.Start()
	t.Cleanup(upstream.Close)
	return upstream.URL
}

func TestRoutedHTTP(t *testing.T) {
	t.Parallel()
	testRoutedHTTP(t, exposeTunnel)
}

func TestAgentRoutedHTTP(t *testing.T) {
	t.Parallel()
	testRoutedHTTP(t, exposeAgentTunnel)
}

func testRoutedHTTP(t *testing.T, start startTunnel) {
	t.Helper()
	relay := startMembershipRelay(t, context.Background())
	started := start(t, tunnel.Config{Name: "web", RelayURLs: []string{relay.relayURL}, HTTPRoutes: []tunnel.HTTPRoute{
		{Prefix: "/", Upstream: startUpstream(t, "web")},
		{Prefix: "/api", Upstream: startUpstream(t, "api")},
		{Prefix: "/api/v2", Upstream: startUpstream(t, "v2")},
	}})
	publicURL := started.urls[relay.relayURL]
	public, err := url.Parse(publicURL)
	if err != nil {
		t.Fatal(err)
	}
	visitor := newVisitor(t, relay)

	for _, tc := range []struct{ path, upstream, uri string }{
		{"/", "web", "/"},
		{"/apiary", "web", "/apiary"},
		{"/api/users?page=2", "api", "/users?page=2"},
		{"/api/v2/users", "v2", "/users"},
	} {
		_, body := visitPath(t, visitor, publicURL+tc.path)
		var got upstreamRequest
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatalf("GET %s: %v in %q", tc.path, err, body)
		}
		if want := (upstreamRequest{tc.upstream, tc.uri, public.Host, public.Host, "https"}); got != want {
			t.Errorf("GET %s reached %+v, want %+v", tc.path, got, want)
		}
	}

	response, _ := visitPath(t, visitor, publicURL+"/api/login")
	if got, want := response.Header.Get("Location"), publicURL+"/api/home"; got != want {
		t.Errorf("redirect of the mounted upstream = %q, want %q", got, want)
	}
	if cookies := response.Cookies(); len(cookies) != 1 || cookies[0].Path != "/api" {
		t.Errorf("cookies of the mounted upstream = %v, want one with path /api", cookies)
	}
}

func TestLocalInspector(t *testing.T) {
	t.Parallel()
	testLocalInspector(t, exposeTunnel)
}

func TestAgentLocalInspector(t *testing.T) {
	t.Parallel()
	testLocalInspector(t, exposeAgentTunnel)
}

type inspectedRequest struct {
	ID             uint64      `json:"id"`
	Method         string      `json:"method"`
	Path           string      `json:"path"`
	Status         int         `json:"status"`
	ReplayedFrom   uint64      `json:"replayed_from"`
	RequestHeaders http.Header `json:"request_headers"`
	RequestBody    string      `json:"request_body"`
	ResponseBody   string      `json:"response_body"`
}

func testLocalInspector(t *testing.T, start startTunnel) {
	t.Helper()
	const order = `{"item":"book"}`
	orders := make(chan string, 2)
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		orders <- string(body)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, marker)
	}))
	t.Cleanup(service.Close)
	relay := startMembershipRelay(t, context.Background())
	started := start(t, tunnel.Config{
		Name: "web", RelayURLs: []string{relay.relayURL}, TargetAddr: service.Listener.Addr().String(),
		Inspect: true, InspectBodies: true,
	})
	if !strings.HasPrefix(started.inspectorURL, "http://127.0.0.1:") {
		t.Fatalf("inspector URL = %q, want one that only this computer reaches", started.inspectorURL)
	}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, started.urls[relay.relayURL]+"/orders?page=2", strings.NewReader(order))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer visitor-secret")
	visit(t, newVisitor(t, relay), req)
	<-orders

	if _, page := visitPath(t, http.DefaultClient, started.inspectorURL); !strings.Contains(page, "<html") {
		t.Errorf("inspector page = %q", page)
	}
	seen := readInspected[inspectedRequest](t, started.inspectorURL+"/transactions/1")
	if seen.Method != http.MethodPost || seen.Path != "/orders?page=2" || seen.Status != http.StatusCreated ||
		seen.RequestBody != order || seen.ResponseBody != marker || seen.RequestHeaders.Get("Authorization") != "[redacted]" {
		t.Errorf("inspected request = %+v", seen)
	}

	replay, err := http.NewRequestWithContext(t.Context(), http.MethodPost, started.inspectorURL+"/transactions/1/replay", nil)
	if err != nil {
		t.Fatal(err)
	}
	replay.Header.Set("Origin", started.inspectorURL)
	replay.Header.Set("X-Portal-Inspector", "replay")
	if response, body := visit(t, http.DefaultClient, replay); response.StatusCode != http.StatusOK {
		t.Fatalf("replay = %d %s", response.StatusCode, body)
	}
	select {
	case got := <-orders:
		if got != order {
			t.Errorf("replayed body = %q, want %q", got, order)
		}
	default:
		t.Error("the replay did not reach the local service")
	}
	list := readInspected[[]inspectedRequest](t, started.inspectorURL+"/transactions")
	if len(list) != 2 || list[0].ReplayedFrom != 1 {
		t.Errorf("recent requests = %+v, want the visit and its replay", list)
	}
}

func readInspected[T any](t *testing.T, address string) T {
	t.Helper()
	var value T
	response, body := visitPath(t, http.DefaultClient, address)
	if err := json.Unmarshal([]byte(body), &value); err != nil {
		t.Fatalf("GET %s = %d %q: %v", address, response.StatusCode, body, err)
	}
	return value
}

func TestStaticServing(t *testing.T) {
	t.Parallel()
	testStaticServing(t, exposeTunnel)
}

func TestAgentStaticServing(t *testing.T) {
	t.Parallel()
	testStaticServing(t, exposeAgentTunnel)
}

func testStaticServing(t *testing.T, start startTunnel) {
	t.Helper()
	dir := t.TempDir()
	site := filepath.Join(dir, "site")
	if err := os.Mkdir(site, 0o700); err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string]string{
		filepath.Join(site, "index.html"): "entry page", filepath.Join(site, "app.js"): "app code", filepath.Join(dir, "secret.txt"): "private",
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	hasSymlinks := true
	for link, target := range map[string]string{"linked.js": "app.js", "leak.txt": filepath.Join(dir, "secret.txt")} {
		if err := os.Symlink(target, filepath.Join(site, link)); err != nil {
			if runtime.GOOS == "windows" {
				hasSymlinks = false
				break
			}
			t.Fatal(err)
		}
	}
	relay := startMembershipRelay(t, context.Background())
	started := start(t, tunnel.Config{Name: "web", RelayURLs: []string{relay.relayURL}, Serve: site})
	visitor := newVisitor(t, relay)
	for _, tc := range []struct {
		path    string
		status  int
		body    string
		symlink bool
	}{
		{"/", http.StatusOK, "entry page", false},
		{"/app.js", http.StatusOK, "app code", false},
		{"/linked.js", http.StatusOK, "app code", true},
		{"/orders/7", http.StatusOK, "entry page", false},
		{"/leak.txt", http.StatusNotFound, "404 page not found\n", true},
		{"/../secret.txt", http.StatusNotFound, "404 page not found\n", false},
		{"/%2e%2e/secret.txt", http.StatusNotFound, "404 page not found\n", false},
	} {
		if tc.symlink && !hasSymlinks {
			continue
		}
		response, body := visitPath(t, visitor, started.urls[relay.relayURL]+tc.path)
		if response.StatusCode != tc.status || body != tc.body {
			t.Errorf("GET %s = %d %q, want %d %q", tc.path, response.StatusCode, body, tc.status, tc.body)
		}
	}
}

func TestCustomHostname(t *testing.T) {
	t.Parallel()
	testCustomHostname(t, exposeTunnel)
}

func TestAgentCustomHostname(t *testing.T) {
	t.Parallel()
	testCustomHostname(t, exposeAgentTunnel)
}

func testCustomHostname(t *testing.T, start startTunnel) {
	t.Helper()
	service, target := listenOriginService(t, "127.0.0.1")
	t.Cleanup(service.Close)
	relay := startMembershipRelay(t, context.Background())
	started := start(t, tunnel.Config{Name: "chosen-host", TargetAddr: target.Host, RelayURLs: []string{relay.relayURL}})
	publicURL := started.urls[relay.relayURL]
	parsed, err := url.Parse(publicURL)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(parsed.Hostname(), "chosen-host.") {
		t.Fatalf("public hostname = %q, want chosen-host.* prefix", parsed.Hostname())
	}
	visitor := newVisitor(t, relay)
	if response, body := visitPath(t, visitor, publicURL); response.StatusCode != http.StatusOK || body != marker {
		t.Fatalf("custom hostname response = (%d, %q), want (200, %q)", response.StatusCode, body, marker)
	}
}
