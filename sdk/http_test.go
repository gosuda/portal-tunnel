package sdk

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gosuda/portal-tunnel/v2/types"
)

func TestRunHTTPStripsInboundPortalIdentityHeaders(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	listener, got := startStrippingServer(t, ctx)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+listener.Addr().String()+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(types.HeaderPortalUser, "forged-user")
	req.Header.Set(types.HeaderPortalAuth, "forged-auth")
	req.Header.Set(types.HeaderPortalProof, "forged-proof")

	for _, name := range []string{"X_Portal_User", "X_portal_auth", "x_portal_proof"} {
		req.Header[name] = []string{"forged"}
	}
	req.Header.Set("X-Keep", "kept")
	req.Header.Set("X-Forwarded-Proto", "http")
	req.Header["X_Forwarded_Proto"] = []string{"http"}
	req.Header.Set("X-Forwarded-For", "198.51.100.99")
	req.Header["X_Forwarded_For"] = []string{"198.51.100.99"}
	req.Header.Set("X-Forwarded-Host", "evil.example")
	req.Header["x_forwarded_host"] = []string{"evil.example"}
	req.Header.Set("X-Forwarded-Prefix", "/admin")
	req.Header.Set("X-Real-IP", "198.51.100.99")
	req.Header["X_Real_Ip"] = []string{"198.51.100.99"}
	req.Header.Set("Forwarded", "for=198.51.100.99;host=evil.example;proto=http")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	checkStrippedPortalHeaders(t, <-got)
}

func startStrippingServer(t *testing.T, ctx context.Context) (net.Listener, chan http.Header) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan http.Header, 1)
	done := make(chan error, 1)
	go func() {
		done <- RunHTTP(ctx, listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got <- r.Header.Clone()
			w.WriteHeader(http.StatusNoContent)
		}), "")
	}()
	t.Cleanup(func() {
		if err := <-done; err != nil {
			t.Errorf("RunHTTP() error = %v", err)
		}
	})
	return listener, got
}

func checkStrippedPortalHeaders(t *testing.T, header http.Header) {
	t.Helper()
	if header.Get("X-Keep") != "kept" {
		t.Fatalf("handler header X-Keep = %q; the request was altered beyond the Portal headers", header.Get("X-Keep"))
	}
	for key, values := range header {
		if strings.HasPrefix(strings.ToLower(strings.ReplaceAll(key, "_", "-")), "x-portal-") {
			t.Errorf("handler received forged %s = %q", key, values)
		}
	}
	if got := header.Values("X-Forwarded-Proto"); len(got) != 1 || got[0] != "https" {
		t.Errorf("handler X-Forwarded-Proto = %q; want only https", got)
	}
	for key := range header {
		normalized := strings.ToLower(strings.ReplaceAll(key, "_", "-"))
		if key != "X-Forwarded-Proto" && normalized == "x-forwarded-proto" {
			t.Errorf("handler received the client's %s", key)
		}
		switch normalized {
		case "x-forwarded-for", "x-forwarded-host", "x-forwarded-prefix", "x-real-ip", "forwarded":
			t.Errorf("handler received untrusted %s = %q", key, header[key])
		}
	}
}

// Visitors get 502 when a busy tunnel uses up its local ports by opening a
// connection for every request, and when it sends a request on an idle
// connection that the app is closing.
func TestHTTPRouteReusesConnectionsAndDropsThemBeforeTheAppDoes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const visitors, shortestKeepAlive = 16, 2 * time.Second
		var opened, closed atomic.Int64
		app := httptest.NewTestServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			time.Sleep(time.Millisecond) // until every visitor is here
		}))
		app.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				opened.Add(1)
			case http.StateClosed:
				closed.Add(1)
			}
		}
		routes, err := NewHTTPRoutes([]HTTPRouteConfig{{Prefix: "/", Upstream: "http://app.example"}})
		if err != nil {
			t.Fatal(err)
		}
		proxy := routes.routes[0].handler.(*httputil.ReverseProxy)
		proxy.Transport.(*upstreamTransport).standard.DialContext = app.Client().Transport.(*http.Transport).DialContext

		for range 3 {
			var round sync.WaitGroup
			for range visitors {
				round.Go(func() {
					response := httptest.NewRecorder()
					routes.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
					if response.Code != http.StatusOK {
						t.Errorf("status = %d, want %d", response.Code, http.StatusOK)
					}
				})
			}
			round.Wait()
		}
		if got := opened.Load(); got != visitors {
			t.Fatalf("%d visitors at a time opened %d connections to the app; want each reused", visitors, got)
		}
		synctest.Sleep(shortestKeepAlive - time.Millisecond)
		if got := closed.Load(); got != visitors {
			t.Fatalf("%d of %d idle connections were dropped before an app would close them", got, visitors)
		}
	})
}

func TestHTTPRoutesUseLongestPrefix(t *testing.T) {
	t.Parallel()

	gotPath := make(chan string, 1)
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath <- r.URL.RequestURI()
		_, _ = w.Write([]byte("api"))
	}))
	defer apiServer.Close()

	rootServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("root"))
	}))
	defer rootServer.Close()

	handler, err := NewHTTPRoutes([]HTTPRouteConfig{
		{Prefix: "/", Upstream: rootServer.URL},
		{Prefix: "/api", Upstream: apiServer.URL},
	})
	if err != nil {
		t.Fatalf("NewHTTPRoutes() error = %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "https://public.example/api/users?active=true", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if got := rec.Body.String(); got != "api" {
		t.Fatalf("body = %q, want api", got)
	}
	if got := <-gotPath; got != "/users?active=true" {
		t.Fatalf("upstream path = %q, want /users?active=true", got)
	}
}

func TestHTTPRoutesRewriteResponseHeaders(t *testing.T) {
	t.Parallel()

	var upstreamURL string
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", upstreamURL+"/base/login")
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "1", Path: "/base/session"})
		w.WriteHeader(http.StatusFound)
	}))
	defer upstreamServer.Close()
	upstreamURL = upstreamServer.URL

	handler, err := NewHTTPRoutes([]HTTPRouteConfig{
		{Prefix: "/app", Upstream: upstreamURL + "/base"},
	})
	if err != nil {
		t.Fatalf("NewHTTPRoutes() error = %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://public.example/app/dashboard", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if got := rec.Header().Get("Location"); got != "https://public.example/app/login" {
		t.Fatalf("Location = %q, want https://public.example/app/login", got)
	}
	if got := rec.Header().Get("Set-Cookie"); !strings.Contains(got, "Path=/app/session") {
		t.Fatalf("Set-Cookie = %q, want rewritten path", got)
	}
}

func TestHTTPRoutesRewriteRedirectsToThePublicAuthority(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		location string
		want     string
	}{
		{name: "app assumes http", location: "http://public.example/base/login", want: "https://public.example/app/login"},
		{name: "app assumes https", location: "https://public.example/base/login", want: "https://public.example/app/login"},
		{name: "unrelated authority", location: "https://other.example/base/login", want: "https://other.example/base/login"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", tt.location)
				w.WriteHeader(http.StatusFound)
			}))
			defer upstream.Close()

			handler, err := NewHTTPRoutes([]HTTPRouteConfig{{Prefix: "/app", Upstream: upstream.URL + "/base"}})
			if err != nil {
				t.Fatalf("NewHTTPRoutes() error = %v", err)
			}
			req := httptest.NewRequest(http.MethodGet, "http://public.example/app/dashboard", nil)
			req.Header.Set("X-Forwarded-Proto", "https")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if got := rec.Header().Get("Location"); got != tt.want {
				t.Fatalf("Location = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestHTTPRoutesKeepTrailingSlash(t *testing.T) {
	t.Parallel()

	// ServeMux redirects /docs to /docs/ and serves only the latter.
	mux := http.NewServeMux()
	mux.HandleFunc("/docs/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.URL.Path)
	})
	upstream := httptest.NewServer(mux)
	defer upstream.Close()

	for prefix, publicPath := range map[string]string{"/": "/docs", "/app": "/app/docs"} {
		handler, err := NewHTTPRoutes([]HTTPRouteConfig{{Prefix: prefix, Upstream: upstream.URL}})
		if err != nil {
			t.Fatalf("NewHTTPRoutes() error = %v", err)
		}
		public := httptest.NewServer(handler)
		defer public.Close()

		resp, err := public.Client().Get(public.URL + publicPath)
		if err != nil {
			t.Fatalf("route %q: GET %s error = %v", prefix, publicPath, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "/docs/" {
			t.Fatalf("route %q: status = %d, upstream path = %q, want 200 and /docs/", prefix, resp.StatusCode, body)
		}
		if got := resp.Request.URL.Path; got != publicPath+"/" {
			t.Fatalf("route %q: final public path = %q, want %q", prefix, got, publicPath+"/")
		}
	}
}

func TestHTTPRoutePreservesPublicHostForEveryUpstream(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		upstream string
	}{
		{name: "loopback ip", upstream: "http://127.0.0.1:3000"},
		{name: "container host name", upstream: "http://host.docker.internal:3000"},
		{name: "remote https backend", upstream: "https://backend.example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			route, err := newHTTPRoute(HTTPRouteConfig{Prefix: "/", Upstream: tt.upstream})
			if err != nil {
				t.Fatalf("newHTTPRoute() error = %v", err)
			}
			in := httptest.NewRequest(http.MethodGet, "http://app.relay.example/", nil)
			pr := &httputil.ProxyRequest{In: in, Out: in.Clone(t.Context())}
			route.rewriteProxyRequest(pr)

			if pr.Out.Host != "app.relay.example" {
				t.Fatalf("outbound Host = %q, want app.relay.example", pr.Out.Host)
			}
		})
	}
}

func TestHTTPRouteRemovesOtherSpellingsOfTheForwardedHeaders(t *testing.T) {
	t.Parallel()

	spoofed := []string{"X_Forwarded_For", "x_forwarded_host", "X_Forwarded_Proto", "X_Forwarded_Prefix", "X-Real-IP", "X_Real_Ip", "Forwarded"}
	for _, prefix := range []string{"/", "/app"} {
		t.Run(prefix, func(t *testing.T) {
			t.Parallel()
			checkForwardedHeadersStripped(t, prefix, spoofed)
		})
	}
}

func checkForwardedHeadersStripped(t *testing.T, prefix string, spoofed []string) {
	t.Helper()
	route, err := newHTTPRoute(HTTPRouteConfig{Prefix: prefix, Upstream: "http://127.0.0.1:3000"})
	if err != nil {
		t.Fatalf("newHTTPRoute() error = %v", err)
	}
	in := httptest.NewRequest(http.MethodGet, "http://app.relay.example"+prefix, nil)
	for _, name := range append(spoofed, "X_keep") {
		in.Header[name] = []string{"spoofed"}
	}
	pr := &httputil.ProxyRequest{In: in, Out: in.Clone(t.Context())}
	route.rewriteProxyRequest(pr)

	for _, name := range spoofed {
		if _, ok := pr.Out.Header[name]; ok {
			t.Errorf("%s reached the upstream", name)
		}
	}
	if _, ok := pr.Out.Header["X_keep"]; !ok {
		t.Error("X_keep was removed, but it is not a forwarded header")
	}
	if got := pr.Out.Header.Get("X-Forwarded-Prefix"); (got != "") != (prefix != "/") {
		t.Errorf("X-Forwarded-Prefix = %q for the route %q", got, prefix)
	}
}

func TestHTTPRoutesRejectDuplicatePrefixes(t *testing.T) {
	t.Parallel()

	_, err := NewHTTPRoutes([]HTTPRouteConfig{
		{Prefix: "/api", Upstream: "http://127.0.0.1:3001"},
		{Prefix: "/api", Upstream: "http://127.0.0.1:3002"},
	})
	if err == nil {
		t.Fatalf("NewHTTPRoutes() error = nil, want duplicate prefix error")
	}
}

func newStaticSiteDir(t *testing.T, name, content string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile(%q) error = %v", name, err)
	}
	return root
}

func TestHTTPRoutesServeStaticRoute(t *testing.T) {
	t.Parallel()

	root := newStaticSiteDir(t, "main.html", "<html>main</html>")
	handler, err := NewHTTPRoutes([]HTTPRouteConfig{
		{Prefix: "/", StaticRoot: root, StaticIndex: "main.html"},
	})
	if err != nil {
		t.Fatalf("NewHTTPRoutes() error = %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "https://public.example/deep/route", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Body.String(); got != "<html>main</html>" {
		t.Fatalf("body = %q, want the configured entry file", got)
	}
}

func TestHTTPRouteRewriteKeepsEscapedRawPath(t *testing.T) {
	t.Parallel()

	route, err := newHTTPRoute(HTTPRouteConfig{Prefix: "/app", Upstream: "http://127.0.0.1:3000"})
	if err != nil {
		t.Fatalf("newHTTPRoute() error = %v", err)
	}
	in := httptest.NewRequest(http.MethodGet, "http://app.relay.example/app/%41", nil)
	pr := &httputil.ProxyRequest{In: in, Out: in.Clone(t.Context())}
	route.rewriteProxyRequest(pr)

	if pr.Out.URL.Path != "/A" {
		t.Fatalf("outbound Path = %q, want %q", pr.Out.URL.Path, "/A")
	}
	if got := pr.Out.URL.EscapedPath(); got != "/%41" {
		t.Fatalf("outbound EscapedPath = %q, want %q", got, "/%41")
	}
}

func TestHTTPRoutesForwardCleartextGRPCAndKeepHTTP1Siblings(t *testing.T) {
	t.Parallel()

	// Single cleartext port multiplexing h2c gRPC alongside HTTP/1.1 endpoints.
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/polycentric.v2.FeedsService/Stream":
			if r.ProtoMajor != 2 {
				http.Error(w, "expected h2c", http.StatusHTTPVersionNotSupported)
				return
			}
			if r.Header.Get("Te") != "trailers" {
				http.Error(w, "missing TE: trailers", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/grpc")
			w.WriteHeader(http.StatusOK)
			rc := http.NewResponseController(w)
			_ = rc.Flush()

			buf := make([]byte, 4)
			for range 2 {
				if _, err := io.ReadFull(r.Body, buf); err != nil {
					t.Errorf("upstream ReadFull() error = %v", err)
					return
				}
				if _, err := w.Write([]byte("ack:" + string(buf))); err != nil {
					t.Errorf("upstream Write() error = %v", err)
					return
				}
				_ = rc.Flush()
			}
			w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
			w.Header().Set(http.TrailerPrefix+"Grpc-Message", "ok")
		default:
			if r.ProtoMajor != 1 {
				http.Error(w, "expected HTTP/1.1", http.StatusHTTPVersionNotSupported)
				return
			}
			_, _ = io.WriteString(w, "http1:"+r.URL.Path)
		}
	}))
	upstream.Config.Protocols = new(http.Protocols)
	upstream.Config.Protocols.SetHTTP1(true)
	upstream.Config.Protocols.SetUnencryptedHTTP2(true)
	upstream.Start()
	defer upstream.Close()

	routes, err := NewHTTPRoutes([]HTTPRouteConfig{{Prefix: "/", Upstream: upstream.URL}})
	if err != nil {
		t.Fatalf("NewHTTPRoutes() error = %v", err)
	}

	edge := httptest.NewUnstartedServer(routes)
	edge.EnableHTTP2 = true
	edge.StartTLS()
	defer edge.Close()

	client := edge.Client()

	// The origin flushes its headers before the client sends any body bytes.
	// Bound both sides of the exchange if a proxy starts buffering again.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, edge.URL+"/polycentric.v2.FeedsService/Stream", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/grpc+proto; charset=utf-8")
	req.Header.Set("Te", "trailers")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("gRPC Do() error = %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
		t.Fatalf("gRPC status=%d proto=%s, want 200 HTTP/2", resp.StatusCode, resp.Proto)
	}

	reply := make([]byte, 8)
	for _, msg := range []string{"ping", "pong"} {
		if _, err := pw.Write([]byte(msg)); err != nil {
			t.Fatalf("client stream Write(%q) error = %v", msg, err)
		}
		if _, err := io.ReadFull(resp.Body, reply); err != nil {
			t.Fatalf("client stream ReadFull(%q) error = %v", msg, err)
		}
		if got := string(reply); got != "ack:"+msg {
			t.Fatalf("stream chunk = %q, want %q", got, "ack:"+msg)
		}
	}
	_ = pw.Close()
	if rest, err := io.ReadAll(resp.Body); err != nil || len(rest) != 0 {
		t.Fatalf("stream EOF = %q, %v", rest, err)
	}
	if got := resp.Trailer.Get("Grpc-Status"); got != "0" {
		t.Fatalf("Grpc-Status trailer = %q, want 0", got)
	}
	if got := resp.Trailer.Get("Grpc-Message"); got != "ok" {
		t.Fatalf("Grpc-Message trailer = %q, want ok", got)
	}

	// A gRPC media type alone must not switch non-POST requests to h2c.
	for _, tc := range []struct {
		method, path, ct string
	}{
		{http.MethodPost, "/grpc-web", "application/grpc-web+proto"},
		{http.MethodPost, "/grpc-web-text", "application/grpc-web-text"},
		{http.MethodPost, "/empty-codec", "application/grpc+"},
		{http.MethodGet, "/status", ""},
		{http.MethodGet, "/get", "application/grpc"},
		{http.MethodHead, "/head", "application/grpc+proto"},
		{http.MethodOptions, "/options", "application/grpc"},
	} {
		sibReq, err := http.NewRequestWithContext(ctx, tc.method, edge.URL+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if tc.ct != "" {
			sibReq.Header.Set("Content-Type", tc.ct)
		}
		sibResp, err := client.Do(sibReq)
		if err != nil {
			t.Fatalf("%s Do() error = %v", tc.path, err)
		}
		body, err := io.ReadAll(sibResp.Body)
		_ = sibResp.Body.Close()
		want := "http1:" + tc.path
		if tc.method == http.MethodHead {
			want = ""
		}
		if err != nil || sibResp.StatusCode != http.StatusOK || sibResp.ProtoMajor != 2 || string(body) != want {
			t.Fatalf("%s: status=%d proto=%s body=%q err=%v", tc.path, sibResp.StatusCode, sibResp.Proto, body, err)
		}
	}

	// An HTTP/1.1 POST with the same content type is not native gRPC either.
	h1 := httptest.NewRequestWithContext(ctx, http.MethodPost, "/legacy", nil)
	h1.Header.Set("Content-Type", "application/grpc")
	rec := httptest.NewRecorder()
	routes.ServeHTTP(rec, h1)
	if rec.Code != http.StatusOK || rec.Body.String() != "http1:/legacy" {
		t.Fatalf("HTTP/1.1 POST: status=%d body=%q", rec.Code, rec.Body.String())
	}
}
