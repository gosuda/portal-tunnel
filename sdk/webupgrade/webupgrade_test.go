package webupgrade

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/sdk/staticsite"
	"github.com/gosuda/portal-tunnel/v2/types"
)

func TestNormalizeAndMatchPaths(t *testing.T) {
	t.Parallel()

	paths, err := NormalizePaths([]string{" /downloads/ ", "/media", "/downloads"})
	if err != nil {
		t.Fatalf("NormalizePaths() error = %v", err)
	}
	if len(paths) != 2 || paths[0] != "/downloads" || paths[1] != "/media" {
		t.Fatalf("NormalizePaths() = %v, want [/downloads /media]", paths)
	}

	for _, invalid := range [][]string{
		{""},
		{"/"},
		{"downloads"},
		{"//downloads"},
		{"/downloads/../secret"},
		{"/downloads/%2e%2e/secret"},
		{"/downloads/%2fsecret"},
		{"/downloads\\file"},
		{"/downloads?x=1"},
		{"/_portal/upgrade"},
		{"/_portal/auth"},
	} {
		if got, err := NormalizePaths(invalid); err == nil {
			t.Fatalf("NormalizePaths(%v) = %v, nil; want error", invalid, got)
		}
	}

	for _, okPath := range []string{"/downloads", "/downloads/", "/downloads/video.mp4", "/media/a/b/c.bin"} {
		if _, ok := MatchPath(paths, okPath); !ok {
			t.Fatalf("MatchPath(%q) = false, want true", okPath)
		}
	}
	for _, blocked := range []string{
		"",
		"/",
		"/downloads-private/video.mp4",
		"/downloads-private",
		"/downloads/../downloads-private/a.bin",
		"/downloads/%2e%2e/secret",
		"/downloads/%5csecret",
		"/_portal/upgrade/discovery",
		"//downloads/a.bin",
	} {
		if got, ok := MatchPath(paths, blocked); ok {
			t.Fatalf("MatchPath(%q) = (%q, true), want false", blocked, got)
		}
	}
}

func TestCSPAllowsSameOriginScript(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		policies []string
		want     bool
	}{
		{"no csp", nil, true},
		{"default-src self", []string{"default-src 'self'"}, true},
		{"script-src self", []string{"default-src 'none'; script-src 'self'"}, true},
		{"script-src-elem overrides script-src", []string{"script-src 'none'; script-src-elem 'self'"}, true},
		{"script-src-elem blocks even if script-src allows", []string{"script-src 'self'; script-src-elem 'none'"}, false},
		{"default-src none", []string{"default-src 'none'"}, false},
		{"nonce only", []string{"script-src 'nonce-abc123'"}, false},
		{"strict-dynamic ignores self", []string{"script-src 'self' 'nonce-abc' 'strict-dynamic'"}, false},
		{"multiple headers intersect", []string{"script-src 'self'", "script-src 'none'"}, false},
		{"sandbox without scripts", []string{"sandbox allow-same-origin; script-src 'self'"}, false},
		{"sandbox with scripts and same-origin", []string{"sandbox allow-scripts allow-same-origin; script-src 'self'"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := CSPAllowsSameOriginScript(tc.policies); got != tc.want {
				t.Fatalf("CSPAllowsSameOriginScript(%v) = %t, want %t", tc.policies, got, tc.want)
			}
		})
	}
}

func TestHandlerBootstrapInjectionRespectsCSPAndSignedContent(t *testing.T) {
	t.Parallel()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /plain", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write([]byte("<!doctype html><html><head><title>App</title></head><body>ok</body></html>"))
	})
	mux.HandleFunc("GET /strict-csp", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'none'")
		_, _ = w.Write([]byte("<html><head></head><body>locked</body></html>"))
	})
	mux.HandleFunc("GET /meta-csp", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head><meta http-equiv="Content-Security-Policy" content="script-src 'nonce-xyz'"></head><body>meta</body></html>`))
	})
	mux.HandleFunc("GET /signed", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Digest", "sha-256=:abc=:")
		_, _ = w.Write([]byte("<html><head></head><body>signed</body></html>"))
	})

	h, err := New(mux, Config{
		Identity:     types.Identity{Address: "0x0000000000000000000000000000000000000001", Name: "demo"},
		UpgradePaths: []string{"/downloads/"},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	// 1. Plain HTML injects bootstrap without modifying CSP.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://demo.example/plain", nil))
	if !strings.Contains(rec.Body.String(), types.PathWebUpgradeBootstrap) {
		t.Fatalf("plain HTML missing bootstrap script: %s", rec.Body.String())
	}
	if got := rec.Header().Get("ETag"); got != `"v1-pu"` {
		t.Fatalf("injected ETag = %q, want \"v1-pu\"", got)
	}

	// 2. Strict HTTP CSP, HTML <meta> CSP, and signed content remain byte-for-byte untouched.
	for _, target := range []string{"/strict-csp", "/meta-csp", "/signed"} {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest(http.MethodGet, "https://demo.example"+target, nil))
		if strings.Contains(r.Body.String(), types.PathWebUpgradeBootstrap) {
			t.Fatalf("%s modified protected HTML: %s", target, r.Body.String())
		}
	}
}

func TestBootstrapKeepsRawTextAndHonorsMetaPolicy(t *testing.T) {
	t.Parallel()
	const prefix = `<html><head><title>İ</title><!-- </head> --><script>const close = "</head>";</script>`
	const suffix = `</HEAD><body>page</body></html>`
	const meta = `<meta data-note=">" http-equiv="Content-Security-Policy" content="script-src &#39;none&#39;">`
	for _, tc := range []struct{ input, want string }{
		{prefix + suffix, prefix + bootstrapScriptTag + suffix},
		{prefix + meta + suffix, prefix + meta + suffix},
		{prefix, prefix},
	} {
		h, err := New(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, tc.input)
		}), Config{UpgradePaths: []string{"/files"}})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if got := rec.Body.String(); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}

func TestBootstrapPreservesStreamingFlush(t *testing.T) {
	t.Parallel()
	for _, mediaType := range []string{"text/event-stream", "text/html"} {
		rec := httptest.NewRecorder()
		h, err := New(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", mediaType)
			_, _ = io.WriteString(w, "first\n\n")
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Fatal(err)
			}
			if !rec.Flushed || rec.Body.String() != "first\n\n" {
				t.Fatalf("%s buffered the first event", mediaType)
			}
			_, _ = io.WriteString(w, "last\n\n")
		}), Config{UpgradePaths: []string{"/files"}})
		if err != nil {
			t.Fatal(err)
		}
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/events", nil))
		if rec.Body.String() != "first\n\nlast\n\n" {
			t.Fatalf("%s stream: %q", mediaType, rec.Body.String())
		}
	}
}

func TestRejectedDownloadCancelsUpstreamBeforeBody(t *testing.T) {
	t.Parallel()
	canceled := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(canceled)
	}))
	defer origin.Close()
	target, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(httputil.NewSingleHostReverseProxy(target), Config{UpgradePaths: []string{"/files"}})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(h.StreamHandler())
	defer server.Close()
	client := server.Client()
	client.Timeout = 3 * time.Second
	res, err := client.Get(server.URL + "/files/blob")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != http.StatusForbidden || !bytes.Contains(body, []byte("private-cache-control")) {
		t.Fatalf("rejected response: %d %q %v", res.StatusCode, body, err)
	}
	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("origin request still running after rejection")
	}
}

func TestHandlerSkipsActivationOnConflict(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	conflictDir := filepath.Join(root, "_portal", "upgrade")
	if err := os.MkdirAll(conflictDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(conflictDir, "discovery"), []byte("app-owned"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("<html><head></head><body>app</body></html>"), 0o644); err != nil {
		t.Fatal(err)
	}

	staticHandler := staticsite.NewHandler("/", root, "index.html")
	h, err := New(staticHandler, Config{
		UpgradePaths: []string{"/downloads"},
		StaticRoot:   root,
	})
	if err != nil {
		t.Fatal(err)
	}
	if h.Enabled() {
		t.Fatal("handler enabled despite conflicting _portal/upgrade directory in static root")
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://demo.example/_portal/upgrade/discovery", nil))
	if rec.Body.String() != "app-owned" {
		t.Fatalf("conflict response = %q, want app-owned static file", rec.Body.String())
	}
}

func TestUnversionedStaticFilesStayOnHTTPS(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	path := filepath.Join(root, "asset.bin")
	stamp := time.Unix(1700000000, 0)
	h, err := New(staticsite.NewHandler("/", root, "index.html"), Config{
		UpgradePaths: []string{"/asset.bin"},
		StaticRoot:   root,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, contents := range []string{"first", "other"} {
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://demo.example/asset.bin", nil))
		if rec.Body.String() != contents || IsStrongETag(rec.Header().Get("ETag")) {
			t.Fatalf("unversioned file: %q, headers %v", rec.Body.String(), rec.Header())
		}
		stream := httptest.NewRecorder()
		h.StreamHandler().ServeHTTP(stream, httptest.NewRequest(http.MethodGet, "https://demo.example/asset.bin", nil))
		if stream.Code != http.StatusForbidden || strings.Contains(stream.Body.String(), contents) {
			t.Fatalf("unversioned stream: %d %q", stream.Code, stream.Body.String())
		}
	}
}

func TestPublisherDiscoveryAndStreamGateEnforcePolicy(t *testing.T) {
	t.Parallel()

	mux := http.NewServeMux()
	mux.HandleFunc("GET "+types.PathWebUpgradePublisherManifest, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"1","files":{
			"/downloads/large.bin":{"size":4096,"etag":"\"large\""},
			"/downloads-private/secret.bin":{"size":4096,"etag":"\"secret\""}
		}}`))
	})
	mux.HandleFunc("GET /downloads/{file}", func(w http.ResponseWriter, r *http.Request) {
		size := 4096
		if r.PathValue("file") == "small.bin" {
			size = 1024
		}
		w.Header().Set("ETag", `"large"`)
		http.ServeContent(w, r, "file.bin", time.Time{}, bytes.NewReader(make([]byte, size)))
	})
	h, err := New(mux, Config{
		Identity:       types.Identity{Address: "0x0000000000000000000000000000000000000001", Name: "demo"},
		UpgradePaths:   []string{"/downloads/"},
		UpgradeMinSize: 2048,
		AllowedHost:    func(host string) bool { return host == "demo.example" },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify discovery metadata.
	discRec := httptest.NewRecorder()
	discReq := httptest.NewRequest(http.MethodGet, "https://demo.example"+types.PathWebUpgradeDiscovery, nil)
	h.ServeHTTP(discRec, discReq)
	if discRec.Code != http.StatusOK {
		t.Fatalf("discovery status = %d, want 200", discRec.Code)
	}
	var disc DiscoveryResponse
	if err := json.Unmarshal(discRec.Body.Bytes(), &disc); err != nil {
		t.Fatal(err)
	}
	if _, leaked := disc.Files["/downloads-private/secret.bin"]; leaked {
		t.Fatal("discovery indexed /downloads-private/secret.bin outside /downloads/")
	}
	if disc.Files["/downloads/large.bin"].Size != 4096 || !IsStrongETag(disc.Files["/downloads/large.bin"].ETag) {
		t.Fatalf("discovery large.bin meta = %+v", disc.Files["/downloads/large.bin"])
	}

	streamGate := h.StreamHandler()

	// 1. Eligible 1 KiB range of a 4 KiB file (>= 2 KiB threshold) succeeds and records route counters.
	rangeReq := httptest.NewRequest(http.MethodGet, "https://demo.example/downloads/large.bin", nil)
	rangeReq = rangeReq.WithContext(WithStreamRoute(rangeReq.Context(), StreamRouteTransit))
	rangeReq.Header.Set("Range", "bytes=0-1023")
	rangeRec := httptest.NewRecorder()
	streamGate.ServeHTTP(rangeRec, rangeReq)
	if rangeRec.Code != http.StatusPartialContent || rangeRec.Body.Len() != 1024 {
		t.Fatalf("eligible range status=%d len=%d, want 206 len=1024", rangeRec.Code, rangeRec.Body.Len())
	}

	if got := rangeRec.Header().Get("ETag"); got != disc.Files["/downloads/large.bin"].ETag {
		t.Fatalf("range ETag %q does not match publisher manifest", got)
	}

	// 2. Below-threshold file (1 KiB < 2 KiB) is rejected at tunnel gate.
	smallReq := httptest.NewRequest(http.MethodGet, "https://demo.example/downloads/small.bin", nil)
	smallRec := httptest.NewRecorder()
	streamGate.ServeHTTP(smallRec, smallReq)
	if smallRec.Code != http.StatusForbidden {
		t.Fatalf("below-threshold status = %d, want 403", smallRec.Code)
	}

	// 3. Non-matching path (/downloads-private), POST write, and wrong Host authority are rejected.
	privReq := httptest.NewRequest(http.MethodGet, "https://demo.example/downloads-private/secret.bin", nil)
	privRec := httptest.NewRecorder()
	streamGate.ServeHTTP(privRec, privReq)
	if privRec.Code != http.StatusForbidden {
		t.Fatalf("/downloads-private status = %d, want 403", privRec.Code)
	}

	postReq := httptest.NewRequest(http.MethodPost, "https://demo.example/downloads/large.bin", nil)
	postRec := httptest.NewRecorder()
	streamGate.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", postRec.Code)
	}

	badHostReq := httptest.NewRequest(http.MethodGet, "https://other.example/downloads/large.bin", nil)
	badHostRec := httptest.NewRecorder()
	streamGate.ServeHTTP(badHostRec, badHostReq)
	if badHostRec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("wrong host status = %d, want 421", badHostRec.Code)
	}

	stats := h.Stats()
	if stats.TransitRequests != 1 || stats.TransitBytes != 1024 || stats.RejectedRequests != 4 {
		t.Fatalf("Stats() = %+v", stats)
	}
}

func TestRemovedDisableEndpointAndContentEncodingGate(t *testing.T) {
	t.Parallel()

	var sawAcceptEncoding string
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+types.PathWebUpgradePublisherManifest, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"1","files":{
			"/downloads/raw.bin":{"size":16,"etag":"\"raw\""},
			"/downloads/Compressed.bin":{"size":16,"etag":"\"gz\"","content_encoding":"gzip"}
		}}`))
	})
	mux.HandleFunc("GET /downloads/raw.bin", func(w http.ResponseWriter, r *http.Request) {
		sawAcceptEncoding = r.Header.Get("Accept-Encoding")
		w.Header().Set("ETag", `"raw"`)
		w.Header().Set("Content-Length", "16")
		_, _ = w.Write(bytes.Repeat([]byte("a"), 16))
	})
	mux.HandleFunc("GET /downloads/gzip.bin", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"gz"`)
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", "16")
		_, _ = w.Write(bytes.Repeat([]byte("g"), 16))
	})

	h, err := New(mux, Config{
		Identity:     types.Identity{Address: "0x0000000000000000000000000000000000000001", Name: "demo"},
		UpgradePaths: []string{"/downloads/"},
		AllowedHost:  func(host string) bool { return host == "demo.example" },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Unauthenticated POST /_portal/upgrade/disable must 404 and never disable the handler.
	disableRec := httptest.NewRecorder()
	h.ServeHTTP(disableRec, httptest.NewRequest(http.MethodPost, "https://demo.example/_portal/upgrade/disable", nil))
	if disableRec.Code != http.StatusNotFound || !h.Enabled() {
		t.Fatalf("POST /_portal/upgrade/disable status=%d enabled=%v, want 404 and enabled=true", disableRec.Code, h.Enabled())
	}

	// Manifest indexing excludes non-identity Content-Encoding entries.
	discRec := httptest.NewRecorder()
	h.ServeHTTP(discRec, httptest.NewRequest(http.MethodGet, "https://demo.example"+types.PathWebUpgradeDiscovery, nil))
	var disc DiscoveryResponse
	if err := json.Unmarshal(discRec.Body.Bytes(), &disc); err != nil {
		t.Fatal(err)
	}
	if _, ok := disc.Files["/downloads/Compressed.bin"]; ok {
		t.Fatal("manifest admitted gzip-encoded file")
	}
	if _, ok := disc.Files["/downloads/raw.bin"]; !ok {
		t.Fatal("manifest dropped raw.bin")
	}

	// StreamHandler strips Accept-Encoding and rejects Content-Encoding: gzip responses.
	rawReq := httptest.NewRequest(http.MethodGet, "https://DEMO.EXAMPLE.:443/downloads/raw.bin", nil)
	rawReq.Header.Set("Accept-Encoding", "gzip, br")
	rawRec := httptest.NewRecorder()
	h.StreamHandler().ServeHTTP(rawRec, rawReq)
	if rawRec.Code != http.StatusOK || sawAcceptEncoding != "" {
		t.Fatalf("raw stream status=%d sawAcceptEncoding=%q", rawRec.Code, sawAcceptEncoding)
	}

	gzRec := httptest.NewRecorder()
	h.StreamHandler().ServeHTTP(gzRec, httptest.NewRequest(http.MethodGet, "https://demo.example/downloads/gzip.bin", nil))
	if gzRec.Code != http.StatusForbidden || gzRec.Header().Get("X-Portal-Upgrade-Ineligible") != "encoded-response" {
		t.Fatalf("gzip stream status=%d reason=%q, want 403 encoded-response", gzRec.Code, gzRec.Header().Get("X-Portal-Upgrade-Ineligible"))
	}
}

func TestInformational103And304ETagCommitOverSocket(t *testing.T) {
	t.Parallel()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /page", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Link", "</app.css>; rel=preload; as=style")
		w.WriteHeader(http.StatusEarlyHints)
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.Header().Set("ETag", `"v1"`)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if r.Header.Get("If-None-Match") == `W/"v2"` {
			w.Header().Set("ETag", `W/"v2"`)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("ETag", `"v1"`)
		_, _ = io.WriteString(w, "<html><head></head><body>ok</body></html>")
	})
	mux.HandleFunc("GET /redirect", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Link", "</app.css>; rel=preload; as=style")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Set("Location", "/dest")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("GET /downloads/hint.bin", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Link", "</meta>; rel=preconnect")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Set("ETag", `"hint-v1"`)
		w.Header().Set("Content-Length", "8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "12345678")
	})

	h, err := New(mux, Config{UpgradePaths: []string{"/downloads/"}})
	if err != nil {
		t.Fatal(err)
	}

	webSrv := httptest.NewServer(h)
	defer webSrv.Close()
	noRedirectClient := &http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. 103 Early Hints before 200 HTML still injects bootstrap and suffixes ETag.
	res200, err := noRedirectClient.Get(webSrv.URL + "/page")
	if err != nil {
		t.Fatal(err)
	}
	body200, _ := io.ReadAll(res200.Body)
	res200.Body.Close()
	if res200.StatusCode != http.StatusOK || res200.Header.Get("ETag") != `"v1-pu"` || !bytes.Contains(body200, []byte(types.PathWebUpgradeBootstrap)) {
		t.Fatalf("200 after 103: status=%d etag=%q body=%q", res200.StatusCode, res200.Header.Get("ETag"), body200)
	}

	// 2. 304 Not Modified over a real TCP socket preserves both strong and weak -pu ETags.
	for _, wantETag := range []string{`"v1-pu"`, `W/"v2-pu"`} {
		req, _ := http.NewRequest(http.MethodGet, webSrv.URL+"/page", nil)
		req.Header.Set("If-None-Match", wantETag)
		res304, reqErr := noRedirectClient.Do(req)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		res304.Body.Close()
		if res304.StatusCode != http.StatusNotModified || res304.Header.Get("ETag") != wantETag {
			t.Fatalf("304 for %s: status=%d etag=%q", wantETag, res304.StatusCode, res304.Header.Get("ETag"))
		}
	}

	// 3. 103 Early Hints before 302 Found preserves 302 and Location header.
	res302, err := noRedirectClient.Get(webSrv.URL + "/redirect")
	if err != nil {
		t.Fatal(err)
	}
	res302.Body.Close()
	if res302.StatusCode != http.StatusFound || res302.Header.Get("Location") != "/dest" {
		t.Fatalf("302 after 103: status=%d location=%q", res302.StatusCode, res302.Header.Get("Location"))
	}

	// 4. 103 Early Hints before 200 download on StreamHandler passes eligibility gate.
	streamSrv := httptest.NewServer(h.StreamHandler())
	defer streamSrv.Close()
	resStream, err := noRedirectClient.Get(streamSrv.URL + "/downloads/hint.bin")
	if err != nil {
		t.Fatal(err)
	}
	streamBody, _ := io.ReadAll(resStream.Body)
	resStream.Body.Close()
	if resStream.StatusCode != http.StatusOK || string(streamBody) != "12345678" {
		t.Fatalf("stream 200 after 103: status=%d body=%q", resStream.StatusCode, streamBody)
	}
}
