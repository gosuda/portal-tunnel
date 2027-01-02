package webupgrade

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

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

func TestDiscoveryIndexesStaticFilesAndStreamGateEnforcesPolicy(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "downloads"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "downloads-private"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("<html></html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	small := make([]byte, 1024)
	large := make([]byte, 4096)
	for i := range large {
		large[i] = byte(i % 251)
	}
	if err := os.WriteFile(filepath.Join(root, "downloads", "small.bin"), small, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "downloads", "large.bin"), large, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "downloads-private", "secret.bin"), large, 0o644); err != nil {
		t.Fatal(err)
	}

	staticHandler := staticsite.NewHandler("/", root, "index.html")
	h, err := New(staticHandler, Config{
		Identity:       types.Identity{Address: "0x0000000000000000000000000000000000000001", Name: "demo"},
		UpgradePaths:   []string{"/downloads/"},
		UpgradeMinSize: 2048,
		StaticRoot:     root,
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
