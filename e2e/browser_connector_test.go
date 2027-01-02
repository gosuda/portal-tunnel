package e2e_test

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal"
)

const browserSmokePage = `<!doctype html>
<script src="/wasm_exec.js"></script>
<script>
async function main() {
  const go = new Go();
  const result = await WebAssembly.instantiateStreaming(fetch("/portal-js-wasm.wasm"), go.importObject);
  void go.run(result.instance);
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (window.portalTunnel) break;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  if (!window.portalTunnel) throw new Error("portalTunnel was not installed by the WASM artifact");
  const ready = await window.portalTunnel.start({
    name: new URLSearchParams(window.location.search).get("name") || "",
    relayURL: window.location.origin,
    body: "portal-browser-smoke-ok",
  });
  await fetch("/browser-ready", {method: "POST", body: JSON.stringify(ready)});
}
main().catch(async (error) => {
  await fetch("/browser-error", {method: "POST", body: String(error?.stack ?? error)});
});
</script>`

func waitBrowserExit(t *testing.T, browserDone <-chan struct{}, tree *browserTree) {
	t.Helper()
	if err := tree.kill(); err != nil {
		t.Logf("kill browser tree: %v", err)
	}
	select {
	case <-browserDone:
	case <-time.After(10 * time.Second):
		t.Error("browser did not exit after its process tree was killed")
	}
}

func readBrowserLog(path string) string {
	data, _ := os.ReadFile(path)
	return string(data)
}

func requireBrowser(t *testing.T) string {
	t.Helper()
	for _, candidate := range []string{"google-chrome", "chromium", "chromium-browser", "chrome"} {
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	for _, winPath := range []string{
		filepath.Join(os.Getenv("ProgramFiles"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(os.Getenv("LocalAppData"), "Google", "Chrome", "Application", "chrome.exe"),
	} {
		if winPath != "" {
			if info, err := os.Stat(winPath); err == nil && !info.IsDir() {
				return winPath
			}
		}
	}
	if os.Getenv("CI") != "" {
		t.Fatal("Chrome or Chromium is required for the browser tests")
	}
	t.Skip("Chrome or Chromium is not installed")
	return ""
}

type browserSmokeResult struct {
	publicURL string
	aliasURL  string
	err       error
}

func TestPackagedBrowserWASM(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"", "browser-preview"} {
		t.Run(cmp.Or(name, "unnamed"), func(t *testing.T) {
			t.Parallel()
			testPackagedBrowserWASM(t, name)
		})
	}
}

func registerSmokeResultHandlers(mux *http.ServeMux, result chan browserSmokeResult) {
	mux.HandleFunc("POST /browser-ready", func(w http.ResponseWriter, r *http.Request) {
		var ready struct {
			PublicURL string `json:"publicURL"`
			AliasURL  string `json:"aliasURL"`
		}
		if err := json.NewDecoder(r.Body).Decode(&ready); err != nil {
			result <- browserSmokeResult{err: fmt.Errorf("decode browser ready state: %w", err)}
			return
		}
		result <- browserSmokeResult{publicURL: ready.PublicURL, aliasURL: ready.AliasURL}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /browser-error", func(w http.ResponseWriter, r *http.Request) {
		var message bytes.Buffer
		_, _ = message.ReadFrom(http.MaxBytesReader(w, r.Body, 64<<10))
		result <- browserSmokeResult{err: fmt.Errorf("browser connector failed: %s", message.String())}
		w.WriteHeader(http.StatusNoContent)
	})
}

func serveBrowserSmoke(t *testing.T, wasmPath, wasmExecPath string, result chan browserSmokeResult) *http.ServeMux {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /browser-smoke", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(browserSmokePage))
	})
	mux.HandleFunc("GET /wasm_exec.js", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, wasmExecPath)
	})
	mux.HandleFunc("GET /portal-js-wasm.wasm", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/wasm")
		http.ServeFile(w, r, wasmPath)
	})
	registerSmokeResultHandlers(mux, result)
	return mux
}

type browserUpgradeWriter struct {
	http.ResponseWriter
	upgrades chan<- net.Conn
}

func (w browserUpgradeWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		select {
		case w.upgrades <- conn:
		default:
		}
	}
	return conn, rw, err
}

func startSmokeRelay(t *testing.T, ctx context.Context, relayURL, stateDir string, port int, mux *http.ServeMux) (*portal.Server, <-chan net.Conn) {
	t.Helper()
	relay, err := portal.NewServer(portal.ServerConfig{
		PortalURL:     relayURL,
		StateDir:      stateDir,
		SNIListenAddr: "127.0.0.1:" + strconv.Itoa(port),
		SNIPort:       port,
	})
	if err != nil {
		t.Fatalf("create relay: %v", err)
	}
	handler := relayHandler(relay, mux)
	upgrades := make(chan net.Conn, 1)
	if err := relay.Start(ctx, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "websocket" {
			w = browserUpgradeWriter{w, upgrades}
		}
		handler.ServeHTTP(w, r)
	})); err != nil {
		t.Fatalf("start relay: %v", err)
	}
	t.Cleanup(func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = relay.Shutdown(shutdownCtx)
		_ = relay.Wait()
	})
	return relay, upgrades
}

func headlessBrowserArgs(userDataDir string, extra ...string) []string {
	args := []string{
		"--headless",
		"--disable-gpu",
		"--disable-dev-shm-usage",
		"--disable-background-networking",
		"--disable-extensions",
		"--no-first-run",
		"--no-default-browser-check",
		"--password-store=basic",
		"--use-mock-keychain",
		"--ignore-certificate-errors",
		"--no-sandbox",
		"--user-data-dir=" + userDataDir,
	}
	return append(args, extra...)
}

func headlessBrowserEnv() []string {
	return append(os.Environ(), "DBUS_SESSION_BUS_ADDRESS=disabled:")
}

func launchSmokeBrowser(t *testing.T, ctx context.Context, browser, pageURL string, logFile *os.File) (<-chan struct{}, *error) {
	t.Helper()
	args := headlessBrowserArgs(filepath.Join(t.TempDir(), "chrome"), pageURL)
	cmd := exec.CommandContext(ctx, browser, args...)
	cmd.Env = headlessBrowserEnv()
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = browserSysProcAttr()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start browser: %v", err)
	}
	tree := newBrowserTree(cmd)
	browserDone := make(chan struct{})
	browserErr := new(error)
	go func() {
		*browserErr = cmd.Wait()
		close(browserDone)
	}()
	t.Cleanup(func() { waitBrowserExit(t, browserDone, tree) })
	return browserDone, browserErr
}

func awaitBrowserResult(t *testing.T, ctx context.Context, result chan browserSmokeResult, browserDone <-chan struct{}, browserErr *error, browserLog string) browserSmokeResult {
	t.Helper()
	var ready browserSmokeResult
	waitBrowser := browserDone
waitReady:
	for {
		select {
		case ready = <-result:
			break waitReady
		case <-waitBrowser:
			if *browserErr != nil {
				t.Fatalf("browser launcher exited with error before connector became ready: %v; browser log=%s", *browserErr, readBrowserLog(browserLog))
			}
			waitBrowser = nil
		case <-ctx.Done():
			t.Fatalf("browser connector did not become ready: %v; browser log=%s", ctx.Err(), readBrowserLog(browserLog))
		}
	}
	return ready
}

func assertSmokeLeaseRegistered(t *testing.T, relay *portal.Server, ready browserSmokeResult) {
	t.Helper()
	leases := relay.PublicLeases()
	if len(leases) != 1 {
		t.Fatalf("relay public leases = %d, want 1", len(leases))
	}
	if leases[0].Hostname == "" {
		t.Fatal("browser lease did not receive a Keyless alias")
	}
	if leases[0].CanonicalHostname != "" {
		t.Fatalf("browser lease unexpectedly has a Local TLS canonical: %+v", leases[0])
	}
	public, err := url.Parse(ready.publicURL)
	if err != nil || public.Hostname() != leases[0].Hostname {
		t.Fatalf("browser connector public URL = %q, want alias hostname %q", ready.publicURL, leases[0].Hostname)
	}
}

func testPackagedBrowserWASM(t *testing.T, name string) {
	t.Helper()
	wasmPath := filepath.Join("..", "cmd", "relay-server", "dist", "tunnel", "portal-js-wasm.wasm")
	wasmExecPath := filepath.Join("..", "cmd", "relay-server", "dist", "tunnel", "wasm_exec.js")
	if _, err := os.Stat(wasmPath); err != nil {
		t.Skip("browser artifact is not built; run make build-tunnel")
	}
	if _, err := os.Stat(wasmExecPath); err != nil {
		t.Skip("WASM runtime glue is not built; run make build-tunnel")
	}

	browser := requireBrowser(t)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	port := harnessPort(t, "127.0.0.1")
	stateDir := t.TempDir()
	relayURL := "https://127.0.0.1:" + strconv.Itoa(port)
	result := make(chan browserSmokeResult, 1)
	mux := serveBrowserSmoke(t, wasmPath, wasmExecPath, result)
	relay, upgrades := startSmokeRelay(t, ctx, relayURL, stateDir, port, mux)

	logFile, err := os.Create(filepath.Join(t.TempDir(), "browser.log"))
	if err != nil {
		t.Fatalf("create browser log: %v", err)
	}
	t.Cleanup(func() { _ = logFile.Close() })
	browserDone, browserErr := launchSmokeBrowser(t, ctx, browser, relayURL+"/browser-smoke?name="+name, logFile)

	ready := awaitBrowserResult(t, ctx, result, browserDone, browserErr, logFile.Name())
	if ready.err != nil {
		t.Fatal(ready.err)
	}
	assertSmokeLeaseRegistered(t, relay, ready)
	if ready.aliasURL != ready.publicURL {
		t.Fatalf("browser URLs differ without Local TLS: %+v", ready)
	}

	sniAddr := "127.0.0.1:" + strconv.Itoa(port)
	certificate := filepath.Join(stateDir, "fullchain.pem")
	checkResponse := func() {
		t.Helper()
		body, ok := tenantGet(sniAddr, certificate, ready.publicURL)
		if !ok || body != "portal-browser-smoke-ok" {
			t.Fatalf("browser tunnel response = %q, ok=%v, want packaged handler response", body, ok)
		}
	}
	checkResponse()
	// Disconnect the carrier, not the relay or the lease. All parked
	// reverse streams on this WebSocket fail together.
	before := relay.PolicyLeases()
	if len(before) != 1 {
		t.Fatalf("leases before disconnect = %d, want 1", len(before))
	}
	select {
	case socket := <-upgrades:
		_ = socket.Close()
	default:
		t.Fatal("missing browser WebSocket")
	}
	select {
	case <-upgrades:
	case <-ctx.Done():
		t.Fatal("browser did not reconnect its reverse WebSocket")
	}
	checkResponse()
	if leases := relay.PolicyLeases(); len(leases) != 1 || leases[0].LeaseID != before[0].LeaseID {
		t.Fatal("browser replaced its lease after a carrier disconnect")
	}
}
