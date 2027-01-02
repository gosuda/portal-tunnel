package e2e_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const browserTCPPage = `<!doctype html>
<script src="/wasm_exec.js"></script>
<script>
const go = new Go();
WebAssembly.instantiateStreaming(fetch("/echo.wasm"), go.importObject)
  .then((result) => go.run(result.instance))
  .catch((error) => fetch("/error", {method: "POST", body: String(error)}));
</script>`

// A page cannot listen on a socket, but the relay can forward its raw TCP port
// to one over the browser's WebSocket carrier.
func TestBrowserRawTCP(t *testing.T) {
	browser := requireBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	addr := startBrowserTCPEcho(t, ctx, browser, bootRawTCPServer(t, ctx, "127.0.0.1"))
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial relay TCP port: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	// Larger than the yamux window, so both directions need flow control.
	payload := bytes.Repeat([]byte("0123456789abcdef"), (1<<20)/16)
	sent := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		if err == nil {
			err = conn.(*net.TCPConn).CloseWrite()
		}
		sent <- err
	}()
	echoed, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if err := <-sent; err != nil {
		t.Fatalf("send payload: %v", err)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatalf("echoed %d bytes, want the %d bytes sent", len(echoed), len(payload))
	}
}

func startBrowserTCPEcho(t *testing.T, ctx context.Context, browser, relayURL string) string {
	t.Helper()
	wasm := filepath.Join(t.TempDir(), "echo.wasm")
	build := exec.CommandContext(ctx, "go", "build", "-o", wasm, "./testdata/browser-tcp-echo")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=js", "GOARCH=wasm")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build browser echo: %v\n%s", err, output)
	}
	goroot, err := exec.CommandContext(ctx, "go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatalf("locate wasm_exec.js: %v", err)
	}
	wasmExec := filepath.Join(strings.TrimSpace(string(goroot)), "lib", "wasm", "wasm_exec.js")

	ready := make(chan string, 1)
	failed := make(chan string, 1)
	receive := func(result chan<- string) http.HandlerFunc {
		return func(_ http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			select {
			case result <- string(body):
			default:
			}
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, browserTCPPage)
	})
	mux.HandleFunc("GET /echo.wasm", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/wasm")
		http.ServeFile(w, r, wasm)
	})
	mux.HandleFunc("GET /wasm_exec.js", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, wasmExec)
	})
	mux.HandleFunc("POST /ready", receive(ready))
	mux.HandleFunc("POST /error", receive(failed))
	page := httptest.NewServer(mux)
	t.Cleanup(page.Close)

	logFile, err := os.Create(filepath.Join(t.TempDir(), "browser.log"))
	if err != nil {
		t.Fatalf("create browser log: %v", err)
	}
	t.Cleanup(func() { _ = logFile.Close() })
	launchSmokeBrowser(t, ctx, browser, page.URL+"/?relay="+url.QueryEscape(relayURL), logFile)

	select {
	case addr := <-ready:
		return addr
	case message := <-failed:
		t.Fatalf("browser echo failed: %s", message)
	case <-ctx.Done():
		t.Fatalf("browser did not get a TCP port: %v; browser log=%s", ctx.Err(), readBrowserLog(logFile.Name()))
	}
	return ""
}
