package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func startProtocolRuntime(t *testing.T, protocol, target string) *Runtime {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	runtime, err := Start(ctx, Config{
		Protocol: protocol, Name: "target", IdentityPath: filepath.Join(t.TempDir(), "identity.json"),
		RelayURLs: []string{"https://127.0.0.1:1"}, Discovery: new(false),
		TargetAddr: target,
	})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = runtime.Close()
	})
	return runtime
}

func useDefaultTransport(t *testing.T, transport http.RoundTripper) {
	t.Helper()
	previous := http.DefaultTransport
	http.DefaultTransport = transport
	t.Cleanup(func() { http.DefaultTransport = previous })
}

func TestHTTPSTargetReachesTLSUpstream(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "tls upstream")
	}))
	t.Cleanup(upstream.Close)
	useDefaultTransport(t, upstream.Client().Transport)

	runtime := startProtocolRuntime(t, "", upstream.URL)
	if runtime.handler == nil {
		t.Fatal("https target is proxied as raw TCP, want the HTTP gateway")
	}
	recorder := httptest.NewRecorder()
	runtime.handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "https://app.example/", nil))
	if recorder.Code != http.StatusOK || recorder.Body.String() != "tls upstream" {
		t.Fatalf("response = %d %q, want 200 from the TLS upstream", recorder.Code, recorder.Body.String())
	}
}

func TestHTTPSTargetWithoutPortDialsPort443(t *testing.T) {
	dialed := make(chan string, 1)
	useDefaultTransport(t, &http.Transport{
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			select {
			case dialed <- addr:
			default:
			}
			return nil, errors.New("test dial refused")
		},
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	})

	runtime := startProtocolRuntime(t, "", "https://localhost")
	if runtime.handler == nil {
		t.Fatal("https target is proxied as raw TCP, want the HTTP gateway")
	}
	runtime.handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://app.example/", nil))
	select {
	case addr := <-dialed:
		if addr != "localhost:443" {
			t.Fatalf("dialed %q, want localhost:443", addr)
		}
	default:
		t.Fatal("upstream was never dialed")
	}
}

func TestProtocolSelectsGatewayOrRawRuntime(t *testing.T) {
	if startProtocolRuntime(t, "", "3000").handler == nil {
		t.Fatal("default protocol did not build the HTTP gateway")
	}
	if startProtocolRuntime(t, ProtocolTCP, "25565").handler != nil {
		t.Fatal("raw TCP protocol unexpectedly built an HTTP gateway")
	}
}

func TestTargetURLRejectsCredentials(t *testing.T) {
	for _, target := range []string{"https://user:secret@localhost:8443", "http://user@localhost:3000"} {
		if _, err := (Config{TargetAddr: target}).Resolve(); err == nil {
			t.Fatalf("Resolve() with target %q succeeded, want credentials rejected", target)
		}
	}
}
