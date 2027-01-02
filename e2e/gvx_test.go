package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/sdk/appauth"
)

func requireGvxRuntime(t *testing.T) {
	t.Helper()
	mustRun := os.Getenv("PORTAL_REQUIRE_GVX_E2E") == "1"
	binPath, err := exec.LookPath("rungvx")
	if err != nil {
		if mustRun {
			t.Fatalf("PORTAL_REQUIRE_GVX_E2E=1 but rungvx is not in PATH: %v", err)
		}
		t.Skip("rungvx is not installed in PATH")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binPath, "system", "info", "--format", "json").Output()
	if err != nil {
		if mustRun {
			t.Fatalf("rungvx system info failed: %v", err)
		}
		t.Skipf("rungvx system info unavailable: %v", err)
	}
	var info struct {
		DefaultBackend string `json:"DefaultBackend"`
		HostLockdown   string `json:"HostLockdown"`
	}
	if err := json.Unmarshal(out, &info); err != nil {
		t.Fatalf("decode rungvx system info: %v", err)
	}
	if info.DefaultBackend == "" || info.DefaultBackend == "unavailable" || info.HostLockdown == "" || info.HostLockdown == "none" ||
		(runtime.GOOS == "windows" && !strings.EqualFold(info.DefaultBackend, "whpx")) {
		if mustRun {
			t.Fatalf("rungvx isolation backend unavailable on CI runner: %+v", info)
		}
		t.Skipf("rungvx isolation backend unavailable on host: %+v", info)
	}
}

func buildGvxGuestLinuxBinary(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(t.TempDir(), "gvx-guest-http")
	cmd := exec.CommandContext(t.Context(), "go", "build", "-trimpath", "-ldflags=-s -w", "-o", outPath, "./e2e/testdata/gvx-guest-http")
	cmd.Dir = filepath.Dir(wd)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build linux guest workload: %v\n%s", err, out)
	}
	return outPath
}

type gvxExposeProcess struct {
	cmd           *exec.Cmd
	stdin         *os.File
	records       <-chan map[string]any
	waitDone      chan struct{}
	waitErr       error
	publishedCh   <-chan string
	publishedAddr string
	stderrMu      sync.Mutex
	stderrBuf     bytes.Buffer
}

func startGvxExposeProcess(t *testing.T, portalBin string, extraEnv []string, args ...string) *gvxExposeProcess {
	t.Helper()
	stdinReader, stdinWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdoutReader, stdoutWriter, err := os.Pipe()
	if err != nil {
		stdinReader.Close()
		stdinWriter.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stdoutReader.Close() })
	stderrReader, stderrWriter, err := os.Pipe()
	if err != nil {
		stdinReader.Close()
		stdinWriter.Close()
		stdoutWriter.Close()
		t.Fatal(err)
	}

	fullArgs := append([]string{"expose", "--log-format=json", "--exit-on-stdin-eof"}, args...)
	cmd := exec.Command(portalBin, fullArgs...)
	cmd.Env = append(os.Environ(), extraEnv...)
	cmd.Stdin = stdinReader
	cmd.Stdout = stdoutWriter
	cmd.Stderr = stderrWriter

	if err := cmd.Start(); err != nil {
		stdinReader.Close()
		stdinWriter.Close()
		stdoutWriter.Close()
		stderrReader.Close()
		stderrWriter.Close()
		t.Fatal(err)
	}
	stdinReader.Close()
	stdoutWriter.Close()
	stderrWriter.Close()

	records := make(chan map[string]any, 64)
	go readLifecycleRecords(t, stdoutReader, records)

	publishedCh := make(chan string, 1)
	proc := &gvxExposeProcess{
		cmd:         cmd,
		stdin:       stdinWriter,
		records:     records,
		waitDone:    make(chan struct{}),
		publishedCh: publishedCh,
	}
	go func() {
		defer stderrReader.Close()
		reader := bufio.NewReader(stderrReader)
		sent := false
		for {
			line, readErr := reader.ReadString('\n')
			if len(line) > 0 {
				proc.stderrMu.Lock()
				proc.stderrBuf.WriteString(line)
				proc.stderrMu.Unlock()
				if !sent {
					if after, ok := strings.CutPrefix(strings.TrimSpace(line), "rungvx: publishing "); ok {
						if hostAddr, _, cutOK := strings.Cut(after, " -> "); cutOK {
							sent = true
							publishedCh <- strings.TrimSpace(hostAddr)
						}
					}
				}
			}
			if readErr != nil {
				return
			}
		}
	}()

	go func() {
		proc.waitErr = cmd.Wait()
		close(proc.waitDone)
	}()

	t.Cleanup(func() {
		_ = stdinWriter.Close()
		select {
		case <-proc.waitDone:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			<-proc.waitDone
		}
		for range records {
		}
		if t.Failed() {
			proc.stderrMu.Lock()
			t.Logf("portal expose stderr:\n%s", proc.stderrBuf.String())
			proc.stderrMu.Unlock()
		}
	})
	return proc
}

func (p *gvxExposeProcess) waitPublishedAddr(t *testing.T) string {
	t.Helper()
	if p.publishedAddr != "" {
		return p.publishedAddr
	}
	select {
	case addr := <-p.publishedCh:
		p.publishedAddr = addr
		return addr
	case <-p.waitDone:
		p.stderrMu.Lock()
		stderr := p.stderrBuf.String()
		p.stderrMu.Unlock()
		t.Fatalf("portal expose exited before rungvx published loopback port: %v\n%s", p.waitErr, stderr)
		return ""
	case <-time.After(45 * time.Second):
		t.Fatal("timed out waiting for rungvx published loopback port")
		return ""
	}
}

func waitTCPClosed(t *testing.T, addr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
		if err != nil {
			return
		}
		_ = conn.Close()
		if !time.Now().Before(deadline) {
			t.Fatalf("forwarded listener %s remained reachable after cleanup", addr)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func nonLoopbackIPv4() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() {
			continue
		}
		if ip4 := ipNet.IP.To4(); ip4 != nil && !ip4.IsUnspecified() && !ip4.IsLinkLocalUnicast() {
			return ip4.String()
		}
	}
	return ""
}

func newRelayHTTPSClient(t *testing.T, relay membershipRelay) *http.Client {
	t.Helper()
	pemBytes, err := os.ReadFile(relay.certPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatal("failed to parse relay certificate")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Jar:     jar,
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
				RootCAs:    pool,
			},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, relay.sniAddr)
			},
		},
	}
}

func TestPortalExposeGvxEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("builds portal and exercises a real rungvx sandbox")
	}
	requireGvxRuntime(t)

	portalBin := buildPortalTunnelBinary(t)
	guestBin := buildGvxGuestLinuxBinary(t)
	relay := startMembershipRelay(t, t.Context())

	hostMarker := filepath.Join(t.TempDir(), "host-secret.txt")
	if err := os.WriteFile(hostMarker, []byte("host-only"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("deny-egress-auth-and-cancel-cleanup", func(t *testing.T) {
		owner, identityPath := writeIdentity(t, "gvx-app")
		identityBefore, err := os.ReadFile(identityPath)
		if err != nil {
			t.Fatal(err)
		}

		// Inject host secrets in the parent env to prove they never leak into the guest.
		extraEnv := []string{
			"AUTH_OIDC_CLIENT_SECRET=should-not-leak",
			"CSPR_CLOUD_API_KEY=should-not-leak",
		}
		proc := startGvxExposeProcess(t, portalBin, extraEnv,
			"8080",
			"--gvx", guestBin,
			"--gvx-egress", "deny",
			"--name", "gvx-app",
			"--auth", "credential",
			"--auth-allow", "reviewer",
			"--hide",
			"--relays", relay.relayURL,
			"--discovery=false",
			"--identity-path", identityPath,
			"--",
			"-listen", ":8080",
			"-tag", "sandbox-1",
			"-host-marker", hostMarker,
		)

		forwardedAddr := proc.waitPublishedAddr(t)
		host, port, err := net.SplitHostPort(forwardedAddr)
		if err != nil || host != "127.0.0.1" {
			t.Fatalf("forwarded address = %q, want 127.0.0.1:<port>", forwardedAddr)
		}
		if lanIP := nonLoopbackIPv4(); lanIP != "" {
			if conn, dialErr := net.DialTimeout("tcp", net.JoinHostPort(lanIP, port), 400*time.Millisecond); dialErr == nil {
				_ = conn.Close()
				t.Fatalf("gvx forward bound to non-loopback interface %s:%s", lanIP, port)
			}
		}

		ready := waitLifecycleRecord(t, proc.records, func(r map[string]any) bool {
			return r["event"] == "relay_status" && r["state"] == "ready"
		}, 60*time.Second)
		publicURL, _ := ready["public_url"].(string)
		if publicURL == "" {
			t.Fatalf("ready record missing public_url: %v", ready)
		}

		// Unauthenticated request must be gated on the host by Portal visitor auth.
		anonClient := newRelayHTTPSClient(t, relay)
		anonClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		anonResp, err := anonClient.Get(publicURL + "/")
		if err != nil {
			t.Fatalf("anonymous GET %s: %v", publicURL, err)
		}
		_ = anonResp.Body.Close()
		if anonResp.StatusCode != http.StatusSeeOther {
			t.Fatalf("anonymous status = %d, want 303 redirect to Portal login", anonResp.StatusCode)
		}

		// Authenticate with a host-issued credential and verify the sandboxed app responds
		// without receiving the Portal credential header.
		parsedPublic, err := url.Parse(publicURL)
		if err != nil {
			t.Fatal(err)
		}
		cred, err := appauth.IssueCredential(owner, parsedPublic.Host, "reviewer", time.Now().UTC().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		authedClient := newRelayHTTPSClient(t, relay)
		authedGet := func(reqURL string) (*http.Response, []byte) {
			t.Helper()
			req, reqErr := http.NewRequestWithContext(t.Context(), http.MethodGet, reqURL, nil)
			if reqErr != nil {
				t.Fatal(reqErr)
			}
			req.Header.Set("X-Portal-Access-Credential", cred)
			res, doErr := authedClient.Do(req)
			if doErr != nil {
				t.Fatalf("authenticated GET %s: %v", reqURL, doErr)
			}
			payload, readErr := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if readErr != nil {
				t.Fatalf("read body %s: %v", reqURL, readErr)
			}
			return res, payload
		}
		resp, body := authedGet(publicURL + "/")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("authenticated GET status=%d body=%q", resp.StatusCode, body)
		}
		var status struct {
			Marker          string `json:"marker"`
			Tag             string `json:"tag"`
			HasIdentityJSON bool   `json:"has_identity_json"`
			HasAuthSecret   bool   `json:"has_auth_secret"`
			HasHostMarker   bool   `json:"has_host_marker"`
		}
		if err := json.Unmarshal(body, &status); err != nil {
			t.Fatalf("decode guest status %q: %v", body, err)
		}
		if status.Marker != "portal-gvx-e2e-ok" || status.Tag != "sandbox-1" {
			t.Fatalf("unexpected guest payload: %+v", status)
		}
		if status.HasIdentityJSON || status.HasAuthSecret || status.HasHostMarker {
			t.Fatalf("host secrets or files leaked into guest: %+v", status)
		}

		// Verify --gvx-egress=deny blocks guest outbound internet, LAN/gateway, and DNS
		// while preserving the host-to-guest service forward.
		for _, probePath := range []string{
			"/probe-tcp?addr=1.1.1.1:80",
			"/probe-tcp?addr=10.0.2.2:80",
			"/probe-dns",
		} {
			probeResp, probeBody := authedGet(publicURL + probePath)
			if probeResp.StatusCode != http.StatusOK || string(probeBody) != "blocked" {
				t.Fatalf("probe %s = %d %q, want 200 blocked", probePath, probeResp.StatusCode, probeBody)
			}
		}

		// Close caller stdin to cancel exposure; verify tunnel unregisters, forwarded
		// loopback listener closes, and host identity file stays intact.
		if err := proc.stdin.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-proc.waitDone:
			if proc.waitErr != nil {
				t.Fatalf("portal expose exit on cancellation = %v, want nil", proc.waitErr)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("portal expose did not exit after stdin cancellation")
		}
		waitTCPClosed(t, forwardedAddr, 10*time.Second)
		if _, served := tenantGet(relay.sniAddr, relay.certPath, publicURL); served {
			t.Fatal("tunnel still served on relay after cancellation")
		}
		identityAfter, err := os.ReadFile(identityPath)
		if err != nil || !bytes.Equal(identityBefore, identityAfter) {
			t.Fatalf("host identity file was modified or lost: err=%v", err)
		}
		if loaded, err := identity.LoadExisting(identityPath, ""); err != nil || loaded.Address != owner.Address {
			t.Fatalf("reloaded identity = %+v, %v; want %s", loaded, err, owner.Address)
		}
	})

	t.Run("guest-exit-stops-publishing", func(t *testing.T) {
		_, identityPath := writeIdentity(t, "gvx-quit")
		proc := startGvxExposeProcess(t, portalBin, nil,
			"8080",
			"--gvx", guestBin,
			"--name", "gvx-quit",
			"--relays", relay.relayURL,
			"--discovery=false",
			"--identity-path", identityPath,
			"--",
			"-listen", ":8080",
		)
		forwardedAddr := proc.waitPublishedAddr(t)
		ready := waitLifecycleRecord(t, proc.records, func(r map[string]any) bool {
			return r["event"] == "relay_status" && r["state"] == "ready"
		}, 60*time.Second)
		publicURL, _ := ready["public_url"].(string)

		client := newRelayHTTPSClient(t, relay)
		quitResp, err := client.Post(publicURL+"/quit", "text/plain", nil)
		if err != nil {
			t.Fatalf("POST /quit: %v", err)
		}
		_ = quitResp.Body.Close()

		select {
		case <-proc.waitDone:
			if proc.waitErr != nil {
				t.Fatalf("clean guest exit returned error: %v", proc.waitErr)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("portal expose did not stop after guest exited")
		}
		waitTCPClosed(t, forwardedAddr, 10*time.Second)
		if _, served := tenantGet(relay.sniAddr, relay.certPath, publicURL); served {
			t.Fatal("tunnel still served after guest exited")
		}
	})

	t.Run("failed-startup-leaves-no-listener", func(t *testing.T) {
		_, identityPath := writeIdentity(t, "gvx-fail")
		proc := startGvxExposeProcess(t, portalBin, nil,
			"8080",
			"--gvx", guestBin,
			"--name", "gvx-fail",
			"--relays", relay.relayURL,
			"--discovery=false",
			"--identity-path", identityPath,
			"--",
			"-mode", "fail-startup",
		)

		select {
		case <-proc.waitDone:
			if proc.waitErr == nil {
				t.Fatal("failed guest startup exited 0, want nonzero error")
			}
			var typedExit *exec.ExitError
			if !errors.As(proc.waitErr, &typedExit) || typedExit.ExitCode() <= 0 {
				t.Fatalf("unexpected exit error: %v", proc.waitErr)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("portal expose hung on failed guest startup")
		}

		select {
		case addr := <-proc.publishedCh:
			waitTCPClosed(t, addr, 10*time.Second)
		default:
		}
		for r := range proc.records {
			if r["event"] == "relay_status" && r["state"] == "ready" {
				t.Fatalf("failed guest startup published ready relay URL: %v", r)
			}
		}
	})
}
