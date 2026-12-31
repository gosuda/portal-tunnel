package e2e_test

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/types"
)

func writeIdentity(t *testing.T, name string) (types.Identity, string) {
	t.Helper()
	owner, err := identity.Generate(name)
	if err != nil {
		t.Fatal(err)
	}
	data, err := identity.Marshal(owner)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "identity.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return owner, path
}

// exposeArgs and agentArgs are the two portal commands that run the tunnel of
// config, which has a certificate of its own.
func exposeArgs(_ *testing.T, config tunnel.Config) []string {
	return []string{
		"expose", "--name", config.Name, "--identity-path", config.IdentityPath, "--relays", config.RelayURLs[0], "--discovery=false",
		"--tls-cert", config.TLSCert, "--tls-key", config.TLSKey, "--tls-monitor-state-dir", config.TLSMonitorStateDir,
		"--tls-monitor-baseline", config.TLSMonitorBaseline, "--tls-monitor-dns-resolver", config.TLSMonitorDNSResolver, config.TargetAddr,
	}
}

func agentArgs(t *testing.T, config tunnel.Config) []string {
	return []string{"agent", "run", "--foreground", "--config", writeAgentConfig(t, t.TempDir(), config)}
}

// runPortal runs the portal command until the test ends; the returned output is
// complete then. The command trusts the certificates in certFile. It reaches
// every HTTPS host except localhost through a proxy, which leads to serverAddr.
func runPortal(t *testing.T, portalBin, serverAddr, certFile string, args ...string) *bytes.Buffer {
	t.Helper()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstream, err := net.Dial("tcp", serverAddr)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		client, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("hijack proxy connection: %v", err)
			return
		}
		defer client.Close()
		_, _ = io.WriteString(client, "HTTP/1.1 200 OK\r\n\r\n")
		go func() {
			_, _ = io.Copy(upstream, client)
			_ = upstream.Close()
		}()
		_, _ = io.Copy(client, upstream)
	}))
	t.Cleanup(proxy.Close)
	output := new(bytes.Buffer)
	cmd := exec.Command(portalBin, args...)
	var cleanEnv []string
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		switch strings.ToUpper(key) {
		case "NO_PROXY", "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "SSL_CERT_FILE":
			continue
		}
		cleanEnv = append(cleanEnv, entry)
	}
	cmd.Env = append(cleanEnv, "HTTPS_PROXY="+proxy.URL, "SSL_CERT_FILE="+certFile)
	cmd.SysProcAttr = portalCommandSysProcAttr()
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = interruptPortalCommand(cmd)
		kill := time.AfterFunc(15*time.Second, func() { _ = cmd.Process.Kill() })
		defer kill.Stop()
		if err := cmd.Wait(); err != nil {
			t.Errorf("stop portal %s: %v", args[0], err)
		}
		if t.Failed() {
			t.Log(output.String())
		}
	})
	return output
}
