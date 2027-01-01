package installer

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRelayScriptShell(t *testing.T) {
	script, filename, contentType, err := RelayScript("https://relay.example.com", false)
	if err != nil {
		t.Fatalf("RelayScript failed: %v", err)
	}
	if filename != "install.sh" {
		t.Errorf("expected install.sh, got %q", filename)
	}
	if contentType != "text/x-shellscript" {
		t.Errorf("expected text/x-shellscript, got %q", contentType)
	}
	if strings.Contains(script, "\r") {
		t.Errorf("expected shell script to contain no carriage returns (\\r), but found one")
	}
	if !strings.Contains(script, "BASE_URL='https://relay.example.com'") {
		t.Errorf("expected script to contain BASE_URL override")
	}
}

func TestRelayShellScriptLineEndings(t *testing.T) {
	const script = "#!/usr/bin/env sh\nset -eu\necho hello\n"
	const expected = "#!/usr/bin/env sh\n" +
		"BASE_URL='https://relay.example.com'\n" +
		"RELAY_URL='https://relay.example.com'\n" +
		"BIN_PATH_PREFIX='api/install/bin'\n" +
		"set -eu\necho hello\n"
	for _, tc := range []struct {
		name, newline string
	}{
		{"LF", "\n"},
		{"CRLF", "\r\n"},
		{"CR", "\r"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := strings.ReplaceAll(script, "\n", tc.newline)
			result := relayShellScript("https://relay.example.com", input)
			if result != expected {
				t.Errorf("normalized script = %q, want %q", result, expected)
			}
		})
	}
}

func TestRelayScript_PowerShell(t *testing.T) {
	script, filename, contentType, err := RelayScript("https://relay.example.com", true)
	if err != nil {
		t.Fatalf("RelayScript failed: %v", err)
	}
	if filename != "install.ps1" {
		t.Errorf("expected install.ps1, got %q", filename)
	}
	if contentType != "text/plain; charset=utf-8" {
		t.Errorf("expected text/plain; charset=utf-8, got %q", contentType)
	}
	if !strings.Contains(script, "$env:BASE_URL = 'https://relay.example.com'") {
		t.Errorf("expected powershell script to contain BASE_URL override")
	}
}

func TestRelayScript_EmptyPortalURL(t *testing.T) {
	_, _, _, err := RelayScript("   ", false)
	if !errors.Is(err, errPortalURLIsRequired) {
		t.Errorf("expected errPortalURLIsRequired, got %v", err)
	}
}

func TestAssetFilenameWASMArtifacts(t *testing.T) {
	for slug, want := range map[string]string{
		"js-wasm":    "portal-js-wasm.wasm",
		"js-sockets": "portal-sockets.js",
		"wasm-exec":  "wasm_exec.js",
	} {
		got, ok := AssetFilename(slug)
		if !ok || got != want {
			t.Fatalf("AssetFilename(%q) = (%q, %v), want (%q, true)", slug, got, ok, want)
		}
	}
}

func TestVerifyUpdateChecksumValidation(t *testing.T) {
	validHex := strings.Repeat("ab", 32)
	got, err := parseVerifyUpdateChecksumExpected([]byte(validHex + "  portal-linux-amd64\n"))
	if err != nil || got != validHex {
		t.Fatalf("parseVerifyUpdateChecksumExpected(valid) = %q, %v; want %q, nil", got, err, validHex)
	}
	for _, bad := range []string{
		"",
		"short",
		strings.Repeat("zz", 32) + "  portal-linux-amd64",
	} {
		if _, err := parseVerifyUpdateChecksumExpected([]byte(bad)); err == nil {
			t.Fatalf("parseVerifyUpdateChecksumExpected(%q) unexpectedly succeeded", bad)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", (64<<10)+10)))
	}))
	defer srv.Close()
	if _, err := fetchVerifyUpdateChecksumBody(srv.URL); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("fetchVerifyUpdateChecksumBody(oversized) = %v, want size limit error", err)
	}
}

func TestPowerShellDownloadLoopbackTLSAndRedirectSafety(t *testing.T) {
	shellName := "pwsh"
	if runtime.GOOS == "windows" {
		if _, err := exec.LookPath("powershell.exe"); err == nil {
			shellName = "powershell.exe"
		}
	}
	shellPath, err := exec.LookPath(shellName)
	if err != nil {
		t.Skip("PowerShell runtime not available")
	}

	functionsOnly, _, ok := strings.Cut(installPowerShellScript, "\n$WorkDir = $null")
	if !ok {
		functionsOnly, _, ok = strings.Cut(strings.ReplaceAll(installPowerShellScript, "\r\n", "\n"), "\n$WorkDir = $null")
	}
	if !ok {
		t.Fatal("could not isolate download helpers in install.ps1")
	}

	payload := []byte("MZ\x90\x00\xff\xfeportal-test-binary")
	sum := sha256.Sum256(payload)
	expectedHex := hex.EncodeToString(sum[:])

	cleartext := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer cleartext.Close()

	var tlsTarget *httptest.Server
	tlsTarget = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect-https":
			http.Redirect(w, r, tlsTarget.URL+"/bin", http.StatusTemporaryRedirect)
		case "/redirect-http":
			http.Redirect(w, r, cleartext.URL+"/bin", http.StatusTemporaryRedirect)
		case "/bin":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write(payload)
		case "/sha":
			_, _ = fmt.Fprintf(w, "%s  portal.exe\n", expectedHex)
		default:
			http.NotFound(w, r)
		}
	}))
	defer tlsTarget.Close()

	dir := t.TempDir()
	helperFile := filepath.Join(dir, "helpers.ps1")
	if err := os.WriteFile(helperFile, []byte(functionsOnly), 0o600); err != nil {
		t.Fatal(err)
	}

	outBin := filepath.Join(dir, "portal.exe")
	runPS := func(code string) (string, error) {
		cmd := exec.Command(shellPath, "-NoProfile", "-NonInteractive", "-Command", code)
		out, runErr := cmd.CombinedOutput()
		return string(out), runErr
	}

	okCmd := fmt.Sprintf(". %q; Invoke-PortalDownload -Uri %q -OutFile %q; $r = Invoke-PortalDownload -Uri %q -OutFile ''; if ($r.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($r.Content) } else { [string]$r.Content }",
		helperFile, tlsTarget.URL+"/redirect-https", outBin, tlsTarget.URL+"/sha")
	out, err := runPS(okCmd)
	if err != nil {
		t.Fatalf("self-signed loopback HTTPS redirect download failed: %v\n%s", err, out)
	}
	gotBytes, err := os.ReadFile(outBin)
	if err != nil {
		t.Fatal(err)
	}
	gotSum := sha256.Sum256(gotBytes)
	if hex.EncodeToString(gotSum[:]) != expectedHex {
		t.Fatalf("downloaded binary sha256 = %x, want %s", gotSum, expectedHex)
	}
	if !strings.Contains(out, expectedHex) {
		t.Fatalf("checksum output = %q, want %q", out, expectedHex)
	}

	downgradeCmd := fmt.Sprintf(". %q; Invoke-PortalDownload -Uri %q -OutFile %q",
		helperFile, tlsTarget.URL+"/redirect-http", filepath.Join(dir, "downgrade.exe"))
	if out, err := runPS(downgradeCmd); err == nil {
		t.Fatalf("HTTPS -> HTTP downgrade redirect unexpectedly succeeded:\n%s", out)
	}
}
