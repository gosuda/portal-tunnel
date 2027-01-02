package installer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gosuda/portal-tunnel/v2/types"
)

func TestNativeInstallerChecksNamedPublisherChecksum(t *testing.T) {
	for _, isWin := range []bool{false, true} {
		rendered, renderedName, _ := Script(isWin)
		if !strings.Contains(rendered, types.ReleaseVersion) || strings.Contains(rendered, "@PORTAL_VERSION@") {
			t.Fatalf("%s did not embed %s cleanly", renderedName, types.ReleaseVersion)
		}
		if !strings.Contains(rendered, types.OfficialReleaseBaseURL) || strings.Contains(rendered, "@PORTAL_RELEASE_BASE_URL@") {
			t.Fatalf("%s did not embed %s cleanly", renderedName, types.OfficialReleaseBaseURL)
		}
		if !isWin && strings.Contains(rendered, "\r") {
			t.Fatalf("%s contains carriage returns", renderedName)
		}
	}
	binary, ok := AssetFilename(runtime.GOOS + "-" + runtime.GOARCH)
	if !ok {
		t.Skip("no native release for this platform")
	}
	windows := runtime.GOOS == "windows"
	script, name, _ := Script(windows)
	work := t.TempDir()
	installer := filepath.Join(work, name)
	source := filepath.Join(work, binary)
	checksums := filepath.Join(work, types.ReleaseVersion)
	if err := os.Mkdir(checksums, 0700); err != nil {
		t.Fatal(err)
	}
	sidecar := filepath.Join(checksums, binary+".sha256")
	payload := []byte("published binary")
	for path, data := range map[string][]byte{installer: []byte(script), source: payload} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	fileURL := func(path string) string {
		path = filepath.ToSlash(path)
		if windows {
			path = "/" + path
		}
		return (&url.URL{Scheme: "file", Path: path}).String()
	}

	t.Setenv("PORTAL_INSTALL_VERSION", types.ReleaseVersion)
	t.Setenv("BIN_URL", fileURL(source))
	t.Setenv("CHECKSUM_URL", fileURL(sidecar))
	t.Setenv("HOME", work)
	t.Setenv("LOCALAPPDATA", work)
	t.Setenv("PATH", work+string(os.PathListSeparator)+os.Getenv("PATH"))
	// If verification regresses, even the Windows installer must stop before modifying the user PATH.
	if windows {
		emptyModules := filepath.Join(work, "empty-ps-modules")
		if err := os.Mkdir(emptyModules, 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PSModulePath", emptyModules)
		if err := os.WriteFile(filepath.Join(work, "portal"), []byte("not a directory"), 0600); err != nil {
			t.Fatal(err)
		}
	} else if err := os.WriteFile(filepath.Join(work, "portal"), []byte("original"), 0700); err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T) ([]byte, error) {
		t.Helper()
		var cmd *exec.Cmd
		if windows {
			cmd = exec.CommandContext(t.Context(), "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", installer)
		} else {
			cmd = exec.CommandContext(t.Context(), "/bin/sh", installer)
		}
		return cmd.CombinedOutput()
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(payload))
	for _, tc := range []struct {
		name, checksum, rejection string
	}{
		{"wrong filename", digest + "  other-platform\n", "Expected a SHA-256 checksum"},
		{"wrong digest", fmt.Sprintf("%064x  %s\n", 0, binary), "Checksum mismatch"},
		{"ambiguous records", digest + "  " + binary + "\n" + digest + "  " + binary + "\n", "Expected a SHA-256 checksum"},
		{"unavailable checksum", "", "missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.checksum == "" {
				t.Setenv("CHECKSUM_URL", fileURL(filepath.Join(work, "missing", types.ReleaseVersion, binary+".sha256")))
			} else if err := os.WriteFile(sidecar, []byte(tc.checksum), 0600); err != nil {
				t.Fatal(err)
			}
			output, err := run(t)
			if err == nil {
				t.Fatalf("installed with %s: %s", tc.name, output)
			}
			if !strings.Contains(string(output), tc.rejection) {
				t.Fatalf("installer failed before checking %s: %s", tc.name, output)
			}
			if !windows {
				got, err := os.ReadFile(filepath.Join(work, "portal"))
				if err != nil || string(got) != "original" {
					t.Fatalf("previous installation changed: %q, %v", got, err)
				}
			}
		})
	}
	t.Run("percent-encoded plus tag", func(t *testing.T) {
		tag := types.ReleaseVersion + "+build.1"
		dir := filepath.Join(work, tag)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		encoded := filepath.Join(dir, binary+".sha256")
		if err := os.WriteFile(encoded, fmt.Appendf(nil, "%064x  %s\n", 0, binary), 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PORTAL_INSTALL_VERSION", tag)
		t.Setenv("CHECKSUM_URL", strings.ReplaceAll(fileURL(encoded), "+", "%2B"))
		output, err := run(t)
		if err == nil || !strings.Contains(string(output), "Checksum mismatch") {
			t.Fatalf("expected checksum mismatch for percent-encoded plus tag, got err=%v: %s", err, output)
		}
	})
	t.Run("untrusted checksum URL", func(t *testing.T) {
		t.Setenv("PORTAL_INSTALL_VERSION", "")
		t.Setenv("CHECKSUM_URL", "https://127.0.0.1:1/"+types.ReleaseVersion+"/"+binary+".sha256")
		output, err := run(t)
		if err == nil || !strings.Contains(string(output), "Use the tagged publisher checksum") {
			t.Fatalf("expected untrusted checksum URL rejection, got err=%v: %s", err, output)
		}
	})
	t.Run("default checksum uses publisher", func(t *testing.T) {
		if err := os.WriteFile(source+".sha256", []byte(digest+"  "+binary+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		wantPath := "/download/" + types.ReleaseVersion + "/" + binary + ".sha256"
		var publisherHits atomic.Int32
		publisher := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != wantPath {
				http.NotFound(w, r)
				return
			}
			publisherHits.Add(1)
			_, _ = fmt.Fprintf(w, "%064x  %s\n", 0, binary)
		}))
		defer publisher.Close()

		caPath := filepath.Join(work, "publisher-ca.pem")
		caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: publisher.Certificate().Raw})
		if err := os.WriteFile(caPath, caPEM, 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("CURL_CA_BUNDLE", caPath)
		t.Setenv("SSL_CERT_FILE", caPath)
		t.Setenv("PORTAL_INSTALL_VERSION", "")
		t.Setenv("PORTAL_RELEASE_BASE_URL", publisher.URL)
		t.Setenv("BASE_URL", strings.TrimSuffix(fileURL(source), "/"+binary))
		t.Setenv("BIN_URL", "")
		t.Setenv("CHECKSUM_URL", "")
		output, err := run(t)
		if err == nil || !strings.Contains(string(output), "Checksum mismatch") {
			t.Fatalf("expected checksum mismatch from publisher checksum, got err=%v: %s", err, output)
		}
		if got := publisherHits.Load(); got != 1 {
			t.Fatalf("publisher checksum hits = %d, want 1 (path %s)", got, wantPath)
		}
	})
}

func TestInstallShRejectsNonHTTPSReleaseBaseURL(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("install.sh is the Unix installer")
	}
	script, name, _ := Script(false)
	work := t.TempDir()
	installer := filepath.Join(work, name)
	if err := os.WriteFile(installer, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PORTAL_INSTALL_VERSION", types.ReleaseVersion)
	t.Setenv("HOME", work)
	t.Setenv("PATH", work+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(work, "portal"), []byte("original"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, publisher := range []string{
		"http://example.invalid/releases",
		"ftp://example.invalid/releases",
		"example.invalid/releases",
	} {
		t.Run(publisher, func(t *testing.T) {
			t.Setenv("PORTAL_RELEASE_BASE_URL", publisher)
			cmd := exec.CommandContext(t.Context(), "/bin/sh", installer)
			output, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("accepted non-HTTPS PORTAL_RELEASE_BASE_URL %q: %s", publisher, output)
			}
			if !strings.Contains(string(output), "PORTAL_RELEASE_BASE_URL must be an HTTPS release publisher.") {
				t.Fatalf("installer failed before rejecting non-HTTPS publisher %q: %s", publisher, output)
			}
			got, readErr := os.ReadFile(filepath.Join(work, "portal"))
			if readErr != nil || string(got) != "original" {
				t.Fatalf("previous installation changed: %q, %v", got, readErr)
			}
		})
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

	psScript, _, _ := Script(true)
	functionsOnly, _, ok := strings.Cut(psScript, "\n$WorkDir = $null")
	if !ok {
		functionsOnly, _, ok = strings.Cut(strings.ReplaceAll(psScript, "\r\n", "\n"), "\n$WorkDir = $null")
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
