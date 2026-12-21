package installer

import (
	"crypto/sha256"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/gosuda/portal-tunnel/v2/types"
)

func TestNativeInstallerChecksNamedPublisherChecksum(t *testing.T) {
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
}
