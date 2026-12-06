package e2e_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/installer"
	"github.com/gosuda/portal-tunnel/v2/types"
)

// Exercise the documented launcher and the real Unix installer in a private install directory.
func TestVerifiedRelayInstall(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("this end-to-end installation uses a private Unix PATH")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("verified mirror installation requires Python 3")
	}
	tag := types.ReleaseVersion
	slug := runtime.GOOS + "-" + runtime.GOARCH
	binary, ok := installer.AssetFilename(slug)
	if !ok {
		t.Skip("no release asset for this platform")
	}
	script, name, _ := installer.Script(false)
	published := []byte("release artifact")
	type asset struct {
		Name   string `json:"name"`
		Size   int    `json:"size"`
		Digest string `json:"digest"`
	}
	entry := func(name string, data []byte) asset {
		return asset{name, len(data), fmt.Sprintf("sha256:%x", sha256.Sum256(data))}
	}
	for _, tc := range []struct {
		name   string
		accept bool
	}{
		{"relay mirror", true},
		{"offline directory", true},
		{"tampered installer", false},
		{"tampered binary and forged relay checksum", false},
		{"wrong release", false},
		{"wrong platform", false},
		{"unavailable publisher metadata", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			mirror := t.TempDir()
			target := filepath.Join(work, "portal")
			write := func(path string, data []byte, mode os.FileMode) {
				t.Helper()
				if err := os.WriteFile(path, data, mode); err != nil {
					t.Fatal(err)
				}
			}
			write(target, []byte("original"), 0700)
			t.Setenv("HOME", work)
			t.Setenv("PATH", work+string(os.PathListSeparator)+os.Getenv("PATH"))
			meta := struct {
				Tag    string  `json:"tag_name"`
				Assets []asset `json:"assets"`
			}{tag, []asset{entry(name, []byte(script)), entry(binary, published)}}
			scriptBytes, binaryBytes := []byte(script), published
			switch tc.name {
			case "tampered installer":
				// Equivalent shell behavior, different published bytes.
				scriptBytes = []byte(strings.Replace(script, "set -eu", "set -ue", 1))
			case "tampered binary and forged relay checksum":
				binaryBytes = []byte("altered artifact")
			case "wrong release":
				meta.Tag = "v0.0.0"
			case "wrong platform":
				meta.Assets[1].Name = "portal-other-arch"
			}
			write(filepath.Join(mirror, name), scriptBytes, 0600)
			write(filepath.Join(mirror, binary), binaryBytes, 0600)
			write(filepath.Join(mirror, binary+".sha256"), fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(binaryBytes), binary), 0600)
			metadata := filepath.Join(work, "release.json")
			if tc.name != "unavailable publisher metadata" {
				data, err := json.Marshal(meta)
				if err != nil {
					t.Fatal(err)
				}
				write(metadata, data, 0600)
			}
			source := mirror
			if tc.name != "offline directory" {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Query().Get("version") != tag {
						http.Error(w, "release tag required", http.StatusConflict)
						return
					}
					switch r.URL.Path {
					case "/api/install.sh":
						_, _ = w.Write(scriptBytes)
					case "/api/install/bin/" + slug:
						_, _ = w.Write(binaryBytes)
					case "/api/install/bin/" + slug + ".sha256":
						_, _ = fmt.Fprintf(w, "%x  %s\n", sha256.Sum256(binaryBytes), binary)
					default:
						http.NotFound(w, r)
					}
				}))
				t.Cleanup(server.Close)
				source = server.URL
			}
			cmd := exec.CommandContext(t.Context(), python, "../cmd/portal-tunnel/installer/install_from_relay.py",
				"--version", tag, "--metadata", metadata, source)
			output, err := cmd.CombinedOutput()
			if (err == nil) != tc.accept {
				t.Fatalf("install: %v\n%s", err, output)
			}
			want := "original"
			if tc.accept {
				want = string(published)
			}
			got, err := os.ReadFile(target)
			if err != nil || string(got) != want {
				t.Fatalf("installed file = %q, %v; want %q", got, err, want)
			}
		})
	}
}
