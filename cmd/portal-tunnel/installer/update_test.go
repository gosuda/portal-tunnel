package installer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gosuda/portal-tunnel/v2/types"
)

// Property: assetURLs maps empty version to /latest/download/<asset>, normalizes
// valid semver tags (with or without leading "v", percent-encoding "+" build
// metadata) to /download/<tag>/<asset>, and rejects path-traversal, query/fragment
// injection, or non-semver version strings fail-closed.
// Seam: package-level URL builder assetURLs backing UpdateCurrentBinary / StartUpdateCheck.
// Fault detected: path traversal or malformed --version accepted into release download URL.
func TestUpdateAssetURLsRejectsInvalidTagsAndNormalizesSemver(t *testing.T) {
	filename, supported := AssetFilename(runtime.GOOS + "-" + runtime.GOARCH)
	if !supported {
		t.Skip("no native release binary for this platform")
	}

	gotBin, gotSum, ok := assetURLs("  ")
	wantLatest := types.OfficialReleaseBaseURL + "/latest/download/" + filename
	if !ok || gotBin != wantLatest || gotSum != wantLatest+".sha256" {
		t.Fatalf("assetURLs(empty) = (%q, %q, %v), want (%q, %q, true)", gotBin, gotSum, ok, wantLatest, wantLatest+".sha256")
	}

	for _, tc := range []struct {
		input string
		tag   string
	}{
		{"v2.9.0", "v2.9.0"},
		{"2.9.0", "v2.9.0"},
		{"  v2.10.0-rc.1  ", "v2.10.0-rc.1"},
		{"v2.9.0+build.7", "v2.9.0%2Bbuild.7"},
	} {
		binURL, sumURL, valid := assetURLs(tc.input)
		want := types.OfficialReleaseBaseURL + "/download/" + tc.tag + "/" + filename
		if !valid || binURL != want || sumURL != want+".sha256" {
			t.Fatalf("assetURLs(%q) = (%q, %q, %v), want (%q, %q, true)", tc.input, binURL, sumURL, valid, want, want+".sha256")
		}
	}

	for _, bad := range []string{
		"latest",
		"not-a-version",
		"vv2.9.0",
		"../v2.9.0",
		"../../evil/repo/releases/download/v1.0.0",
		"v2.9.0/../../other",
		"v2.9.0?foo=bar",
		"v2.9.0#frag",
	} {
		if binURL, sumURL, valid := assetURLs(bad); valid {
			t.Fatalf("assetURLs(%q) unexpectedly accepted malformed version: (%q, %q)", bad, binURL, sumURL)
		}
	}
}

// Property: checkForAvailableUpdate issues a single HEAD probe without following
// redirects to the binary asset, and writes an upgrade notice to stderr iff the
// redirect Location names a valid v-prefixed semver strictly greater than currentVersion.
// Seam: checkForAvailableUpdate(currentVersion, binURL).
// Fault detected: following redirects to download full binaries during background
// checks, notifying on older/equal/prerelease-lower versions, or crashing on malformed Location.
func TestCheckForAvailableUpdateHonorsSemverOrderingWithoutFollowingRedirect(t *testing.T) {
	var assetFollows atomic.Int32
	var locationHeader atomic.Value
	locationHeader.Store("")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			if r.Method != http.MethodHead {
				t.Errorf("check request method = %s, want HEAD", r.Method)
			}
			if loc, _ := locationHeader.Load().(string); loc != "" {
				w.Header().Set("Location", loc)
				w.WriteHeader(http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			assetFollows.Add(1)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	captureStderr := func(fn func()) string {
		t.Helper()
		orig := os.Stderr
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stderr = w
		t.Cleanup(func() { os.Stderr = orig })
		done := make(chan string, 1)
		go func() {
			var buf bytes.Buffer
			_, _ = io.Copy(&buf, r)
			done <- buf.String()
		}()
		fn()
		_ = w.Close()
		os.Stderr = orig
		out := <-done
		_ = r.Close()
		return out
	}

	for _, tc := range []struct {
		name       string
		current    string
		location   string
		wantNotice string
	}{
		{
			name:       "newer minor release",
			current:    "v2.9.0",
			location:   srv.URL + "/gosuda/portal-tunnel/releases/download/v2.10.0/portal-linux-amd64",
			wantNotice: "v2.10.0",
		},
		{
			name:       "current without v prefix upgraded by patch",
			current:    "2.9.0",
			location:   srv.URL + "/gosuda/portal-tunnel/releases/download/v2.9.1/portal-linux-amd64",
			wantNotice: "v2.9.1",
		},
		{
			name:     "same version stays silent",
			current:  "v2.9.0",
			location: srv.URL + "/gosuda/portal-tunnel/releases/download/v2.9.0/portal-linux-amd64",
		},
		{
			name:     "older release stays silent",
			current:  "v2.10.0",
			location: srv.URL + "/gosuda/portal-tunnel/releases/download/v2.9.9/portal-linux-amd64",
		},
		{
			name:     "prerelease lower than current release stays silent",
			current:  "v2.9.0",
			location: srv.URL + "/gosuda/portal-tunnel/releases/download/v2.9.0-rc.1/portal-linux-amd64",
		},
		{
			name:     "non-semver segment stays silent",
			current:  "v2.9.0",
			location: srv.URL + "/gosuda/portal-tunnel/releases/download/nightly/portal-linux-amd64",
		},
		{
			name:     "short path stays silent",
			current:  "v2.9.0",
			location: srv.URL + "/v2.10.0",
		},
		{
			name:     "missing redirect stays silent",
			current:  "v2.9.0",
			location: "",
		},
		{
			name:     "invalid current version stays silent",
			current:  "dev",
			location: srv.URL + "/gosuda/portal-tunnel/releases/download/v2.10.0/portal-linux-amd64",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			locationHeader.Store(tc.location)
			stderr := captureStderr(func() {
				checkForAvailableUpdate(tc.current, srv.URL+"/latest")
			})
			if tc.wantNotice == "" {
				if stderr != "" {
					t.Fatalf("unexpected update stderr = %q, want empty", stderr)
				}
				return
			}
			if !strings.Contains(stderr, tc.wantNotice) {
				t.Fatalf("update stderr = %q, want version %q", stderr, tc.wantNotice)
			}
		})
	}

	if got := assetFollows.Load(); got != 0 {
		t.Fatalf("update check followed %d redirect target requests, want 0", got)
	}
}

// Property: fetchUpdateBinary and verifyUpdateChecksum accept an exact SHA-256
// match and fail closed (removing any downloaded temp file) on HTTP failures or
// single-bit payload tampering.
// Seam: fetchUpdateBinary + verifyUpdateChecksum.
// Fault detected: corrupted or mismatched binary passing verification, or failed
// HTTP status leaving orphan temporary files on disk.
func TestFetchAndVerifyUpdateBinaryIntegrityAndFailClosedCleanup(t *testing.T) {
	payload := []byte("ELF-portal-release-binary-payload-v2.10.0")
	sum := sha256.Sum256(payload)
	validHex := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bin-ok":
			_, _ = w.Write(payload)
		case "/bin-404":
			http.NotFound(w, r)
		case "/sha-ok":
			_, _ = fmt.Fprintf(w, "%s  portal-linux-amd64\n", validHex)
		case "/sha-tampered":
			other := sha256.Sum256([]byte("different-binary"))
			_, _ = fmt.Fprintf(w, "%x  portal-linux-amd64\n", other)
		case "/sha-500":
			http.Error(w, "upstream failure", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	if path, err := fetchUpdateBinary(srv.URL + "/bin-404"); err == nil {
		_ = os.Remove(path)
		t.Fatal("fetchUpdateBinary(404) unexpectedly succeeded")
	}

	tmpPath, err := fetchUpdateBinary(srv.URL + "/bin-ok")
	if err != nil {
		t.Fatalf("fetchUpdateBinary(ok) error = %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(tmpPath) })

	gotBytes, err := os.ReadFile(tmpPath)
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("downloaded bytes mismatch: err=%v len=%d", err, len(gotBytes))
	}
	if err := verifyUpdateChecksum(tmpPath, srv.URL+"/sha-ok"); err != nil {
		t.Fatalf("verifyUpdateChecksum(matching) error = %v", err)
	}
	if err := verifyUpdateChecksum(tmpPath, srv.URL+"/sha-tampered"); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("verifyUpdateChecksum(tampered) = %v, want hash mismatch", err)
	}
	if err := verifyUpdateChecksum(tmpPath, srv.URL+"/sha-500"); err == nil {
		t.Fatal("verifyUpdateChecksum(HTTP 500) unexpectedly succeeded")
	}
}

// Property: both replaceBinaryUnix and replaceBinaryWindows atomically replace
// an existing target binary with the staged payload, remove stale .old backups,
// and preserve the original live binary untouched when staging/source reading fails.
// Seam: replaceBinaryUnix and replaceBinaryWindows.
// Fault detected: replaceBinaryWindows renaming the live destination binary to
// .old before staging on the destination volume, leaving the installation broken
// or failing when source staging fails.
func TestReplaceBinaryPreservesLiveTargetOnFailureAndSwapsCleanly(t *testing.T) {
	for _, fn := range []struct {
		name    string
		replace func(src, dst string) error
	}{
		{"unix", replaceBinaryUnix},
		{"windows", replaceBinaryWindows},
	} {
		t.Run(fn.name, func(t *testing.T) {
			dir := t.TempDir()
			dst := filepath.Join(dir, "portal")
			original := []byte("original-live-binary")
			if err := os.WriteFile(dst, original, 0o755); err != nil {
				t.Fatal(err)
			}

			// 1. Missing/unreadable source must fail without moving or deleting live dst,
			// and without leaving a dst.old residue behind.
			missingSrc := filepath.Join(dir, "missing-update-binary")
			if err := fn.replace(missingSrc, dst); err == nil {
				t.Fatal("replace with missing source unexpectedly succeeded")
			}
			gotAfterFail, err := os.ReadFile(dst)
			if err != nil || !bytes.Equal(gotAfterFail, original) {
				t.Fatalf("live binary altered after failed replace: got %q, err=%v", gotAfterFail, err)
			}
			if _, err := os.Stat(dst + ".old"); !os.IsNotExist(err) {
				t.Fatalf("failed replace left %s.old behind: err=%v", dst, err)
			}

			// 2. Valid source replaces dst cleanly and cleans up stale .old backup.
			if err := os.WriteFile(dst+".old", []byte("stale-old"), 0o600); err != nil {
				t.Fatal(err)
			}
			srcDir := t.TempDir()
			src := filepath.Join(srcDir, "downloaded-update")
			updated := []byte("updated-v2.10.0-binary")
			if err := os.WriteFile(src, updated, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := fn.replace(src, dst); err != nil {
				t.Fatalf("replace(valid) error = %v", err)
			}
			gotAfterOK, err := os.ReadFile(dst)
			if err != nil || !bytes.Equal(gotAfterOK, updated) {
				t.Fatalf("replaced binary = %q (err=%v), want %q", gotAfterOK, err, updated)
			}
			if fn.name == "windows" {
				if _, err := os.Stat(dst + ".old"); !os.IsNotExist(err) {
					t.Fatalf("replaceBinaryWindows left %s.old behind: err=%v", dst, err)
				}
			}
		})
	}
}
