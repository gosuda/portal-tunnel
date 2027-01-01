package installer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

const updateCheckInterval = 24 * time.Hour

var updateCheckClient = utils.NewHTTPClient(
	utils.WithHTTPTimeout(10*time.Second),
	utils.WithHTTPCheckRedirect(func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}),
)

var updateDownloadClient = utils.NewHTTPClient(utils.WithHTTPTimeout(120 * time.Second))

func StartUpdateCheck(currentVersion string) {
	binURL, _, err := assetURLs("")
	if err != nil {
		return
	}

	go func() {
		for {
			checkForAvailableUpdate(currentVersion, binURL)
			time.Sleep(updateCheckInterval)
		}
	}()
}

func checkForAvailableUpdate(currentVersion, binURL string) {
	version, err := latestReleaseVersion(binURL)
	if err != nil {
		return
	}
	current := strings.TrimSpace(currentVersion)
	if current != "" && !strings.HasPrefix(current, "v") {
		current = "v" + current
	}
	if !semver.IsValid(current) || semver.Compare(version, current) <= 0 {
		return
	}
	fmt.Fprintf(os.Stderr, "\nA new version is available: %s. Run 'portal update' to upgrade.\n", version)
}

// latestReleaseVersion is the release a latest/download asset URL redirects
// to, such as v2.8.0.
func latestReleaseVersion(latestURL string) (string, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodHead, latestURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := updateCheckClient.Do(req)
	if err != nil {
		return "", err
	}
	location := resp.Header.Get("Location")
	_ = resp.Body.Close()

	parsed, err := url.Parse(location)
	if err != nil {
		return "", err
	}
	segments := strings.Split(strings.TrimPrefix(parsed.Path, "/"), "/")
	if len(segments) < 5 || !strings.HasPrefix(segments[4], "v") || !semver.IsValid(segments[4]) {
		return "", fmt.Errorf("%s redirects to no release: %q", latestURL, location)
	}
	return segments[4], nil
}

func resolveExecutablePath() (string, error) {
	execPath, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("failed to determine executable path: %w", err)
	}
	execPath, err = filepath.EvalSymlinks(execPath)
	if err != nil {
		return "", fmt.Errorf("failed to resolve executable path: %w", err)
	}
	return execPath, nil
}

// fetchUpdateBinary downloads binURL into a new file in dir and returns its
// path.
func fetchUpdateBinary(dir, binURL string) (string, error) {
	tmpFile, err := os.CreateTemp(dir, "portal-update-*")
	if err != nil {
		return "", fmt.Errorf("failed to create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	resp, err := acquireFetchUpdateBinaryResponse(binURL, tmpFile, tmpPath)
	if err != nil {
		return "", err
	}
	if err := persistFetchUpdateBinaryResponse(resp, tmpFile, tmpPath); err != nil {
		return "", err
	}
	return tmpPath, nil
}

// errReleaseAssetNotFound is a release that does not publish the asset, such
// as a release older than Portal Desktop.
var errReleaseAssetNotFound = errors.New("the release has no such asset")

func acquireFetchUpdateBinaryResponse(binURL string, tmpFile *os.File, tmpPath string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, binURL, nil)
	if err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("failed to build binary request: %w", err)
	}
	resp, err := updateDownloadClient.Do(req)
	if err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("failed to download binary: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		if resp.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("failed to download %s: %w", binURL, errReleaseAssetNotFound)
		}
		return nil, fmt.Errorf("failed to download binary: unexpected status %d", resp.StatusCode)
	}
	return resp, nil
}

func persistFetchUpdateBinaryResponse(resp *http.Response, tmpFile *os.File, tmpPath string) error {
	if _, err := io.Copy(tmpFile, resp.Body); err != nil {
		_ = resp.Body.Close()
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to download binary: %w", err)
	}
	_ = resp.Body.Close()

	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to sync downloaded binary: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to close downloaded binary: %w", err)
	}
	return nil
}

func verifyUpdateChecksum(tmpPath, checksumURL string) error {
	body, err := fetchVerifyUpdateChecksumBody(checksumURL)
	if err != nil {
		return err
	}
	expectedHash, err := parseVerifyUpdateChecksumExpected(body)
	if err != nil {
		return err
	}
	actualHash, err := digestVerifyUpdateChecksumFile(tmpPath)
	if err != nil {
		return err
	}
	if actualHash != expectedHash {
		return fmt.Errorf("hash mismatch: expected %s, got %s", expectedHash, actualHash)
	}
	return nil
}

func fetchVerifyUpdateChecksumBody(checksumURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, checksumURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to build checksum request: %w", err)
	}
	resp, err := updateDownloadClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to download checksum: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("checksum download returned status %d", resp.StatusCode)
	}
	const maxChecksumBodyBytes = 64 << 10
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxChecksumBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read checksum response: %w", err)
	}
	if len(body) > maxChecksumBodyBytes {
		return nil, fmt.Errorf("checksum response exceeds %d bytes", maxChecksumBodyBytes)
	}
	return body, nil
}

func parseVerifyUpdateChecksumExpected(body []byte) (string, error) {
	fields := strings.Fields(strings.TrimSpace(string(body)))
	if len(fields) == 0 {
		return "", fmt.Errorf("empty checksum response")
	}
	expectedHash := strings.ToLower(fields[0])
	if len(expectedHash) != 64 {
		return "", fmt.Errorf("invalid checksum format (expected 64 hex chars, got %d)", len(expectedHash))
	}
	if _, err := hex.DecodeString(expectedHash); err != nil {
		return "", fmt.Errorf("invalid checksum format: %w", err)
	}
	return expectedHash, nil
}

func digestVerifyUpdateChecksumFile(tmpPath string) (string, error) {
	f, err := os.Open(tmpPath)
	if err != nil {
		return "", fmt.Errorf("failed to open downloaded file: %w", err)
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("failed to compute hash: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Update replaces the running CLI with the one of version, the latest when
// empty. When Portal Desktop is installed with the CLI, it updates the
// desktop to the same release, so the two stay compatible; a CLI-only
// installation stays CLI-only. It downloads and verifies everything before it
// replaces anything, replaces the desktop first, and puts the desktop back
// when the CLI cannot be replaced. With cliOnly, it replaces the CLI alone and
// leaves the desktop at its release. It returns the installed desktop, or "".
// On Windows it replaces only the CLI in Program Files; see ProtectedCLI.
func Update(version string, cliOnly bool) (string, error) {
	if _, _, err := assetURLs(version); err != nil {
		return "", err
	}
	execPath, err := resolveExecutablePath()
	if err != nil {
		return "", err
	}
	if execPath, err = ProtectedCLI(execPath); err != nil {
		return "", err
	}
	desktop, hasDesktop := Desktop(execPath)
	if hasDesktop && !cliOnly && strings.TrimSpace(version) == "" {
		// Pin "latest" once, so a release published meanwhile cannot split
		// the pair.
		latestURL, _, _ := assetURLs("")
		if version, err = latestReleaseVersion(latestURL); err != nil {
			return "", fmt.Errorf("find the latest release: %w", err)
		}
	}
	binURL, checksumURL, err := assetURLs(version)
	if err != nil {
		return "", err
	}

	// The new CLI is written beside the old one, so that it takes the
	// permissions of that directory. A file renamed into place keeps those of
	// the directory where it was written; on Windows, a CLI written in the
	// temporary directory of the user would let the user change it in
	// Program Files.
	tmpPath, err := fetchUpdateBinary(filepath.Dir(execPath), binURL)
	if err != nil {
		if runtime.GOOS == "windows" && errors.Is(err, fs.ErrPermission) {
			err = fmt.Errorf("%w; run portal update in a terminal that runs as administrator", err)
		}
		return "", err
	}
	defer func() { _ = os.Remove(tmpPath) }()
	if err := verifyUpdateChecksum(tmpPath, checksumURL); err != nil {
		return "", err
	}
	if !hasDesktop || cliOnly {
		if err := replaceBinary(tmpPath, execPath); err != nil {
			return "", fmt.Errorf("failed to replace binary: %w", err)
		}
		return desktop, nil
	}

	staged, stageDir, err := stageDesktop(version, desktop)
	if stageDir != "" {
		defer func() { _ = os.RemoveAll(stageDir) }()
	}
	if err != nil {
		return "", fmt.Errorf("update Portal Desktop: %w; %s", err, cliOnlyHint)
	}
	restore, commit, err := swapIn(staged, desktop)
	if err != nil {
		return "", fmt.Errorf("update Portal Desktop: %w; %s", err, cliOnlyHint)
	}
	if err := replaceBinary(tmpPath, execPath); err != nil {
		if restoreErr := restore(); restoreErr != nil {
			err = errors.Join(err, fmt.Errorf("restore Portal Desktop: %w", restoreErr))
		}
		return "", fmt.Errorf("failed to replace binary: %w", err)
	}
	commit()
	return desktop, nil
}

// cliOnlyHint is how to update the CLI when Portal Desktop cannot be updated
// with it.
const cliOnlyHint = "the CLI was not changed. To update the CLI alone and keep Portal Desktop at its release, add --cli-only"

func assetURLs(version string) (binURL, checksumURL string, err error) {
	slug := runtime.GOOS + "-" + runtime.GOARCH
	filename, ok := AssetFilename(slug)
	if !ok {
		return "", "", fmt.Errorf("unsupported platform: %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	if binURL, err = releaseAssetURL(version, filename); err != nil {
		return "", "", err
	}
	return binURL, binURL + ".sha256", nil
}

// releaseAssetURL is where the official release of version, the latest when
// empty, publishes filename. It refuses a version that is not a release tag.
func releaseAssetURL(version, filename string) (string, error) {
	baseURL := types.OfficialReleaseBaseURL + "/latest/download"
	version = strings.TrimSpace(version)
	if version != "" {
		tag := "v" + strings.TrimPrefix(version, "v")
		if !semver.IsValid(tag) {
			return "", fmt.Errorf("invalid release version: %q", version)
		}
		escapedVersion := strings.ReplaceAll(url.PathEscape(tag), "+", "%2B")
		baseURL = types.OfficialReleaseBaseURL + "/download/" + escapedVersion
	}
	return baseURL + "/" + filename, nil
}

func replaceBinary(srcPath, dstPath string) error {
	if runtime.GOOS == "windows" {
		return replaceBinaryWindows(srcPath, dstPath)
	}
	return replaceBinaryUnix(srcPath, dstPath)
}

func stageReplacementBinary(srcPath, dstPath string, perm os.FileMode) (string, error) {
	src, err := os.Open(srcPath)
	if err != nil {
		return "", err
	}
	defer func() { _ = src.Close() }()

	tmp, err := os.CreateTemp(filepath.Dir(dstPath), "."+filepath.Base(dstPath)+".update-*")
	if err != nil {
		return "", fmt.Errorf("failed to create replacement file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}
	defer cleanup()

	if _, err := io.Copy(tmp, src); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("failed to copy binary: %w", err)
	}
	if perm != 0 {
		if err := tmp.Chmod(perm); err != nil {
			_ = tmp.Close()
			return "", fmt.Errorf("failed to set replacement permissions: %w", err)
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("failed to sync replacement binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("failed to close replacement binary: %w", err)
	}
	staged := tmpPath
	tmpPath = ""
	return staged, nil
}

func replaceBinaryUnix(srcPath, dstPath string) error {
	if err := os.Chmod(srcPath, 0o755); err != nil {
		return fmt.Errorf("failed to set permissions: %w", err)
	}
	if err := os.Rename(srcPath, dstPath); err == nil {
		return nil
	}

	stagedPath, err := stageReplacementBinary(srcPath, dstPath, 0o755)
	if err != nil {
		return err
	}
	if err := os.Rename(stagedPath, dstPath); err != nil {
		_ = os.Remove(stagedPath)
		return fmt.Errorf("failed to replace destination: %w", err)
	}
	return nil
}

func replaceBinaryWindows(srcPath, dstPath string) error {
	stagedPath, err := stageReplacementBinary(srcPath, dstPath, 0)
	if err != nil {
		return err
	}
	defer func() {
		if stagedPath != "" {
			_ = os.Remove(stagedPath)
		}
	}()

	oldPath := dstPath + ".old"
	_ = os.Remove(oldPath)

	if err := os.Rename(dstPath, oldPath); err != nil {
		return fmt.Errorf("failed to rename old binary: %w", err)
	}

	if err := os.Rename(stagedPath, dstPath); err != nil {
		_ = os.Rename(oldPath, dstPath)
		return fmt.Errorf("failed to place new binary: %w", err)
	}
	stagedPath = ""

	_ = os.Remove(oldPath)
	return nil
}
