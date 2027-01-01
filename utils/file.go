package utils

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// ErrFileLocked indicates another process owns the file, or the platform does
// not support file locking. Closing the returned file releases its lock.
var ErrFileLocked = errors.New("file is locked or file locking is unsupported")

// DefaultStaticIndex is the SPA entry file served for a directory and for any
// unknown path under a static site.
const DefaultStaticIndex = "index.html"

func EnsureParentDir(path string) error {
	dir := filepath.Dir(strings.TrimSpace(path))
	if dir == "." {
		return nil
	}
	return os.MkdirAll(dir, 0o700)
}

func FileExists(path string) bool {
	path = strings.TrimSpace(path)
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}

func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	path = strings.TrimSpace(path)
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()

	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if mode.Perm()&0o077 == 0 {
		if err := EnsurePrivateFile(tmpName); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func ReadJSONFile(path string, out any) error {
	raw, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

func ReadJSONFileIfExists(path string, out any) (bool, error) {
	err := ReadJSONFile(path, out)
	switch {
	case err == nil:
		return true, nil
	case os.IsNotExist(err):
		return false, nil
	default:
		return false, err
	}
}

func WriteJSONFile(path string, payload any, mode os.FileMode) error {
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	if err := EnsureParentDir(path); err != nil {
		return err
	}
	return WriteFileAtomic(path, data, mode)
}

// ResolveStaticSite turns a user-supplied path into a static site root
// directory and its SPA entry file. A directory serves DefaultStaticIndex; a
// file serves its parent directory with that file as the entry. The entry file
// must exist. Callers add their own flag or field context to the error.
func ResolveStaticSite(input string) (root string, index string, err error) {
	abs, err := filepath.Abs(strings.TrimSpace(input))
	if err != nil {
		return "", "", err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", "", err
	}
	if info.IsDir() {
		root, index = abs, DefaultStaticIndex
	} else {
		root, index = filepath.Dir(abs), filepath.Base(abs)
	}

	indexInfo, err := os.Stat(filepath.Join(root, index))
	if err != nil {
		return "", "", fmt.Errorf("entry file %q not found: %w", index, err)
	}
	if indexInfo.IsDir() {
		return "", "", fmt.Errorf("entry %q is a directory", index)
	}
	return root, index, nil
}

// StaticSiteRequestPath strips the route prefix from a request path and returns
// a clean, root-relative path. It reports false for parent-directory traversal,
// backslash path separators, or paths outside prefix.
func StaticSiteRequestPath(prefix, urlPath string) (string, bool) {
	if strings.ContainsRune(urlPath, '\\') || containsDotDot(urlPath) {
		return "", false
	}

	prefix = NormalizeURLPath(prefix)
	p := NormalizeURLPath(urlPath)
	if prefix != "/" {
		switch {
		case p == prefix:
			p = "/"
		case strings.HasPrefix(p, prefix+"/"):
			p = strings.TrimPrefix(p, prefix)
		default:
			return "", false
		}
	}
	return p, true
}

func containsDotDot(v string) bool {
	if !strings.Contains(v, "..") {
		return false
	}
	return slices.Contains(strings.FieldsFunc(v, func(r rune) bool { return r == '/' || r == '\\' }), "..")
}
