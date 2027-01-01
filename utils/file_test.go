package utils

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteFileAtomicAndEnsurePrivateFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.json")
	if err := EnsurePrivateFile(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("EnsurePrivateFile(missing) = %v, want os.ErrNotExist", err)
	}
	if err := EnsurePrivateFile(dir); err == nil {
		t.Fatal("EnsurePrivateFile(directory) succeeded, want error")
	}

	secretPath := filepath.Join(dir, "secret.json")
	if err := WriteFileAtomic(secretPath, []byte("v1"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic(v1): %v", err)
	}
	if err := WriteFileAtomic(secretPath, []byte("v2"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic(v2): %v", err)
	}
	got, err := os.ReadFile(secretPath)
	if err != nil || !bytes.Equal(got, []byte("v2")) {
		t.Fatalf("ReadFile(secret) = %q, %v; want %q", got, err, "v2")
	}
	if err := EnsurePrivateFile(secretPath); err != nil {
		t.Fatalf("EnsurePrivateFile(secret): %v", err)
	}

	if runtime.GOOS != "windows" {
		openPath := filepath.Join(dir, "open.key")
		if err := os.WriteFile(openPath, []byte("key"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := EnsurePrivateFile(openPath); err != nil {
			t.Fatalf("EnsurePrivateFile(open): %v", err)
		}
		info, err := os.Stat(openPath)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("EnsurePrivateFile mode = %o, want 0600", perm)
		}
	}
}

func newStaticSite(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		full := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("MkdirAll(%q) error = %v", name, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("WriteFile(%q) error = %v", name, err)
		}
	}
	return root
}

func TestResolveStaticSiteDirectoryUsesDefaultIndex(t *testing.T) {
	t.Parallel()

	dir := newStaticSite(t, map[string]string{"index.html": "<html>index</html>"})

	root, index, err := ResolveStaticSite(dir)
	if err != nil {
		t.Fatalf("ResolveStaticSite() error = %v", err)
	}
	if root != dir {
		t.Fatalf("root = %q, want %q", root, dir)
	}
	if index != DefaultStaticIndex {
		t.Fatalf("index = %q, want %q", index, DefaultStaticIndex)
	}
}

func TestResolveStaticSiteFileUsesParentDirectory(t *testing.T) {
	t.Parallel()

	dir := newStaticSite(t, map[string]string{"main.html": "<html>main</html>"})

	root, index, err := ResolveStaticSite(filepath.Join(dir, "main.html"))
	if err != nil {
		t.Fatalf("ResolveStaticSite() error = %v", err)
	}
	if root != dir {
		t.Fatalf("root = %q, want %q", root, dir)
	}
	if index != "main.html" {
		t.Fatalf("index = %q, want main.html", index)
	}
}

func TestResolveStaticSiteRejectsMissingEntry(t *testing.T) {
	t.Parallel()

	dir := newStaticSite(t, map[string]string{"assets/app.css": "body{}"})
	if _, _, err := ResolveStaticSite(dir); err == nil {
		t.Fatal("ResolveStaticSite() error = nil, want missing entry error")
	}

	if _, _, err := ResolveStaticSite(filepath.Join(dir, "nope")); err == nil {
		t.Fatal("ResolveStaticSite() error = nil, want missing path error")
	}
}

func TestStaticSiteRequestPathStripsPrefixAndRejectsTraversal(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		prefix  string
		urlPath string
		want    string
		wantOK  bool
	}{
		{name: "root prefix", prefix: "/", urlPath: "/assets/app.css", want: "/assets/app.css", wantOK: true},
		{name: "prefix exact", prefix: "/app", urlPath: "/app", want: "/", wantOK: true},
		{name: "prefix with trailing slash", prefix: "/app/", urlPath: "/app/assets/app.css", want: "/assets/app.css", wantOK: true},
		{name: "prefix stripped", prefix: "/app", urlPath: "/app/assets/app.css", want: "/assets/app.css", wantOK: true},
		{name: "outside prefix sibling", prefix: "/app", urlPath: "/application/app.css", want: "", wantOK: false},
		{name: "outside prefix root", prefix: "/app", urlPath: "/other.txt", want: "", wantOK: false},
		{name: "backslash separator", prefix: "/", urlPath: `/assets\app.css`, want: "", wantOK: false},
		{name: "traversal", prefix: "/", urlPath: "/../secret.txt", want: "", wantOK: false},
		{name: "nested traversal", prefix: "/", urlPath: "/sub/../../secret.txt", want: "", wantOK: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, ok := StaticSiteRequestPath(tt.prefix, tt.urlPath)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
			}
			if got != tt.want {
				t.Fatalf("path = %q, want %q", got, tt.want)
			}
		})
	}
}
