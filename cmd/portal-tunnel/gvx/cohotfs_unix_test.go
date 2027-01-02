//go:build unix

package gvx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCohotFSForwardLifetime(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	dir := t.TempDir()
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("IDENTITY_JSON", "private")
	t.Setenv("AUTH_OIDC_CLIENT_SECRET", "private")
	script := `#!/bin/sh
set -eu
[ "$*" = 'port-forward api 127.0.0.1:0:3000 --json' ]
[ -z "${IDENTITY_JSON-}${AUTH_OIDC_CLIENT_SECRET-}" ]
echo '{"host":"127.0.0.1","port":` + strings.TrimPrefix(server.URL, "http://127.0.0.1:") + `,"guest_port":3000}'
exec sleep 60
`
	if err := os.WriteFile(filepath.Join(dir, "cohotfs"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, unexpected := range []bool{false, true} {
		w, err := Start(ctx, Config{CohotFS: true, Target: "api", GuestPort: 3000})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = w.Close() })
		if w.UpstreamURL() != server.URL {
			t.Fatalf("wrong upstream: %s", w.UpstreamURL())
		}
		if unexpected {
			if err := w.cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
		} else if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-w.Done():
			if unexpected && w.ExitErr() == nil {
				t.Fatal("forward loss reported as a clean exit")
			}
		case <-ctx.Done():
			t.Fatal("forward process did not exit")
		}
	}
}
