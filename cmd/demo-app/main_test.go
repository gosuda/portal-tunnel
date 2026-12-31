package main

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/gosuda/portal-tunnel/v2/cmd/internal/cli"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
)

func TestDemoServiceNamePrecedence(t *testing.T) {
	saved, err := identity.Generate("saved-demo")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := identity.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "saved.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	unnamed := filepath.Join(dir, "unnamed.json")
	if _, err := identity.LoadOrCreate("", unnamed, ""); err != nil {
		t.Fatal(err)
	}

	for _, mode := range []struct {
		fallback string
		register func(*flag.FlagSet, *demoConfig) *cli.Env
	}{
		{"demo-app", registerTCPFlags},
		{"demo-udp", registerUDPFlags},
	} {
		for _, tc := range []struct {
			label, path, json, want string
			args                    []string
		}{
			{"saved file", path, "", "saved-demo", nil},
			{"saved JSON", unnamed, string(raw), "saved-demo", nil},
			{"explicit default", path, "", mode.fallback, []string{"--name", mode.fallback}},
			{"override JSON", unnamed, string(raw), "custom", []string{"--name=custom"}},
			{"unnamed", unnamed, "", mode.fallback, nil},
			{"new", filepath.Join(dir, mode.fallback+".json"), "", mode.fallback, nil},
		} {
			t.Run(mode.fallback+"/"+tc.label, func(t *testing.T) {
				var cfg demoConfig
				fs := flag.NewFlagSet(mode.fallback, flag.ContinueOnError)
				mode.register(fs, &cfg)
				args := []string{"--identity-path", tc.path, "--identity-json", tc.json}
				if err := fs.Parse(append(args, tc.args...)); err != nil {
					t.Fatal(err)
				}
				got, err := cfg.loadIdentity()
				if err != nil {
					t.Fatal(err)
				}
				if got.Name != tc.want {
					t.Fatalf("service name = %q, want %q", got.Name, tc.want)
				}
			})
		}
	}
}
