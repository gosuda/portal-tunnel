package main

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/gosuda/portal-tunnel/v2/portal/identity"
)

func TestPaymentServiceNamePrecedence(t *testing.T) {
	saved, err := identity.Generate("saved-shop")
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

	for _, tc := range []struct {
		label, path, json, want string
		args                    []string
	}{
		{"saved file", path, "", "saved-shop", nil},
		{"saved JSON", unnamed, string(raw), "saved-shop", nil},
		{"explicit default", path, "", "payment-app", []string{"--name", "payment-app"}},
		{"override JSON", unnamed, string(raw), "custom", []string{"--name=custom"}},
		{"unnamed", unnamed, "", "payment-app", nil},
		{"new", filepath.Join(dir, "new.json"), "", "payment-app", nil},
	} {
		t.Run(tc.label, func(t *testing.T) {
			var cfg paymentConfig
			fs := flag.NewFlagSet("payment-app", flag.ContinueOnError)
			registerRunPaymentFlags(fs, &cfg)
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
