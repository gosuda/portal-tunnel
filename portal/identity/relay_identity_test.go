package identity

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/gosuda/portal-tunnel/v2/types"
)

func TestLoadOrCreateRelayIdentityCreatesAndReloads(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, types.RelayIdentityFilename)
	created, err := LoadOrCreateRelayIdentity(path, "relay.example.com")
	if err != nil {
		t.Fatalf("create relay identity: %v", err)
	}
	if created.Name != "relay.example.com" || created.Address == "" || created.PrivateKey == "" {
		t.Fatalf("created relay identity incomplete: %+v", created)
	}

	reloaded, err := LoadOrCreateRelayIdentity(path, "relay.example.com")
	if err != nil {
		t.Fatalf("reload relay identity: %v", err)
	}
	if reloaded.PrivateKey != created.PrivateKey {
		t.Fatalf("reloaded relay identity mismatch: %+v", reloaded)
	}
}

func TestLoadOrCreateRelayIdentityToleratesStaleSeed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, types.RelayIdentityFilename)
	created, err := LoadOrCreateRelayIdentity(path, "relay.example.com")
	if err != nil {
		t.Fatalf("create relay identity: %v", err)
	}
	injectedStaleRelaySeed(t, path)
	reloaded, err := LoadOrCreateRelayIdentity(path, "relay.example.com")
	if err != nil {
		t.Fatalf("reload identity with stale seed: %v", err)
	}
	if reloaded.PrivateKey != created.PrivateKey {
		t.Fatalf("reloaded relay identity mismatch: %+v", reloaded)
	}
}

func injectedStaleRelaySeed(t *testing.T, path string) {
	t.Helper()
	stale, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read identity file: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(stale, &payload); err != nil {
		t.Fatalf("decode identity file: %v", err)
	}
	payload["encrypted_client_hello_seed"] = "stale-seed"
	withSeed, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("encode identity file: %v", err)
	}
	if err := os.WriteFile(path, withSeed, 0o600); err != nil {
		t.Fatalf("write identity file: %v", err)
	}
}

func TestRelayIdentityImportsKeyMaterial(t *testing.T) {
	id, err := Generate("relay")
	if err != nil {
		t.Fatal(err)
	}
	for name, input := range map[string]storedIdentity{
		"private key":    {PrivateKey: id.PrivateKey},
		"mnemonic":       {Mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"},
		"blank mnemonic": {PrivateKey: id.PrivateKey, Mnemonic: " ", Address: id.Address, PublicKey: id.PublicKey},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), types.RelayIdentityFilename)
			data, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := LoadOrCreateRelayIdentity(path, "relay.example.com")
			if err != nil {
				t.Fatal(err)
			}
			if got.Address == "" || got.PublicKey == "" || got.PrivateKey == "" || (input.PrivateKey != "" && got.PrivateKey != input.PrivateKey) {
				t.Fatal("missing or changed key material")
			}
			reloaded, err := LoadOrCreateRelayIdentity(path, "")
			if err != nil {
				t.Fatal(err)
			}
			if got != reloaded || reloaded.Name != "relay.example.com" {
				t.Fatal("relay identity changed on reload")
			}
		})
	}
}

func TestLoadOrCreateRelayIdentityReturnsNamedWrapper(t *testing.T) {
	var load func(string, string) (RelayIdentity, error) = LoadOrCreateRelayIdentity
	if got, err := load("", "relay.example.com"); err == nil || got != (RelayIdentity{}) {
		t.Fatal("load with empty path must return a zero RelayIdentity and an error")
	}
	path := filepath.Join(t.TempDir(), types.RelayIdentityFilename)
	loaded, err := load(path, "relay.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Identity.Name != "relay.example.com" || loaded.Address == "" || loaded.PrivateKey == "" {
		t.Fatal("relay identity is missing its normalized host or key material")
	}
	reloaded, err := load(path, "relay.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Identity != loaded.Identity {
		t.Fatal("reloaded relay identity mismatch")
	}
}
