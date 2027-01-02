package ivnpnet

import (
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigDefaultsAndRolePolicies(t *testing.T) {
	t.Parallel()

	relay, err := (Config{Role: RoleRelay}).Normalize()
	if err != nil {
		t.Fatalf("Normalize(RoleRelay): %v", err)
	}
	if relay.Participation != ParticipationContributor {
		t.Fatalf("relay default participation = %q, want %q", relay.Participation, ParticipationContributor)
	}
	if relay.MaxTransitTunnels != DefaultRelayMaxTransitTunnels || relay.MaxTransitBPS != DefaultRelayMaxTransitBPS {
		t.Fatalf("relay default transit limits = (%d, %d), want (%d, %d)",
			relay.MaxTransitTunnels, relay.MaxTransitBPS, DefaultRelayMaxTransitTunnels, DefaultRelayMaxTransitBPS)
	}
	if !relay.RelayedOnly || relay.LAN || relay.Hops != DefaultOverlayHops {
		t.Fatalf("relay defaults = relayedOnly:%v lan:%v hops:%d", relay.RelayedOnly, relay.LAN, relay.Hops)
	}

	agent, err := (Config{Role: RoleAgent, Participation: ParticipationLight}).Normalize()
	if err != nil {
		t.Fatalf("Normalize(RoleAgent light): %v", err)
	}
	if agent.MaxTransitTunnels != DefaultAgentMaxTransitTunnels || agent.MaxTransitBPS != DefaultAgentMaxTransitBPS {
		t.Fatalf("agent light limits = (%d, %d), want (%d, %d)",
			agent.MaxTransitTunnels, agent.MaxTransitBPS, DefaultAgentMaxTransitTunnels, DefaultAgentMaxTransitBPS)
	}

	cli, err := (Config{Role: RoleEphemeralCLI}).Normalize()
	if err != nil {
		t.Fatalf("Normalize(RoleEphemeralCLI): %v", err)
	}
	if cli.Participation != ParticipationOff || cli.EffectiveTransit() {
		t.Fatalf("default CLI = part:%q transit:%v", cli.Participation, cli.EffectiveTransit())
	}

	relayedCLI, err := (Config{Role: RoleEphemeralCLI, RelayedOnly: true}).Normalize()
	if err != nil {
		t.Fatalf("Normalize(RoleEphemeralCLI RelayedOnly): %v", err)
	}
	if relayedCLI.Participation != ParticipationClient || relayedCLI.EffectiveTransit() {
		t.Fatalf("relayed CLI = part:%q transit:%v", relayedCLI.Participation, relayedCLI.EffectiveTransit())
	}

	if _, err := (Config{Role: RoleRelay, Participation: ParticipationClient}).Normalize(); !errors.Is(err, ErrInvalidParticipation) {
		t.Fatalf("relay+client err = %v, want ErrInvalidParticipation", err)
	}
	if _, err := (Config{Role: RoleEphemeralCLI, RelayedOnly: true, Participation: ParticipationLight}).Normalize(); !errors.Is(err, ErrInvalidParticipation) {
		t.Fatalf("relayed-only CLI+light err = %v, want ErrInvalidParticipation", err)
	}
}

func TestParseMeshConfigFailClosed(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"unknown field", `{"net_id": 42, "typo": true}`},
		{"duplicate key", `{"net_id": 42, "exclusive": true, "Exclusive": false}`},
		{"reserved net_id 2", `{"net_id": 2}`},
		{"reserved net_id 105", `{"net_id": 105}`},
		{"reserved net_id 109", `{"net_id": 109}`},
		{"reseed without cert", `{"net_id": 42, "reseed_urls": ["https://reseed.example/su3"]}`},
		{"non-https reseed", `{"net_id": 42, "reseed_urls": ["http://reseed.example/su3"], "reseed_certs": ["-----BEGIN CERTIFICATE-----\n"]}`},
		{"invalid admission", `{"net_id": 42, "admission": "secret"}`},
		{"invalid router hash", `{"net_id": 42, "allow_routers": ["not-a-hash"]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseMeshConfig([]byte(tc.raw)); !errors.Is(err, ErrInvalidMeshConfig) {
				t.Fatalf("ParseMeshConfig(%s) err = %v, want ErrInvalidMeshConfig", tc.name, err)
			}
		})
	}

	mesh, err := ParseMeshConfig([]byte(`{"net_id": 42}`))
	if err != nil {
		t.Fatalf("ParseMeshConfig(valid): %v", err)
	}
	if !mesh.ExclusiveEffective() {
		t.Fatal("mesh Exclusive must default to true (fail-closed)")
	}
	if mesh.NetworkName() != "mesh_42" {
		t.Fatalf("NetworkName() = %q, want mesh_42", mesh.NetworkName())
	}
}

func TestLoadMeshConfigResolvesRelativePaths(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	seedFile := filepath.Join(dir, "ff.json")
	if err := os.WriteFile(seedFile, []byte(`{"router_info":"AQID"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "mesh.json")
	if err := os.WriteFile(cfgPath, []byte(`{"net_id": 42, "floodfills": ["ff.json"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	mesh, err := LoadMeshConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadMeshConfig: %v", err)
	}
	if len(mesh.Floodfills) != 1 || mesh.Floodfills[0] != seedFile {
		t.Fatalf("Floodfills = %v, want [%s]", mesh.Floodfills, seedFile)
	}
}

func TestParseDestination(t *testing.T) {
	t.Parallel()

	sum := sha256.Sum256([]byte("portal-test"))
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	valid := strings.ToLower(enc.EncodeToString(sum[:])) + ".b32.i2p"

	got, err := ParseDestination("  " + strings.ToUpper(valid) + " ")
	if err != nil || got != valid {
		t.Fatalf("ParseDestination(valid) = (%q, %v), want (%q, nil)", got, err, valid)
	}
	if _, err := ParseDestination("not-a-destination"); !errors.Is(err, ErrInvalidDestination) {
		t.Fatalf("ParseDestination(invalid) err = %v, want ErrInvalidDestination", err)
	}
}
