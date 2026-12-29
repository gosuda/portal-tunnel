package portal_test

import (
	"path/filepath"
	"testing"

	"github.com/gosuda/portal-tunnel/v2/portal"
	"github.com/gosuda/portal-tunnel/v2/portal/identity"
	"github.com/gosuda/portal-tunnel/v2/types"
)

func TestRelayIdentityForExternalConsumer(t *testing.T) {
	t.Parallel()
	stateDir := t.TempDir()
	path := filepath.Join(stateDir, types.RelayIdentityFilename)
	var loaded identity.RelayIdentity
	loaded, err := identity.LoadOrCreateRelayIdentity(path, "relay.example.com")
	if err != nil {
		t.Fatal(err)
	}
	server, err := portal.NewServer(portal.ServerConfig{
		PortalURL: "https://relay.example.com",
		StateDir:  stateDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	var served identity.RelayIdentity = server.RelayIdentity()
	if served.Name != "relay.example.com" || served.Address == "" || served.Identity != loaded.Identity {
		t.Fatal("server did not return the persisted relay identity")
	}
}
