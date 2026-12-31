package identity

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

var errIdentityPathIsRequired = errors.New("identity path is required")

// RelayIdentity preserves the v2 relay identity result. New code that does
// not need the named v2 result can use the embedded types.Identity.
type RelayIdentity struct {
	types.Identity
}

// LoadOrCreateRelayIdentity loads the relay identity from path or creates it
// during relay startup. It validates existing key material and persists
// derived fields and hostname changes in the canonical file format.
func LoadOrCreateRelayIdentity(path, rootHost string) (RelayIdentity, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return RelayIdentity{}, errIdentityPathIsRequired
	}
	relay, err := loadRelayIdentityFile(path)
	changed := errors.Is(err, os.ErrNotExist)
	switch {
	case err == nil:
		stored := storedIdentity(relay)
		relay, err = resolveKeyMaterial(relay)
		if err != nil {
			return RelayIdentity{}, fmt.Errorf("load identity: %w", err)
		}
		relay, err = ensureTokenSecret(relay)
		if err != nil {
			return RelayIdentity{}, fmt.Errorf("load identity: %w", err)
		}
		changed = storedIdentityFromIdentity(relay) != stored
	case changed:
		relay, err = Generate("relay")
		if err != nil {
			return RelayIdentity{}, fmt.Errorf("generate relay identity: %w", err)
		}
	default:
		return RelayIdentity{}, fmt.Errorf("load identity: %w", err)
	}
	trimmedRootHost := strings.TrimSpace(rootHost)
	rootHostname := utils.NormalizeHostname(trimmedRootHost)
	if normalizedRootHost := utils.PortalRootHost(trimmedRootHost); normalizedRootHost != "" {
		rootHostname = normalizedRootHost
	}
	if rootHostname != "" && relay.Name != rootHostname {
		relay.Name = rootHostname
		changed = true
	}
	if changed {
		if err := saveRelayIdentity(path, relay); err != nil {
			return RelayIdentity{}, fmt.Errorf("persist identity: %w", err)
		}
	}
	return RelayIdentity{Identity: relay}, nil
}

func loadRelayIdentityFile(path string) (types.Identity, error) {
	if err := utils.EnsurePrivateFile(path); err != nil {
		return types.Identity{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return types.Identity{}, err
	}
	relay, err := decode(data)
	if err != nil {
		return types.Identity{}, fmt.Errorf("decode identity file: %w", err)
	}
	return relay, nil
}

func saveRelayIdentity(path string, relay types.Identity) error {
	data, err := Marshal(relay)
	if err != nil {
		return err
	}
	if err := utils.EnsureParentDir(path); err != nil {
		return err
	}
	return utils.WriteFileAtomic(path, data, 0o600)
}
