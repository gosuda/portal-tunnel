package identity

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/gosuda/portal-tunnel/v2/types"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

var (
	errIdentityPathIsRequired        = errors.New("identity path is required")
	errRelayIdentityFileIsIncomplete = errors.New("relay identity file is incomplete")
)

// LoadOrCreateRelayIdentity loads the relay identity from path or creates it
// during relay startup. The file is written by the relay itself, so a
// loaded identity is trusted as-is; only the relay hostname is applied.
// The file is rewritten only when something changed.
func LoadOrCreateRelayIdentity(path, rootHost string) (types.Identity, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return types.Identity{}, errIdentityPathIsRequired
	}
	relay, err := loadRelayIdentityFile(path)
	created := errors.Is(err, os.ErrNotExist)
	switch {
	case err == nil:
		if relay.Mnemonic != "" && relay.PrivateKey == "" {
			if err := applyMnemonicKeyMaterial(&relay); err != nil {
				return types.Identity{}, fmt.Errorf("load identity: %w", err)
			}
		}
		if relay.Address == "" || relay.PublicKey == "" || relay.PrivateKey == "" {
			return types.Identity{}, errRelayIdentityFileIsIncomplete
		}
	case created:
		relay, err = Generate("relay")
		if err != nil {
			return types.Identity{}, fmt.Errorf("generate relay identity: %w", err)
		}
	default:
		return types.Identity{}, fmt.Errorf("load identity: %w", err)
	}
	trimmedRootHost := strings.TrimSpace(rootHost)
	rootHostname := utils.NormalizeHostname(trimmedRootHost)
	if normalizedRootHost := utils.PortalRootHost(trimmedRootHost); normalizedRootHost != "" {
		rootHostname = normalizedRootHost
	}
	return persistRelayIdentity(path, relay, rootHostname, created)
}

func persistRelayIdentity(path string, relay types.Identity, rootHost string, created bool) (types.Identity, error) {
	changed := created
	if rootHost != "" && relay.Name != rootHost {
		relay.Name = rootHost
		changed = true
	}
	if changed {
		if err := saveRelayIdentity(path, relay); err != nil {
			return types.Identity{}, fmt.Errorf("persist identity: %w", err)
		}
	}
	return relay, nil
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
