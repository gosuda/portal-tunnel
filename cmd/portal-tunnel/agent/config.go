package agent

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"unicode"

	"github.com/pelletier/go-toml/v2"

	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/agent/service"
	"github.com/gosuda/portal-tunnel/v2/cmd/portal-tunnel/tunnel"
	"github.com/gosuda/portal-tunnel/v2/utils"
)

var (
	errAgentStateDirIsRequired    = errors.New("agent.state_dir is required")
	errAgentControlAddrIsRequired = errors.New("agent.control_addr is required")
)

const (
	DefaultControlAddr = "127.0.0.1:4018"
	DefaultServiceName = "portal-agent"

	defaultIdentityFilename = "identity.json"
	defaultTargetAddr       = "127.0.0.1:3000"
	agentPathInvalidChars   = `<>:"/\|?*`
)

type Config struct {
	sourcePath string
	Agent      AgentConfig    `toml:"agent,omitempty"`
	Tunnels    []TunnelConfig `toml:"tunnels"`
}

type AgentConfig struct {
	StateDir       string   `toml:"state_dir,omitempty"`
	ControlAddr    string   `toml:"control_addr,omitempty"`
	ServiceName    string   `toml:"service_name,omitempty"`
	AllowedWallets []string `toml:"allowed_wallets,omitempty"`
}

// TunnelConfig is one [[tunnels]] entry: the config of a tunnel under the ID the
// agent manages it by. The file, the Agent API and the dashboard change it, and
// the runtime resolves an execution copy.
type TunnelConfig struct {
	ID string `toml:"id,omitempty"`
	tunnel.Config
}

func LoadExistingConfig(path string) (Config, error) {
	path = strings.TrimSpace(path)
	path = cmp.Or(path, service.DefaultConfigPath())
	absPath, err := filepath.Abs(path)
	if err != nil {
		return Config{}, err
	}
	if _, err := os.Stat(absPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Config{}, fmt.Errorf("agent config %q does not exist", absPath)
		}
		return Config{}, err
	}
	cfg, _, err := readConfigDocument(absPath)
	if err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// CreateConfig writes a config without tunnels at path, the default config
// path when empty, unless a file is there already. The agent fills in its
// defaults when it reads the file, and keeps there the tunnels that it is
// asked to add.
func CreateConfig(path string) error {
	path = cmp.Or(strings.TrimSpace(path), service.DefaultConfigPath())
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	err := utils.CreatePrivateFile(path, []byte("[agent]\n"))
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	return err
}

// StateDir is the state directory of the agent the config at path describes,
// where the agent publishes its control endpoint. Without a config there yet,
// it is the directory a new agent uses by default.
func StateDir(path string) (string, error) {
	path = cmp.Or(strings.TrimSpace(path), service.DefaultConfigPath())
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return service.DefaultDataDir(), nil
		}
		return "", err
	}
	cfg, err := LoadExistingConfig(path)
	if err != nil {
		return "", err
	}
	return cfg.Agent.StateDir, nil
}

func loadConfigDocument(path string) (Config, string, os.FileMode, error) {
	path = strings.TrimSpace(path)
	path = cmp.Or(path, service.DefaultConfigPath())
	absPath, err := filepath.Abs(path)
	if err != nil {
		return Config{}, "", 0, err
	}
	cfg, mode, err := readConfigDocument(absPath)
	if err != nil {
		return Config{}, "", 0, err
	}
	return cfg, absPath, mode, nil
}

func readConfigDocument(absPath string) (Config, os.FileMode, error) {
	if filepath.Clean(absPath) == filepath.Clean(service.DefaultConfigPath()) {
		if err := utils.EnsurePrivateDir(filepath.Dir(absPath)); err != nil {
			return Config{}, 0, fmt.Errorf("secure default agent config directory: %w", err)
		}
	}
	if runtime.GOOS == "windows" {
		if err := utils.EnsurePrivateFile(absPath); err != nil {
			return Config{}, 0, fmt.Errorf("secure agent config: %w", err)
		}
	}
	info, err := os.Stat(absPath)
	if err != nil {
		return Config{}, 0, err
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return Config{}, 0, err
	}
	cfg, err := parseConfigDocument(data, absPath)
	if err != nil {
		return Config{}, 0, err
	}
	return cfg, info.Mode().Perm(), nil
}

func parseConfigDocument(data []byte, absPath string) (Config, error) {
	var cfg Config
	if err := toml.Unmarshal(data, &cfg); err != nil {
		return Config{}, err
	}
	cfg.sourcePath = absPath
	if err := cfg.normalize(absPath); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// stagedConfig is a complete document that is ready to become the live config.
type stagedConfig struct {
	// source is the configured path, and path the actual file behind a symlink.
	source, path string
	// temp is the document beside path, or empty to write path in place.
	temp string
	// old is the live content that data replaces.
	old, data []byte
	mode      os.FileMode
}

// stageConfigDocument prepares a document for the caller to commit or discard.
// The live file must remain untouched until retiring tunnels join.
func stageConfigDocument(source string, mode os.FileMode, cfg Config) (*stagedConfig, error) {
	// Rename needs directory permissions, not write access to the config.
	// Honor both the read-only bits (even as root) and filesystem ACLs.
	if mode&0o222 == 0 {
		return nil, &os.PathError{Op: "write", Path: source, Err: os.ErrPermission}
	}
	// Publish beside the actual file without replacing a config symlink.
	path, err := filepath.EvalSymlinks(source)
	if err != nil {
		return nil, err
	}
	current, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer current.Close()
	info, err := current.Stat()
	if err != nil {
		return nil, err
	}
	old, err := io.ReadAll(current)
	if err != nil {
		return nil, err
	}

	data, err := toml.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(cfg.Tunnels, TunnelConfig.holdsSecret) {
		mode &^= 0o077
	}
	staged := &stagedConfig{source: source, path: path, old: old, data: data, mode: mode}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".agent-config-*")
	inPlace := folderRefusesReplacement(err)
	if err == nil && runtime.GOOS != "windows" && (utils.CopyOwner(tmp, info) != nil || tmp.Chmod(mode) != nil) {
		// A replacement would take the config away from its owner.
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		inPlace = true
	}
	if inPlace {
		// A refusal here still leaves every tunnel running.
		return staged, staged.restrict(current)
	}
	if err != nil {
		return nil, err
	}
	staged.temp = tmp.Name()
	if runtime.GOOS == "windows" {
		err = utils.EnsurePrivateFile(tmp.Name())
	}
	if err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		staged.discard()
		return nil, err
	}
	return staged, nil
}

func (s *stagedConfig) discard() {
	if s.temp != "" {
		_ = os.Remove(s.temp)
	}
}

func (s *stagedConfig) commit() error {
	// Someone may have edited the file, or switched the symlink to it, while
	// the tunnels stopped.
	path, err := filepath.EvalSymlinks(s.source)
	if err != nil {
		return err
	}
	live, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if path != s.path || !bytes.Equal(live, s.old) {
		return errors.New("agent config changed on disk during the update; try again")
	}
	if s.temp != "" {
		if err := os.Rename(s.temp, s.path); !folderRefusesReplacement(err) {
			return err
		}
	}
	return s.overwrite()
}

// restrict removes the access of others before a secret enters the live file.
func (s *stagedConfig) restrict(file *os.File) error {
	// Loading the config already made it private on Windows.
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := file.Stat()
	if err == nil && info.Mode().Perm()&^s.mode != 0 {
		err = file.Chmod(info.Mode().Perm() & s.mode)
	}
	if err != nil {
		return fmt.Errorf("restrict agent config that holds a secret: %w", err)
	}
	return nil
}

// overwrite serves a config that cannot be replaced. It is not atomic, so a
// failed write, such as on a full disk, puts the old content back.
func (s *stagedConfig) overwrite() error {
	file, err := os.OpenFile(s.path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := s.restrict(file); err != nil {
		return err
	}
	write := func(data []byte) error {
		if _, err := file.WriteAt(data, 0); err != nil {
			return err
		}
		if err := file.Truncate(int64(len(data))); err != nil {
			return err
		}
		return file.Sync()
	}
	if err := write(s.data); err != nil {
		return errors.Join(err, write(s.old))
	}
	return nil
}

// folderRefusesReplacement reports an error that concerns the folder of the
// config, not the file: a read-only folder, or a container mount of the one file.
func folderRefusesReplacement(err error) bool {
	return errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EROFS) || errors.Is(err, syscall.EBUSY)
}

func (cfg TunnelConfig) holdsSecret() bool {
	return strings.TrimSpace(cfg.OIDCClientSecret) != "" ||
		strings.TrimSpace(cfg.SMTPPassword) != "" ||
		strings.TrimSpace(cfg.IdentityJSON) != "" ||
		strings.TrimSpace(cfg.FacilitatorToken) != ""
}

func (cfg *Config) normalize(configPath string) error {
	var configDir string
	if absConfig, err := filepath.Abs(strings.TrimSpace(configPath)); err == nil {
		configDir = filepath.Dir(absConfig)
	} else {
		configDir = "."
	}

	cfg.Agent.StateDir = strings.TrimSpace(cfg.Agent.StateDir)
	cfg.Agent.ControlAddr = strings.TrimSpace(cfg.Agent.ControlAddr)
	cfg.Agent.ServiceName = strings.TrimSpace(cfg.Agent.ServiceName)
	cfg.Agent.AllowedWallets = utils.CompactStrings(cfg.Agent.AllowedWallets)
	if cfg.Agent.StateDir == "" {
		cfg.Agent.StateDir = service.DefaultDataDir()
	} else {
		cfg.Agent.StateDir = resolveAgentPath(configDir, cfg.Agent.StateDir)
	}
	cfg.Agent.ControlAddr = cmp.Or(cfg.Agent.ControlAddr, DefaultControlAddr)
	cfg.Agent.ServiceName = cmp.Or(cfg.Agent.ServiceName, DefaultServiceName)

	for i := range cfg.Tunnels {
		t := &cfg.Tunnels[i]
		t.ID = cmp.Or(strings.TrimSpace(t.ID), strings.TrimSpace(t.Name), fmt.Sprintf("tunnel-%d", i+1))
		if err := t.Normalize(); err != nil {
			return fmt.Errorf("normalize tunnel %q: %w", t.ID, err)
		}
		// TOML omits empty lists. Clearing an already absent list must not
		// turn an unchanged PATCH into a runtime restart.
		if len(t.Allow) == 0 {
			t.Allow = nil
		}
		if len(t.EmailList) == 0 {
			t.EmailList = nil
		}
		t.Serve = resolveAgentPath(configDir, t.Serve)
		t.SAMLMetadataFile = resolveAgentPath(configDir, t.SAMLMetadataFile)
		t.TLSCert = resolveAgentPath(configDir, t.TLSCert)
		t.TLSKey = resolveAgentPath(configDir, t.TLSKey)
		t.TLSStateDir = resolveAgentPath(configDir, t.TLSStateDir)
		t.TLSMonitorStateDir = resolveAgentPath(configDir, t.TLSMonitorStateDir)
		t.TLSMonitorBaseline = resolveAgentPath(configDir, t.TLSMonitorBaseline)
		t.DirectStateDir = resolveAgentPath(configDir, t.DirectStateDir)
		t.DirectMeshConfig = resolveAgentPath(configDir, t.DirectMeshConfig)
		if t.IdentityPath != "" {
			t.IdentityPath = resolveAgentPath(configDir, t.IdentityPath)
		}
		if t.IdentityPath == "" {
			if len(cfg.Tunnels) <= 1 {
				t.IdentityPath = filepath.Join(cfg.Agent.StateDir, defaultIdentityFilename)
			} else {
				t.IdentityPath = filepath.Join(cfg.Agent.StateDir, t.ID, defaultIdentityFilename)
			}
		}
	}
	return nil
}

func resolveAgentPath(configDir, path string) string {
	if path != "" && !filepath.IsAbs(path) {
		return filepath.Join(configDir, path)
	}
	return path
}

func (cfg Config) Validate() error {
	if strings.TrimSpace(cfg.Agent.StateDir) == "" {
		return errAgentStateDirIsRequired
	}
	if strings.TrimSpace(cfg.Agent.ControlAddr) == "" {
		return errAgentControlAddrIsRequired
	}
	if err := validateControlAddr(cfg.Agent.ControlAddr); err != nil {
		return err
	}
	if err := validateAgentPathComponent("agent.service_name", cfg.Agent.ServiceName); err != nil {
		return err
	}
	seen := make(map[string]struct{}, len(cfg.Tunnels))
	for _, tunnel := range cfg.Tunnels {
		if err := tunnel.Validate(); err != nil {
			return err
		}
		if _, ok := seen[tunnel.ID]; ok {
			return fmt.Errorf("duplicate tunnel id %q", tunnel.ID)
		}
		seen[tunnel.ID] = struct{}{}
	}
	return nil
}

func (cfg TunnelConfig) Validate() error {
	if err := validateAgentPathComponent("tunnel id", cfg.ID); err != nil {
		return err
	}
	if _, err := cfg.Resolve(); err != nil {
		return fmt.Errorf("validate tunnel %q: %w", cfg.ID, err)
	}
	return nil
}

func validateAgentPathComponent(name, value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return fmt.Errorf("%s is required", name)
	}
	if value == "." || value == ".." {
		return fmt.Errorf("%s cannot be %q", name, value)
	}
	for _, r := range value {
		if invalidAgentPathComponentRune(r) {
			return fmt.Errorf("%s contains invalid character %q", name, r)
		}
	}
	return nil
}

func invalidAgentPathComponentRune(r rune) bool {
	return unicode.IsSpace(r) || r < 0x20 || r == 0x7f || strings.ContainsRune(agentPathInvalidChars, r)
}
