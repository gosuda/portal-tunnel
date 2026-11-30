package service

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/gosuda/portal-tunnel/v2/utils"
)

const defaultConfigFilename = "config.toml"

type Definition struct {
	Name        string
	DisplayName string
	Description string
	Executable  string
	Args        []string
	WorkingDir  string
}

func DefaultConfigPath() string {
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(windowsProgramDataDir(), "Portal Tunnel", "Agent", defaultConfigFilename)
	case "darwin":
		return darwinAgentConfigPath()
	default:
		return linuxAgentConfigPath()
	}
}

func darwinAgentConfigPath() string {
	if os.Geteuid() == 0 {
		return filepath.Join(string(filepath.Separator), "Library", "Application Support", "Portal Tunnel", "Agent", defaultConfigFilename)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".", "Library", "Application Support", "Portal Tunnel", "Agent", defaultConfigFilename)
	}
	return filepath.Join(home, "Library", "Application Support", "Portal Tunnel", "Agent", defaultConfigFilename)
}

func linuxAgentConfigPath() string {
	if os.Geteuid() == 0 {
		return filepath.Join(string(filepath.Separator), "etc", "portal-tunnel", "agent", defaultConfigFilename)
	}
	configHome := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME"))
	if configHome == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return filepath.Join(".", ".config", "portal-tunnel", "agent", defaultConfigFilename)
		}
		configHome = filepath.Join(home, ".config")
	}
	return filepath.Join(configHome, "portal-tunnel", "agent", defaultConfigFilename)
}

func DefaultDataDir() string {
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(windowsProgramDataDir(), "Portal Tunnel", "Agent")
	case "darwin":
		return darwinAgentDataDir()
	default:
		return linuxAgentDataDir()
	}
}

func darwinAgentDataDir() string {
	if os.Geteuid() == 0 {
		return filepath.Join(string(filepath.Separator), "Library", "Application Support", "Portal Tunnel", "Agent")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".", "Library", "Application Support", "Portal Tunnel", "Agent")
	}
	return filepath.Join(home, "Library", "Application Support", "Portal Tunnel", "Agent")
}

func linuxAgentDataDir() string {
	if os.Geteuid() == 0 {
		return filepath.Join(string(filepath.Separator), "var", "lib", "portal-tunnel", "agent")
	}
	dataHome := strings.TrimSpace(os.Getenv("XDG_DATA_HOME"))
	if dataHome == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return filepath.Join(".", ".local", "share", "portal-tunnel", "agent")
		}
		dataHome = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(dataHome, "portal-tunnel", "agent")
}

func windowsProgramDataDir() string {
	programData := strings.TrimSpace(os.Getenv("ProgramData"))
	if programData == "" {
		return `C:\ProgramData`
	}
	return programData
}

// installExecutable copies the binary at source to target, which must be in a
// directory that only root or administrators can write. A service that runs as
// root or LocalSystem must not run a file that the user can replace without
// elevation, such as a per-user install in the home directory.
func installExecutable(source, target string) error {
	data, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	if current, err := os.ReadFile(target); err == nil && bytes.Equal(current, data) {
		return nil
	}
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "portal-*.tmp")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, writeErr := tmp.Write(data)
	if err := errors.Join(writeErr, tmp.Close()); err != nil {
		return err
	}
	return utils.ReplaceExecutable(tmp.Name(), target)
}
