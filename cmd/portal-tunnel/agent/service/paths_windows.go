package service

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

func DefaultConfigPath() string {
	return filepath.Join(DefaultDataDir(), defaultConfigFilename)
}

// DefaultDataDir is ProgramData\Portal Tunnel\Agent on the volume that holds
// Windows. The elevated CLI registers this path for the LocalSystem service,
// so a non-elevated program must not be able to move it. Such a program can
// set ProgramData and SystemDrive in HKCU\Environment, and the ProgramData
// known folder is stored as %SystemDrive%\ProgramData. The kernel reports the
// Windows directory without the environment.
func DefaultDataDir() string {
	volume := `C:`
	if windowsDir, err := windows.GetSystemWindowsDirectory(); err == nil && filepath.VolumeName(windowsDir) != "" {
		volume = filepath.VolumeName(windowsDir)
	}
	return filepath.Join(volume+`\`, "ProgramData", "Portal Tunnel", "Agent")
}
