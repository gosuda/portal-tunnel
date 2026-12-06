package installer

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/gosuda/portal-tunnel/v2/types"
)

// windowsCLI is where install.ps1 puts the portal CLI: in Portal\bin of the
// Program Files folder. The files there take the permissions of that folder,
// so only administrators and SYSTEM can change them. Windows keeps the folder
// for the machine, so a user cannot move it as with an environment variable.
func windowsCLI() (string, error) {
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", fmt.Errorf("find the Program Files folder: %w", err)
	}
	return filepath.Join(programFiles, "Portal", "bin", "portal.exe"), nil
}

// ProtectedCLI is the path of the CLI at executable that the agent service
// may run and portal update may replace. On Windows that is only the CLI in
// windowsCLI. A CLI in another place, such as the user profile where older
// installers put it, can be replaced by any program of the user, which then
// runs with the rights of the service, so ProtectedCLI refuses it. It
// returns the path in Program Files, not executable, so that a link to the
// CLI there does not become the path that a service runs.
func ProtectedCLI(executable string) (string, error) {
	cli, err := windowsCLI()
	if err != nil {
		return "", err
	}
	running, runningErr := os.Stat(executable)
	installed, installedErr := os.Stat(cli)
	if runningErr == nil && installedErr == nil && os.SameFile(running, installed) {
		return cli, nil
	}
	return "", fmt.Errorf("%s is not the portal CLI in %s, which only administrators can change. "+
		"On Windows, the agent service runs and portal update replaces only that CLI. "+
		"Install it there in PowerShell run as administrator; the installer also moves an older installation: "+
		"irm %s/latest/download/install.ps1 | iex", executable, filepath.Dir(cli), types.OfficialReleaseBaseURL)
}
