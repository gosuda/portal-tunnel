package installer

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRelayScriptShell(t *testing.T) {
	script, filename, contentType, err := RelayScript("https://relay.example.com", false)
	if err != nil {
		t.Fatalf("RelayScript failed: %v", err)
	}
	if filename != "install.sh" {
		t.Errorf("expected install.sh, got %q", filename)
	}
	if contentType != "text/x-shellscript" {
		t.Errorf("expected text/x-shellscript, got %q", contentType)
	}
	if strings.Contains(script, "\r") {
		t.Errorf("expected shell script to contain no carriage returns (\\r), but found one")
	}
	if !strings.Contains(script, "BASE_URL='https://relay.example.com'") {
		t.Errorf("expected script to contain BASE_URL override")
	}
}

func TestRelayShellScriptLineEndings(t *testing.T) {
	const script = "#!/usr/bin/env sh\nset -eu\necho hello\n"
	const expected = "#!/usr/bin/env sh\n" +
		"BASE_URL='https://relay.example.com'\n" +
		"RELAY_URL='https://relay.example.com'\n" +
		"BIN_PATH_PREFIX='api/install/bin'\n" +
		"set -eu\necho hello\n"
	for _, tc := range []struct {
		name, newline string
	}{
		{"LF", "\n"},
		{"CRLF", "\r\n"},
		{"CR", "\r"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := strings.ReplaceAll(script, "\n", tc.newline)
			result := relayShellScript("https://relay.example.com", input)
			if result != expected {
				t.Errorf("normalized script = %q, want %q", result, expected)
			}
		})
	}
}

func TestRelayScript_PowerShell(t *testing.T) {
	script, filename, contentType, err := RelayScript("https://relay.example.com", true)
	if err != nil {
		t.Fatalf("RelayScript failed: %v", err)
	}
	if filename != "install.ps1" {
		t.Errorf("expected install.ps1, got %q", filename)
	}
	if contentType != "text/plain; charset=utf-8" {
		t.Errorf("expected text/plain; charset=utf-8, got %q", contentType)
	}
	if !strings.Contains(script, "$env:BASE_URL = 'https://relay.example.com'") {
		t.Errorf("expected powershell script to contain BASE_URL override")
	}
}

func TestRelayScript_EmptyPortalURL(t *testing.T) {
	_, _, _, err := RelayScript("   ", false)
	if !errors.Is(err, errPortalURLIsRequired) {
		t.Errorf("expected errPortalURLIsRequired, got %v", err)
	}
}

// runInstallerFunction runs the function name of install.ps1 with pwsh and
// args, and returns what it writes.
func runInstallerFunction(t *testing.T, name string, args ...string) string {
	t.Helper()
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh is not installed")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "install.ps1")
	harness := filepath.Join(dir, "harness.ps1")
	if err := os.WriteFile(script, []byte(installPowerShellScript), 0o644); err != nil {
		t.Fatal(err)
	}
	const harnessScript = `param($Script, $Name)
$ErrorActionPreference = "Stop"
$Ast = [System.Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$null)
$Function = $Ast.Find({ param($Node) $Node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $Node.Name -eq $Name }, $true)
if (-not $Function) { throw "install.ps1 has no $Name" }
Invoke-Expression $Function.Extent.Text
& $Name @args
`
	if err := os.WriteFile(harness, []byte(harnessScript), 0o644); err != nil {
		t.Fatal(err)
	}
	cmdArgs := append([]string{"-NoProfile", "-NonInteractive", "-File", harness, script, name}, args...)
	out, err := exec.CommandContext(t.Context(), pwsh, cmdArgs...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v: %s", name, err, out)
	}
	return strings.TrimSpace(string(out))
}

// install.ps1 runs as administrator and installs what it downloads into
// Program Files. Any program of the user can swap a file in the temporary
// directory of the user between the checksum and the install, so the
// installer downloads into a new directory beside Portal\bin, which only
// administrators can change.
func TestPowerShellInstallerStagesBesideTheInstallDirectory(t *testing.T) {
	portal := filepath.Join(t.TempDir(), "Program Files", "Portal")
	userTemp := t.TempDir()
	for _, name := range []string{"TEMP", "TMP", "TMPDIR"} {
		t.Setenv(name, userTemp)
	}
	stage := runInstallerFunction(t, "New-StageDir", filepath.Join(portal, "bin"))
	if filepath.Dir(stage) != portal {
		t.Fatalf("New-StageDir = %s; want a new directory in %s", stage, portal)
	}
	if info, err := os.Stat(stage); err != nil || !info.IsDir() {
		t.Fatalf("New-StageDir did not create %s: %v", stage, err)
	}
}

// install.ps1 removes what older installers put in the user profile, where
// any program of the user can replace it: the CLI, Portal Desktop, and the
// Start menu shortcut of the user that starts that desktop.
func TestPowerShellInstallerRemovesTheLegacyInstall(t *testing.T) {
	root := t.TempDir()
	legacy := filepath.Join(root, "portal", "bin")
	shortcut := filepath.Join(root, "Programs", "Portal Desktop.lnk")
	files := []string{shortcut}
	for _, name := range []string{"portal.exe", "portal.exe.old", "portal-desktop.exe", "portal-desktop.exe.old"} {
		files = append(files, filepath.Join(legacy, name))
	}
	for _, file := range files {
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runInstallerFunction(t, "Remove-LegacyInstall", legacy, shortcut)
	for _, left := range append(files, legacy, filepath.Dir(legacy)) {
		if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is still there: %v", left, err)
		}
	}
}
