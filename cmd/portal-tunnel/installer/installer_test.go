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

// install.ps1 runs as administrator and installs what it downloads into
// Program Files. Any program of the user can swap a file in the temporary
// directory of the user between the checksum and the install, so the
// installer never downloads there.
func TestPowerShellInstallerDoesNotStageInTheUserTemp(t *testing.T) {
	script := strings.ToLower(installPowerShellScript)
	for _, temp := range []string{"$env:temp", "$env:tmp", "gettemppath", "new-temporaryfile"} {
		if strings.Contains(script, temp) {
			t.Errorf("install.ps1 uses %s", temp)
		}
	}
}

// install.ps1 removes what older installers put in the user profile, where
// any program of the user can replace it: the CLI, Portal Desktop, and the
// Start menu shortcut of the user that starts that desktop.
func TestPowerShellInstallerRemovesTheLegacyInstall(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh is not installed")
	}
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
	script := filepath.Join(root, "install.ps1")
	harness := filepath.Join(root, "harness.ps1")
	if err := os.WriteFile(script, []byte(installPowerShellScript), 0o644); err != nil {
		t.Fatal(err)
	}
	const harnessScript = `param($Script, $Dir, $Shortcut)
$ErrorActionPreference = "Stop"
$Ast = [System.Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$null)
$Function = $Ast.Find({ param($Node) $Node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $Node.Name -eq "Remove-LegacyInstall" }, $true)
if (-not $Function) { throw "install.ps1 has no Remove-LegacyInstall" }
Invoke-Expression $Function.Extent.Text
Remove-LegacyInstall $Dir $Shortcut
`
	if err := os.WriteFile(harness, []byte(harnessScript), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(t.Context(), pwsh, "-NoProfile", "-NonInteractive", "-File", harness, script, legacy, shortcut).CombinedOutput()
	if err != nil {
		t.Fatalf("Remove-LegacyInstall: %v: %s", err, out)
	}
	for _, left := range append(files, legacy, filepath.Dir(legacy)) {
		if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is still there: %v", left, err)
		}
	}
}
