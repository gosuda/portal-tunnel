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
	for _, want := range []string{
		"$RelayBaseUrl = 'https://relay.example.com'",
		"$RelayRelayUrl = 'https://relay.example.com'",
		"$RelayBinPathPrefix = 'api/install/bin'",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("expected powershell script to contain %q", want)
		}
	}
	for _, want := range []string{"$env:BASE_URL", "$env:RELAY_URL", "$env:BIN_PATH_PREFIX"} {
		if strings.Contains(script, want) {
			t.Errorf("expected powershell script to name no ambient source variable, found %q", want)
		}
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

// install.ps1 runs its installer at load, so tests cannot load the whole
// file. runInstallerSnippet defines every function of install.ps1 with pwsh
// and runs snippet against them, with $env:INSTALLER_TEST_ROOT naming a
// directory the test owns. It returns what the snippet writes.
func runInstallerSnippet(t *testing.T, snippet string) string {
	t.Helper()
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh is not installed")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "install.ps1")
	loader := filepath.Join(dir, "loader.ps1")
	snippetFile := filepath.Join(dir, "snippet.ps1")
	if err := os.WriteFile(script, []byte(installPowerShellScript), 0o644); err != nil {
		t.Fatal(err)
	}
	const loaderScript = `param($Script, $Snippet)
$ErrorActionPreference = "Stop"
$Ast = [System.Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$null)
$Functions = $Ast.FindAll({ param($Node) $Node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
foreach ($Function in $Functions) { Invoke-Expression $Function.Extent.Text }
Invoke-Expression (Get-Content -Raw $Snippet)
`
	if err := os.WriteFile(loader, []byte(loaderScript), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(snippetFile, []byte(snippet), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(t.Context(), pwsh, "-NoProfile", "-NonInteractive", "-File", loader, script, snippetFile).CombinedOutput()
	if err != nil {
		t.Fatalf("snippet: %v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

// A service whose move to Program Files failed, or was never reached
// because an earlier step failed, still runs the old program, which other
// programs of the user can replace. The installer leaves such a service
// stopped and starts again only the services whose current program is the
// protected installation.
func TestPowerShellInstallerRestartsOnlyMigratedServices(t *testing.T) {
	root := t.TempDir()
	install := filepath.Join(root, "Portal", "bin", "portal.exe")
	if err := os.MkdirAll(filepath.Dir(install), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(install, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INSTALLER_TEST_ROOT", root)
	const snippet = `
$InstallPath = Join-Path $env:INSTALLER_TEST_ROOT "Portal/bin/portal.exe"
$LegacyPath = Join-Path $env:INSTALLER_TEST_ROOT "legacy/portal.exe"
$Migrated = [pscustomobject]@{ Service = [pscustomobject]@{ Name = "portal-migrated" } }
$Legacy = [pscustomobject]@{ Service = [pscustomobject]@{ Name = "portal-legacy" } }
$Running = @($Migrated, $Legacy)
$Programs = @{ "portal-migrated" = $InstallPath; "portal-legacy" = $LegacyPath }
Get-RestartableService $Running $Programs $InstallPath
$Programs["portal-migrated"] = $LegacyPath
"---"
Get-RestartableService $Running $Programs $InstallPath
`
	if got, want := runInstallerSnippet(t, snippet), "portal-migrated\n---"; got != want {
		t.Fatalf("restartable = %q, want %q", got, want)
	}
}

// install.ps1 stages and installs only beside and in Portal\bin, which take
// their permissions from Program Files. An existing directory that breaks
// that rule, a link or one a program of the user can change, stops the
// installer before anything is staged.
func TestPowerShellInstallerRejectsUnsafeInstallDirectory(t *testing.T) {
	root := t.TempDir()
	plain := filepath.Join(root, "plain")
	if err := os.MkdirAll(plain, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(plain, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INSTALLER_TEST_ROOT", root)
	const snippet = `
$Results = @()
foreach ($Name in @("plain", "file", "link", "missing")) {
    $Path = Join-Path $env:INSTALLER_TEST_ROOT $Name
    try {
        Assert-ProtectedDir $Path
        $Results += "${Name}:ok"
    } catch {
        $Results += "${Name}:rejected"
    }
}
$Results -join [Environment]::NewLine
`
	if got, want := runInstallerSnippet(t, snippet), "plain:ok\nfile:rejected\nlink:rejected\nmissing:ok"; got != want {
		t.Fatalf("protected = %q, want %q", got, want)
	}
}

// install.ps1 judges an install directory only by the rights that change
// files. The composite sets also carry read and execute rights, so testing
// them flagged the inherited read access of a protected installation as
// writable and stopped reinstalls and upgrades.
func TestPowerShellInstallerWritableAccessMask(t *testing.T) {
	t.Setenv("INSTALLER_TEST_ROOT", t.TempDir())
	const snippet = `
$Cases = @(
    @("ReadAndExecute", $false),
    @("Read", $false),
    @("ExecuteFile", $false),
    @("WriteData", $true),
    @("Modify", $true),
    @("FullControl", $true)
)
$Results = @()
foreach ($Case in $Cases) {
    $Rights = [System.Security.AccessControl.FileSystemRights]$Case[0]
    $Results += "$($Case[0]):$(Test-WritableAccess $Rights)"
}
$Results -join [Environment]::NewLine
`
	if got, want := runInstallerSnippet(t, snippet), "ReadAndExecute:False\nRead:False\nExecuteFile:False\nWriteData:True\nModify:True\nFullControl:True"; got != want {
		t.Fatalf("writable = %q, want %q", got, want)
	}
}

// install.ps1 takes its install source only from the script: the official
// release, or the relay that served it through the relay variables. Ambient
// source and file overrides never select the bytes: a program of the user
// that seeds them before an administrator runs the installer would otherwise
// choose the bytes that land in Program Files, and the checksum with them.
func TestPowerShellInstallerIgnoresAmbientUrlOverrides(t *testing.T) {
	t.Setenv("BASE_URL", "https://evil.example")
	t.Setenv("BIN_PATH_PREFIX", "evil-prefix")
	t.Setenv("BIN_URL", "https://evil.example/portal.exe")
	t.Setenv("CHECKSUM_URL", "https://evil.example/portal.exe.sha256")
	t.Setenv("DESKTOP_URL", "https://evil.example/portal-desktop.exe")
	t.Setenv("INSTALLER_TEST_ROOT", t.TempDir())
	const snippet = `
$OfficialBaseUrl = "https://github.com/gosuda/portal-tunnel/releases/latest/download"
$Official = Resolve-InstallSource $null $null $null
$Source = Resolve-DownloadSource $Official.BaseUrl $Official.BinPathPrefix "amd64"
@($Official.BaseUrl, $Official.RelayUrl, $Source.BinUrl, $Source.ChecksumUrl, $Source.DesktopUrl) -join [Environment]::NewLine
"---"
$Relay = Resolve-InstallSource "https://relay.example.com" "https://relay.example.com" "api/install/bin"
$RelaySource = Resolve-DownloadSource $Relay.BaseUrl $Relay.BinPathPrefix "arm64"
@($Relay.BaseUrl, $Relay.RelayUrl, $RelaySource.BinUrl, $RelaySource.ChecksumUrl, $RelaySource.DesktopUrl) -join [Environment]::NewLine
`
	const want = "https://github.com/gosuda/portal-tunnel/releases/latest/download\n" +
		"https://your-relay.example.com\n" +
		"https://github.com/gosuda/portal-tunnel/releases/latest/download/portal-windows-amd64.exe\n" +
		"https://github.com/gosuda/portal-tunnel/releases/latest/download/portal-windows-amd64.exe.sha256\n" +
		"https://github.com/gosuda/portal-tunnel/releases/latest/download/portal-desktop-windows-amd64.exe\n" +
		"---\n" +
		"https://relay.example.com\n" +
		"https://relay.example.com\n" +
		"https://relay.example.com/api/install/bin/windows-arm64\n" +
		"https://relay.example.com/api/install/bin/windows-arm64.sha256\n" +
		"https://relay.example.com/portal-desktop-windows-arm64.exe"
	if got := runInstallerSnippet(t, snippet); got != want {
		t.Fatalf("source = %q, want %q", got, want)
	}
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
