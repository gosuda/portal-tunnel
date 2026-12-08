package installer

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
// installer before anything is staged. Whether a plain directory passes
// depends on its access list: the per-user temporary directory grants the
// user write access, so Windows rejects it while the check is skipped
// elsewhere. The protected allowlist itself is pinned with synthetic
// rules in TestPowerShellInstallerProtectedAccessNamesUnprivilegedWriters.
func TestPowerShellInstallerRejectsUnsafeInstallDirectory(t *testing.T) {
	root := t.TempDir()
	plain := filepath.Join(root, "plain")
	if err := os.MkdirAll(plain, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "userwritable"), 0o755); err != nil {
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
foreach ($Name in @("plain", "userwritable", "file", "link", "missing")) {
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
	want := "plain:ok\nuserwritable:ok\nfile:rejected\nlink:rejected\nmissing:ok"
	if runtime.GOOS == "windows" {
		// The per-user temporary directory grants the user write access,
		// which Assert-ProtectedDir rejects. Mutating the fixture DACL
		// instead would lock a non-admin test owner out of listing it
		// and break the temporary directory cleanup.
		want = "plain:rejected\nuserwritable:rejected\nfile:rejected\nlink:rejected\nmissing:ok"
	}
	if got := runInstallerSnippet(t, snippet); got != want {
		t.Fatalf("protected = %q, want %q", got, want)
	}
}

// syntheticAccessRuleSnippet defines New-AccessRule, which builds a synthetic
// access rule from plain values. The Windows security constructors throw on
// Linux and macOS, while the installer judges only these properties, so the
// tests below run everywhere pwsh runs.
const syntheticAccessRuleSnippet = `
class FakeIdentity {
    [string]$Sid
    FakeIdentity([string]$Sid) { $this.Sid = $Sid }
    [object] Translate($Type) { return [PSCustomObject]@{ Value = $this.Sid } }
    [string] ToString() { return $this.Sid }
}
function New-AccessRule($Sid, $Rights, $Propagation, $Type) {
    [PSCustomObject]@{
        IdentityReference = [FakeIdentity]::new($Sid)
        FileSystemRights = [Security.AccessControl.FileSystemRights]$Rights
        PropagationFlags = [Security.AccessControl.PropagationFlags]$Propagation
        AccessControlType = $Type
    }
}
`

// install.ps1 judges an access list only by the entries that let their
// holder change the directory itself. The allowlist names only SYSTEM, the
// Administrators group, and TrustedInstaller, so a user write entry is
// rejected while read entries, inherit-only placeholders such as CREATOR
// OWNER, and deny entries are accepted.
func TestPowerShellInstallerProtectedAccessNamesUnprivilegedWriters(t *testing.T) {
	t.Setenv("INSTALLER_TEST_ROOT", t.TempDir())
	const snippet = syntheticAccessRuleSnippet + `
$Privileged = @(
    (New-AccessRule "S-1-5-18" "FullControl" "None" "Allow"),
    (New-AccessRule "S-1-5-32-544" "FullControl" "None" "Allow"),
    (New-AccessRule "S-1-5-80-956008885-3418522649-1831038044-1853296211-2271478464" "FullControl" "None" "Allow")
)
$Cases = @(
    @("privileged", ($Privileged), ""),
    @("user-write", ($Privileged + (New-AccessRule "S-1-5-21-100-200-300-1001" "WriteData" "None" "Allow")), "S-1-5-21-100-200-300-1001"),
    @("user-read", ($Privileged + (New-AccessRule "S-1-5-21-100-200-300-1001" "ReadAndExecute" "None" "Allow")), ""),
    @("creator-inherit-only", ($Privileged + (New-AccessRule "S-1-3-0" "FullControl" "InheritOnly" "Allow")), ""),
    @("user-deny", ($Privileged + (New-AccessRule "S-1-5-21-100-200-300-1001" "FullControl" "None" "Deny")), "")
)
$Results = @()
foreach ($Case in $Cases) {
    $Offender = Test-ProtectedAccess $Case[1]
    $Shown = ""
    if ($null -ne $Offender) { $Shown = $Offender }
    $Results += "$($Case[0]):$Shown"
}
$Results -join [Environment]::NewLine
`
	const want = "privileged:\n" +
		"user-write:S-1-5-21-100-200-300-1001\n" +
		"user-read:\n" +
		"creator-inherit-only:\n" +
		"user-deny:"
	if got := runInstallerSnippet(t, snippet); got != want {
		t.Fatalf("protected access = %q, want %q", got, want)
	}
}

// install.ps1 checks each staged file itself after verifying its checksum.
// The staged files inherit their access list from Portal, where an
// inherit-only entry for an unprivileged program, which Assert-ProtectedDir
// skips on the directory, is effective write access to the file.
func TestPowerShellInstallerStagedFileRejectsInheritedWriter(t *testing.T) {
	t.Setenv("INSTALLER_TEST_ROOT", t.TempDir())
	const snippet = syntheticAccessRuleSnippet + `
$Privileged = @(
    (New-AccessRule "S-1-5-18" "FullControl" "None" "Allow"),
    (New-AccessRule "S-1-5-32-544" "FullControl" "None" "Allow"),
    (New-AccessRule "S-1-5-80-956008885-3418522649-1831038044-1853296211-2271478464" "FullControl" "None" "Allow")
)
$Cases = @(
    @("privileged", ($Privileged), ""),
    @("user-write", ($Privileged + (New-AccessRule "S-1-5-21-100-200-300-1001" "WriteData" "None" "Allow")), "S-1-5-21-100-200-300-1001"),
    @("inherited-user-write", ($Privileged + (New-AccessRule "S-1-5-21-100-200-300-1001" "WriteData" "InheritOnly" "Allow")), "S-1-5-21-100-200-300-1001"),
    @("creator-inherit-only", ($Privileged + (New-AccessRule "S-1-3-0" "FullControl" "InheritOnly" "Allow")), "S-1-3-0"),
    @("user-read", ($Privileged + (New-AccessRule "S-1-5-21-100-200-300-1001" "ReadAndExecute" "None" "Allow")), ""),
    @("user-deny", ($Privileged + (New-AccessRule "S-1-5-21-100-200-300-1001" "FullControl" "None" "Deny")), "")
)
$Results = @()
foreach ($Case in $Cases) {
    $Offender = Test-StagedAccess $Case[1]
    $Shown = ""
    if ($null -ne $Offender) { $Shown = $Offender }
    $Results += "$($Case[0]):$Shown"
}
$Results -join [Environment]::NewLine
`
	const want = "privileged:\n" +
		"user-write:S-1-5-21-100-200-300-1001\n" +
		"inherited-user-write:S-1-5-21-100-200-300-1001\n" +
		"creator-inherit-only:S-1-3-0\n" +
		"user-read:\n" +
		"user-deny:"
	if got := runInstallerSnippet(t, snippet); got != want {
		t.Fatalf("staged access = %q, want %q", got, want)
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
	runInstallerFunction(t, "Remove-LegacyInstall", legacy, shortcut, filepath.Join(root, "Program Files", "Portal", "bin"))
	for _, left := range append(files, legacy, filepath.Dir(legacy)) {
		if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is still there: %v", left, err)
		}
	}
}

// install.ps1 judges an access entry by what it grants the directory itself.
// Windows keeps generic SIDs such as CREATOR OWNER (S-1-3-0) in inherit-only
// ACEs as placeholders and maps them onto created children, so the standard
// Program Files ACL carries an inherit-only FullControl entry that must not
// read as an unprivileged writer.
func TestPowerShellInstallerDirectoryWriterSkipsInheritOnly(t *testing.T) {
	t.Setenv("INSTALLER_TEST_ROOT", t.TempDir())
	const snippet = `
$Cases = @(
    @("ReadAndExecute", "None", $false),
    @("WriteData", "None", $true),
    @("Modify", "None", $true),
    @("FullControl", "None", $true),
    @("Modify", "NoPropagateInherit", $true),
    @("FullControl", "InheritOnly", $false),
    @("WriteData", "InheritOnly", $false),
    @("FullControl", "NoPropagateInherit, InheritOnly", $false)
)
$Results = @()
foreach ($Case in $Cases) {
    $Rights = [System.Security.AccessControl.FileSystemRights]$Case[0]
    $Flags = [System.Security.AccessControl.PropagationFlags]$Case[1]
    $Results += "$($Case[0])/$($Case[1]):$(Test-DirectoryWriter $Rights $Flags)"
}
$Results -join [Environment]::NewLine
`
	const want = "ReadAndExecute/None:False\n" +
		"WriteData/None:True\n" +
		"Modify/None:True\n" +
		"FullControl/None:True\n" +
		"Modify/NoPropagateInherit:True\n" +
		"FullControl/InheritOnly:False\n" +
		"WriteData/InheritOnly:False\n" +
		"FullControl/NoPropagateInherit, InheritOnly:False"
	if got := runInstallerSnippet(t, snippet); got != want {
		t.Fatalf("directory writer = %q, want %q", got, want)
	}
}

// install.ps1 cleans the legacy directory only when it is a plain directory
// outside the protected installation. A seeded LOCALAPPDATA or a junction
// planted before the elevated install can steer it at or inside the install
// directory, where deleting would remove the verified portal.
func TestPowerShellInstallerLegacyCleanupRejectsRedirectedDir(t *testing.T) {
	root := t.TempDir()
	install := filepath.Join(root, "Program Files", "Portal", "bin")
	if err := os.MkdirAll(install, 0o755); err != nil {
		t.Fatal(err)
	}
	guarded := filepath.Join(install, "portal.exe")
	if err := os.WriteFile(guarded, []byte("protected"), 0o644); err != nil {
		t.Fatal(err)
	}
	shortcut := filepath.Join(root, "Programs", "Portal Desktop.lnk")
	if err := os.MkdirAll(filepath.Dir(shortcut), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shortcut, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// A link that steers the legacy directory into the installation.
	link := filepath.Join(root, "profile", "bin")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(install, link); err != nil {
		t.Fatal(err)
	}
	runInstallerFunction(t, "Remove-LegacyInstall", link, shortcut, install)
	for _, want := range []string{guarded, shortcut} {
		if _, err := os.Stat(want); err != nil {
			t.Errorf("%s is gone: %v", want, err)
		}
	}
	// The legacy directory naming the installation itself, and one inside
	// it, are left alone too.
	inner := filepath.Join(install, "staged")
	if err := os.MkdirAll(inner, 0o755); err != nil {
		t.Fatal(err)
	}
	innerFile := filepath.Join(inner, "portal.exe")
	if err := os.WriteFile(innerFile, []byte("protected"), 0o644); err != nil {
		t.Fatal(err)
	}
	runInstallerFunction(t, "Remove-LegacyInstall", install, shortcut, install)
	runInstallerFunction(t, "Remove-LegacyInstall", inner, shortcut, install)
	for _, want := range []string{guarded, innerFile, shortcut} {
		if _, err := os.Stat(want); err != nil {
			t.Errorf("%s is gone: %v", want, err)
		}
	}
}
