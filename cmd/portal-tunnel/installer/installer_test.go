package installer

import (
	"archive/tar"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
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
	if !strings.HasSuffix(strings.TrimSpace(script), "} 'https://relay.example.com'") {
		t.Errorf("expected powershell script to pass the relay URL to the installer block")
	}
	for _, unwanted := range []string{"$RelayBaseUrl", "$RelayBinPathPrefix"} {
		if strings.Contains(script, unwanted) {
			t.Errorf("expected powershell script not to trust relay download source %q", unwanted)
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
	// PowerShell on Windows ends each output line with CRLF.
	return strings.ReplaceAll(strings.TrimSpace(string(out)), "\r\n", "\n")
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
	// PowerShell on Windows ends each output line with CRLF.
	return strings.ReplaceAll(strings.TrimSpace(string(out)), "\r\n", "\n")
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
Get-RestartableService $Running $Programs $InstallPath | ForEach-Object { $_.Service.Name }
$Programs["portal-migrated"] = $LegacyPath
"---"
Get-RestartableService $Running $Programs $InstallPath | ForEach-Object { $_.Service.Name }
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
    (New-AccessRule "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" "FullControl" "None" "Allow")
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

// Windows makes the SID of a service from the SHA-1 of its upper-case name
// in UTF-16LE. Program Files gives TrustedInstaller full control, so a wrong
// SID in the allowlist refuses Portal\bin on every run after the first. The
// test derives the SID instead of repeating the one in install.ps1.
func TestPowerShellInstallerTrustsTrustedInstaller(t *testing.T) {
	var name []byte
	for _, c := range utf16.Encode([]rune("TRUSTEDINSTALLER")) {
		name = binary.LittleEndian.AppendUint16(name, c)
	}
	sum := sha1.Sum(name)
	sid := "S-1-5-80"
	for i := 0; i < len(sum); i += 4 {
		sid += fmt.Sprintf("-%d", binary.LittleEndian.Uint32(sum[i:]))
	}
	if got := strings.Split(runInstallerFunction(t, "Get-PrivilegedSids"), "\n"); !slices.Contains(got, sid) {
		t.Fatalf("Get-PrivilegedSids = %q, want it to contain TrustedInstaller %s", got, sid)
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
    (New-AccessRule "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" "FullControl" "None" "Allow")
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

// install.ps1 keeps privileged bytes on the official release even when a
// relay serves the script. The relay only becomes the suggested next hop:
// letting it choose both executable and checksum would run attacker-controlled
// bytes with administrator rights. Ambient file overrides never select bytes.
func TestPowerShellInstallerKeepsPrivilegedDownloadsOfficial(t *testing.T) {
	t.Setenv("BASE_URL", "https://evil.example")
	t.Setenv("BIN_PATH_PREFIX", "evil-prefix")
	t.Setenv("BIN_URL", "https://evil.example/portal.exe")
	t.Setenv("CHECKSUM_URL", "https://evil.example/portal.exe.sha256")
	t.Setenv("DESKTOP_URL", "https://evil.example/portal-desktop.exe")
	t.Setenv("INSTALLER_TEST_ROOT", t.TempDir())
	const snippet = `
$OfficialBaseUrl = "https://github.com/gosuda/portal-tunnel/releases/latest/download"
$Official = Resolve-InstallSource $null
$Source = Resolve-DownloadSource $Official.BaseUrl "amd64"
@($Official.BaseUrl, $Official.RelayUrl, $Source.BinUrl, $Source.ChecksumUrl, $Source.DesktopUrl) -join [Environment]::NewLine
"---"
$Relay = Resolve-InstallSource "https://relay.example.com"
$RelaySource = Resolve-DownloadSource $Relay.BaseUrl "arm64"
@($Relay.BaseUrl, $Relay.RelayUrl, $RelaySource.BinUrl, $RelaySource.ChecksumUrl, $RelaySource.DesktopUrl) -join [Environment]::NewLine
`
	const want = "https://github.com/gosuda/portal-tunnel/releases/latest/download\n" +
		"https://your-relay.example.com\n" +
		"https://github.com/gosuda/portal-tunnel/releases/latest/download/portal-windows-amd64.exe\n" +
		"https://github.com/gosuda/portal-tunnel/releases/latest/download/portal-windows-amd64.exe.sha256\n" +
		"https://github.com/gosuda/portal-tunnel/releases/latest/download/portal-desktop-windows-amd64.exe\n" +
		"---\n" +
		"https://github.com/gosuda/portal-tunnel/releases/latest/download\n" +
		"https://relay.example.com\n" +
		"https://github.com/gosuda/portal-tunnel/releases/latest/download/portal-windows-arm64.exe\n" +
		"https://github.com/gosuda/portal-tunnel/releases/latest/download/portal-windows-arm64.exe.sha256\n" +
		"https://github.com/gosuda/portal-tunnel/releases/latest/download/portal-desktop-windows-arm64.exe"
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

// install.ps1 never deletes the user-controlled legacy installation from an
// elevated process. A same-user process can swap unchecked ancestors between
// any reparse check and deletion, so the installer only warns and relies on
// machine PATH precedence plus service migration instead.
func TestPowerShellInstallerLeavesLegacyCleanupToItsOwner(t *testing.T) {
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
	out := runInstallerFunction(t, "Write-LegacyInstallWarning", legacy, shortcut)
	if !strings.Contains(out, "elevated cleanup cannot safely delete user-controlled paths") {
		t.Fatalf("warning = %q, want elevated-cleanup explanation", out)
	}
	for _, left := range files {
		if _, err := os.Stat(left); err != nil {
			t.Errorf("%s was deleted: %v", left, err)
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

func TestPowerShellInstallerWaitsForServiceTransitions(t *testing.T) {
	const snippet = `
$script:States = @("StopPending", "StopPending", "Stopped")
$script:Reads = 0
function Get-CimInstance {
    param($ClassName)
    $State = $script:States[[Math]::Min($script:Reads, $script:States.Count - 1)]
    $script:Reads++
    [pscustomobject]@{ Name = "portal"; State = $State; PathName = '"C:/Program Files/Portal/bin/portal.exe"' }
}
$Results = @()
$Results += "wait:$((Wait-ServiceState "portal" "Stopped" 2))"
$Results += "reads:$script:Reads"
$script:States = @("StopPending")
$script:Reads = 0
$Results += "timeout:$((Wait-ServiceState "portal" "Stopped" 0.3))"
$Results -join [Environment]::NewLine
`
	if got, want := runInstallerSnippet(t, snippet), "wait:True\nreads:3\ntimeout:False"; got != want {
		t.Fatalf("service waits = %q, want %q", got, want)
	}
}

func TestPowerShellInstallerRestartWaitsAreOrdered(t *testing.T) {
	stop := strings.Index(installPowerShellScript, "MethodName StopService")
	stopped := strings.Index(installPowerShellScript, `Wait-ServiceState $Entry.Service.Name "Stopped" 45`)
	start := strings.Index(installPowerShellScript, "MethodName StartService")
	running := strings.Index(installPowerShellScript, `Wait-ServiceState $Entry.Service.Name "Running" 45`)
	if stop < 0 || stopped < 0 || start < 0 || running < 0 || stop >= stopped || stopped >= start || start >= running {
		t.Fatalf("restart waits are not ordered: stop=%d stopped=%d start=%d running=%d", stop, stopped, start, running)
	}
}

func TestVerifyUpdateChecksumValidation(t *testing.T) {
	validHex := strings.Repeat("ab", 32)
	got, err := parseVerifyUpdateChecksumExpected([]byte(validHex + "  portal-linux-amd64\n"))
	if err != nil || got != validHex {
		t.Fatalf("parseVerifyUpdateChecksumExpected(valid) = %q, %v; want %q, nil", got, err, validHex)
	}
	for _, bad := range []string{
		"",
		"short",
		strings.Repeat("zz", 32) + "  portal-linux-amd64",
	} {
		if _, err := parseVerifyUpdateChecksumExpected([]byte(bad)); err == nil {
			t.Fatalf("parseVerifyUpdateChecksumExpected(%q) unexpectedly succeeded", bad)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", (64<<10)+10)))
	}))
	defer srv.Close()
	if _, err := fetchVerifyUpdateChecksumBody(srv.URL); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("fetchVerifyUpdateChecksumBody(oversized) = %v, want size limit error", err)
	}
}

func TestPowerShellDownloadLoopbackTLSAndRedirectSafety(t *testing.T) {
	shellName := "pwsh"
	if runtime.GOOS == "windows" {
		if _, err := exec.LookPath("powershell.exe"); err == nil {
			shellName = "powershell.exe"
		}
	}
	shellPath, err := exec.LookPath(shellName)
	if err != nil {
		t.Skip("PowerShell runtime not available")
	}

	payload := []byte("MZ\x90\x00\xff\xfeportal-test-binary")
	sum := sha256.Sum256(payload)
	expectedHex := hex.EncodeToString(sum[:])

	cleartext := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer cleartext.Close()

	var tlsTarget *httptest.Server
	tlsTarget = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect-https":
			http.Redirect(w, r, tlsTarget.URL+"/bin", http.StatusTemporaryRedirect)
		case "/redirect-http":
			http.Redirect(w, r, cleartext.URL+"/bin", http.StatusTemporaryRedirect)
		case "/bin":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write(payload)
		case "/sha":
			_, _ = fmt.Fprintf(w, "%s  portal.exe\n", expectedHex)
		default:
			http.NotFound(w, r)
		}
	}))
	defer tlsTarget.Close()

	// install.ps1 runs its installer at load, so the helper defines only
	// its functions.
	dir := t.TempDir()
	script := filepath.Join(dir, "install.ps1")
	if err := os.WriteFile(script, []byte(installPowerShellScript), 0o600); err != nil {
		t.Fatal(err)
	}
	helperFile := filepath.Join(dir, "helpers.ps1")
	loader := `$Ast = [System.Management.Automation.Language.Parser]::ParseFile('` + strings.ReplaceAll(script, "'", "''") + `', [ref]$null, [ref]$null)
foreach ($Function in $Ast.FindAll({ param($Node) $Node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) { Invoke-Expression $Function.Extent.Text }
`
	if err := os.WriteFile(helperFile, []byte(loader), 0o600); err != nil {
		t.Fatal(err)
	}

	outBin := filepath.Join(dir, "portal.exe")
	runPS := func(code string) (string, error) {
		cmd := exec.Command(shellPath, "-NoProfile", "-NonInteractive", "-Command", code)
		out, runErr := cmd.CombinedOutput()
		return string(out), runErr
	}

	okCmd := fmt.Sprintf(". %q; Invoke-PortalDownload -Uri %q -OutFile %q; $r = Invoke-PortalDownload -Uri %q -OutFile ''; if ($r.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($r.Content) } else { [string]$r.Content }",
		helperFile, tlsTarget.URL+"/redirect-https", outBin, tlsTarget.URL+"/sha")
	out, err := runPS(okCmd)
	if err != nil {
		t.Fatalf("self-signed loopback HTTPS redirect download failed: %v\n%s", err, out)
	}
	gotBytes, err := os.ReadFile(outBin)
	if err != nil {
		t.Fatal(err)
	}
	gotSum := sha256.Sum256(gotBytes)
	if hex.EncodeToString(gotSum[:]) != expectedHex {
		t.Fatalf("downloaded binary sha256 = %x, want %s", gotSum, expectedHex)
	}
	if !strings.Contains(out, expectedHex) {
		t.Fatalf("checksum output = %q, want %q", out, expectedHex)
	}

	downgradeCmd := fmt.Sprintf(". %q; Invoke-PortalDownload -Uri %q -OutFile %q",
		helperFile, tlsTarget.URL+"/redirect-http", filepath.Join(dir, "downgrade.exe"))
	if out, err := runPS(downgradeCmd); err == nil {
		t.Fatalf("HTTPS -> HTTP downgrade redirect unexpectedly succeeded:\n%s", out)
	}
}

// A piped `irm ... | iex` runs in the caller's PowerShell session. Running a
// relay's installer first must not leave $RelayRelayUrl, helper functions, or
// $ErrorActionPreference behind to poison a subsequent official install, and
// official runs must work under Set-StrictMode.
func TestPowerShellInstallerIsolatesCallerScopeAndStrictMode(t *testing.T) {
	shell, err := exec.LookPath("pwsh")
	if err != nil && runtime.GOOS == "windows" {
		shell, err = exec.LookPath("powershell")
	}
	if err != nil {
		t.Skip("neither pwsh nor powershell is installed")
	}
	relayScript, _, _, err := RelayScript("https://relay.example.com", true)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	relayFile := filepath.Join(dir, "relay.ps1")
	officialFile := filepath.Join(dir, "official.ps1")
	driverFile := filepath.Join(dir, "driver.ps1")
	if err := os.WriteFile(relayFile, []byte(relayScript), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(officialFile, []byte(installPowerShellScript), 0o644); err != nil {
		t.Fatal(err)
	}
	// Pre-seed $RelayRelayUrl as an older relay installer would, and verify
	// neither relay nor official script leaks variables, functions, or
	// $ErrorActionPreference or misreads ambient $RelayRelayUrl.
	const driver = `param($RelayFile, $OfficialFile)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"
$RelayRelayUrl = "https://stale-session-relay.example.com"
function Build-Probe([string]$Path) {
    $Src = Get-Content -Raw -LiteralPath $Path
    $Ast = [System.Management.Automation.Language.Parser]::ParseInput($Src, [ref]$null, [ref]$null)
    $Fn = $Ast.Find({ param($Node) $Node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $Node.Name -eq 'Resolve-InstallSource' }, $true)
    $HeadEnd = $Src.IndexOf('$OfficialBaseUrl =')
    $HeadLineEnd = $Src.IndexOf("` + "\n" + `", $HeadEnd)
    $TailStart = $Src.LastIndexOf('}')
    $Src.Substring(0, $HeadLineEnd + 1) +
        $Fn.Extent.Text + "` + "\n" + `" +
        '$SrcObj = Resolve-InstallSource $RelayRelayUrl; $Served = -not [string]::IsNullOrWhiteSpace($RelayRelayUrl); Write-Output "relay=$($SrcObj.RelayUrl)|served=$Served"' + "` + "\n" + `" +
        $Src.Substring($TailStart)
}
$RelayOut = Invoke-Expression (Build-Probe $RelayFile)
$OfficialOut = Invoke-Expression (Build-Probe $OfficialFile)
"relay_out:$RelayOut"
"official_out:$OfficialOut"
"leaked_fn:$(Test-Path Function:Resolve-InstallSource)"
"pref:$([string]$ErrorActionPreference)"
`
	if err := os.WriteFile(driverFile, []byte(driver), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(t.Context(), shell, "-NoProfile", "-NonInteractive", "-File", driverFile, relayFile, officialFile).CombinedOutput()
	if err != nil {
		t.Fatalf("driver: %v: %s", err, out)
	}
	got := strings.ReplaceAll(strings.TrimSpace(string(out)), "\r\n", "\n")
	const want = "relay_out:relay=https://relay.example.com|served=True\nofficial_out:relay=https://your-relay.example.com|served=False\nleaked_fn:False\npref:Continue"
	if got != want {
		t.Fatalf("scope isolation = %q, want %q", got, want)
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestShellInstallerInstallsDesktopAndRollsBack(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("install.sh runs on Unix")
	}
	for _, tool := range []string{"sh", "curl", "tar", "awk", "sed"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	if _, err := exec.LookPath("sha256sum"); err != nil {
		if _, err := exec.LookPath("shasum"); err != nil {
			t.Skip("neither sha256sum nor shasum is installed")
		}
	}
	cliBytes := []byte("#!/bin/sh\necho portal-new\n")
	archivePath := writeTarGz(t,
		tarEntry{name: "Portal Desktop.app/", typeflag: tar.TypeDir},
		tarEntry{name: "Portal Desktop.app/Contents/", typeflag: tar.TypeDir},
		tarEntry{name: "Portal Desktop.app/Contents/MacOS/", typeflag: tar.TypeDir},
		tarEntry{name: "Portal Desktop.app/Contents/MacOS/portal-desktop", typeflag: tar.TypeReg, body: "desktop-new"},
		tarEntry{name: "usr/", typeflag: tar.TypeDir},
		tarEntry{name: "usr/bin/", typeflag: tar.TypeDir},
		tarEntry{name: linuxDesktopProgram, typeflag: tar.TypeReg, body: "desktop-new"},
		tarEntry{name: "usr/share/", typeflag: tar.TypeDir},
		tarEntry{name: "usr/share/applications/", typeflag: tar.TypeDir},
		tarEntry{name: "usr/share/applications/org.gosuda.portal.desktop.desktop", typeflag: tar.TypeReg, body: "[Desktop Entry]\nName=Portal Desktop\nExec=portal-desktop\n"},
	)
	archiveBytes, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	assets := map[string][]byte{
		"/portal":                cliBytes,
		"/portal.sha256":         []byte(sha256Hex(cliBytes) + "  portal\n"),
		"/desktop.tar.gz":        archiveBytes,
		"/desktop.tar.gz.sha256": []byte(sha256Hex(archiveBytes) + "  desktop.tar.gz\n"),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := assets[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	scriptPath := filepath.Join(t.TempDir(), "install.sh")
	if err := os.WriteFile(scriptPath, []byte(installShellScript), 0o755); err != nil {
		t.Fatal(err)
	}

	// Include spaces, '|', '&', '$', and '%' in the install path to exercise
	// Freedesktop two-layer Exec= escaping and sed/awk replacement safety.
	home := filepath.Join(t.TempDir(), "home & $%|dir")
	binDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	existingCLI := filepath.Join(binDir, "portal")
	if err := os.WriteFile(existingCLI, []byte("portal-old"), 0o755); err != nil {
		t.Fatal(err)
	}
	dataHome := filepath.Join(home, "share")
	runInstall := func(targetHome, pathEnv string) ([]byte, error) {
		cmd := exec.CommandContext(t.Context(), "sh", scriptPath, "--with-gui")
		cmd.Env = append(os.Environ(),
			"HOME="+targetHome,
			"XDG_DATA_HOME="+dataHome,
			"PATH="+pathEnv,
			"BIN_URL="+srv.URL+"/portal",
			"CHECKSUM_URL="+srv.URL+"/portal.sha256",
			"DESKTOP_URL="+srv.URL+"/desktop.tar.gz",
		)
		return cmd.CombinedOutput()
	}

	if out, err := runInstall(home, binDir+string(os.PathListSeparator)+os.Getenv("PATH")); err != nil {
		t.Fatalf("install.sh --with-gui: %v: %s", err, out)
	}
	if got, err := os.ReadFile(existingCLI); err != nil || string(got) != string(cliBytes) {
		t.Fatalf("installed CLI = %q, %v", got, err)
	}
	switch runtime.GOOS {
	case "linux":
		desktopBin := filepath.Join(binDir, "portal-desktop")
		info, err := os.Stat(desktopBin)
		if err != nil || info.Mode().Perm() != 0o755 {
			t.Fatalf("installed desktop = %v, %v", info, err)
		}
		entry, err := os.ReadFile(filepath.Join(dataHome, "applications", "org.gosuda.portal.desktop.desktop"))
		if err != nil {
			t.Fatal(err)
		}
		replacer := strings.NewReplacer(`\`, `\\\\`, `"`, `\\"`, `$`, `\\$`, "`", "\\\\`", `%`, `%%`)
		wantExec := `Exec="` + replacer.Replace(desktopBin) + `"`
		if !strings.Contains(string(entry), wantExec) {
			t.Fatalf("desktop entry = %q, want %q", entry, wantExec)
		}
	case "darwin":
		appBin := filepath.Join(home, "Applications", desktopApp, "Contents", "MacOS", "portal-desktop")
		if got, err := os.ReadFile(appBin); err != nil || string(got) != "desktop-new" {
			t.Fatalf("installed macOS desktop = %q, %v", got, err)
		}
	}

	// Rollback: when replacing the CLI fails after install_desktop ran,
	// restore_desktop must put the previous desktop back.
	rollbackHome := t.TempDir()
	rollbackBin := filepath.Join(rollbackHome, ".local", "bin")
	// Make $HOME/.local/bin/portal a non-empty directory so mv -f fails
	// while pick_install_path still selects $HOME/.local/bin without any
	// portal on PATH.
	if err := os.MkdirAll(filepath.Join(rollbackBin, "portal", "keep"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldDesktop := filepath.Join(rollbackBin, "portal-desktop")
	if runtime.GOOS == "darwin" {
		oldDesktop = filepath.Join(rollbackHome, "Applications", desktopApp, "Contents", "MacOS", "portal-desktop")
	}
	if err := os.MkdirAll(filepath.Dir(oldDesktop), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldDesktop, []byte("desktop-old"), 0o755); err != nil {
		t.Fatal(err)
	}
	cleanPath := filterOutPortalFromPath(t, os.Getenv("PATH"))
	if out, err := runInstall(rollbackHome, cleanPath); err == nil {
		t.Fatalf("expected CLI overwrite failure, got success: %s", out)
	}
	if got, err := os.ReadFile(oldDesktop); err != nil || string(got) != "desktop-old" {
		t.Fatalf("desktop after rollback = %q, %v; want desktop-old", got, err)
	}
}

func filterOutPortalFromPath(t *testing.T, rawPath string) string {
	t.Helper()
	var kept []string
	for _, dir := range filepath.SplitList(rawPath) {
		if dir == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, "portal")); os.IsNotExist(err) {
			kept = append(kept, dir)
		}
	}
	return strings.Join(kept, string(os.PathListSeparator))
}
