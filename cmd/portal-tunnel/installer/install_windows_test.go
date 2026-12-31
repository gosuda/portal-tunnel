package installer

import (
	"os/exec"
	"testing"
)

func TestPowerShellBinaryReplacement(t *testing.T) {
	// Load just the installer function, without downloading or changing the user's PATH.
	t.Setenv("PORTAL_TEST_DIR", t.TempDir())
	const script = `
$ErrorActionPreference = 'Stop'
$ast = [scriptblock]::Create((Get-Content -Raw -LiteralPath ./install.ps1)).Ast
$fn = $ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Install-PortalBinary'}, $true)
. ([scriptblock]::Create($fn.Extent.Text))
$dir = [IO.Directory]::CreateDirectory((Join-Path $env:PORTAL_TEST_DIR '[dev]')).FullName
$src = Join-Path $dir 'download'
$dst = Join-Path $dir 'portal.exe'
[IO.File]::WriteAllText($src, 'original')
Install-PortalBinary $src $dst
[IO.File]::WriteAllText("$dst.old", 'previous')
[IO.File]::WriteAllText($src, 'upgrade')
foreach ($path in @($src, $dst)) {
    $lock = [IO.File]::Open($path, 'Open', 'Read', 'None')
    try {
        Install-PortalBinary $src $dst
        throw "Installation unexpectedly succeeded with $path locked"
    } catch [IO.IOException] {
    } finally {
        $lock.Dispose()
    }
    if ([IO.File]::ReadAllText($dst) -ne 'original') { throw 'Lost original executable' }
}
Install-PortalBinary $src $dst
if ([IO.File]::ReadAllText($dst) -ne 'upgrade') { throw 'Missing upgrade' }
if ([IO.File]::ReadAllText("$dst.old") -ne 'previous') { throw 'Lost pre-existing backup' }
if ([IO.Directory]::GetFiles($dir).Length -ne 3) { throw 'Unexpected installer leftovers' }
`
	cmd := exec.CommandContext(t.Context(), "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("PowerShell installer: %v\n%s", err, out)
	}
}
