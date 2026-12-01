$ErrorActionPreference = "Stop"
$OfficialBaseUrl = "https://github.com/gosuda/portal-tunnel/releases/latest/download"
$BaseUrl = if ($env:BASE_URL) { $env:BASE_URL } else { $OfficialBaseUrl }
$RelayUrl = if ($env:RELAY_URL) { $env:RELAY_URL } else { "https://your-relay.example.com" }
# Portal Desktop is opt-in: set PORTAL_WITH_GUI=1 before the installer runs.
# Without it the installer installs the CLI alone, and Portal Desktop too when
# it moves an older installation that has it.
$GuiChoice = if ($env:PORTAL_WITH_GUI) { $env:PORTAL_WITH_GUI.Trim().ToLowerInvariant() } else { "" }
# portal goes in Portal\bin of the Program Files folder. The files there take
# the permissions of that folder, so only administrators and SYSTEM can change
# them, and the agent service and an elevated Portal Desktop can run them.
# The 64-bit view of the registry names the folder of 64-bit programs, also
# in a 32-bit PowerShell.
$ProgramFiles = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64).OpenSubKey("SOFTWARE\Microsoft\Windows\CurrentVersion").GetValue("ProgramFilesDir")
$InstallDir = Join-Path $ProgramFiles "Portal\bin"
$InstallPath = Join-Path $InstallDir "portal.exe"
# Older installers put portal in the user profile, where any program of the
# user can replace it. The installer moves such an installation.
$LegacyDir = Join-Path $env:LOCALAPPDATA "portal\bin"
$LegacyPath = Join-Path $LegacyDir "portal.exe"
$OriginalSecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
$StageDir = $null

function Assert-Checksum($Path, $ChecksumUrl, $Label) {
    $ChecksumResponse = Invoke-WebRequest -UseBasicParsing -Uri $ChecksumUrl
    if ($ChecksumResponse.Content -is [byte[]]) {
        $ChecksumPayload = [System.Text.Encoding]::UTF8.GetString($ChecksumResponse.Content)
    } else {
        $ChecksumPayload = [string]$ChecksumResponse.Content
    }
    $ChecksumMatch = [regex]::Match($ChecksumPayload, '([A-Fa-f0-9]{64})')
    if (-not $ChecksumMatch.Success) {
        throw "Invalid checksum payload from $ChecksumUrl. Expected '<sha256>  <filename>'."
    }

    $ExpectedHash = $ChecksumMatch.Groups[1].Value.ToLowerInvariant()
    $ActualHash = (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant()
    if ($ActualHash -ne $ExpectedHash) {
        throw "Checksum mismatch for $Label."
    }
}

# Get-PortalService finds the services whose program is one of $Paths. The
# program is the first word of the command line of a service, in quotes when
# it holds a space.
function Get-PortalService($Paths) {
    foreach ($Service in Get-CimInstance -ClassName Win32_Service) {
        if ($Service.PathName -match '^\s*(?:"([^"]+)"|(\S+))(.*)$') {
            $Program = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
            if ($Paths -contains $Program) {
                [pscustomobject]@{ Service = $Service; Program = $Program; Arguments = $Matches[3] }
            }
        }
    }
}

# New-StageDir creates the directory for downloads: a new directory beside
# $InstallDir, which only administrators can change, so the files that pass
# the checksum are the files that the installer moves into place. It is not
# in the temporary directory of the user, where any program of the user can
# swap a file between the checksum and the install.
function New-StageDir($InstallDir) {
    $Dir = Join-Path (Split-Path -Parent $InstallDir) ("install-" + [Guid]::NewGuid().ToString())
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    $Dir
}

# Remove-LegacyInstall removes what older installers put in $Dir, in the user
# profile, where any program of the user can replace it, and $Shortcut, the
# Start menu shortcut of the user that started Portal Desktop there.
function Remove-LegacyInstall($Dir, $Shortcut) {
    foreach ($Name in @("portal.exe", "portal.exe.old", "portal-desktop.exe", "portal-desktop.exe.old")) {
        $Legacy = Join-Path $Dir $Name
        if (Test-Path $Legacy) {
            try {
                Remove-Item -Force $Legacy
                Write-Host "Removed $Legacy, which other programs of your user could replace."
            } catch {
                Write-Warning "Could not remove $Legacy, which other programs of your user can replace. Quit the program that runs from it, then run the installer again."
            }
        }
    }
    Remove-Item -Force -ErrorAction SilentlyContinue $Shortcut
    foreach ($Empty in @($Dir, (Split-Path -Parent $Dir))) {
        if ((Test-Path $Empty) -and -not (Get-ChildItem -Force $Empty)) {
            Remove-Item -Force $Empty
        }
    }
}

try {
    $Principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Run the installer in PowerShell run as administrator. It installs portal in $InstallDir, where only administrators can change it."
    }

    $Arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    if ($Arch -eq "ARM64") {
        $PortalArch = "arm64"
    } elseif ($Arch -eq "AMD64" -or $Arch -eq "x86_64") {
        $PortalArch = "amd64"
    } else {
        throw "Unsupported architecture: $Arch"
    }

    $BinPathPrefix = if ($env:BIN_PATH_PREFIX) { $env:BIN_PATH_PREFIX.Trim() } else { "" }
    $HadLegacyDesktop = Test-Path (Join-Path $LegacyDir "portal-desktop.exe")
    if ($GuiChoice) {
        $WithGui = @("0", "false") -notcontains $GuiChoice
    } else {
        # Only the official release has Portal Desktop.
        $WithGui = $HadLegacyDesktop -and [string]::IsNullOrWhiteSpace($BinPathPrefix)
    }
    if ($WithGui -and -not [string]::IsNullOrWhiteSpace($BinPathPrefix)) {
        throw "This relay serves the portal CLI only, not Portal Desktop. Install both from the official release: `$env:PORTAL_WITH_GUI = '1'; irm $OfficialBaseUrl/install.ps1 | iex"
    }
    # The CLI and the desktop must come from one release. Pin "latest" once,
    # so a release published between the two downloads cannot split the pair.
    $Release = $null
    if ($WithGui -and $BaseUrl -eq $OfficialBaseUrl -and -not $env:BIN_URL) {
        $Request = [System.Net.WebRequest]::Create("$BaseUrl/portal-windows-$PortalArch.exe")
        $Request.Method = "HEAD"
        $Request.AllowAutoRedirect = $false
        $Response = $Request.GetResponse()
        $Location = $Response.Headers["Location"]
        $Response.Close()
        if ($Location -notmatch '^https://github\.com/gosuda/portal-tunnel/releases/download/v[^/]+/portal-windows-') {
            throw "Could not find the latest release."
        }
        $BaseUrl = $Location.Substring(0, $Location.LastIndexOf('/'))
        $Release = $BaseUrl.Substring($BaseUrl.LastIndexOf('/') + 1)
    }

    if ($env:BIN_URL) {
        $BinUrl = $env:BIN_URL
    } elseif ([string]::IsNullOrWhiteSpace($BinPathPrefix)) {
        $BinUrl = "$BaseUrl/portal-windows-$PortalArch.exe"
    } else {
        $BinUrl = "$BaseUrl/$BinPathPrefix/windows-$PortalArch"
    }
    $ChecksumUrl = if ($env:CHECKSUM_URL) { $env:CHECKSUM_URL } else { "$BinUrl.sha256" }
    $DesktopUrl = if ($env:DESKTOP_URL) { $env:DESKTOP_URL } else { "$BaseUrl/portal-desktop-windows-$PortalArch.exe" }
    $StageDir = New-StageDir $InstallDir
    $BinPath = Join-Path $StageDir "portal.exe"
    $DesktopDownload = Join-Path $StageDir "portal-desktop.exe"

    Write-Host "Downloading portal (windows/$PortalArch)..."
    Invoke-WebRequest -UseBasicParsing -Uri $BinUrl -OutFile $BinPath

    Write-Host "Verifying SHA256 checksum..."
    Assert-Checksum $BinPath $ChecksumUrl "portal binary"

    # Everything is downloaded and verified before anything is installed.
    if ($WithGui) {
        Write-Host "Downloading Portal Desktop (windows/$PortalArch)..."
        try {
            Invoke-WebRequest -UseBasicParsing -Uri $DesktopUrl -OutFile $DesktopDownload
        } catch {
            throw "Could not download Portal Desktop from $DesktopUrl. Nothing was installed. A release publishes Portal Desktop shortly after the CLI. Try again later, or set `$env:PORTAL_WITH_GUI = '0' to install the CLI alone."
        }

        Write-Host "Verifying SHA256 checksum..."
        Assert-Checksum $DesktopDownload "$DesktopUrl.sha256" "Portal Desktop"
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $DesktopPath = Join-Path $InstallDir "portal-desktop.exe"
    $DesktopBackup = $null
    $CliBackup = $null

    # A service that runs portal stops while its program is replaced, and
    # starts again from the new one. A service of an older installation is
    # moved to the CLI here.
    $Services = @(Get-PortalService @($InstallPath, $LegacyPath))
    $Running = @($Services | Where-Object { $_.Service.State -eq "Running" })
    try {
        foreach ($Entry in $Running) {
            Stop-Service -Name $Entry.Service.Name
        }
        # The desktop goes in first, beside the CLI; the one it replaces,
        # which may be running, is moved aside until the CLI is installed too.
        if ($WithGui) {
            # Portal Desktop needs the CLI of its own release, so an older CLI
            # is updated with it.
            if ($Release -and (Test-Path $InstallPath)) {
                Write-Host "Replacing portal at $InstallPath with portal $Release, the release of Portal Desktop."
            }
            if (Test-Path $DesktopPath) {
                $DesktopBackup = "$DesktopPath.old"
                Remove-Item -Force -ErrorAction SilentlyContinue $DesktopBackup
                Move-Item -Force $DesktopPath $DesktopBackup
            }
            try {
                Move-Item -Force $DesktopDownload $DesktopPath
            } catch {
                if ($DesktopBackup) { Move-Item -Force $DesktopBackup $DesktopPath }
                throw
            }
        }
        try {
            # Windows renames a running program but does not overwrite it, so
            # the CLI is moved aside too.
            if (Test-Path $InstallPath) {
                Remove-Item -Force -ErrorAction SilentlyContinue "$InstallPath.old"
                Move-Item -Force $InstallPath "$InstallPath.old"
                $CliBackup = "$InstallPath.old"
            }
            Move-Item -Force $BinPath $InstallPath
        } catch {
            if ($CliBackup) {
                Remove-Item -Force -ErrorAction SilentlyContinue $InstallPath
                Move-Item -Force $CliBackup $InstallPath
            }
            if ($WithGui) {
                Remove-Item -Force -ErrorAction SilentlyContinue $DesktopPath
                if ($DesktopBackup) { Move-Item -Force $DesktopBackup $DesktopPath }
            }
            throw
        }
        foreach ($Entry in $Services) {
            if ($Entry.Program -ne $InstallPath) {
                $Result = Invoke-CimMethod -InputObject $Entry.Service -MethodName Change -Arguments @{ PathName = "`"$InstallPath`"$($Entry.Arguments)" }
                if ($Result.ReturnValue -ne 0) {
                    throw "Could not move the service $($Entry.Service.Name) to $InstallPath. Win32_Service.Change returned $($Result.ReturnValue)."
                }
                Write-Host "Moved the service $($Entry.Service.Name) to $InstallPath."
            }
        }
    } finally {
        foreach ($Entry in $Running) {
            try {
                Start-Service -Name $Entry.Service.Name
            } catch {
                Write-Warning "Could not start the service $($Entry.Service.Name) again: $_"
            }
        }
    }
    foreach ($Backup in @($CliBackup, $DesktopBackup)) {
        # A program that is still running keeps its file until it exits.
        if ($Backup) { Remove-Item -Force -ErrorAction SilentlyContinue $Backup }
    }

    # The services of an older installation run the CLI here now, and the
    # PATH of the user no longer names its directory.
    Remove-LegacyInstall $LegacyDir (Join-Path ([Environment]::GetFolderPath("Programs")) "Portal Desktop.lnk")
    if ($HadLegacyDesktop -and -not $WithGui) {
        Write-Host "Portal Desktop of the older installation is not in $InstallDir. To install it there: `$env:PORTAL_WITH_GUI = '1'; irm $OfficialBaseUrl/install.ps1 | iex"
    }

    # The PATH of the machine comes before the PATH of the user, so a program
    # of the user cannot put another portal first.
    $MachineEntries = @([Environment]::GetEnvironmentVariable("Path", "Machine") -split ';' | Where-Object { $_ -ne "" })
    if (-not ($MachineEntries -contains $InstallDir)) {
        [Environment]::SetEnvironmentVariable("Path", (($MachineEntries + $InstallDir) -join ';'), "Machine")
    }
    $UserEntries = @([Environment]::GetEnvironmentVariable("Path", "User") -split ';' | Where-Object { $_ -ne "" })
    if ($UserEntries -contains $LegacyDir) {
        [Environment]::SetEnvironmentVariable("Path", ((@($UserEntries | Where-Object { $_ -ne $LegacyDir })) -join ';'), "User")
    }
    $SessionEntries = @($env:Path -split ';' | Where-Object { $_ -ne "" -and $_ -ne $InstallDir -and $_ -ne $LegacyDir })
    $env:Path = (@($InstallDir) + $SessionEntries) -join ';'

    Write-Host "Installed portal to $InstallPath"
    if ($WithGui) {
        # Only administrators can change the Start menu of all users, so no
        # program of the user can point this shortcut at another program.
        $Shell = New-Object -ComObject WScript.Shell
        $Shortcut = $Shell.CreateShortcut((Join-Path ([Environment]::GetFolderPath("CommonPrograms")) "Portal Desktop.lnk"))
        $Shortcut.TargetPath = $DesktopPath
        $Shortcut.WorkingDirectory = $InstallDir
        $Shortcut.Description = "Portal Desktop"
        $Shortcut.Save()
        Write-Host "Installed Portal Desktop to $DesktopPath and added it to the Start menu"
        if ($DesktopBackup) {
            Write-Host "Reopen Portal Desktop if it is running."
        }
    }
    Write-Host "Next step:"
    Write-Host "  portal expose 3000 --relays $RelayUrl"
    if ($WithGui) {
        Write-Host "  portal gui"
    }
} finally {
    [System.Net.ServicePointManager]::SecurityProtocol = $OriginalSecurityProtocol
    if ($StageDir -and (Test-Path $StageDir)) {
        Remove-Item -Recurse -Force $StageDir
    }
}
