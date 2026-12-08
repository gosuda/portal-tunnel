$ErrorActionPreference = "Stop"
$OfficialBaseUrl = "https://github.com/gosuda/portal-tunnel/releases/latest/download"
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
# user can replace it. The installer moves such an installation. The folder
# comes from the known folder, never the environment: a program of the user
# that seeds LOCALAPPDATA before an administrator runs the installer would
# otherwise steer the cleanup below into the protected installation.
$LegacyDir = Join-Path ([Environment]::GetFolderPath("LocalApplicationData")) "portal\bin"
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

# Resolve-InstallSource selects the install source: the relay that served
# this script when it names one through the relay variables above, else the
# official release. The environment never selects the source: a program of
# the user that seeds BASE_URL or BIN_PATH_PREFIX before an administrator
# runs the installer would otherwise choose the bytes that land in Program
# Files, and the checksum with them. A served script sets the relay variables
# above; nothing else can.
function Resolve-InstallSource($RelayBaseUrl, $RelayRelayUrl, $RelayBinPathPrefix) {
    if ($RelayBaseUrl) {
        [pscustomobject]@{
            BaseUrl = $RelayBaseUrl
            RelayUrl = $RelayRelayUrl
            BinPathPrefix = $RelayBinPathPrefix
        }
    } else {
        [pscustomobject]@{
            BaseUrl = $OfficialBaseUrl
            RelayUrl = "https://your-relay.example.com"
            BinPathPrefix = ""
        }
    }
}

# Resolve-DownloadSource derives every download URL from the install source.
# The file names never come from the environment: a program of the user that
# seeds BIN_URL, CHECKSUM_URL, or DESKTOP_URL before an administrator runs
# the installer would otherwise choose the bytes that land in Program Files,
# and the checksum with them.
function Resolve-DownloadSource($BaseUrl, $BinPathPrefix, $PortalArch) {
    if ([string]::IsNullOrWhiteSpace($BinPathPrefix)) {
        $BinUrl = "$BaseUrl/portal-windows-$PortalArch.exe"
    } else {
        $BinUrl = "$BaseUrl/$BinPathPrefix/windows-$PortalArch"
    }
    [pscustomobject]@{
        BinUrl = $BinUrl
        ChecksumUrl = "$BinUrl.sha256"
        DesktopUrl = "$BaseUrl/portal-desktop-windows-$PortalArch.exe"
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

# Get-ServiceProgram returns the program the service control manager stores
# for the service Name: the first word of its command line, in quotes when
# it holds a space. It returns nothing when the service is gone or cannot
# be read, so a service that cannot be verified never counts as verified.
function Get-ServiceProgram($Name) {
    try {
        $Service = Get-CimInstance -ClassName Win32_Service -Filter "Name = '$Name'" -ErrorAction Stop
    } catch {
        return $null
    }
    if ($Service.PathName -match '^\s*(?:"([^"]+)"|(\S+))(.*)$') {
        if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
    } else {
        $null
    }
}

# Get-RestartableService returns the names of the entries of Running that
# may start again: only those whose current program in the service control
# manager is InstallPath, which exists. A service whose move failed, or was
# never reached because an earlier step failed, still names the old program,
# which other programs of the user can replace, so it stays stopped.
# $Programs maps each service name to its current program.
function Get-RestartableService($Running, $Programs, $InstallPath) {
    foreach ($Entry in $Running) {
        $Current = $Programs[$Entry.Service.Name]
        if ($Current -and $Current -eq $InstallPath -and (Test-Path -LiteralPath $InstallPath)) {
            $Entry.Service.Name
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
# Test-WritableAccess reports whether the file-system rights let their holder
# change the directory. It tests only the rights that change files, never the
# composite sets: Modify and FullControl also carry read and execute rights,
# so testing them would flag the inherited read access of a protected
# installation as writable and stop reinstalls and upgrades.
function Test-WritableAccess($Rights) {
    $Writable = [System.Security.AccessControl.FileSystemRights]::WriteData -bor `
        [System.Security.AccessControl.FileSystemRights]::AppendData -bor `
        [System.Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor `
        [System.Security.AccessControl.FileSystemRights]::WriteAttributes -bor `
        [System.Security.AccessControl.FileSystemRights]::Delete -bor `
        [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor `
        [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor `
        [System.Security.AccessControl.FileSystemRights]::TakeOwnership
    ($Rights -band $Writable) -ne 0
}
# Test-DirectoryWriter reports whether an access entry lets its holder change
# the directory itself. Inherit-only entries grant nothing to the directory:
# Windows keeps generic SIDs such as CREATOR OWNER (S-1-3-0) in inherit-only
# ACEs as placeholders and maps them onto created children, so the standard
# Program Files ACL carries an inherit-only CREATOR OWNER FullControl entry
# on every protected folder. Only the rights that change files count, never
# the composite sets (see Test-WritableAccess).
function Test-DirectoryWriter($Rights, $PropagationFlags) {
    if ($PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { return $false }
    Test-WritableAccess $Rights
}
# Get-PrivilegedSids returns the SIDs that may hold an allow entry with the
# rights that change files: SYSTEM, the Administrators group, and
# TrustedInstaller. The rules carry SecurityIdentifier identities, so this
# needs no Windows account lookup and runs on any platform.
function Get-PrivilegedSids() {
    $Privileged = @("S-1-5-18", "S-1-5-32-544")
    try {
        $Privileged += (New-Object Security.Principal.NTAccount "NT SERVICE\TrustedInstaller").Translate([Security.Principal.SecurityIdentifier]).Value
    } catch {
        $Privileged += "S-1-5-80-956008885-3418522649-1831038044-1853296211-2271478464"
    }
    $Privileged
}
# Test-ProtectedAccess names the first access rule in $Access that lets a
# program of the user change the directory, else nothing. Only SYSTEM, the
# Administrators group, and TrustedInstaller may hold an allow entry with
# the rights that change files; anywhere else the installer refuses the
# directory before anything is staged or installed. Inherit-only entries
# grant nothing to the directory itself (see Test-DirectoryWriter), and deny
# entries never grant, so both are skipped.
function Test-ProtectedAccess($Access) {
    $Privileged = Get-PrivilegedSids
    foreach ($Rule in $Access) {
        if ($Rule.AccessControlType -ne "Allow") { continue }
        # Inherit-only entries grant nothing to the directory itself (see
        # Test-DirectoryWriter): the Program Files CREATOR OWNER entry is one.
        if (-not (Test-DirectoryWriter $Rule.FileSystemRights $Rule.PropagationFlags)) { continue }
        $Sid = $null
        try {
            $Sid = $Rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        } catch {
            $Sid = $null
        }
        if ($Privileged -notcontains $Sid) {
            return $Rule.IdentityReference.ToString()
        }
    }
    return $null
}
# Test-StagedAccess names the first access rule in $Access that lets a
# program of the user change the staged file, else nothing. Unlike
# Test-ProtectedAccess, inherit-only entries count: the staged file is the
# descendant those entries apply to, so an inherit-only write entry on an
# ancestor is effective write access to it.
function Test-StagedAccess($Access) {
    $Privileged = Get-PrivilegedSids
    foreach ($Rule in $Access) {
        if ($Rule.AccessControlType -ne "Allow") { continue }
        if (-not (Test-WritableAccess $Rule.FileSystemRights)) { continue }
        $Sid = $null
        try {
            $Sid = $Rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        } catch {
            $Sid = $null
        }
        if ($Privileged -notcontains $Sid) {
            return $Rule.IdentityReference.ToString()
        }
    }
    return $null
}

# Assert-ProtectedDir rejects a directory the installer would otherwise
# trust: a link, which can point anywhere, or one whose access list lets a
# program of the user change it. Portal\bin takes its permissions from
# Program Files, where only administrators and SYSTEM can change files, so
# an existing directory that breaks that rule must go before anything is
# staged or installed.
function Assert-ProtectedDir($Path) {
    $Item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $Item) { return }
    if (-not $Item.PSIsContainer) {
        throw "$Path is not a directory. Remove it, then run the installer again."
    }
    if ($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "$Path is a link. Remove it, then run the installer again so portal installs in a folder that only administrators can change."
    }
    # The access list below only exists on Windows, and the installer only
    # runs there. Elsewhere the link check above is the whole check.
    if ([Environment]::OSVersion.Platform -ne "Win32NT") { return }
    $Offender = Test-ProtectedAccess (Get-Acl -LiteralPath $Path).Access
    if ($Offender) {
        throw "$Path lets $Offender change it. Remove it, then run the installer again so portal installs in a folder that only administrators can change."
    }
}
# Assert-StagedFile rejects a staged file a program of the user can change.
# The staged files inherit their access list from Portal, where an
# inherit-only entry for an unprivileged program, which Assert-ProtectedDir
# skips on the directory, is effective write access to them. The checksum
# passes on bytes such a program can replace before they move into place,
# so the installer checks each staged file after verifying it.
function Assert-StagedFile($Path) {
    # The access list below only exists on Windows, and the installer only
    # runs there. Elsewhere there is nothing to check.
    if ([Environment]::OSVersion.Platform -ne "Win32NT") { return }
    $Offender = Test-StagedAccess (Get-Acl -LiteralPath $Path).Access
    if ($Offender) {
        throw "$Path lets $Offender change it. Remove the Portal directory, then run the installer again so portal installs in a folder that only administrators can change."
    }
}

# Test-LegacyLink reports whether $Path or its parent is a link, which can
# point anywhere. The legacy directory lives in the user profile, so a link
# there steers the elevated cleanup wherever it points.
function Test-LegacyLink($Path) {
    foreach ($Check in @($Path, (Split-Path -Parent $Path))) {
        if ([string]::IsNullOrWhiteSpace($Check)) { continue }
        $Link = Get-Item -LiteralPath $Check -Force -ErrorAction SilentlyContinue
        if ($Link -and ($Link.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $true }
    }
    return $false
}

# Remove-LegacyInstall removes what older installers put in $Dir, in the user
# profile, where any program of the user can replace it, and $Shortcut, the
# Start menu shortcut of the user that started Portal Desktop there.
# $InstallDir names the protected installation: $Dir is cleaned only when it
# is a plain directory outside of it. A seeded LOCALAPPDATA or a junction
# planted before the elevated install can steer $Dir at or inside $InstallDir,
# where deleting would remove the verified portal, so such a $Dir is left in
# place with a warning instead.
function Remove-LegacyInstall($Dir, $Shortcut, $InstallDir) {
    if (-not [string]::IsNullOrWhiteSpace($Dir)) {
        if (-not [string]::IsNullOrWhiteSpace($InstallDir)) {
            $FullDir = [IO.Path]::GetFullPath($Dir)
            $FullInstall = [IO.Path]::GetFullPath($InstallDir).TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
            if ($FullDir.Equals($FullInstall, [StringComparison]::OrdinalIgnoreCase) -or $FullDir.StartsWith($FullInstall + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
                Write-Warning "Not removing ${Dir}: it is the protected installation or inside it. Remove it by hand when no program runs from it."
                return
            }
        }
        if (Test-LegacyLink $Dir) {
            Write-Warning "Not removing ${Dir}: it is a link. Remove it by hand when no program runs from it, then run the installer again."
            return
        }
        # $Dir lives in the user profile, where any program of the user can
        # replace it with a link after the check above and steer the deletes
        # below into the protected installation. Move it aside to a name only
        # this run knows before deleting anything: a moved link is still a
        # link, and the check below refuses it, while a moved directory can
        # only be swapped back by winning a blind race for the new name. The
        # containment check above still holds: the new name only extends the
        # checked one, so it cannot name the installation or anything in it.
        if (Test-Path -LiteralPath $Dir) {
            $Staged = "$Dir-$([Guid]::NewGuid().ToString("N"))"
            try {
                Move-Item -LiteralPath $Dir -Destination $Staged
            } catch {
                Write-Warning "Not removing ${Dir}: it changed while the installer ran. Remove it by hand when no program runs from it."
                return
            }
            $Dir = $Staged
            if (Test-LegacyLink $Dir) {
                Write-Warning "Not removing ${Dir}: it is a link. Remove it by hand when no program runs from it, then run the installer again."
                return
            }
        }
    }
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

    $InstallSource = Resolve-InstallSource $RelayBaseUrl $RelayRelayUrl $RelayBinPathPrefix
    $BaseUrl = $InstallSource.BaseUrl
    $RelayUrl = $InstallSource.RelayUrl
    $BinPathPrefix = $InstallSource.BinPathPrefix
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
    if ($WithGui -and $BaseUrl -eq $OfficialBaseUrl) {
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

    $Source = Resolve-DownloadSource $BaseUrl $BinPathPrefix $PortalArch
    $BinUrl = $Source.BinUrl
    $ChecksumUrl = $Source.ChecksumUrl
    $DesktopUrl = $Source.DesktopUrl
    Assert-ProtectedDir (Split-Path -Parent $InstallDir)
    Assert-ProtectedDir $InstallDir
    $StageDir = New-StageDir $InstallDir
    $BinPath = Join-Path $StageDir "portal.exe"
    $DesktopDownload = Join-Path $StageDir "portal-desktop.exe"

    Write-Host "Downloading portal (windows/$PortalArch)..."
    Invoke-WebRequest -UseBasicParsing -Uri $BinUrl -OutFile $BinPath

    Write-Host "Verifying SHA256 checksum..."
    Assert-Checksum $BinPath $ChecksumUrl "portal binary"
    Assert-StagedFile $BinPath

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
        Assert-StagedFile $DesktopDownload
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
        # A service starts again only from the protected installation. One
        # whose move failed, or was never reached because an earlier step
        # failed, still names the old program, which other programs of the
        # user can replace, so it stays stopped until its move runs again. A
        # service that already ran from the protected installation starts
        # again, which keeps the restart and rollback of such installations.
        $Programs = @{}
        foreach ($Entry in $Running) {
            $Programs[$Entry.Service.Name] = Get-ServiceProgram $Entry.Service.Name
        }
        foreach ($Name in Get-RestartableService $Running $Programs $InstallPath) {
            try {
                Start-Service -Name $Name
            } catch {
                Write-Warning "Could not start the service ${Name} again: $_"
            }
        }
        foreach ($Entry in $Running) {
            $Current = $Programs[$Entry.Service.Name]
            if ($Current -ne $InstallPath) {
                if ($Current) {
                    Write-Warning "Left the service $($Entry.Service.Name) stopped. It still runs $Current, which other programs of the user can replace. Move it to $InstallPath, then start it again."
                } else {
                    Write-Warning "Left the service $($Entry.Service.Name) stopped. Its program could not be read from the service control manager. Move it to $InstallPath, then start it again."
                }
            }
        }
        }
    foreach ($Backup in @($CliBackup, $DesktopBackup)) {
        # A program that is still running keeps its file until it exits.
        if ($Backup) { Remove-Item -Force -ErrorAction SilentlyContinue $Backup }
    }

    # The services of an older installation run the CLI here now, and the
    # PATH of the user no longer names its directory.
    Remove-LegacyInstall $LegacyDir (Join-Path ([Environment]::GetFolderPath("Programs")) "Portal Desktop.lnk") $InstallDir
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
