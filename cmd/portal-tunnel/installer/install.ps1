& {
param([string]$RelayRelayUrl = "")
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
$OriginalCertCallback = [System.Net.ServicePointManager]::ServerCertificateValidationCallback
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
$StageDir = $null

function Test-LocalHttpsUrl([string]$RawUrl) {
    try {
        $Parsed = [Uri]$RawUrl
        if ($Parsed.Scheme -ne "https") { return $false }
        $HostName = $Parsed.Host.Trim('[', ']').ToLowerInvariant()
        return ($HostName -eq "localhost" -or $HostName -eq "127.0.0.1" -or $HostName -eq "::1" -or $HostName.EndsWith(".localhost"))
    } catch {
        return $false
    }
}

function Assert-PortalDownloadUri([string]$RawUri, [bool]$RequireHttps) {
    $Parsed = $null
    if (-not [Uri]::TryCreate($RawUri, [UriKind]::Absolute, [ref]$Parsed)) {
        throw "Invalid download URL: $RawUri"
    }
    if ($Parsed.Scheme -ne "https" -and $Parsed.Scheme -ne "http") {
        throw "Unsupported download URL scheme '$($Parsed.Scheme)' in $RawUri."
    }
    if ($RequireHttps -and $Parsed.Scheme -ne "https") {
        throw "Refusing insecure HTTP redirect for HTTPS download URL: $RawUri"
    }
    return $Parsed
}

function Resolve-PortalRedirectUri([string]$CurrentUri, $LocationHeader, [bool]$RequireHttps) {
    $Locations = @($LocationHeader | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($Locations.Count -eq 0) {
        throw "Download redirect from $CurrentUri did not include a Location header."
    }
    if ($Locations.Count -gt 1) {
        throw "Download redirect from $CurrentUri included multiple Location headers."
    }
    $NextUri = [System.Uri]::new([Uri]$CurrentUri, [string]$Locations[0]).AbsoluteUri
    [void](Assert-PortalDownloadUri -RawUri $NextUri -RequireHttps $RequireHttps)
    return $NextUri
}

function Register-PortalLoopbackTlsPolicy {
    if (-not ('PortalLoopbackTlsPolicy' -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

public static class PortalLoopbackTlsPolicy {
    public static RemoteCertificateValidationCallback Create(RemoteCertificateValidationCallback fallback) {
        return delegate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
            if (errors == SslPolicyErrors.None) {
                return true;
            }
            HttpWebRequest req = sender as HttpWebRequest;
            if (req != null && req.RequestUri != null && string.Equals(req.RequestUri.Scheme, "https", StringComparison.OrdinalIgnoreCase)) {
                string host = req.RequestUri.Host.Trim('[', ']').ToLowerInvariant();
                if (host == "localhost" || host == "127.0.0.1" || host == "::1" || host.EndsWith(".localhost", StringComparison.Ordinal)) {
                    return true;
                }
            }
            return fallback != null ? fallback(sender, cert, chain, errors) : false;
        };
    }
}
"@
    }
}

function Invoke-PortalDownloadCore([string]$Uri, [string]$OutFile) {
    $Initial = Assert-PortalDownloadUri -RawUri $Uri -RequireHttps $false
    $RequireHttps = ($Initial.Scheme -eq "https")
    $WebRequestParameters = (Get-Command Invoke-WebRequest).Parameters
    $CurrentUri = $Initial.AbsoluteUri
    for ($RedirectCount = 0; ; $RedirectCount++) {
        $RequestArgs = @{
            Uri = $CurrentUri
            UseBasicParsing = $true
            MaximumRedirection = 0
        }
        if ($WebRequestParameters.ContainsKey("SkipHttpErrorCheck")) {
            $RequestArgs.SkipHttpErrorCheck = $true
        }
        if (Test-LocalHttpsUrl $CurrentUri) {
            if (-not $WebRequestParameters.ContainsKey("SkipCertificateCheck")) {
                throw "Downloading a self-signed loopback relay requires PowerShell 7 or later."
            }
            $RequestArgs.SkipCertificateCheck = $true
        }
        $RequestArgs.ErrorAction = "SilentlyContinue"
        $Response = Invoke-WebRequest @RequestArgs
        if ($null -eq $Response) {
            throw "Download failed for $CurrentUri."
        }

        $StatusCode = [int]$Response.StatusCode
        if ($StatusCode -ge 300 -and $StatusCode -lt 400) {
            if ($RedirectCount -ge 5) {
                throw "Too many redirects downloading $Uri."
            }
            $CurrentUri = Resolve-PortalRedirectUri -CurrentUri $CurrentUri -LocationHeader $Response.Headers["Location"] -RequireHttps $RequireHttps
            continue
        }
        if ($StatusCode -lt 200 -or $StatusCode -ge 300) {
            throw "Download failed for $CurrentUri with HTTP status $StatusCode."
        }
        if ($OutFile) {
            if ($Response.PSObject.Properties["RawContentStream"] -and $null -ne $Response.RawContentStream) {
                $Bytes = $Response.RawContentStream.ToArray()
            } elseif ($Response.Content -is [byte[]]) {
                $Bytes = $Response.Content
            } else {
                $Bytes = [System.Text.Encoding]::UTF8.GetBytes([string]$Response.Content)
            }
            [System.IO.File]::WriteAllBytes($OutFile, $Bytes)
            return
        }
        return $Response
    }
}

function Invoke-PortalDownloadLegacy([string]$Uri, [string]$OutFile) {
    $Initial = Assert-PortalDownloadUri -RawUri $Uri -RequireHttps $false
    $RequireHttps = ($Initial.Scheme -eq "https")
    $CurrentUri = $Initial.AbsoluteUri
    $PrevCallback = [System.Net.ServicePointManager]::ServerCertificateValidationCallback
    $PolicyInstalled = $false
    try {
        for ($RedirectCount = 0; ; $RedirectCount++) {
            if ((-not $PolicyInstalled) -and (Test-LocalHttpsUrl $CurrentUri)) {
                Register-PortalLoopbackTlsPolicy
                [System.Net.ServicePointManager]::ServerCertificateValidationCallback = [PortalLoopbackTlsPolicy]::Create($PrevCallback)
                $PolicyInstalled = $true
            }
            $Request = [System.Net.HttpWebRequest]::Create($CurrentUri)
            $Request.AllowAutoRedirect = $false
            $Request.Method = "GET"
            $WebResponse = $null
            try {
                try {
                    $WebResponse = [System.Net.HttpWebResponse]$Request.GetResponse()
                } catch [System.Net.WebException] {
                    if ($null -ne $_.Exception.Response -and $_.Exception.Response -is [System.Net.HttpWebResponse]) {
                        $WebResponse = [System.Net.HttpWebResponse]$_.Exception.Response
                    } else {
                        throw
                    }
                }
                $StatusCode = [int]$WebResponse.StatusCode
                if ($StatusCode -ge 300 -and $StatusCode -lt 400) {
                    if ($RedirectCount -ge 5) {
                        throw "Too many redirects downloading $Uri."
                    }
                    $LocationValues = $WebResponse.Headers.GetValues("Location")
                    $CurrentUri = Resolve-PortalRedirectUri -CurrentUri $CurrentUri -LocationHeader $LocationValues -RequireHttps $RequireHttps
                    continue
                }
                if ($StatusCode -lt 200 -or $StatusCode -ge 300) {
                    throw "Download failed for $CurrentUri with HTTP status $StatusCode."
                }
                $Stream = $WebResponse.GetResponseStream()
                if ($OutFile) {
                    $FileStream = [System.IO.File]::Create($OutFile)
                    try {
                        $Stream.CopyTo($FileStream)
                    } finally {
                        $FileStream.Dispose()
                    }
                    return
                }
                $Buffer = New-Object System.IO.MemoryStream
                try {
                    $Stream.CopyTo($Buffer)
                    return [PSCustomObject]@{ Content = $Buffer.ToArray() }
                } finally {
                    $Buffer.Dispose()
                }
            } finally {
                if ($null -ne $WebResponse) {
                    $WebResponse.Close()
                }
            }
        }
    } finally {
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $PrevCallback
    }
}

function Invoke-PortalDownload([string]$Uri, [string]$OutFile) {
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        return Invoke-PortalDownloadCore -Uri $Uri -OutFile $OutFile
    }
    return Invoke-PortalDownloadLegacy -Uri $Uri -OutFile $OutFile
}

function Assert-Checksum($Path, $ChecksumUrl, $Label) {
    $ChecksumResponse = Invoke-PortalDownload -Uri $ChecksumUrl -OutFile ""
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

# Resolve-InstallSource keeps privileged bytes on the official release even
# when a relay serves this script. The relay still becomes the suggested next
# hop, but never chooses the executable or checksum that lands in Program
# Files: a malicious or compromised relay could otherwise run its own bytes
# with administrator rights. The environment never selects the source either.
function Resolve-InstallSource($RelayRelayUrl) {
    $RelayUrl = if ($RelayRelayUrl) { $RelayRelayUrl } else { "https://your-relay.example.com" }
    [pscustomobject]@{
        BaseUrl = $OfficialBaseUrl
        RelayUrl = $RelayUrl
    }
}

# Resolve-DownloadSource derives every download URL from the official release
# source. The file names never come from the environment: a program of the
# user that seeds BIN_URL, CHECKSUM_URL, or DESKTOP_URL before an
# administrator runs the installer would otherwise choose the bytes that land
# in Program Files, and the checksum with them.
function Resolve-DownloadSource($BaseUrl, $PortalArch) {
    [pscustomobject]@{
        BinUrl = "$BaseUrl/portal-windows-$PortalArch.exe"
        ChecksumUrl = "$BaseUrl/portal-windows-$PortalArch.exe.sha256"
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

# Get-ServiceByName reads one exact service name. PowerShell comparison does
# not use wildcards with -eq, so brackets in a service name stay literal.
function Get-ServiceByName($Name) {
    Get-CimInstance -ClassName Win32_Service -ErrorAction Stop | Where-Object { $_.Name -eq $Name } | Select-Object -First 1
}

# Wait-ServiceState polls one exact service until it reaches State or the
# bounded deadline passes. StopService and StartService are requests to the
# service control manager, not proof that the service finished transitioning.
function Wait-ServiceState($Name, $State, $TimeoutSeconds) {
    $Deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    while ($true) {
        $Service = Get-ServiceByName $Name
        if ($null -eq $Service) {
            return $false
        }
        if ($Service.State -eq $State) {
            return $true
        }
        if ([DateTime]::UtcNow -ge $Deadline) {
            return $false
        }
        Start-Sleep -Milliseconds 250
    }
}

# Get-ServiceProgram returns the program the service control manager stores
# for the service Name: the first word of its command line, in quotes when
# it holds a space. It returns nothing when the service is gone or cannot
# be read, so a service that cannot be verified never counts as verified.
function Get-ServiceProgram($Name) {
    try {
        $Service = Get-ServiceByName $Name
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
            $Entry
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

# Persistent PATH values can be expandable registry strings. Edit their raw
# text so unrelated entries such as %JAVA_HOME%\bin remain variable references.
function Get-EnvironmentPathValue($Target) {
    $Hive = if ($Target -eq "Machine") { [Microsoft.Win32.RegistryHive]::LocalMachine } else { [Microsoft.Win32.RegistryHive]::CurrentUser }
    $KeyPath = if ($Target -eq "Machine") { "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" } else { "Environment" }
    $Base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($Hive, [Microsoft.Win32.RegistryView]::Default)
    try {
        $Key = $Base.OpenSubKey($KeyPath, $false)
        if ($null -eq $Key) {
            return [pscustomobject]@{ Value = ""; Kind = [Microsoft.Win32.RegistryValueKind]::ExpandString }
        }
        try {
            $Kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
            try { $Kind = $Key.GetValueKind("Path") } catch { }
            [pscustomobject]@{
                Value = [string]$Key.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                Kind = $Kind
            }
        } finally {
            $Key.Close()
        }
    } finally {
        $Base.Close()
    }
}

function Publish-EnvironmentChange {
    if ([Environment]::OSVersion.Platform -ne "Win32NT") { return }
    if (-not ("PortalEnvironmentBroadcast" -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PortalEnvironmentBroadcast {
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, IntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out IntPtr lpdwResult);
}
'@
    }
    $Result = [IntPtr]::Zero
    [void][PortalEnvironmentBroadcast]::SendMessageTimeout([IntPtr]::new(0xffff), 0x1a, [IntPtr]::Zero, "Environment", 2, 5000, [ref]$Result)
}

function Set-EnvironmentPathValue($Target, $Value, $Kind) {
    $Hive = if ($Target -eq "Machine") { [Microsoft.Win32.RegistryHive]::LocalMachine } else { [Microsoft.Win32.RegistryHive]::CurrentUser }
    $KeyPath = if ($Target -eq "Machine") { "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" } else { "Environment" }
    $Base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($Hive, [Microsoft.Win32.RegistryView]::Default)
    try {
        $Key = $Base.OpenSubKey($KeyPath, $true)
        if ($null -eq $Key) {
            $Key = $Base.CreateSubKey($KeyPath)
        }
        if ($null -eq $Key) { throw "Could not open the $Target environment registry key." }
        try {
            $Key.SetValue("Path", $Value, $Kind)
        } finally {
            $Key.Close()
        }
    } finally {
        $Base.Close()
    }
    Publish-EnvironmentChange
}

function Test-ExpandedPathEntry($Entries, $Path) {
    foreach ($Entry in $Entries) {
        if ([Environment]::ExpandEnvironmentVariables($Entry) -eq $Path) { return $true }
    }
    return $false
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

# Write-LegacyInstallWarning warns about what older installers put in the
# user profile without deleting it from the elevated installer. The directory
# and shortcut are user-writable, so no check made here can hold their identity
# stable until a later delete; a same-user process could swap a parent for a
# reparse point and steer an administrator delete into the protected install.
# The machine PATH and migrated services no longer use those files, and their
# unprivileged owner can remove them without elevation.
function Write-LegacyInstallWarning($Dir, $Shortcut) {
    $Left = @()
    foreach ($Path in @($Dir, $Shortcut)) {
        if (-not [string]::IsNullOrWhiteSpace($Path) -and (Test-Path -LiteralPath $Path)) {
            $Left += $Path
        }
    }
    if ($Left.Count -ne 0) {
        Write-Warning "Left the user-level installation in place because elevated cleanup cannot safely delete user-controlled paths: $($Left -join ', '). Remove those files as their owner when no program runs from them."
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

    $InstallSource = Resolve-InstallSource $RelayRelayUrl
    $BaseUrl = $InstallSource.BaseUrl
    $RelayUrl = $InstallSource.RelayUrl
    $HadLegacyDesktop = Test-Path (Join-Path $LegacyDir "portal-desktop.exe")
    $RelayServed = -not [string]::IsNullOrWhiteSpace($RelayRelayUrl)
    if ($GuiChoice) {
        $WithGui = @("0", "false") -notcontains $GuiChoice
    } else {
        $WithGui = $HadLegacyDesktop -and -not $RelayServed
    }
    if ($WithGui -and $RelayServed) {
        throw "This relay installer installs the portal CLI only. Install Portal Desktop from the official release: `$env:PORTAL_WITH_GUI = '1'; irm $OfficialBaseUrl/install.ps1 | iex"
    }
    # The CLI and the desktop must come from one release. Pin "latest" once,
    # so a release published between the two downloads cannot split the pair.
    $Release = $null
    if ($WithGui -and $BaseUrl -eq $OfficialBaseUrl) {
        $Request = [System.Net.HttpWebRequest]::Create("$BaseUrl/portal-windows-$PortalArch.exe")
        $Request.Method = "HEAD"
        $Request.AllowAutoRedirect = $false
        $Response = $null
        $Location = $null
        try {
            try {
                $Response = [System.Net.HttpWebResponse]$Request.GetResponse()
            } catch [System.Net.WebException] {
                if ($null -ne $_.Exception.Response -and $_.Exception.Response -is [System.Net.HttpWebResponse]) {
                    $Response = [System.Net.HttpWebResponse]$_.Exception.Response
                } else {
                    throw
                }
            }
            $Location = $Response.Headers["Location"]
        } finally {
            if ($null -ne $Response) {
                $Response.Close()
            }
        }
        if ($Location -notmatch '^https://github\.com/gosuda/portal-tunnel/releases/download/v[^/]+/portal-windows-') {
            throw "Could not find the latest release."
        }
        $BaseUrl = $Location.Substring(0, $Location.LastIndexOf('/'))
        $Release = $BaseUrl.Substring($BaseUrl.LastIndexOf('/') + 1)
    }

    $Source = Resolve-DownloadSource $BaseUrl $PortalArch
    $BinUrl = $Source.BinUrl
    $ChecksumUrl = $Source.ChecksumUrl
    $DesktopUrl = $Source.DesktopUrl
    Assert-ProtectedDir (Split-Path -Parent $InstallDir)
    Assert-ProtectedDir $InstallDir
    $StageDir = New-StageDir $InstallDir
    $BinPath = Join-Path $StageDir "portal.exe"
    $DesktopDownload = Join-Path $StageDir "portal-desktop.exe"

    Write-Host "Downloading portal (windows/$PortalArch)..."
    Invoke-PortalDownload -Uri $BinUrl -OutFile $BinPath

    Write-Host "Verifying SHA256 checksum..."
    Assert-Checksum $BinPath $ChecksumUrl "portal binary"
    Assert-StagedFile $BinPath

    # Everything is downloaded and verified before anything is installed.
    if ($WithGui) {
        Write-Host "Downloading Portal Desktop (windows/$PortalArch)..."
        try {
            Invoke-PortalDownload -Uri $DesktopUrl -OutFile $DesktopDownload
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
            $Result = Invoke-CimMethod -InputObject $Entry.Service -MethodName StopService
            if ($Result.ReturnValue -ne 0) {
                throw "Could not stop the service $($Entry.Service.Name). Win32_Service.StopService returned $($Result.ReturnValue)."
            }
            if (-not (Wait-ServiceState $Entry.Service.Name "Stopped" 45)) {
                throw "The service $($Entry.Service.Name) did not stop within 45 seconds."
            }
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
        foreach ($Entry in Get-RestartableService $Running $Programs $InstallPath) {
            try {
                $Result = Invoke-CimMethod -InputObject $Entry.Service -MethodName StartService
                if ($Result.ReturnValue -ne 0) {
                    throw "Win32_Service.StartService returned $($Result.ReturnValue)"
                }
                if (-not (Wait-ServiceState $Entry.Service.Name "Running" 45)) {
                    throw "the service did not reach Running within 45 seconds"
                }
            } catch {
                Write-Warning "Could not start the service $($Entry.Service.Name) again: $_"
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
    # PATH of the user no longer names its directory. Elevated cleanup must
    # not delete the remaining user-controlled paths, so warn about them.
    Write-LegacyInstallWarning $LegacyDir (Join-Path ([Environment]::GetFolderPath("Programs")) "Portal Desktop.lnk")
    if ($HadLegacyDesktop -and -not $WithGui) {
        Write-Host "Portal Desktop of the older installation is not in $InstallDir. To install it there: `$env:PORTAL_WITH_GUI = '1'; irm $OfficialBaseUrl/install.ps1 | iex"
    }

    # The PATH of the machine comes before the PATH of the user, so a program
    # of the user cannot put another portal first.
    $MachinePath = Get-EnvironmentPathValue "Machine"
    $MachineEntries = @($MachinePath.Value -split ';' | Where-Object { $_ -ne "" })
    if (-not (Test-ExpandedPathEntry $MachineEntries $InstallDir)) {
        Set-EnvironmentPathValue "Machine" (($MachineEntries + $InstallDir) -join ';') $MachinePath.Kind
    }
    $UserPath = Get-EnvironmentPathValue "User"
    $UserEntries = @($UserPath.Value -split ';' | Where-Object { $_ -ne "" })
    $KeptUserEntries = @()
    foreach ($Entry in $UserEntries) {
        if ([Environment]::ExpandEnvironmentVariables($Entry) -ne $LegacyDir) {
            $KeptUserEntries += $Entry
        }
    }
    if ($KeptUserEntries.Count -ne $UserEntries.Count) {
        Set-EnvironmentPathValue "User" ($KeptUserEntries -join ';') $UserPath.Kind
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
    [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $OriginalCertCallback
    [System.Net.ServicePointManager]::SecurityProtocol = $OriginalSecurityProtocol
    if ($StageDir -and (Test-Path $StageDir)) {
        Remove-Item -Recurse -Force $StageDir
    }
}
}
