$ErrorActionPreference = "Stop"
$Version = if ($env:PORTAL_INSTALL_VERSION) { $env:PORTAL_INSTALL_VERSION } else { "@PORTAL_VERSION@" }
if ($Version -cnotmatch '\Av[0-9][a-zA-Z0-9.+-]*\z') {
    throw "Set PORTAL_INSTALL_VERSION to an exact release tag such as v2.8.0."
}
$Publisher = if ($env:PORTAL_RELEASE_BASE_URL) { $env:PORTAL_RELEASE_BASE_URL.TrimEnd('/') } else { "https://github.com/gosuda/portal-tunnel/releases" }
if (([uri]$Publisher).Scheme -ne 'https') { throw "PORTAL_RELEASE_BASE_URL must be an HTTPS release publisher." }
$ReleaseUrl = "$Publisher/download/$Version"
$BaseUrl = if ($env:BASE_URL) { $env:BASE_URL.TrimEnd('/') } else { $ReleaseUrl }
$RelayUrl = if ($env:RELAY_URL) { $env:RELAY_URL } else { "https://your-relay.example.com" }
$OriginalSecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol
$OriginalCertCallback = [System.Net.ServicePointManager]::ServerCertificateValidationCallback
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12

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
            $CurrentUri = Resolve-PortalRedirectUri -CurrentUri $CurrentUri -LocationHeader $Response.Headers.Location -RequireHttps $RequireHttps
            continue
        }
        if ($StatusCode -lt 200 -or $StatusCode -ge 300) {
            throw "Download failed for $CurrentUri with HTTP status $StatusCode."
        }
        if ($OutFile) {
            if ($null -ne $Response.RawContentStream) {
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

function Get-PortalFileSha256([string]$Path) {
    $Sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        $Stream = [System.IO.File]::OpenRead($Path)
        try {
            $HashBytes = $Sha256.ComputeHash($Stream)
        } finally {
            $Stream.Dispose()
        }
        return [System.BitConverter]::ToString($HashBytes).Replace("-", "").ToLowerInvariant()
    } finally {
        $Sha256.Dispose()
    }
}

function Install-PortalBinary([string]$Source, [string]$Destination) {
    # Stage on the destination volume before touching the live executable.
    $Stage = "$Destination.$([Guid]::NewGuid()).tmp"
    $Backup = "$Stage.old"
    try {
        [IO.File]::Copy($Source, $Stage)
        if (-not [IO.File]::Exists($Destination)) {
            [IO.File]::Move($Stage, $Destination)
            return
        }
        try {
            [IO.File]::Replace($Stage, $Destination, $Backup)
        } catch {
            # ReplaceFile can fail after moving the original to its backup.
            if ([IO.File]::Exists($Backup) -and -not [IO.File]::Exists($Destination)) {
                [IO.File]::Move($Backup, $Destination)
            }
            throw
        }
        Remove-Item -LiteralPath $Backup -Force -ErrorAction SilentlyContinue
    } finally {
        Remove-Item -LiteralPath $Stage -Force -ErrorAction SilentlyContinue
    }
}

$WorkDir = $null
try {
    $Arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    if ($Arch -eq "ARM64") {
        $PortalArch = "arm64"
    } elseif ($Arch -eq "AMD64" -or $Arch -eq "x86_64") {
        $PortalArch = "amd64"
    } else {
        throw "Unsupported architecture: $Arch"
    }

    $Filename = "portal-windows-$PortalArch.exe"
    $BinUrl = if ($env:BIN_URL) { $env:BIN_URL } else { "$BaseUrl/$Filename" }
    $PublishedChecksum = "$ReleaseUrl/$Filename.sha256"
    $ChecksumUrl = if ($env:CHECKSUM_URL) { $env:CHECKSUM_URL } else { $PublishedChecksum }
    $ChecksumUri = [uri]$ChecksumUrl
    if ($ChecksumUrl -cne $PublishedChecksum) {
        $suffix = "/$Version/$Filename.sha256"
        if (!$ChecksumUrl.StartsWith('file:///') -or $ChecksumUri.IsUnc -or
            !($ChecksumUri.LocalPath -replace '\\', '/').EndsWith($suffix, [StringComparison]::Ordinal)) {
            throw "Use the tagged publisher checksum or a trusted local checksum ending in $suffix."
        }
    }
    $WorkDir = Join-Path $env:TEMP ("portal-install-" + [Guid]::NewGuid().ToString())
    New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
    $BinPath = Join-Path $WorkDir "portal.exe"

    Write-Host "Downloading portal (windows/$PortalArch)..."
    $BinaryUri = [uri]$BinUrl
    if ($BinaryUri.IsFile) {
        Copy-Item -LiteralPath $BinaryUri.LocalPath -Destination $BinPath
    } else {
        Invoke-PortalDownload -Uri $BinUrl -OutFile $BinPath
    }

    Write-Host "Verifying SHA256 checksum..."
    if ($ChecksumUri.IsFile) {
        $ChecksumPayload = [IO.File]::ReadAllText($ChecksumUri.LocalPath)
    } else {
        $ChecksumResponse = Invoke-PortalDownload -Uri $ChecksumUrl -OutFile ""
        if ($ChecksumResponse.Content -is [byte[]]) {
            $ChecksumPayload = [System.Text.Encoding]::UTF8.GetString($ChecksumResponse.Content)
        } else {
            $ChecksumPayload = [string]$ChecksumResponse.Content
        }
    }
    $ChecksumPattern = '\A([a-fA-F0-9]{64})[ \t]+' + [regex]::Escape($Filename) + '(?:\r?\n)?\z'
    $ChecksumMatch = [regex]::Match($ChecksumPayload, $ChecksumPattern)
    if (-not $ChecksumMatch.Success) {
        throw "Expected a SHA-256 checksum for $Filename from $ChecksumUrl."
    }
    $ExpectedHash = $ChecksumMatch.Groups[1].Value.ToLowerInvariant()
    $ActualHash = Get-PortalFileSha256 -Path $BinPath
    if ($ActualHash -ne $ExpectedHash) {
        throw "Checksum mismatch for portal binary."
    }

    $InstallPath = $null
    $ExistingCmd = Get-Command portal.exe -CommandType Application -ErrorAction SilentlyContinue
    if ($ExistingCmd -and $ExistingCmd.Source) {
        $CandidateDir = Split-Path -Parent $ExistingCmd.Source
        if (Test-Path -LiteralPath $CandidateDir) {
            try {
                $Probe = Join-Path $CandidateDir (".portal-write-test-" + [Guid]::NewGuid().ToString())
                [IO.File]::WriteAllBytes($Probe, @())
                Remove-Item -LiteralPath $Probe -Force -ErrorAction SilentlyContinue
                $InstallPath = $ExistingCmd.Source
                $InstallDir = $CandidateDir
            } catch {}
        }
    }
    if (-not $InstallPath) {
        $InstallDir = Join-Path $env:LOCALAPPDATA "portal\bin"
        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        $InstallPath = Join-Path $InstallDir "portal.exe"
    }

    Install-PortalBinary $BinPath $InstallPath
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $UserEntries = @()
    if (-not [string]::IsNullOrWhiteSpace($UserPath)) {
        $UserEntries = @($UserPath -split ';' | Where-Object { $_ -ne "" })
    }
    if (-not ($UserEntries -contains $InstallDir)) {
        $NewUserPath = if ([string]::IsNullOrWhiteSpace($UserPath)) {
            $InstallDir
        } else {
            "$InstallDir;$UserPath"
        }
        [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
    }

    $SessionEntries = @($env:Path -split ';' | Where-Object { $_ -ne "" })
    if (-not ($SessionEntries -contains $InstallDir)) {
        $env:Path = "$InstallDir;$env:Path"
    }

    Write-Host "Installed portal to $InstallPath"
    Write-Host "Next step:"
    Write-Host "  portal expose 3000 --relays $RelayUrl"
} finally {
    [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $OriginalCertCallback
    [System.Net.ServicePointManager]::SecurityProtocol = $OriginalSecurityProtocol
    if ($WorkDir -and (Test-Path $WorkDir)) {
        Remove-Item -Recurse -Force $WorkDir
    }
}
