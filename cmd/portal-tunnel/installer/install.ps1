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
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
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
    $BinPathPrefix = if ($env:BIN_PATH_PREFIX) { $env:BIN_PATH_PREFIX.Trim() } else { "" }
    if ($env:BIN_URL) {
        $BinUrl = $env:BIN_URL
    } elseif ([string]::IsNullOrWhiteSpace($BinPathPrefix)) {
        $BinUrl = "$BaseUrl/$Filename"
    } else {
        $QueryVersion = [uri]::EscapeDataString($Version)
        $BinUrl = "$BaseUrl/$BinPathPrefix/windows-${PortalArch}?version=$QueryVersion"
    }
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
        Invoke-WebRequest -UseBasicParsing -Uri $BinaryUri -OutFile $BinPath
    }

    Write-Host "Verifying SHA256 checksum..."
    if ($ChecksumUri.IsFile) {
        $ChecksumPayload = [IO.File]::ReadAllText($ChecksumUri.LocalPath)
    } else {
        $ChecksumPath = Join-Path $WorkDir "checksum"
        Invoke-WebRequest -UseBasicParsing -Uri $ChecksumUri -OutFile $ChecksumPath
        $ChecksumPayload = [IO.File]::ReadAllText($ChecksumPath)
    }
    $ChecksumPattern = '\A([a-fA-F0-9]{64})[ \t]+' + [regex]::Escape($Filename) + '(?:\r?\n)?\z'
    $ChecksumMatch = [regex]::Match($ChecksumPayload, $ChecksumPattern)
    if (-not $ChecksumMatch.Success) {
        throw "Expected a SHA-256 checksum for $Filename from $ChecksumUrl."
    }
    $ExpectedHash = $ChecksumMatch.Groups[1].Value.ToLowerInvariant()
    $ActualHash = (Get-FileHash -Algorithm SHA256 -Path $BinPath).Hash.ToLowerInvariant()
    if ($ActualHash -ne $ExpectedHash) {
        throw "Checksum mismatch for portal binary."
    }

    $InstallDir = Join-Path $env:LOCALAPPDATA "portal\bin"
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $InstallPath = Join-Path $InstallDir "portal.exe"
    Copy-Item -Force $BinPath $InstallPath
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
    [System.Net.ServicePointManager]::SecurityProtocol = $OriginalSecurityProtocol
    if ($WorkDir -and (Test-Path $WorkDir)) {
        Remove-Item -Recurse -Force $WorkDir
    }
}
