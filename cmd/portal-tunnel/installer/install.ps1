$ErrorActionPreference = "Stop"
$BaseUrl = if ($env:BASE_URL) { $env:BASE_URL } else { "https://github.com/gosuda/portal-tunnel/releases/latest/download" }
$RelayUrl = if ($env:RELAY_URL) { $env:RELAY_URL } else { "https://your-relay.example.com" }
$OriginalSecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol
$OriginalCertCallback = [System.Net.ServicePointManager]::ServerCertificateValidationCallback
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12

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

function Invoke-PortalDownload([string]$Uri, [string]$OutFile) {
    $PrevCallback = [System.Net.ServicePointManager]::ServerCertificateValidationCallback
    try {
        if (Test-LocalHttpsUrl $Uri) {
            [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
        }
        if ($OutFile) {
            Invoke-WebRequest -UseBasicParsing -Uri $Uri -OutFile $OutFile
        } else {
            return Invoke-WebRequest -UseBasicParsing -Uri $Uri
        }
    } finally {
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $PrevCallback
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

    $BinPathPrefix = if ($env:BIN_PATH_PREFIX) { $env:BIN_PATH_PREFIX.Trim() } else { "" }
    if ($env:BIN_URL) {
        $BinUrl = $env:BIN_URL
    } elseif ([string]::IsNullOrWhiteSpace($BinPathPrefix)) {
        $BinUrl = "$BaseUrl/portal-windows-$PortalArch.exe"
    } else {
        $BinUrl = "$BaseUrl/$BinPathPrefix/windows-$PortalArch"
    }
    $ChecksumUrl = if ($env:CHECKSUM_URL) { $env:CHECKSUM_URL } else { "$BinUrl.sha256" }
    $WorkDir = Join-Path $env:TEMP ("portal-install-" + [Guid]::NewGuid().ToString())
    New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
    $BinPath = Join-Path $WorkDir "portal.exe"

    Write-Host "Downloading portal (windows/$PortalArch)..."
    Invoke-PortalDownload -Uri $BinUrl -OutFile $BinPath

    Write-Host "Verifying SHA256 checksum..."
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
    $ActualHash = (Get-FileHash -Algorithm SHA256 -Path $BinPath).Hash.ToLowerInvariant()
    if ($ActualHash -ne $ExpectedHash) {
        throw "Checksum mismatch for portal binary."
    }

    $InstallPath = $null
    $ExistingCmd = Get-Command portal.exe -ErrorAction SilentlyContinue
    if ($ExistingCmd -and $ExistingCmd.Source) {
        $CandidateDir = Split-Path -Parent $ExistingCmd.Source
        if (Test-Path $CandidateDir) {
            try {
                $Probe = Join-Path $CandidateDir (".portal-write-test-" + [Guid]::NewGuid().ToString())
                [IO.File]::WriteAllBytes($Probe, @())
                Remove-Item -Force $Probe -ErrorAction SilentlyContinue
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

    $OldPath = "$InstallPath.old"
    Remove-Item -Force $OldPath -ErrorAction SilentlyContinue
    $RenamedOld = $false
    if (Test-Path $InstallPath) {
        Move-Item -Force $InstallPath $OldPath
        $RenamedOld = $true
    }
    try {
        Copy-Item -Force $BinPath $InstallPath
    } catch {
        if ($RenamedOld -and (Test-Path $OldPath) -and -not (Test-Path $InstallPath)) {
            Move-Item -Force $OldPath $InstallPath -ErrorAction SilentlyContinue
        }
        throw
    }
    Remove-Item -Force $OldPath -ErrorAction SilentlyContinue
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
