<#
.SYNOPSIS
    Downloads and SHA-256 verifies official Windows proxy cores (xray.exe + mihomo.exe)
    for x64 (x86-64) or arm64 into PrivateBrowserManager\bin\.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet("x64", "amd64", "arm64")]
    [string]$Arch = "x64",

    [Parameter(Mandatory = $false)]
    [string]$OutDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

$NormArch = if ($Arch -eq "arm64") { "arm64" } else { "x64" }
$XrayZipName = if ($NormArch -eq "arm64") { "Xray-windows-arm64-v8a.zip" } else { "Xray-windows-64.zip" }
$MihomoPrefix = if ($NormArch -eq "arm64") { "mihomo-windows-arm64" } else { "mihomo-windows-amd64" }

$RepoRoot = Split-Path -Path $PSScriptRoot -Parent
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path -Path $RepoRoot -ChildPath "PrivateBrowserManager\bin"
}
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$TmpDir = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ("nebula_win_cores_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

$Headers = @{
    "Accept"     = "application/vnd.github+json"
    "User-Agent" = "Nebula-Windows-Fetcher/1.0"
}
if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) {
    $Headers["Authorization"] = "Bearer $($env:GITHUB_TOKEN)"
}

try {
    Write-Host "[1/2] Downloading official XTLS/Xray-core (windows-$NormArch -> $XrayZipName)..." -ForegroundColor Cyan
    $xrayRel = Invoke-RestMethod -Uri "https://api.github.com/repos/XTLS/Xray-core/releases/latest" -Headers $Headers
    $xrayAsset = $xrayRel.assets | Where-Object { $_.name -eq $XrayZipName } | Select-Object -First 1
    $xrayDgstAsset = $xrayRel.assets | Where-Object { $_.name -eq "$XrayZipName.dgst" } | Select-Object -First 1
    if ($null -eq $xrayAsset -or $null -eq $xrayDgstAsset) {
        throw "Missing $XrayZipName or .dgst in $($xrayRel.tag_name)"
    }

    $xrayZip = Join-Path $TmpDir $XrayZipName
    $xrayDgst = Join-Path $TmpDir "$XrayZipName.dgst"
    Invoke-WebRequest -Uri $xrayAsset.browser_download_url -OutFile $xrayZip -UseBasicParsing
    Invoke-WebRequest -Uri $xrayDgstAsset.browser_download_url -OutFile $xrayDgst -UseBasicParsing

    $dgstText = Get-Content -LiteralPath $xrayDgst -Raw -Encoding UTF8
    if ($dgstText -notmatch '(?im)^\s*SHA2?-?256\s*=\s*([0-9a-f]{64})\s*$') {
        throw "Failed to parse SHA2-256 from Xray .dgst"
    }
    $expectedXraySha = $Matches[1].ToLowerInvariant()
    $actualXraySha = (Get-FileHash -LiteralPath $xrayZip -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualXraySha -ne $expectedXraySha) {
        throw "Xray SHA-256 mismatch! expected=$expectedXraySha actual=$actualXraySha"
    }
    Write-Host "  Xray $($xrayRel.tag_name) ($NormArch) SHA-256 verified: $actualXraySha" -ForegroundColor Green

    $xrayExtract = Join-Path $TmpDir "xray_extract"
    Expand-Archive -LiteralPath $xrayZip -DestinationPath $xrayExtract -Force
    Copy-Item -LiteralPath (Join-Path $xrayExtract "xray.exe") -Destination (Join-Path $OutDir "xray.exe") -Force

    Write-Host "[2/2] Downloading official MetaCubeX/mihomo ($MihomoPrefix)..." -ForegroundColor Cyan
    $mihomoRel = Invoke-RestMethod -Uri "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest" -Headers $Headers
    $mihomoAsset = $mihomoRel.assets | Where-Object {
        $_.name -like "$MihomoPrefix-v*.zip" -and
        $_.name -notlike "*compatible*" -and
        $_.name -notlike "*go120*"
    } | Select-Object -First 1
    if ($null -eq $mihomoAsset) {
        $mihomoAsset = $mihomoRel.assets | Where-Object { $_.name -like "$MihomoPrefix*.zip" } | Select-Object -First 1
    }
    if ($null -eq $mihomoAsset) {
        throw "No $MihomoPrefix zip asset found in $($mihomoRel.tag_name)"
    }

    $mihomoZip = Join-Path $TmpDir $mihomoAsset.name
    Invoke-WebRequest -Uri $mihomoAsset.browser_download_url -OutFile $mihomoZip -UseBasicParsing
    if ($mihomoAsset.PSObject.Properties["digest"] -and $mihomoAsset.digest -like "sha256:*") {
        $expectedMihomoSha = $mihomoAsset.digest.Substring(7).ToLowerInvariant()
        $actualMihomoSha = (Get-FileHash -LiteralPath $mihomoZip -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualMihomoSha -ne $expectedMihomoSha) {
            throw "Mihomo SHA-256 mismatch! expected=$expectedMihomoSha actual=$actualMihomoSha"
        }
        Write-Host "  Mihomo $($mihomoRel.tag_name) ($NormArch) SHA-256 verified: $actualMihomoSha" -ForegroundColor Green
    }

    $mihomoExtract = Join-Path $TmpDir "mihomo_extract"
    Expand-Archive -LiteralPath $mihomoZip -DestinationPath $mihomoExtract -Force
    $mihomoExe = Get-ChildItem -LiteralPath $mihomoExtract -Filter "*.exe" -Recurse | Select-Object -First 1
    if ($null -eq $mihomoExe) {
        throw "Extracted mihomo archive contained no .exe file"
    }
    Copy-Item -LiteralPath $mihomoExe.FullName -Destination (Join-Path $OutDir "mihomo.exe") -Force
    Write-Host "[OK] Windows ($NormArch) proxy cores installed in $OutDir" -ForegroundColor Green
}
finally {
    if (Test-Path -LiteralPath $TmpDir) {
        Remove-Item -LiteralPath $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
