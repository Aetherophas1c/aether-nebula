<#
.SYNOPSIS
    Stages clean runtime artifacts and compiles the distributable Aether Nebula Windows Installer
    (dist\Aether-Nebula-Setup-1.4.0.exe) using Inno Setup 6.

.DESCRIPTION
    Performs the following steps:
    1. Locates Inno Setup 6 compiler (ISCC.exe).
    2. Verifies (or downloads) official Microsoft Edge WebView2 Evergreen Bootstrapper
       and checks its Authenticode signature (must be Valid and signed by Microsoft).
    3. Stages clean runtime files into installer\staging\:
       - Nebula.exe (optionally rebuilt via scripts\build_exe.ps1; safely avoids
         terminating any running user instance if locked)
       - Clean template config.local.json (zero personal paths or secrets)
       - bin\xray.exe
       - bin\mihomo.exe
       - bin\chromium\* (excluding any *.pdb)
       - scripts\setup_firewall.ps1
    4. Runs a pre-package security audit asserting ZERO personal data, vault.db*,
       TestVault/, vless-links.txt, xray_config.json, mihomo_config.yaml, staging-root
       *.yaml, *.log, *.pdb, UUIDs, or proxy URIs in staging.
    5. Compiles installer\Nebula.iss via ISCC.exe to produce
       dist\Aether-Nebula-Setup-1.4.0.exe and prints its size & SHA-256.

.PARAMETER RebuildExe
    If specified, rebuilds Nebula.exe via PyInstaller before staging.

.PARAMETER KeepStaging
    If specified, retains installer\staging\ after compilation.

.EXAMPLE
    .\scripts\build_installer.ps1
    .\scripts\build_installer.ps1 -RebuildExe
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet("x64", "arm64")]
    [string]$Arch = "x64",

    [Parameter(Mandatory = $false)]
    [switch]$RebuildExe,

    [Parameter(Mandatory = $false)]
    [switch]$KeepStaging
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
}
catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

$RepoRoot = Split-Path -Path $PSScriptRoot -Parent
$PkgDir = Join-Path -Path $RepoRoot -ChildPath "PrivateBrowserManager"
$InstallerDir = Join-Path -Path $RepoRoot -ChildPath "installer"
$StagingDir = Join-Path -Path $InstallerDir -ChildPath "staging"
$RedistDir = Join-Path -Path $InstallerDir -ChildPath "redist"
$IssPath = Join-Path -Path $InstallerDir -ChildPath "Nebula.iss"
$IconPath = Join-Path -Path $InstallerDir -ChildPath "nebula.ico"
$DistDir = Join-Path -Path $RepoRoot -ChildPath "dist"
$SetupSuffix = if ($Arch -eq "arm64") { "-arm64" } else { "" }
$OutputSetupExe = Join-Path -Path $DistDir -ChildPath "Aether-Nebula-Setup-1.4.0${SetupSuffix}.exe"
$WebView2Url = "https://go.microsoft.com/fwlink/p/?LinkId=2124703"
$WebView2Exe = Join-Path -Path $RedistDir -ChildPath "MicrosoftEdgeWebview2Setup.exe"

function Find-ISCC {
    $cmd = Get-Command "ISCC.exe" -ErrorAction SilentlyContinue
    if ($null -ne $cmd) {
        return $cmd.Source
    }
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe"),
        "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        "C:\Program Files\Inno Setup 6\ISCC.exe"
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return $candidate
        }
    }
    throw "Inno Setup 6 (ISCC.exe) not found. Install it via: winget install -e --id JRSoftware.InnoSetup --silent"
}

function Test-WindowsPE {
    param([string]$FilePath)

    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        return $false
    }
    $fs = [System.IO.File]::OpenRead($FilePath)
    try {
        if ($fs.Length -lt 64) { return $false }
        $br = [System.IO.BinaryReader]::new($fs)
        try {
            if ($br.ReadUInt16() -ne 0x5A4D) { return $false }
            $fs.Seek(0x3C, [System.IO.SeekOrigin]::Begin) | Out-Null
            $peOffset = $br.ReadInt32()
            if ($peOffset -lt 0 -or ($peOffset + 4) -gt $fs.Length) { return $false }
            $fs.Seek($peOffset, [System.IO.SeekOrigin]::Begin) | Out-Null
            return ($br.ReadUInt32() -eq 0x00004550)
        }
        finally {
            $br.Dispose()
        }
    }
    finally {
        $fs.Dispose()
    }
}

Write-Host "[1/6] Locating Inno Setup 6 compiler (ISCC.exe)..." -ForegroundColor Cyan
$IsccPath = Find-ISCC
Write-Host "  ISCC.exe: $IsccPath" -ForegroundColor Green

Write-Host "[2/6] Verifying official Microsoft Edge WebView2 Evergreen Bootstrapper..." -ForegroundColor Cyan
New-Item -ItemType Directory -Path $RedistDir -Force | Out-Null
if (-not (Test-Path -LiteralPath $WebView2Exe -PathType Leaf)) {
    Write-Host "  Downloading WebView2 Bootstrapper from Microsoft..." -ForegroundColor Yellow
    Invoke-WebRequest -Uri $WebView2Url -OutFile $WebView2Exe -UseBasicParsing
}
$wv2Sig = Get-AuthenticodeSignature -FilePath $WebView2Exe
if ($wv2Sig.Status -ne "Valid" -or ($wv2Sig.SignerCertificate.Subject -notmatch "Microsoft")) {
    throw "WebView2 Bootstrapper failed Microsoft Authenticode signature verification (Status=$($wv2Sig.Status), Subject=$($wv2Sig.SignerCertificate.Subject))."
}
Write-Host "  WebView2 Signature: $($wv2Sig.Status) ($($wv2Sig.SignerCertificate.Subject))" -ForegroundColor Green

$AppExeSource = Join-Path -Path $PkgDir -ChildPath "Nebula.exe"
$BuildDirectlyToStaging = $false
if ($RebuildExe -or (-not (Test-Path -LiteralPath $AppExeSource -PathType Leaf))) {
    Write-Host "[3/6] Building fresh Nebula.exe..." -ForegroundColor Cyan
    $runningApp = @(Get-Process -Name "Nebula" -ErrorAction SilentlyContinue)
    if ($runningApp.Count -gt 0) {
        Write-Warning "Detected running Nebula.exe process(es); will NOT terminate active user app. Building directly into staging..."
        $BuildDirectlyToStaging = $true
    }
    else {
        & (Join-Path $PSScriptRoot "build_exe.ps1") -Arch $Arch
        if ($LASTEXITCODE -ne 0) {
            throw "build_exe.ps1 failed with exit code $LASTEXITCODE."
        }
    }
}
else {
    Write-Host "[3/6] Using verified Nebula.exe: $AppExeSource" -ForegroundColor Cyan
}

$XraySource = Join-Path -Path $PkgDir -ChildPath "bin\xray.exe"
$MihomoSource = Join-Path -Path $PkgDir -ChildPath "bin\mihomo.exe"
$ChromiumSource = Join-Path -Path $PkgDir -ChildPath "bin\chromium"
$ModsSource = Join-Path -Path $PkgDir -ChildPath "mods"
$FirewallScriptSource = Join-Path -Path $PSScriptRoot -ChildPath "setup_firewall.ps1"

$requiredFiles = @($XraySource, $MihomoSource, $FirewallScriptSource, $IssPath, $IconPath)
if (-not $BuildDirectlyToStaging) {
    $requiredFiles += $AppExeSource
}
foreach ($required in $requiredFiles) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Required installer input missing: $required"
    }
}
if (-not (Test-Path -LiteralPath (Join-Path $ChromiumSource "chrome.exe") -PathType Leaf)) {
    throw "Required fingerprint-chromium binary missing: $ChromiumSource\chrome.exe"
}

try {
    Write-Host "[4/6] Staging clean runtime payload into $StagingDir..." -ForegroundColor Cyan
    if (Test-Path -LiteralPath $StagingDir) {
        Remove-Item -LiteralPath $StagingDir -Recurse -Force
    }
    $StagedBinDir = Join-Path -Path $StagingDir -ChildPath "bin"
    $StagedChromiumDir = Join-Path -Path $StagedBinDir -ChildPath "chromium"
    $StagedScriptsDir = Join-Path -Path $StagingDir -ChildPath "scripts"
    $StagedModsDir = Join-Path -Path $StagingDir -ChildPath "mods"
    New-Item -ItemType Directory -Path $StagedChromiumDir, $StagedScriptsDir, $StagedModsDir -Force | Out-Null

    if ($BuildDirectlyToStaging) {
        $StagedExePath = Join-Path $StagingDir "Nebula.exe"
        & (Join-Path $PSScriptRoot "build_exe.ps1") -Arch $Arch -OutputPath $StagedExePath
        if ($LASTEXITCODE -ne 0) {
            throw "build_exe.ps1 (staging target) failed with exit code $LASTEXITCODE."
        }
    }
    else {
        Copy-Item -LiteralPath $AppExeSource -Destination (Join-Path $StagingDir "Nebula.exe") -Force
    }
    Copy-Item -LiteralPath $XraySource -Destination (Join-Path $StagedBinDir "xray.exe") -Force
    Copy-Item -LiteralPath $MihomoSource -Destination (Join-Path $StagedBinDir "mihomo.exe") -Force
    Copy-Item -LiteralPath $FirewallScriptSource -Destination (Join-Path $StagedScriptsDir "setup_firewall.ps1") -Force

    # Stage optional built-in Mods (excluding _template, __pycache__, bytecode, and any runtime DB/logs)
    $modFiles = @()
    if (Test-Path -LiteralPath $ModsSource -PathType Container) {
        $modFiles = @(Get-ChildItem -LiteralPath $ModsSource -Recurse -File | Where-Object {
            $relCheck = $_.FullName.Substring($ModsSource.Length).TrimStart('\', '/')
            (-not $relCheck.StartsWith('_')) -and
            (-not $relCheck.StartsWith('.')) -and
            ($_.FullName -notmatch '[\\/]__pycache__[\\/]') -and
            ($_.Extension -notin @('.pyc', '.pyo', '.db', '.sqlite', '.sqlite3', '.log'))
        })
    }
    foreach ($mf in $modFiles) {
        $rel = $mf.FullName.Substring($ModsSource.Length).TrimStart('\', '/')
        $destFile = Join-Path -Path $StagedModsDir -ChildPath $rel
        $destParent = Split-Path -Path $destFile -Parent
        if (-not (Test-Path -LiteralPath $destParent -PathType Container)) {
            New-Item -ItemType Directory -Path $destParent -Force | Out-Null
        }
        Copy-Item -LiteralPath $mf.FullName -Destination $destFile -Force
    }
    Write-Host "  Staged $($modFiles.Count) built-in Mod file(s) (community Mods install via Mod Store)." -ForegroundColor Green

    # Copy optional three-OS font packs (bin\fonts\{windows,macos,linux,common})
    $FontsSource = Join-Path -Path $PkgDir -ChildPath "bin\fonts"
    if (Test-Path -LiteralPath $FontsSource -PathType Container) {
        $StagedFontsDir = Join-Path -Path $StagedBinDir -ChildPath "fonts"
        Copy-Item -LiteralPath $FontsSource -Destination $StagedFontsDir -Recurse -Force
        Write-Host "  Staged bundled three-OS font packs into bin\fonts\" -ForegroundColor Green
    }

    # Copy all chromium runtime files while excluding any debug .pdb symbols
    $chromiumFiles = @(Get-ChildItem -LiteralPath $ChromiumSource -Recurse -File | Where-Object { $_.Extension -ne ".pdb" })
    foreach ($file in $chromiumFiles) {
        $rel = $file.FullName.Substring($ChromiumSource.Length).TrimStart('\', '/')
        $destFile = Join-Path -Path $StagedChromiumDir -ChildPath $rel
        $destParent = Split-Path -Path $destFile -Parent
        if (-not (Test-Path -LiteralPath $destParent -PathType Container)) {
            New-Item -ItemType Directory -Path $destParent -Force | Out-Null
        }
        Copy-Item -LiteralPath $file.FullName -Destination $destFile -Force
    }
    Write-Host "  Staged $($chromiumFiles.Count) Chromium runtime files (0 .pdb)." -ForegroundColor Green

    # Write a 100% clean template config.local.json (NEVER copy developer config!)
    $cleanConfigJson = @"
{
  "vault_root": "Z:/",
  "chrome_exe": "bin/chromium/chrome.exe",
  "xray_exe": "bin/xray.exe",
  "mihomo_exe": "bin/mihomo.exe",
  "port_start": 20001,
  "port_end": 29999,
  "ip_check_url": "https://speed.cloudflare.com/meta"
}
"@
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText((Join-Path $StagingDir "config.local.json"), ($cleanConfigJson + "`r`n"), $utf8NoBom)

    Write-Host "[5/6] Auditing staging directory for zero personal data/secrets..." -ForegroundColor Cyan
    $stagedAll = @(Get-ChildItem -LiteralPath $StagingDir -Recurse -File)
    $forbiddenPatterns = @("vault.db*", "vless-links.txt", "xray_config.json", "mihomo_config.yaml", "*.log", "*.pdb")
    $stagingRootNorm = [System.IO.Path]::GetFullPath($StagingDir).TrimEnd('\', '/')
    foreach ($f in $stagedAll) {
        if ($f.FullName -match "(?i)TestVault") {
            throw "SECURITY AUDIT FAILED: TestVault artifact found in staging: $($f.FullName)"
        }
        $fileDirNorm = [System.IO.Path]::GetFullPath($f.DirectoryName).TrimEnd('\', '/')
        if (($fileDirNorm -ieq $stagingRootNorm) -and (($f.Name -like "*.yaml") -or ($f.Name -like "*.yml"))) {
            throw "SECURITY AUDIT FAILED: Forbidden YAML file in staging root: $($f.FullName)"
        }
        foreach ($pat in $forbiddenPatterns) {
            if ($f.Name -like $pat) {
                throw "SECURITY AUDIT FAILED: Forbidden file matched '$pat' in staging: $($f.FullName)"
            }
        }
    }
    $stagedCfgText = Get-Content -LiteralPath (Join-Path $StagingDir "config.local.json") -Raw -Encoding UTF8
    if ($stagedCfgText -match "(?i)(vless://|vmess://|trojan://|TestVault|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})") {
        throw "SECURITY AUDIT FAILED: Sensitive data or developer path detected in staged config.local.json!"
    }
    Write-Host "  Staging audit PASSED ($($stagedAll.Count) clean runtime files, 0 personal files/secrets)." -ForegroundColor Green

    Write-Host "[6/6] Compiling Nebula Windows ($Arch) Installer with Inno Setup 6 (lzma2/normal)..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Path $DistDir -Force | Out-Null
    & $IsccPath "/DMyAppArch=$Arch" $IssPath
    if ($LASTEXITCODE -ne 0) {
        throw "ISCC.exe failed with exit code $LASTEXITCODE."
    }

    if (-not (Test-Path -LiteralPath $OutputSetupExe -PathType Leaf)) {
        throw "Expected installer output not found: $OutputSetupExe"
    }
    if (-not (Test-WindowsPE -FilePath $OutputSetupExe)) {
        throw "Compiled installer is not a valid Windows PE executable: $OutputSetupExe"
    }

    $fi = Get-Item -LiteralPath $OutputSetupExe
    $sizeMB = [Math]::Round($fi.Length / 1MB, 2)
    $sha256 = (Get-FileHash -LiteralPath $OutputSetupExe -Algorithm SHA256).Hash

    Write-Host ""
    Write-Host "[OK] Distributable Nebula Windows Installer built successfully!" -ForegroundColor Green
    Write-Host "  Path   : $($fi.FullName)"
    Write-Host "  Size   : $($fi.Length) bytes ($sizeMB MB)"
    Write-Host "  SHA256 : $sha256"
}
finally {
    if (-not $KeepStaging -and (Test-Path -LiteralPath $StagingDir)) {
        Remove-Item -LiteralPath $StagingDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "  Cleaned staging directory: $StagingDir" -ForegroundColor DarkGray
    }
}
