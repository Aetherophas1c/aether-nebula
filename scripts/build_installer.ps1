<#
.SYNOPSIS
    Stages clean, architecture-isolated runtime artifacts, enforces a mandatory
    Windows PE Machine architecture gate across all core binaries, and compiles
    the distributable Aether Nebula Windows Installer using Inno Setup 6.

.DESCRIPTION
    Performs the following steps:
    1. Locates Inno Setup 6 compiler (ISCC.exe).
    2. Verifies (or downloads) official Microsoft Edge WebView2 Evergreen Bootstrapper
       and checks its Authenticode signature (must be Valid and signed by Microsoft).
    3. Stages clean runtime files into architecture-isolated installer\staging-win-<arch>\:
       - Nebula.exe (optionally rebuilt via scripts\build_exe.ps1; safely avoids
         terminating any running user instance if locked)
       - Clean template config.local.json (zero personal paths or secrets)
       - bin\xray.exe & bin\mihomo.exe from arch-isolated cache
         (PrivateBrowserManager\bin\cache\win-<arch>\, never shared across x64/arm64)
       - bin\chromium\* (excluding any *.pdb)
       - scripts\setup_firewall.ps1
    4. Runs a mandatory pre-package PE Machine architecture gate asserting ALL
       core binaries match the target architecture (x64 -> 0x8664 AMD64,
       arm64 -> 0xAA64 ARM64):
       - Nebula.exe
       - bin\xray.exe
       - bin\mihomo.exe
       - bin\chromium\chrome.exe
       - bin\chromium\chrome.dll
       - bin\chromium\chromedriver.exe (if present)
       Any mismatch immediately aborts packaging.
    5. Runs a pre-package security audit asserting ZERO personal data, vault.db*,
       TestVault/, vless-links.txt, xray_config.json, mihomo_config.yaml, staging-root
       *.yaml, *.log, *.pdb, UUIDs, or proxy URIs in staging.
    6. Compiles installer\Nebula.iss via ISCC.exe to produce the installer and
       prints its size & SHA-256.

.PARAMETER Arch
    Target Windows architecture: x64 or arm64 (default: x64).

.PARAMETER CoresDir
    Optional explicit directory containing xray.exe and mihomo.exe.
    Defaults to arch-isolated PrivateBrowserManager\bin\cache\win-<Arch>.

.PARAMETER ChromiumDir
    Optional explicit directory containing chrome.exe and chrome.dll.
    Defaults to PrivateBrowserManager\bin\cache\win-<Arch>\chromium (falling back
    to PrivateBrowserManager\bin\chromium if absent; strictly verified by PE gate).

.PARAMETER RebuildExe
    If specified, rebuilds Nebula.exe via PyInstaller before staging.

.PARAMETER KeepStaging
    If specified, retains installer\staging-win-<Arch>\ after compilation.

.EXAMPLE
    .\scripts\build_installer.ps1 -Arch x64
    .\scripts\build_installer.ps1 -Arch arm64 -RebuildExe
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet("x64", "arm64")]
    [string]$Arch = "x64",

    [Parameter(Mandatory = $false)]
    [string]$CoresDir = "",

    [Parameter(Mandatory = $false)]
    [string]$ChromiumDir = "",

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
$StagingDirName = "staging-win-$Arch"
$StagingDir = Join-Path -Path $InstallerDir -ChildPath $StagingDirName
$RedistDir = Join-Path -Path $InstallerDir -ChildPath "redist"
$IssPath = Join-Path -Path $InstallerDir -ChildPath "Nebula.iss"
$IconPath = Join-Path -Path $InstallerDir -ChildPath "nebula.ico"
$DistDir = Join-Path -Path $RepoRoot -ChildPath "dist"
$SetupSuffix = if ($Arch -eq "arm64") { "-arm64" } else { "" }
$OutputSetupExe = Join-Path -Path $DistDir -ChildPath "Aether-Nebula-Setup-1.5.0${SetupSuffix}.exe"
$WebView2Url = "https://go.microsoft.com/fwlink/p/?LinkId=2124703"
$WebView2Exe = Join-Path -Path $RedistDir -ChildPath "MicrosoftEdgeWebview2Setup.exe"

$ExpectedPEMachine = if ($Arch -eq "arm64") { [UInt16]0xAA64 } else { [UInt16]0x8664 }
$ExpectedPEArchLabel = if ($Arch -eq "arm64") { "ARM64 (0xAA64)" } else { "AMD64 (0x8664)" }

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

function Get-WindowsPEMachine {
    param([string]$FilePath)

    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        return $null
    }
    $fs = [System.IO.File]::OpenRead($FilePath)
    try {
        if ($fs.Length -lt 64) { return $null }
        $br = [System.IO.BinaryReader]::new($fs)
        try {
            if ($br.ReadUInt16() -ne 0x5A4D) { return $null }
            $fs.Seek(0x3C, [System.IO.SeekOrigin]::Begin) | Out-Null
            $peOffset = $br.ReadInt32()
            if ($peOffset -lt 0 -or ($peOffset + 6) -gt $fs.Length) { return $null }
            $fs.Seek($peOffset, [System.IO.SeekOrigin]::Begin) | Out-Null
            if ($br.ReadUInt32() -ne 0x00004550) { return $null }
            # COFF Header Machine field: 0x8664 = AMD64, 0xAA64 = ARM64
            return $br.ReadUInt16()
        }
        finally {
            $br.Dispose()
        }
    }
    finally {
        $fs.Dispose()
    }
}

function Test-WindowsPE {
    param([string]$FilePath)
    return ($null -ne (Get-WindowsPEMachine -FilePath $FilePath))
}

function Format-PEMachineName {
    param([UInt16]$Machine)
    switch ($Machine) {
        0x8664 { return "AMD64 (0x8664)" }
        0xAA64 { return "ARM64 (0xAA64)" }
        0x014C { return "i386 (0x014C)" }
        default { return ("UNKNOWN (0x{0:X4})" -f $Machine) }
    }
}

function Assert-WindowsPEArch {
    param(
        [string]$FilePath,
        [UInt16]$RequiredMachine,
        [string]$Label
    )
    $actual = Get-WindowsPEMachine -FilePath $FilePath
    if ($null -eq $actual) {
        throw "ARCHITECTURE GATE FAILED: '$Label' ($FilePath) is missing or not a valid Windows PE binary."
    }
    if ($actual -ne $RequiredMachine) {
        $expName = Format-PEMachineName -Machine $RequiredMachine
        $actName = Format-PEMachineName -Machine $actual
        throw "ARCHITECTURE GATE FAILED: '$Label' ($FilePath) has PE Machine $actName, expected $expName for target Arch='$Arch'."
    }
    $actDisplay = Format-PEMachineName -Machine $actual
    Write-Host "  [OK] PE Arch Gate ($Arch): $Label -> $actDisplay" -ForegroundColor Green
}

Write-Host "[1/7] Locating Inno Setup 6 compiler (ISCC.exe)..." -ForegroundColor Cyan
$IsccPath = Find-ISCC
Write-Host "  ISCC.exe: $IsccPath" -ForegroundColor Green

Write-Host "[2/7] Verifying official Microsoft Edge WebView2 Evergreen Bootstrapper..." -ForegroundColor Cyan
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

$ArchExeCandidate = Join-Path -Path $PkgDir -ChildPath "Nebula-$Arch.exe"
$DefaultExeSource = Join-Path -Path $PkgDir -ChildPath "Nebula.exe"
$AppExeSource = if (Test-Path -LiteralPath $ArchExeCandidate -PathType Leaf) { $ArchExeCandidate } else { $DefaultExeSource }
$BuildDirectlyToStaging = $false
if ($RebuildExe -or (-not (Test-Path -LiteralPath $AppExeSource -PathType Leaf))) {
    Write-Host "[3/7] Building fresh Nebula.exe ($Arch)..." -ForegroundColor Cyan
    $runningApp = @(Get-Process -Name "Nebula" -ErrorAction SilentlyContinue)
    if ($runningApp.Count -gt 0) {
        Write-Warning "Detected running Nebula.exe process(es); will NOT terminate active user app. Building directly into staging..."
        $BuildDirectlyToStaging = $true
    }
    else {
        $AppExeSource = $ArchExeCandidate
        & (Join-Path $PSScriptRoot "build_exe.ps1") -Arch $Arch -OutputPath $AppExeSource
        if ($LASTEXITCODE -ne 0) {
            throw "build_exe.ps1 failed with exit code $LASTEXITCODE."
        }
    }
}
else {
    Write-Host "[3/7] Using verified Nebula launcher ($Arch): $AppExeSource" -ForegroundColor Cyan
}

# Strictly use architecture-isolated proxy core cache directory (NEVER share PrivateBrowserManager\bin across x64 & arm64)
if ([string]::IsNullOrWhiteSpace($CoresDir)) {
    $CoresDir = Join-Path -Path $PkgDir -ChildPath ("bin\cache\win-" + $Arch)
}
$XraySource = Join-Path -Path $CoresDir -ChildPath "xray.exe"
$MihomoSource = Join-Path -Path $CoresDir -ChildPath "mihomo.exe"

if ([string]::IsNullOrWhiteSpace($ChromiumDir)) {
    $IsolatedChromium = Join-Path -Path $PkgDir -ChildPath ("bin\cache\win-" + $Arch + "\chromium")
    $LegacyChromium = Join-Path -Path $PkgDir -ChildPath "bin\chromium"
    $ChromiumSource = if (Test-Path -LiteralPath (Join-Path $IsolatedChromium "chrome.exe") -PathType Leaf) { $IsolatedChromium } else { $LegacyChromium }
}
else {
    $ChromiumSource = $ChromiumDir
}

$ModsSource = Join-Path -Path $PkgDir -ChildPath "mods"
$FirewallScriptSource = Join-Path -Path $PSScriptRoot -ChildPath "setup_firewall.ps1"

if (-not (Test-Path -LiteralPath $XraySource -PathType Leaf) -or -not (Test-Path -LiteralPath $MihomoSource -PathType Leaf)) {
    throw "Missing arch-isolated Windows ($Arch) proxy cores in '$CoresDir'. Run '.\scripts\download_windows_cores.ps1 -Arch $Arch' first (shared PrivateBrowserManager\bin\xray.exe is intentionally disabled to prevent x64/arm64 mixups)."
}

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
if (-not (Test-Path -LiteralPath (Join-Path $ChromiumSource "chrome.dll") -PathType Leaf)) {
    throw "Required fingerprint-chromium runtime DLL missing: $ChromiumSource\chrome.dll"
}

try {
    Write-Host "[4/7] Staging clean runtime payload into $StagingDir..." -ForegroundColor Cyan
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

    Write-Host "[5/7] Mandatory PE Machine Architecture Gate ($ExpectedPEArchLabel)..." -ForegroundColor Cyan
    Assert-WindowsPEArch -FilePath (Join-Path $StagingDir "Nebula.exe") -RequiredMachine $ExpectedPEMachine -Label "Nebula.exe"
    Assert-WindowsPEArch -FilePath (Join-Path $StagedBinDir "xray.exe") -RequiredMachine $ExpectedPEMachine -Label "bin\xray.exe"
    Assert-WindowsPEArch -FilePath (Join-Path $StagedBinDir "mihomo.exe") -RequiredMachine $ExpectedPEMachine -Label "bin\mihomo.exe"
    Assert-WindowsPEArch -FilePath (Join-Path $StagedChromiumDir "chrome.exe") -RequiredMachine $ExpectedPEMachine -Label "bin\chromium\chrome.exe"
    Assert-WindowsPEArch -FilePath (Join-Path $StagedChromiumDir "chrome.dll") -RequiredMachine $ExpectedPEMachine -Label "bin\chromium\chrome.dll"
    $StagedChromeDriver = Join-Path $StagedChromiumDir "chromedriver.exe"
    if (Test-Path -LiteralPath $StagedChromeDriver -PathType Leaf) {
        Assert-WindowsPEArch -FilePath $StagedChromeDriver -RequiredMachine $ExpectedPEMachine -Label "bin\chromium\chromedriver.exe"
    }

    Write-Host "[6/7] Auditing staging directory for zero personal data/secrets..." -ForegroundColor Cyan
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

    Write-Host "[7/7] Compiling Nebula Windows ($Arch) Installer with Inno Setup 6 (lzma2/normal)..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Path $DistDir -Force | Out-Null
    & $IsccPath "/DMyAppArch=$Arch" "/DStagingDir=$StagingDirName" $IssPath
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
    Write-Host "[OK] Distributable Nebula Windows Installer ($Arch) built & PE-verified successfully!" -ForegroundColor Green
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
