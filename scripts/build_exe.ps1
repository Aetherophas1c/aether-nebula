<#
.SYNOPSIS
    Builds the single-file, zero-console Windows executable Nebula.exe with nebula.ico.

.DESCRIPTION
    Checks for PyInstaller (installing it via pip if absent), bundles PrivateBrowserManager\main.py
    together with offline ui/ and assets/, installer\nebula.ico, and pywebview/pythonnet/httpx/socksio
    dependencies into a single --onefile --windowed executable at:
        <RepoRoot>\PrivateBrowserManager\Nebula.exe
    Verifies the resulting binary is a valid Windows PE64 (AMD64) executable, prints its
    size and SHA256 digest, and cleans up intermediate build_pyinstaller/ artifacts.

.PARAMETER PythonExe
    Python executable to invoke. Defaults to "python".

.PARAMETER OutputPath
    Optional custom output path for Nebula.exe.

.PARAMETER KeepBuildArtifacts
    If specified, retains intermediate build_pyinstaller/ work/spec/dist directories.

.EXAMPLE
    .\scripts\build_exe.ps1
    .\scripts\build_exe.ps1 -KeepBuildArtifacts
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$PythonExe = "python",

    [Parameter(Mandatory = $false)]
    [ValidateSet("auto", "x64", "arm64")]
    [string]$Arch = "auto",

    [Parameter(Mandatory = $false)]
    [string]$OutputPath = "",

    [Parameter(Mandatory = $false)]
    [switch]$KeepBuildArtifacts
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Get-WindowsPEMachine {
    param([string]$FilePath)

    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        return $null
    }

    $fs = [System.IO.File]::OpenRead($FilePath)
    try {
        if ($fs.Length -lt 64) {
            return $null
        }
        $br = [System.IO.BinaryReader]::new($fs)
        try {
            # DOS header magic "MZ" (0x4D 0x5A)
            $mz = $br.ReadUInt16()
            if ($mz -ne 0x5A4D) {
                return $null
            }
            # e_lfanew at offset 0x3C
            $fs.Seek(0x3C, [System.IO.SeekOrigin]::Begin) | Out-Null
            $peOffset = $br.ReadInt32()
            if ($peOffset -lt 0 -or ($peOffset + 6) -gt $fs.Length) {
                return $null
            }
            $fs.Seek($peOffset, [System.IO.SeekOrigin]::Begin) | Out-Null
            # PE signature "PE\0\0" (0x00004550)
            $peSig = $br.ReadUInt32()
            if ($peSig -ne 0x00004550) {
                return $null
            }
            # COFF Machine field: 0x8664 = AMD64, 0xAA64 = ARM64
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

function Test-WindowsPE64 {
    param(
        [string]$FilePath,
        [string]$ExpectedArch = "auto"
    )
    $machine = Get-WindowsPEMachine -FilePath $FilePath
    if ($null -eq $machine) {
        return $false
    }
    if ($ExpectedArch -eq "x64") {
        return ($machine -eq 0x8664)
    }
    if ($ExpectedArch -eq "arm64") {
        return ($machine -eq 0xAA64)
    }
    return ($machine -eq 0x8664 -or $machine -eq 0xAA64)
}

$RepoRoot = Split-Path -Path $PSScriptRoot -Parent
$PkgDir = Join-Path -Path $RepoRoot -ChildPath "PrivateBrowserManager"
$EntryScript = Join-Path -Path $PkgDir -ChildPath "main.py"
$UiDir = Join-Path -Path $PkgDir -ChildPath "ui"
$AssetsDir = Join-Path -Path $PkgDir -ChildPath "assets"
$ModsDir = Join-Path -Path $PkgDir -ChildPath "mods"
$IconPath = Join-Path -Path $RepoRoot -ChildPath "installer\nebula.ico"
$OutputExe = if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    Join-Path -Path $PkgDir -ChildPath "Nebula.exe"
}
else {
    [System.IO.Path]::GetFullPath($OutputPath)
}

$BuildRoot = Join-Path -Path $RepoRoot -ChildPath "build_pyinstaller"
$DistDir = Join-Path -Path $BuildRoot -ChildPath "dist"
$WorkDir = Join-Path -Path $BuildRoot -ChildPath "work"
$SpecDir = Join-Path -Path $BuildRoot -ChildPath "spec"

if (-not (Test-Path -LiteralPath $EntryScript -PathType Leaf)) {
    throw "Entry script not found: $EntryScript"
}
if (-not (Test-Path -LiteralPath $UiDir -PathType Container)) {
    throw "Offline UI directory not found: $UiDir"
}
if (-not (Test-Path -LiteralPath $AssetsDir -PathType Container)) {
    throw "Offline assets directory not found: $AssetsDir"
}
if (-not (Test-Path -LiteralPath $IconPath -PathType Leaf)) {
    throw "Application icon not found: $IconPath"
}

Write-Host "[1/5] Checking PyInstaller availability..." -ForegroundColor Cyan
$pyiVersion = $null
try {
    $pyiVersion = & $PythonExe -m PyInstaller --version 2>&1
    if ($LASTEXITCODE -ne 0) {
        $pyiVersion = $null
    }
}
catch {
    $pyiVersion = $null
}

if ([string]::IsNullOrWhiteSpace([string]$pyiVersion)) {
    Write-Host "  PyInstaller not found; installing via pip..." -ForegroundColor Yellow
    & $PythonExe -m pip install --upgrade pyinstaller
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to install PyInstaller via pip (exit=$LASTEXITCODE)."
    }
    $pyiVersion = & $PythonExe -m PyInstaller --version
}
Write-Host "  PyInstaller version: $pyiVersion" -ForegroundColor Green

try {
    Write-Host "[2/5] Preparing clean build directory ($BuildRoot)..." -ForegroundColor Cyan
    if (Test-Path -LiteralPath $BuildRoot) {
        Remove-Item -LiteralPath $BuildRoot -Recurse -Force
    }
    New-Item -ItemType Directory -Path $DistDir, $WorkDir, $SpecDir -Force | Out-Null

    $CleanModsDir = Join-Path -Path $BuildRoot -ChildPath "mods_clean"
    New-Item -ItemType Directory -Path $CleanModsDir -Force | Out-Null
    $stagedModCount = 0
    if (Test-Path -LiteralPath $ModsDir -PathType Container) {
        $modFiles = @(Get-ChildItem -LiteralPath $ModsDir -Recurse -File | Where-Object {
            $relCheck = $_.FullName.Substring($ModsDir.Length).TrimStart('\', '/')
            (-not $relCheck.StartsWith('_')) -and
            (-not $relCheck.StartsWith('.')) -and
            ($_.FullName -notmatch '[\\/]__pycache__[\\/]') -and
            ($_.Extension -notin @('.pyc', '.pyo', '.db', '.sqlite', '.sqlite3', '.log'))
        })
        foreach ($mf in $modFiles) {
            $rel = $mf.FullName.Substring($ModsDir.Length).TrimStart('\', '/')
            $destFile = Join-Path -Path $CleanModsDir -ChildPath $rel
            $destParent = Split-Path -Path $destFile -Parent
            if (-not (Test-Path -LiteralPath $destParent -PathType Container)) {
                New-Item -ItemType Directory -Path $destParent -Force | Out-Null
            }
            Copy-Item -LiteralPath $mf.FullName -Destination $destFile -Force
        }
        $stagedModCount = $modFiles.Count
        Write-Host "  Bundling $stagedModCount built-in Mod file(s) into Nebula.exe." -ForegroundColor Green
    }

    Write-Host "[3/5] Running PyInstaller (--onefile --windowed --name Nebula --icon nebula.ico)..." -ForegroundColor Cyan
    $pyiArgs = @(
        "-m", "PyInstaller",
        "--onefile",
        "--windowed",
        "--clean",
        "--noconfirm",
        "--name", "Nebula",
        "--icon", $IconPath,
        "--paths", $PkgDir,
        "--distpath", $DistDir,
        "--workpath", $WorkDir,
        "--specpath", $SpecDir,
        "--add-data", "$UiDir;ui",
        "--add-data", "$AssetsDir;assets"
    )
    if ($stagedModCount -gt 0) {
        $pyiArgs += @("--add-data", "$CleanModsDir;mods")
    }
    $pyiArgs += @(
        "--collect-all", "webview",
        "--hidden-import", "clr",
        "--hidden-import", "pythonnet",
        "--hidden-import", "socksio",
        "--hidden-import", "httpx",
        "--hidden-import", "httpcore",
        "--hidden-import", "http.client",
        "--hidden-import", "sqlite3",
        "--hidden-import", "yaml",
        "--hidden-import", "api",
        "--hidden-import", "db",
        "--hidden-import", "proxy_parser",
        "--hidden-import", "vless_parser",
        "--hidden-import", "xray_manager",
        "--hidden-import", "browser_launcher",
        "--hidden-import", "mod_manager",
        "--hidden-import", "local_api_server",
        "--hidden-import", "profile_transfer",
        "--hidden-import", "footprint_generator",
        "--hidden-import", "cloud_sync",
        "--hidden-import", "mod_store",
        "--hidden-import", "updater",
        "--hidden-import", "mcp_server",
        "--hidden-import", "http.server",
        "--exclude-module", "matplotlib",
        "--exclude-module", "numpy",
        "--exclude-module", "scipy",
        "--exclude-module", "pandas",
        "--exclude-module", "PIL",
        "--exclude-module", "IPython",
        "--exclude-module", "tkinter",
        "--exclude-module", "PyQt5",
        "--exclude-module", "PyQt6",
        "--exclude-module", "PySide2",
        "--exclude-module", "PySide6",
        "--exclude-module", "pytest",
        $EntryScript
    )

    & $PythonExe @pyiArgs
    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller build failed with exit code $LASTEXITCODE."
    }

    $BuiltExe = Join-Path -Path $DistDir -ChildPath "Nebula.exe"
    if (-not (Test-Path -LiteralPath $BuiltExe -PathType Leaf)) {
        throw "Expected PyInstaller output not found: $BuiltExe"
    }

    Write-Host "[4/5] Copying executable to $OutputExe..." -ForegroundColor Cyan
    $outParent = Split-Path -Path $OutputExe -Parent
    if (-not (Test-Path -LiteralPath $outParent -PathType Container)) {
        New-Item -ItemType Directory -Path $outParent -Force | Out-Null
    }
    Copy-Item -LiteralPath $BuiltExe -Destination $OutputExe -Force

    Write-Host "[5/5] Verifying PE64 binary integrity and SHA256..." -ForegroundColor Cyan
    if (-not (Test-WindowsPE64 -FilePath $OutputExe -ExpectedArch $Arch)) {
        throw "Output file is not a valid Windows PE64 ($Arch) executable: $OutputExe"
    }
    $detectedMachine = Get-WindowsPEMachine -FilePath $OutputExe
    $archLabel = if ($detectedMachine -eq 0xAA64) { "ARM64" } else { "AMD64" }

    $fileInfo = Get-Item -LiteralPath $OutputExe
    $sizeMB = [Math]::Round($fileInfo.Length / 1MB, 2)
    $sha256 = (Get-FileHash -LiteralPath $OutputExe -Algorithm SHA256).Hash

    Write-Host ""
    Write-Host "[OK] Single-EXE build succeeded!" -ForegroundColor Green
    Write-Host "  Path   : $($fileInfo.FullName)"
    Write-Host "  Format : Windows PE64 ($archLabel, GUI / Windowed)"
    Write-Host "  Icon   : $IconPath"
    Write-Host "  Size   : $($fileInfo.Length) bytes ($sizeMB MB)"
    Write-Host "  SHA256 : $sha256"
}
finally {
    if (-not $KeepBuildArtifacts -and (Test-Path -LiteralPath $BuildRoot)) {
        Remove-Item -LiteralPath $BuildRoot -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "  Cleaned intermediate directory: $BuildRoot" -ForegroundColor DarkGray
    }
}
