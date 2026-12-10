#!/usr/bin/env python3
"""Architecture-isolated Windows Portable ZIP + Inno Setup packager for Linux/HPC+Wine.

Prevents x64 / arm64 binary mixups by:
  1. Using strictly isolated per-architecture staging directories
     (<iss_dir>/staging-win-<arch>/), wiped clean before every build.
  2. Loading xray.exe and mihomo.exe exclusively from an explicit per-arch
     --cores-dir (never sharing PrivateBrowserManager/bin).
  3. Enforcing scripts/verify_binary_arch.py PE Machine header verification
     (x64 -> 0x8664 AMD64, arm64 -> 0xAA64 ARM64) across Nebula.exe,
     bin/xray.exe, bin/mihomo.exe, bin/chromium/chrome.exe,
     bin/chromium/chrome.dll, and bin/chromium/chromedriver.exe BEFORE zipping
     or compiling the Inno Setup installer.
  4. Re-verifying every core PE binary inside the produced portable .zip.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from verify_binary_arch import (  # noqa: E402
    PE_MACHINE_AMD64,
    PE_MACHINE_ARM64,
    PE_MACHINE_NAMES,
    normalize_arch,
    verify_windows_bundle_dir,
)

CLEAN_CONFIG_JSON = """{
  "vault_root": "Z:/",
  "chrome_exe": "bin/chromium/chrome.exe",
  "xray_exe": "bin/xray.exe",
  "mihomo_exe": "bin/mihomo.exe",
  "port_start": 20001,
  "port_end": 29999,
  "ip_check_url": "https://speed.cloudflare.com/meta"
}
"""


def _verify_zip_pe_headers(zip_path: Path, arch: str) -> dict[str, str]:
    norm = normalize_arch(arch)
    exp_code = PE_MACHINE_ARM64 if norm == "arm64" else PE_MACHINE_AMD64
    results: dict[str, str] = {}
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = zf.namelist()
        assert not any(
            "/mods/ai_login/" in n or "/mods/gpt_reset/" in n for n in names
        ), f"Community mod leaked into {zip_path.name}!"
        for suffix in (
            "Nebula.exe",
            "bin/xray.exe",
            "bin/mihomo.exe",
            "bin/chromium/chrome.exe",
            "bin/chromium/chrome.dll",
        ):
            matches = [n for n in names if n.endswith("/" + suffix) or n == suffix]
            if not matches:
                raise ValueError(f"Missing {suffix} inside {zip_path}")
            for member in matches:
                with zf.open(member) as f:
                    head = f.read(4096)
                if len(head) < 64 or head[:2] != b"MZ":
                    raise ValueError(f"Invalid DOS header for {member} in {zip_path}")
                pe_off = struct.unpack_from("<I", head, 0x3C)[0]
                if pe_off + 6 > len(head) or head[pe_off : pe_off + 4] != b"PE\x00\x00":
                    raise ValueError(f"Invalid PE signature for {member} in {zip_path}")
                mach = struct.unpack_from("<H", head, pe_off + 4)[0]
                if mach != exp_code:
                    raise ValueError(
                        f"Zip PE arch mismatch for {member}: expected 0x{exp_code:04X}, found 0x{mach:04X}"
                    )
                results[suffix] = f"PE:{PE_MACHINE_NAMES.get(mach, hex(mach))}(0x{mach:04X})"
    return results


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def package_windows_release(
    *,
    arch: str,
    version: str,
    repo_root: Path,
    nebula_exe: Path,
    cores_dir: Path,
    chromium_zip: Path,
    fonts_dir: Path | None,
    iss_work_dir: Path,
    out_dir: Path,
    wine_bin: Path | None,
    wine_prefix: Path | None,
    skip_installer: bool = False,
) -> tuple[Path, Path | None]:
    norm = normalize_arch(arch)
    staging_name = f"staging-win-{norm}"
    stage_dir = iss_work_dir / staging_name

    # 1. Clean isolated per-arch staging directory
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    (stage_dir / "bin" / "chromium").mkdir(parents=True)
    (stage_dir / "scripts").mkdir(parents=True)
    (stage_dir / "mods").mkdir(parents=True)

    # 2. Copy arch-specific Nebula.exe + arch-isolated xray.exe & mihomo.exe
    shutil.copy2(nebula_exe, stage_dir / "Nebula.exe")
    shutil.copy2(cores_dir / "xray.exe", stage_dir / "bin" / "xray.exe")
    shutil.copy2(cores_dir / "mihomo.exe", stage_dir / "bin" / "mihomo.exe")
    shutil.copy2(
        repo_root / "scripts" / "setup_firewall.ps1",
        stage_dir / "scripts" / "setup_firewall.ps1",
    )
    (stage_dir / "config.local.json").write_text(CLEAN_CONFIG_JSON, encoding="utf-8")

    for doc_name in ("LICENSE", "THIRD_PARTY_LICENSES.md"):
        doc_src = repo_root / doc_name
        if doc_src.is_file():
            shutil.copy2(doc_src, stage_dir / doc_name)

    mod_template = repo_root / "PrivateBrowserManager" / "mods" / "_template"
    if mod_template.is_dir():
        shutil.copytree(mod_template, stage_dir / "mods" / "_template")

    if fonts_dir and fonts_dir.is_dir():
        shutil.copytree(fonts_dir, stage_dir / "bin" / "fonts")

    # 3. Extract verified Chromium portable zip (excluding .pdb)
    with zipfile.ZipFile(chromium_zip, "r") as zf:
        for info in zf.infolist():
            if info.filename.lower().endswith(".pdb"):
                continue
            zf.extract(info, stage_dir / "bin" / "chromium")

    # 4. MANDATORY PRE-PACKAGE PE MACHINE ARCHITECTURE GATE
    print(f"[GATE] Verifying staged Windows ({norm}) PE Machine headers in {stage_dir}...")
    gate_results = verify_windows_bundle_dir(stage_dir, norm)
    for label, desc in gate_results.items():
        print(f"  [OK] {label}: {desc}")

    # 5. Build Portable ZIP with root folder Aether-Nebula-v<version>-win-<arch>/
    out_dir.mkdir(parents=True, exist_ok=True)
    bundle_root_name = f"Aether-Nebula-v{version}-win-{norm}"
    portable_zip = out_dir / f"{bundle_root_name}-portable.zip"
    if portable_zip.exists():
        portable_zip.unlink()

    print(f"[ZIP] Creating {portable_zip}...")
    with zipfile.ZipFile(portable_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for p in sorted(stage_dir.rglob("*")):
            if p.is_file():
                arcname = f"{bundle_root_name}/{p.relative_to(stage_dir).as_posix()}"
                zf.write(p, arcname)

    zip_check = _verify_zip_pe_headers(portable_zip, norm)
    print(
        f"[OK] Verified portable ZIP ({portable_zip.stat().st_size:,} B, "
        f"sha256={_sha256_file(portable_zip)[:16]}...): {zip_check}"
    )

    if skip_installer:
        return portable_zip, None

    # 6. Sync latest Nebula.iss & icon into iss_work_dir and compile via Wine ISCC.exe
    assert wine_bin and wine_prefix, "--wine-bin and --wine-prefix are required unless --skip-installer"
    shutil.copy2(repo_root / "installer" / "Nebula.iss", iss_work_dir / "Nebula.iss")
    shutil.copy2(repo_root / "installer" / "nebula.ico", iss_work_dir / "nebula.ico")

    env = os.environ.copy()
    env["WINEPREFIX"] = str(wine_prefix)
    env["WINEDEBUG"] = "-all"

    # Compute Wine relative path from drive_c
    drive_c = (wine_prefix / "drive_c").resolve()
    iss_rel = iss_work_dir.resolve().relative_to(drive_c)
    iss_win_path = "C:\\" + str(iss_rel / "Nebula.iss").replace("/", "\\")

    expected_iscc_name = (
        f"Aether-Nebula-Setup-{version}-arm64.exe"
        if norm == "arm64"
        else f"Aether-Nebula-Setup-{version}.exe"
    )
    iscc_dist_dir = iss_work_dir.parent / "dist"
    iscc_out_file = iscc_dist_dir / expected_iscc_name
    if iscc_out_file.exists():
        iscc_out_file.unlink()

    print(f"[ISCC] Compiling Windows ({norm}) installer with /DMyAppArch={norm} /DStagingDir={staging_name}...")
    subprocess.run(
        [
            str(wine_bin),
            r"C:\InnoSetup6\ISCC.exe",
            f"/DMyAppArch={norm}",
            f"/DStagingDir={staging_name}",
            iss_win_path,
        ],
        env=env,
        check=True,
    )
    if not iscc_out_file.is_file():
        raise RuntimeError(f"Expected ISCC output missing: {iscc_out_file}")

    final_setup_exe = out_dir / f"Aether-Nebula-Setup-{version}-{norm}.exe"
    shutil.copy2(iscc_out_file, final_setup_exe)
    print(
        f"[OK] Built Windows ({norm}) Installer: {final_setup_exe} "
        f"({final_setup_exe.stat().st_size:,} B, sha256={_sha256_file(final_setup_exe)[:16]}...)"
    )
    return portable_zip, final_setup_exe


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Arch-gated Windows Portable & Inno Setup packager.")
    p.add_argument("--arch", required=True, choices=("x64", "arm64"))
    p.add_argument("--version", default="1.5.0")
    p.add_argument("--repo-root", required=True, type=Path)
    p.add_argument("--nebula-exe", required=True, type=Path)
    p.add_argument("--cores-dir", required=True, type=Path)
    p.add_argument("--chromium-zip", required=True, type=Path)
    p.add_argument("--fonts-dir", type=Path, default=None)
    p.add_argument("--iss-work-dir", required=True, type=Path)
    p.add_argument("--out-dir", required=True, type=Path)
    p.add_argument("--wine-bin", type=Path, default=None)
    p.add_argument("--wine-prefix", type=Path, default=None)
    p.add_argument("--skip-installer", action="store_true")
    args = p.parse_args(argv)

    package_windows_release(
        arch=args.arch,
        version=args.version,
        repo_root=args.repo_root,
        nebula_exe=args.nebula_exe,
        cores_dir=args.cores_dir,
        chromium_zip=args.chromium_zip,
        fonts_dir=args.fonts_dir,
        iss_work_dir=args.iss_work_dir,
        out_dir=args.out_dir,
        wine_bin=args.wine_bin,
        wine_prefix=args.wine_prefix,
        skip_installer=args.skip_installer,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
