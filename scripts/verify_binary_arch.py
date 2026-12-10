#!/usr/bin/env python3
"""Binary architecture header verification gate for Aether Nebula release builds.

Reads native executable headers directly with zero third-party dependencies:
  - Windows PE COFF Machine field:
      * 0x8664 -> x64 (AMD64)
      * 0xAA64 -> arm64 (ARM64)
  - Linux ELF e_machine field:
      * 62  (EM_X86_64)  -> x64
      * 183 (EM_AARCH64) -> arm64
  - macOS Mach-O thin / fat cputype:
      * 0x01000007 -> x86_64
      * 0x0100000C -> arm64

Used by scripts/build_installer.ps1, scripts/build_linux_app.sh, HPC packaging
flows, and unit tests to prevent cross-architecture binary mixups.
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

PE_MACHINE_AMD64 = 0x8664
PE_MACHINE_ARM64 = 0xAA64
PE_MACHINE_I386 = 0x014C

PE_MACHINE_NAMES: dict[int, str] = {
    PE_MACHINE_I386: "i386",
    PE_MACHINE_AMD64: "AMD64",
    PE_MACHINE_ARM64: "ARM64",
}

ELF_MACHINE_386 = 3
ELF_MACHINE_ARM = 40
ELF_MACHINE_X86_64 = 62
ELF_MACHINE_AARCH64 = 183

ELF_MACHINE_NAMES: dict[int, str] = {
    ELF_MACHINE_386: "EM_386",
    ELF_MACHINE_ARM: "EM_ARM",
    ELF_MACHINE_X86_64: "EM_X86_64",
    ELF_MACHINE_AARCH64: "EM_AARCH64",
}

MACHO_CPU_X86_64 = 0x01000007
MACHO_CPU_ARM64 = 0x0100000C

MACHO_CPU_NAMES: dict[int, str] = {
    MACHO_CPU_X86_64: "x86_64",
    MACHO_CPU_ARM64: "arm64",
}


def normalize_arch(arch: str) -> str:
    """Normalize architecture alias to canonical 'x64' or 'arm64'."""
    val = (arch or "").strip().lower()
    if val in ("x64", "amd64", "x86_64"):
        return "x64"
    if val in ("arm64", "aarch64"):
        return "arm64"
    raise ValueError(f"Unsupported architecture: {arch!r} (expected x64 or arm64)")


def read_pe_machine(path: Path | str) -> int:
    """Read COFF Machine uint16 from a Windows PE executable/DLL."""
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"PE binary missing: {p}")
    with p.open("rb") as f:
        dos = f.read(64)
        if len(dos) < 64 or dos[:2] != b"MZ":
            raise ValueError(f"Not a valid Windows PE (missing MZ magic): {p}")
        pe_offset = struct.unpack_from("<I", dos, 0x3C)[0]
        f.seek(pe_offset)
        pe_hdr = f.read(6)
        if len(pe_hdr) < 6 or pe_hdr[:4] != b"PE\x00\x00":
            raise ValueError(f"Not a valid Windows PE (missing PE\\0\\0 signature): {p}")
        return int(struct.unpack_from("<H", pe_hdr, 4)[0])


def verify_pe_arch(path: Path | str, expected_arch: str, label: str = "") -> str:
    """Assert a PE binary's Machine field strictly matches expected_arch."""
    norm = normalize_arch(expected_arch)
    expected_code = PE_MACHINE_ARM64 if norm == "arm64" else PE_MACHINE_AMD64
    actual_code = read_pe_machine(path)
    actual_name = PE_MACHINE_NAMES.get(actual_code, f"0x{actual_code:04X}")
    expected_name = PE_MACHINE_NAMES[expected_code]
    tag = label or str(path)
    if actual_code != expected_code:
        raise ValueError(
            f"PE architecture mismatch for {tag} ({path}): "
            f"expected {expected_name} (0x{expected_code:04X}), "
            f"found {actual_name} (0x{actual_code:04X})"
        )
    return f"PE:{actual_name}(0x{actual_code:04X})"


def read_elf_machine(path: Path | str) -> int:
    """Read ELF e_machine uint16 from a Linux ELF binary."""
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"ELF binary missing: {p}")
    with p.open("rb") as f:
        hdr = f.read(20)
    if len(hdr) < 20 or hdr[:4] != b"\x7fELF":
        raise ValueError(f"Not a valid ELF binary (missing \\x7fELF magic): {p}")
    ei_data = hdr[5]
    if ei_data == 1:
        endian = "<"
    elif ei_data == 2:
        endian = ">"
    else:
        raise ValueError(f"Invalid ELF endianness (EI_DATA={ei_data}): {p}")
    return int(struct.unpack_from(f"{endian}H", hdr, 18)[0])


def verify_elf_arch(path: Path | str, expected_arch: str, label: str = "") -> str:
    """Assert an ELF binary's e_machine strictly matches expected_arch."""
    norm = normalize_arch(expected_arch)
    expected_code = ELF_MACHINE_AARCH64 if norm == "arm64" else ELF_MACHINE_X86_64
    actual_code = read_elf_machine(path)
    actual_name = ELF_MACHINE_NAMES.get(actual_code, str(actual_code))
    expected_name = ELF_MACHINE_NAMES[expected_code]
    tag = label or str(path)
    if actual_code != expected_code:
        raise ValueError(
            f"ELF architecture mismatch for {tag} ({path}): "
            f"expected {expected_name} ({expected_code}), "
            f"found {actual_name} ({actual_code})"
        )
    return f"ELF:{actual_name}({actual_code})"


def read_macho_arches(path: Path | str) -> list[str]:
    """Read architecture slice names from a thin or universal Mach-O binary."""
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"Mach-O binary missing: {p}")
    with p.open("rb") as f:
        head = f.read(512)
    if len(head) < 8:
        raise ValueError(f"File too small to be Mach-O: {p}")
    magic_be = struct.unpack_from(">I", head, 0)[0]
    if magic_be in (0xFEEDFACF, 0xFEEDFACE):
        cpu = struct.unpack_from(">I", head, 4)[0]
        return [MACHO_CPU_NAMES.get(cpu, f"0x{cpu:X}")]
    if magic_be in (0xCFFAEDFE, 0xCEFAEDFE):
        cpu = struct.unpack_from("<I", head, 4)[0]
        return [MACHO_CPU_NAMES.get(cpu, f"0x{cpu:X}")]
    if magic_be == 0xCAFEBABE:
        nfat = struct.unpack_from(">I", head, 4)[0]
        if nfat == 0 or nfat > 32 or len(head) < 8 + nfat * 20:
            raise ValueError(f"Invalid Mach-O fat header (nfat={nfat}): {p}")
        arches: list[str] = []
        for idx in range(nfat):
            cpu = struct.unpack_from(">I", head, 8 + idx * 20)[0]
            arches.append(MACHO_CPU_NAMES.get(cpu, f"0x{cpu:X}"))
        return arches
    raise ValueError(f"Not a valid Mach-O binary: {p}")


def verify_macho_arch(path: Path | str, expected_arch: str, label: str = "") -> str:
    """Assert a Mach-O binary contains the target architecture slice."""
    norm = normalize_arch(expected_arch)
    expected_slice = "arm64" if norm == "arm64" else "x86_64"
    slices = read_macho_arches(path)
    tag = label or str(path)
    if expected_slice not in slices:
        raise ValueError(
            f"Mach-O architecture mismatch for {tag} ({path}): "
            f"expected slice {expected_slice}, found {slices}"
        )
    return f"MachO:{','.join(slices)}"


def verify_windows_bundle_dir(stage_dir: Path | str, expected_arch: str) -> dict[str, str]:
    """Verify all mandatory PE binaries inside a Windows staging/bundle directory."""
    root = Path(stage_dir)
    results: dict[str, str] = {}
    required = [
        ("Nebula.exe", root / "Nebula.exe"),
        ("bin/xray.exe", root / "bin" / "xray.exe"),
        ("bin/mihomo.exe", root / "bin" / "mihomo.exe"),
        ("bin/chromium/chrome.exe", root / "bin" / "chromium" / "chrome.exe"),
        ("bin/chromium/chrome.dll", root / "bin" / "chromium" / "chrome.dll"),
    ]
    for label, path in required:
        results[label] = verify_pe_arch(path, expected_arch, label=label)
    chromedriver = root / "bin" / "chromium" / "chromedriver.exe"
    if chromedriver.is_file():
        results["bin/chromium/chromedriver.exe"] = verify_pe_arch(
            chromedriver, expected_arch, label="bin/chromium/chromedriver.exe"
        )
    return results


def verify_linux_bundle_dir(
    stage_dir: Path | str,
    expected_arch: str,
    *,
    require_bundled_cores: bool = True,
) -> dict[str, str]:
    """Verify mandatory ELF binaries inside a Linux staging/bundle directory."""
    root = Path(stage_dir)
    results: dict[str, str] = {}

    # Main launcher may be named 'aether-nebula' or 'Nebula' (ELF executable or POSIX wrapper over bundled python3)
    launcher: Path | None = None
    for candidate_name in ("aether-nebula", "Nebula"):
        cand = root / candidate_name
        if cand.is_file():
            launcher = cand
            break
    if launcher is None:
        raise ValueError(f"Missing Linux launcher ('aether-nebula' or 'Nebula') in {root}")

    with launcher.open("rb") as f:
        magic = f.read(4)
    if magic[:2] == b"#!":
        # Portable wrapper script launching bundled python interpreter (e.g. linux-arm64)
        py_bin = root / "python" / "bin" / "python3"
        if not py_bin.is_file():
            raise ValueError(
                f"Wrapper launcher {launcher} has no bundled python ELF at {py_bin}"
            )
        results["python/bin/python3"] = verify_elf_arch(
            py_bin, expected_arch, label="python/bin/python3"
        )
    else:
        results[launcher.name] = verify_elf_arch(
            launcher, expected_arch, label=launcher.name
        )

    core_targets = [
        ("bin/xray", root / "bin" / "xray"),
        ("bin/mihomo", root / "bin" / "mihomo"),
        ("bin/chromium/chrome", root / "bin" / "chromium" / "chrome"),
    ]
    for label, path in core_targets:
        if require_bundled_cores or path.is_file():
            results[label] = verify_elf_arch(path, expected_arch, label=label)

    for optional_label, optional_path in (
        ("bin/chromium/chrome_crashpad_handler", root / "bin" / "chromium" / "chrome_crashpad_handler"),
        ("bin/chromium/chromedriver", root / "bin" / "chromium" / "chromedriver"),
    ):
        if optional_path.is_file():
            results[optional_label] = verify_elf_arch(
                optional_path, expected_arch, label=optional_label
            )
    return results


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Verify PE / ELF / Mach-O binary architectures.")
    p.add_argument("--arch", required=True, help="Expected target architecture: x64/amd64/x86_64 or arm64/aarch64")
    p.add_argument("--platform", choices=("windows", "linux"), help="Verify an entire staging directory")
    p.add_argument("--dir", dest="stage_dir", help="Staging directory to verify (requires --platform)")
    p.add_argument("--require-cores", action="store_true", help="Fail if bin/xray, bin/mihomo, or chrome are absent (Linux)")
    p.add_argument("--file", dest="single_file", help="Verify a single binary file")
    p.add_argument("--format", dest="fmt", choices=("pe", "elf", "macho"), help="Binary header format for --file")
    p.add_argument("--label", default="", help="Optional display label for --file")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.single_file:
            if not args.fmt:
                raise ValueError("--format (pe|elf|macho) is required with --file")
            fn = {"pe": verify_pe_arch, "elf": verify_elf_arch, "macho": verify_macho_arch}[args.fmt]
            desc = fn(args.single_file, args.arch, label=args.label or args.single_file)
            print(f"  [OK] Arch gate ({normalize_arch(args.arch)}): {args.label or args.single_file} -> {desc}")
            return 0

        if not args.platform or not args.stage_dir:
            raise ValueError("Provide either --file + --format or --platform + --dir")

        if args.platform == "windows":
            res = verify_windows_bundle_dir(args.stage_dir, args.arch)
        else:
            res = verify_linux_bundle_dir(
                args.stage_dir, args.arch, require_bundled_cores=args.require_cores
            )
        for label, desc in res.items():
            print(f"  [OK] Arch gate ({normalize_arch(args.arch)}): {label} -> {desc}")
        return 0
    except Exception as exc:
        print(f"[ERROR] Architecture gate FAILED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
