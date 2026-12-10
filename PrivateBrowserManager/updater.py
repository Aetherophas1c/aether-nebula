"""Cross-platform self-updater for Aether Nebula (PrivateBrowserManager).

Implements strict SemVer 2.0.0 version comparison, OS/architecture release asset
matching (Windows x64/arm64, macOS arm64/x64, Linux x64/arm64), multi-source
SHA-256 checksum resolution and enforcement, thread-safe streaming background
downloads with cancellation, and safe platform-specific installer handoff plans.

Constraints:
- Pure Python standard library + ``httpx`` only (zero extra dependencies).
- Targets ``Aetherophas1c/aether-nebula`` GitHub Releases by default.
- Never leaves a checksum-mismatched or unverified installer in ``ready`` state.
- Never leaks ``github_token`` to third-party mirror prefixes.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import os
from pathlib import Path
import platform
import re
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, NamedTuple
from urllib.parse import urlsplit

import httpx

DEFAULT_UPDATE_REPO = "Aetherophas1c/aether-nebula"
DEFAULT_CHECK_COOLDOWN_SECONDS = 6 * 3600
DEFAULT_API_BASE = "https://api.github.com"
DEFAULT_USER_AGENT = "Aether-Nebula-Updater"
DOWNLOAD_CHUNK_SIZE = 64 * 1024

_SEMVER_RE = re.compile(
    r"^[vV]?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SHA256_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+?)\s*$")
_BSD_SHA256_LINE_RE = re.compile(r"^SHA256\s*\((.+?)\)\s*=\s*([0-9a-fA-F]{64})\s*$", re.IGNORECASE)

_ARCH_ARM64_RE = re.compile(r"(?:^|[^a-z0-9])(arm64|aarch64)(?:[^a-z0-9]|$)", re.IGNORECASE)
_ARCH_X64_RE = re.compile(r"(?:^|[^a-z0-9])(x86_64|x86-64|amd64|x64)(?:[^a-z0-9]|$)", re.IGNORECASE)
_ARCH_UNIVERSAL_RE = re.compile(r"(?:^|[^a-z0-9])(universal2?)(?:[^a-z0-9]|$)", re.IGNORECASE)

_OS_WIN_RE = re.compile(r"(?:^|[^a-z0-9])(win|windows|win32|win64)(?:[^a-z0-9]|$)", re.IGNORECASE)
_OS_MAC_RE = re.compile(r"(?:^|[^a-z0-9])(macos|darwin|osx)(?:[^a-z0-9]|$)", re.IGNORECASE)
_OS_LINUX_RE = re.compile(r"(?:^|[^a-z0-9])(linux)(?:[^a-z0-9]|$)", re.IGNORECASE)

_IGNORED_ASSET_SUFFIXES = (
    ".sha256",
    ".sha512",
    ".md5",
    ".sig",
    ".asc",
    ".txt",
    ".json",
    ".blockmap",
    ".pdb",
)
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h", "socks4"})


class UpdaterError(RuntimeError):
    """Base error raised for update check, download, or installation failures."""


class UpdateChecksumError(UpdaterError):
    """Raised when a downloaded update artifact fails SHA-256 integrity verification."""


def _compare_prerelease(
    left: tuple[int | str, ...],
    right: tuple[int | str, ...],
) -> int:
    if not left and not right:
        return 0
    if not left:
        return 1
    if not right:
        return -1

    for a, b in zip(left, right):
        if a == b:
            continue
        a_is_int = isinstance(a, int)
        b_is_int = isinstance(b, int)
        if a_is_int and b_is_int:
            return -1 if a < b else 1
        if a_is_int != b_is_int:
            # Per SemVer 2.0.0 §11.4.3: numeric identifiers have lower precedence than non-numeric.
            return -1 if a_is_int else 1
        return -1 if str(a) < str(b) else 1

    if len(left) == len(right):
        return 0
    return -1 if len(left) < len(right) else 1


def _compare_semver_objs(left: SemVer, right: SemVer) -> int:
    left_core = (left.major, left.minor, left.patch)
    right_core = (right.major, right.minor, right.patch)
    if left_core != right_core:
        return -1 if left_core < right_core else 1
    return _compare_prerelease(left.prerelease, right.prerelease)


class SemVer(NamedTuple):
    """Parsed SemVer 2.0.0 version tuple with SemVer-compliant ordering operators."""

    major: int
    minor: int
    patch: int
    prerelease: tuple[int | str, ...] = ()

    def __str__(self) -> str:
        base = f"{self.major}.{self.minor}.{self.patch}"
        if self.prerelease:
            pre = ".".join(str(part) for part in self.prerelease)
            return f"{base}-{pre}"
        return base

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return _compare_semver_objs(self, other) < 0

    def __le__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return _compare_semver_objs(self, other) <= 0

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return _compare_semver_objs(self, other) > 0

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return _compare_semver_objs(self, other) >= 0


def parse_semver(version: str | SemVer) -> SemVer:
    """Parse a strict SemVer 2.0.0 version string (allowing optional leading ``v``/``V``).

    Build metadata (``+...``) is accepted and ignored for precedence comparison.
    Raises :class:`ValueError` on invalid version strings.
    """
    if isinstance(version, SemVer):
        return version
    if not isinstance(version, str):
        raise ValueError(f"Version must be a string, got {type(version).__name__}")

    raw = version.strip()
    match = _SEMVER_RE.match(raw)
    if not match:
        raise ValueError(f"Invalid SemVer version: {version!r}")

    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3))
    pre_raw = match.group(4)

    prerelease: list[int | str] = []
    if pre_raw:
        for ident in pre_raw.split("."):
            if ident.isdigit():
                if len(ident) > 1 and ident.startswith("0"):
                    raise ValueError(
                        f"Invalid SemVer prerelease numeric identifier with leading zero: {version!r}"
                    )
                prerelease.append(int(ident))
            else:
                prerelease.append(ident)

    return SemVer(major=major, minor=minor, patch=patch, prerelease=tuple(prerelease))


def compare_semver(left: str | SemVer, right: str | SemVer) -> int:
    """Compare two SemVer versions, returning ``-1``, ``0``, or ``1``."""
    return _compare_semver_objs(parse_semver(left), parse_semver(right))


def is_newer_version(candidate: str | SemVer, current: str | SemVer) -> bool:
    """Return ``True`` if ``candidate`` has strictly higher SemVer precedence than ``current``.

    Any newer major, minor, or patch release (e.g. ``1.4.1`` over ``1.4.0``) or stable
    promotion (e.g. ``1.4.1`` over ``1.4.1-rc.1``) returns ``True``.
    """
    return compare_semver(candidate, current) > 0


def _normalize_os(raw_os: str) -> str:
    val = str(raw_os or "").strip().lower()
    if val in ("win", "win32", "windows", "cygwin", "msys") or val.startswith("win"):
        return "windows"
    if val in ("darwin", "mac", "macos", "osx"):
        return "macos"
    if val == "linux" or val.startswith("linux"):
        return "linux"
    raise UpdaterError(f"Unsupported operating system: {raw_os!r}")


def _normalize_arch(raw_arch: str) -> str:
    val = str(raw_arch or "").strip().lower()
    if val in ("x86_64", "amd64", "x64", "x86-64", "intel64"):
        return "x64"
    if val in ("arm64", "aarch64", "armv8", "armv8l", "armv8b"):
        return "arm64"
    raise UpdaterError(f"Unsupported CPU architecture: {raw_arch!r}")


def _is_macos_apple_silicon_under_rosetta() -> bool:
    """Return ``True`` when running as ``x86_64`` under Rosetta 2 on Apple Silicon.

    Checks ``sysctl -n sysctl.proc_translated`` first and falls back to
    ``sysctl -n hw.optional.arm64``. Never raises if ``sysctl`` is absent or
    returns a non-zero exit status.
    """
    for key in ("sysctl.proc_translated", "hw.optional.arm64"):
        try:
            proc = subprocess.run(
                ["sysctl", "-n", key],
                capture_output=True,
                text=True,
                timeout=2.0,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip() == "1":
                return True
        except Exception:
            continue
    return False


def detect_platform_arch(
    platform_name: str | None = None,
    machine: str | None = None,
) -> tuple[str, str]:
    """Return normalized ``(os_name, arch)`` where ``os_name`` is in
    ``("windows", "macos", "linux")`` and ``arch`` is in ``("x64", "arm64")``.

    On macOS, if live detection (``machine is None``) reports ``x86_64`` while
    running under Rosetta 2 on Apple Silicon, automatically corrects the
    architecture to ``"arm64"`` so auto-updates fetch the native Apple Silicon
    installer instead of Intel ``x86_64``.
    """
    raw_os = platform_name if platform_name is not None else sys.platform
    os_name = _normalize_os(raw_os)

    if machine is not None:
        raw_arch = machine
    else:
        raw_arch = platform.machine() or ""
        if os_name == "windows" and raw_arch.strip().lower() in ("", "x86", "i386", "i686"):
            raw_arch = (
                os.environ.get("PROCESSOR_ARCHITEW6432")
                or os.environ.get("PROCESSOR_ARCHITECTURE")
                or raw_arch
            )

    arch = _normalize_arch(raw_arch)
    if machine is None and os_name == "macos" and arch == "x64":
        if _is_macos_apple_silicon_under_rosetta():
            arch = "arm64"
    return os_name, arch


def _is_ignored_asset_name(name: str) -> bool:
    low = name.strip().lower()
    if not low:
        return True
    if low == "sha256sums.txt" or "sha256sum" in low:
        return True
    if low.endswith(_IGNORED_ASSET_SUFFIXES):
        return True
    if low.startswith("nebula-mod-"):
        return True
    if low.startswith("fingerprint-chromium"):
        return True
    return False


def match_release_asset(
    assets: list[dict[str, Any]],
    host_os: str,
    arch: str,
) -> dict[str, Any] | None:
    """Select the highest-priority installer/archive asset for ``(host_os, arch)``.

    Ignores checksum sidecars (``SHA256SUMS.txt``, ``*.sha256``), mod packages
    (``nebula-mod-*.zip``), and standalone Chromium kernel bundles.
    """
    if not assets:
        return None

    target_os = _normalize_os(host_os)
    target_arch = _normalize_arch(arch)

    best_score: tuple[int, int] | None = None
    best_asset: dict[str, Any] | None = None

    for idx, asset in enumerate(assets):
        if not isinstance(asset, dict):
            continue
        raw_name = asset.get("name")
        if not isinstance(raw_name, str) or _is_ignored_asset_name(raw_name):
            continue

        name = raw_name.strip()
        low = name.lower()
        has_arm64 = bool(_ARCH_ARM64_RE.search(low))
        has_x64 = bool(_ARCH_X64_RE.search(low))
        has_universal = bool(_ARCH_UNIVERSAL_RE.search(low))
        has_win = bool(_OS_WIN_RE.search(low))
        has_mac = bool(_OS_MAC_RE.search(low))
        has_linux = bool(_OS_LINUX_RE.search(low))

        score: int | None = None

        if target_os == "windows":
            if has_mac or has_linux:
                continue
            if low.endswith(".exe"):
                # Priority 1: Inno Setup installer (Aether-Nebula-Setup-<ver>[-<arch>].exe)
                is_setup = "setup" in low and ("nebula" in low)
                if not is_setup:
                    continue
                if target_arch == "x64":
                    if has_arm64:
                        continue
                    score = 10 if has_x64 else 15
                else:  # arm64
                    if has_arm64 and not has_x64:
                        score = 10
            elif low.endswith(".zip"):
                # Priority 2: Portable Windows zip matching target arch
                arch_matches = (
                    (target_arch == "x64" and has_x64 and not has_arm64)
                    or (target_arch == "arm64" and has_arm64 and not has_x64)
                )
                if not arch_matches:
                    continue
                if has_win and "portable" in low:
                    score = 20
                elif has_win:
                    score = 25
                else:
                    score = 30

        elif target_os == "macos":
            if has_win or has_linux:
                continue
            if not low.endswith(".dmg"):
                continue
            if target_arch == "arm64":
                if has_arm64 and not has_x64:
                    score = 10 if has_mac else 15
                elif has_universal and not has_x64:
                    score = 25
            else:  # x64
                if has_x64 and not has_arm64:
                    score = 10 if has_mac else 15
                elif has_universal and not has_arm64:
                    score = 25

        elif target_os == "linux":
            if has_win or has_mac:
                continue
            arch_matches = (
                (target_arch == "x64" and has_x64 and not has_arm64)
                or (target_arch == "arm64" and has_arm64 and not has_x64)
            )
            if not arch_matches:
                continue
            if low.endswith(".tar.gz") or low.endswith(".tgz"):
                # Priority 1: Linux portable tar.gz
                score = 10 if has_linux else 15
            elif low.endswith(".appimage"):
                # Priority 2: Linux AppImage
                score = 20 if has_linux else 25

        if score is not None:
            candidate_key = (score, idx)
            if best_score is None or candidate_key < best_score:
                best_score = candidate_key
                best_asset = asset

    return best_asset


def _normalize_sha256(raw: str | None) -> str:
    if not isinstance(raw, str):
        return ""
    val = raw.strip()
    if val.lower().startswith("sha256:"):
        val = val[7:].strip()
    if _SHA256_HEX_RE.match(val):
        return val.lower()
    return ""


def parse_sha256sums_text(text: str) -> dict[str, str]:
    """Parse ``SHA256SUMS.txt`` or ``*.sha256`` contents into ``{filename: sha256_hex}``.

    Handles GNU coreutils format (``<hex>  <filename>`` and ``<hex> *<filename>``)
    as well as BSD format (``SHA256 (<filename>) = <hex>``).
    """
    result: dict[str, str] = {}
    if not isinstance(text, str):
        return result

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        digest = ""
        fname = ""

        m_gnu = _SHA256_LINE_RE.match(line)
        if m_gnu:
            digest = m_gnu.group(1).lower()
            fname = m_gnu.group(2).strip()
        else:
            m_bsd = _BSD_SHA256_LINE_RE.match(line)
            if m_bsd:
                fname = m_bsd.group(1).strip()
                digest = m_bsd.group(2).lower()

        if not digest or not fname:
            continue

        if fname.startswith("./"):
            fname = fname[2:]
        result[fname] = digest

        basename = fname.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        if basename and basename not in result:
            result[basename] = digest

    return result


def _lookup_checksum_for_name(checksum_map: dict[str, str], asset_name: str) -> str:
    if asset_name in checksum_map:
        return checksum_map[asset_name]
    low_target = asset_name.lower()
    for name, digest in checksum_map.items():
        if name.lower() == low_target:
            return digest
    return ""


def _normalize_proxy_url(proxy_url: str | None) -> str | None:
    if proxy_url is None:
        return None
    cleaned = str(proxy_url).strip()
    if not cleaned:
        return None
    if cleaned.lower().startswith("socks://"):
        cleaned = "socks5://" + cleaned[8:]
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in _ALLOWED_PROXY_SCHEMES or not parsed.netloc:
        raise UpdaterError(f"Invalid proxy URL: {proxy_url!r}")
    return cleaned


def apply_mirror_prefix(url: str, mirror_prefix: str = "") -> str:
    """Prepend an optional HTTP(S) mirror prefix to a download URL idempotently."""
    cleaned_url = str(url or "").strip()
    if not cleaned_url:
        raise UpdaterError("Download URL cannot be empty")
    parsed_url = urlsplit(cleaned_url)
    if parsed_url.scheme.lower() not in ("http", "https") or not parsed_url.netloc:
        raise UpdaterError(f"Invalid download URL: {url!r}")

    prefix = str(mirror_prefix or "").strip()
    if not prefix:
        return cleaned_url

    parsed_prefix = urlsplit(prefix)
    if parsed_prefix.scheme.lower() not in ("http", "https") or not parsed_prefix.netloc:
        raise UpdaterError(f"Invalid mirror prefix: {mirror_prefix!r}")

    if not prefix.endswith("/"):
        prefix = f"{prefix}/"
    if cleaned_url.startswith(prefix):
        return cleaned_url
    return f"{prefix}{cleaned_url}"


def _is_loopback_url(url: str) -> bool:
    host = (urlsplit(url).hostname or "").strip().lower()
    return host in _LOOPBACK_HOSTS


def _build_http_client(
    *,
    proxy_url: str | None = None,
    timeout: float = 20.0,
    headers: dict[str, str] | None = None,
    target_url: str = "",
) -> httpx.Client:
    norm_proxy = _normalize_proxy_url(proxy_url)
    # Explicit proxy always disables env proxy; loopback mocks also disable env proxy
    # so host HTTP_PROXY variables never hijack local test servers.
    trust_env = norm_proxy is None and not _is_loopback_url(target_url)
    return httpx.Client(
        proxy=norm_proxy,
        trust_env=trust_env,
        follow_redirects=True,
        timeout=httpx.Timeout(timeout),
        headers=headers or {},
    )


def resolve_asset_sha256(
    asset: dict[str, Any],
    release_assets: list[dict[str, Any]] | None = None,
    *,
    client: httpx.Client | None = None,
    mirror_prefix: str = "",
    proxy_url: str | None = None,
    github_token: str = "",
    timeout: float = 15.0,
) -> str:
    """Resolve the expected SHA-256 hex digest for a release asset.

    Resolution priority:
    1. ``asset["digest"]`` (``"sha256:<64hex>"``) returned directly by GitHub Release API.
    2. Sidecar ``<asset_name>.sha256`` asset in ``release_assets``.
    3. ``SHA256SUMS.txt`` asset in ``release_assets``.

    Returns lowercase 64-char hex string, or ``""`` if unavailable.
    """
    if not isinstance(asset, dict):
        return ""

    # 1. Native GitHub Release API digest field
    direct = _normalize_sha256(asset.get("digest"))
    if direct:
        return direct

    asset_name = str(asset.get("name") or "").strip()
    if not asset_name or not release_assets:
        return ""

    # 2. Identify candidate sidecar checksum assets (dedicated .sha256 first, then SHA256SUMS.txt)
    sidecar_target = f"{asset_name}.sha256".lower()
    candidates: list[tuple[bool, dict[str, Any]]] = []
    sums_assets: list[dict[str, Any]] = []

    for item in release_assets:
        if not isinstance(item, dict):
            continue
        cname = str(item.get("name") or "").strip()
        clow = cname.lower()
        if not clow or not item.get("browser_download_url"):
            continue
        if clow == sidecar_target:
            candidates.append((True, item))
        elif clow in ("sha256sums.txt", "sha256sums"):
            sums_assets.append(item)

    for item in sums_assets:
        candidates.append((False, item))

    if not candidates:
        return ""

    use_mirror = bool(str(mirror_prefix or "").strip())
    headers: dict[str, str] = {"User-Agent": DEFAULT_USER_AGENT}
    # Never send GitHub auth token to a third-party mirror server.
    if github_token and not use_mirror:
        headers["Authorization"] = f"Bearer {github_token.strip()}"

    for is_dedicated_sidecar, sum_asset in candidates:
        raw_url = str(sum_asset.get("browser_download_url") or "").strip()
        if not raw_url:
            continue
        try:
            fetch_url = apply_mirror_prefix(raw_url, mirror_prefix) if use_mirror else raw_url
        except UpdaterError:
            continue

        try:
            if client is not None and not use_mirror:
                resp = client.get(fetch_url, headers=headers)
                resp.raise_for_status()
                body = resp.text
            else:
                with _build_http_client(
                    proxy_url=proxy_url,
                    timeout=timeout,
                    headers=headers,
                    target_url=fetch_url,
                ) as tmp_client:
                    resp = tmp_client.get(fetch_url)
                    resp.raise_for_status()
                    body = resp.text
        except httpx.HTTPError:
            continue

        parsed = parse_sha256sums_text(body)
        matched_hex = _lookup_checksum_for_name(parsed, asset_name)
        if matched_hex:
            return matched_hex

        if is_dedicated_sidecar:
            # Some build tools write a bare 64-hex hash into <asset_name>.sha256
            bare = _normalize_sha256(body)
            if bare:
                return bare

    return ""


def compute_file_sha256(path: str | Path) -> str:
    """Compute lowercase SHA-256 hex digest of a file using streaming reads."""
    file_path = Path(path)
    if not file_path.is_file():
        raise UpdaterError(f"File does not exist for SHA-256 calculation: {file_path}")
    hasher = hashlib.sha256()
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(DOWNLOAD_CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_file_sha256(path: str | Path, expected_hex: str) -> str:
    """Verify a file's SHA-256 digest against ``expected_hex``.

    On mismatch, IMMEDIATELY deletes the corrupted file from disk and raises
    :class:`UpdateChecksumError`.
    """
    file_path = Path(path)
    expected = _normalize_sha256(expected_hex)
    if not expected:
        raise UpdateChecksumError(f"Invalid expected SHA-256 digest: {expected_hex!r}")
    if not file_path.is_file():
        raise UpdaterError(f"File not found for checksum verification: {file_path}")

    actual = compute_file_sha256(file_path)
    if not hmac.compare_digest(actual, expected):
        try:
            file_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise UpdateChecksumError(
            f"SHA-256 checksum mismatch for {file_path.name}: "
            f"expected {expected}, got {actual}"
        )
    return actual


def _is_dir_writable(path: Path | None) -> bool:
    if path is None:
        return False
    try:
        if not path.is_dir():
            return False
        mode = path.stat().st_mode
        # Guard against root test runners where os.access(..., W_OK) ignores 0555 mode bits.
        if (mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)) == 0:
            return False
        return os.access(path, os.W_OK | os.X_OK)
    except OSError:
        return False


def _render_linux_update_script(
    *,
    parent_pid: int,
    archive_path: Path,
    app_dir: Path,
    executable_name: str,
) -> str:
    q_archive = shlex.quote(str(archive_path))
    q_app_dir = shlex.quote(str(app_dir))
    q_exec = shlex.quote(executable_name)
    is_appimage = archive_path.name.lower().endswith(".appimage")

    if is_appimage:
        q_target = shlex.quote(str(app_dir / archive_path.name))
        return (
            "#!/usr/bin/env sh\n"
            "set -eu\n"
            f"PARENT_PID={int(parent_pid)}\n"
            f"ARCHIVE_PATH={q_archive}\n"
            f"TARGET_APPIMAGE={q_target}\n"
            "WAITED=0\n"
            'while kill -0 "$PARENT_PID" 2>/dev/null; do\n'
            "  sleep 0.25\n"
            "  WAITED=$((WAITED + 1))\n"
            '  if [ "$WAITED" -ge 240 ]; then\n'
            "    break\n"
            "  fi\n"
            "done\n"
            'chmod +x "$ARCHIVE_PATH"\n'
            'cp -f "$ARCHIVE_PATH" "$TARGET_APPIMAGE"\n'
            'chmod +x "$TARGET_APPIMAGE"\n'
            'nohup "$TARGET_APPIMAGE" >/dev/null 2>&1 &\n'
            'rm -f "$0"\n'
        )

    return (
        "#!/usr/bin/env sh\n"
        "set -eu\n"
        f"PARENT_PID={int(parent_pid)}\n"
        f"ARCHIVE_PATH={q_archive}\n"
        f"APP_DIR={q_app_dir}\n"
        f"EXEC_NAME={q_exec}\n"
        "WAITED=0\n"
        'while kill -0 "$PARENT_PID" 2>/dev/null; do\n'
        "  sleep 0.25\n"
        "  WAITED=$((WAITED + 1))\n"
        '  if [ "$WAITED" -ge 240 ]; then\n'
        "    break\n"
        "  fi\n"
        "done\n"
        'STAGE_DIR="$(mktemp -d)"\n'
        'cleanup() { rm -rf "$STAGE_DIR"; }\n'
        "trap cleanup EXIT\n"
        'tar -xzf "$ARCHIVE_PATH" -C "$STAGE_DIR"\n'
        'SRC_DIR="$STAGE_DIR"\n'
        "DIR_COUNT=0\n"
        "FILE_COUNT=0\n"
        'SINGLE_DIR=""\n'
        'for entry in "$STAGE_DIR"/*; do\n'
        '  [ -e "$entry" ] || continue\n'
        '  if [ -d "$entry" ]; then\n'
        "    DIR_COUNT=$((DIR_COUNT + 1))\n"
        '    SINGLE_DIR="$entry"\n'
        "  else\n"
        "    FILE_COUNT=$((FILE_COUNT + 1))\n"
        "  fi\n"
        "done\n"
        'if [ "$DIR_COUNT" -eq 1 ] && [ "$FILE_COUNT" -eq 0 ]; then\n'
        '  SRC_DIR="$SINGLE_DIR"\n'
        "fi\n"
        'PRESERVED_CFG=""\n'
        'if [ -f "$APP_DIR/config.local.json" ]; then\n'
        '  PRESERVED_CFG="$STAGE_DIR/.preserved_config.local.json"\n'
        '  cp -p "$APP_DIR/config.local.json" "$PRESERVED_CFG"\n'
        "fi\n"
        'cp -a "$SRC_DIR/." "$APP_DIR/"\n'
        'if [ -n "$PRESERVED_CFG" ] && [ -f "$PRESERVED_CFG" ]; then\n'
        '  cp -p "$PRESERVED_CFG" "$APP_DIR/config.local.json"\n'
        "fi\n"
        'if [ -f "$APP_DIR/$EXEC_NAME" ]; then\n'
        '  chmod +x "$APP_DIR/$EXEC_NAME"\n'
        '  nohup "$APP_DIR/$EXEC_NAME" >/dev/null 2>&1 &\n'
        "fi\n"
        'rm -f "$0"\n'
    )


def build_install_plan(
    installer_path: str | Path,
    *,
    host_os: str | None = None,
    app_dir: str | Path | None = None,
    silent: bool = False,
    current_pid: int | None = None,
    executable_name: str = "aether-nebula",
) -> dict[str, Any]:
    """Build a pure, side-effect-free platform-specific installation plan.

    - **Windows**: ``[str(installer_path), "/SILENT"]`` (when ``silent=True``) or
      ``[str(installer_path)]`` for ``.exe`` installers; folder handoff for ``.zip``.
    - **macOS**: ``["open", str(installer_path)]`` plus drag-to-Applications instructions.
    - **Linux**: when ``app_dir`` is writable, returns a safe shell helper script
      path and content that waits for the current PID to exit, extracts the
      ``.tar.gz`` while preserving ``config.local.json``, replaces app files, and
      relaunches; when ``app_dir`` is read-only or omitted, returns folder-open
      instructions.
    """
    resolved_os = _normalize_os(host_os) if host_os is not None else detect_platform_arch()[0]
    inst = Path(installer_path)
    low_name = inst.name.lower()

    if resolved_os == "windows":
        if low_name.endswith(".exe"):
            cmd = [str(inst), "/SILENT"] if silent else [str(inst)]
            return {
                "os": "windows",
                "action": "run_installer",
                "installer_path": str(inst),
                "cmd": cmd,
                "requires_app_exit": True,
                "writable": True,
                "script_path": None,
                "script_content": None,
                "instructions": (
                    "Launch the Aether Nebula Windows Setup installer to upgrade in place. "
                    "Your Vault data and config.local.json will be preserved."
                ),
            }
        return {
            "os": "windows",
            "action": "open_folder",
            "installer_path": str(inst),
            "cmd": ["explorer.exe", f"/select,{inst}"],
            "requires_app_exit": False,
            "writable": True,
            "script_path": None,
            "script_content": None,
            "instructions": (
                "Extract the downloaded Windows portable archive into your Aether Nebula "
                "folder while keeping your existing config.local.json."
            ),
        }

    if resolved_os == "macos":
        return {
            "os": "macos",
            "action": "open_dmg" if low_name.endswith(".dmg") else "open_installer",
            "installer_path": str(inst),
            "cmd": ["open", str(inst)],
            "requires_app_exit": True,
            "writable": True,
            "script_path": None,
            "script_content": None,
            "instructions": (
                "The macOS disk image will open automatically. Quit Aether Nebula and "
                "drag Aether Nebula.app to Applications to finish updating."
            ),
        }

    # Linux
    target_dir = Path(app_dir) if app_dir is not None else None
    writable = _is_dir_writable(target_dir)
    is_supported_linux_pkg = low_name.endswith((".tar.gz", ".tgz", ".appimage"))

    if writable and target_dir is not None and is_supported_linux_pkg:
        pid = int(current_pid if current_pid is not None else os.getpid())
        script_path = inst.parent / f"apply_nebula_update_{pid}.sh"
        script_content = _render_linux_update_script(
            parent_pid=pid,
            archive_path=inst,
            app_dir=target_dir,
            executable_name=executable_name,
        )
        return {
            "os": "linux",
            "action": "run_linux_helper",
            "installer_path": str(inst),
            "cmd": ["/bin/sh", str(script_path)],
            "requires_app_exit": True,
            "writable": True,
            "script_path": str(script_path),
            "script_content": script_content,
            "instructions": (
                "The Linux helper script will wait for Aether Nebula to exit, extract "
                "the update into the application directory (preserving config.local.json), "
                "and relaunch automatically."
            ),
        }

    return {
        "os": "linux",
        "action": "open_folder",
        "installer_path": str(inst),
        "cmd": ["xdg-open", str(inst.parent)],
        "requires_app_exit": False,
        "writable": False,
        "script_path": None,
        "script_content": None,
        "instructions": (
            "The application directory is read-only or unspecified. Open the download "
            "folder and extract the Linux update archive manually with appropriate permissions."
        ),
    }


def _sanitize_download_filename(filename: str) -> str:
    raw = str(filename or "").strip()
    if not raw or "/" in raw or "\\" in raw or "\x00" in raw or raw in (".", ".."):
        raise UpdaterError(f"Unsafe or invalid download filename: {filename!r}")
    return raw


class UpdateManager:
    """Thread-safe manager for release checks, streaming downloads, and update handoff."""

    def __init__(
        self,
        *,
        cooldown_seconds: float = DEFAULT_CHECK_COOLDOWN_SECONDS,
        default_download_dir: str | Path | None = None,
        clock: Callable[[], float] | None = None,
        request_timeout: float = 20.0,
        download_timeout: float = 60.0,
    ) -> None:
        self._lock = threading.RLock()
        self._cooldown_seconds = max(0.0, float(cooldown_seconds))
        self._default_download_dir = (
            Path(default_download_dir)
            if default_download_dir is not None
            else Path(tempfile.gettempdir()) / "aether-nebula-updates"
        )
        self._clock: Callable[[], float] = clock or time.monotonic
        self._request_timeout = float(request_timeout)
        self._download_timeout = float(download_timeout)

        self._check_cache_key: tuple[Any, ...] | None = None
        self._check_cache_mono: float = 0.0
        self._check_cache_result: dict[str, Any] | None = None

        self._download_state: dict[str, Any] = self._make_idle_state()
        self._download_thread: threading.Thread | None = None
        self._cancel_event: threading.Event | None = None
        self._active_response: httpx.Response | None = None
        self._active_part_path: Path | None = None
        self._download_seq: int = 0

    @staticmethod
    def _make_idle_state() -> dict[str, Any]:
        return {
            "state": "idle",
            "downloaded_bytes": 0,
            "total_bytes": 0,
            "percent": 0.0,
            "speed_bps": 0.0,
            "filename": "",
            "file_path": "",
            "sha256": "",
            "expected_sha256": "",
            "error": None,
        }

    @staticmethod
    def build_install_plan(
        installer_path: str | Path,
        *,
        host_os: str | None = None,
        app_dir: str | Path | None = None,
        silent: bool = False,
        current_pid: int | None = None,
        executable_name: str = "aether-nebula",
    ) -> dict[str, Any]:
        """Delegate to module-level :func:`build_install_plan`."""
        return build_install_plan(
            installer_path,
            host_os=host_os,
            app_dir=app_dir,
            silent=silent,
            current_pid=current_pid,
            executable_name=executable_name,
        )

    @staticmethod
    def _is_version_ignored(latest_version: str, ignored_version: str) -> bool:
        raw_ignored = str(ignored_version or "").strip()
        if not raw_ignored:
            return False
        try:
            return compare_semver(latest_version, raw_ignored) == 0
        except ValueError:
            return raw_ignored.lstrip("vV") == latest_version

    @staticmethod
    def _clone_check_result(
        base: dict[str, Any],
        *,
        current_version: str,
        ignored_version: str,
        from_cache: bool,
    ) -> dict[str, Any]:
        cloned = dict(base)
        if isinstance(base.get("asset"), dict):
            cloned["asset"] = dict(base["asset"])
        latest_ver = str(cloned.get("latest_version") or "")
        is_newer = False
        if latest_ver:
            try:
                is_newer = is_newer_version(latest_ver, current_version)
            except ValueError:
                is_newer = False
        is_ignored = bool(is_newer and UpdateManager._is_version_ignored(latest_ver, ignored_version))
        cloned["current_version"] = current_version
        cloned["has_update"] = is_newer
        cloned["ignored"] = is_ignored
        cloned["from_cache"] = from_cache
        return cloned

    @staticmethod
    def _select_highest_semver_release(
        releases: list[Any],
        *,
        include_prerelease: bool,
    ) -> tuple[dict[str, Any], SemVer] | None:
        best_release: dict[str, Any] | None = None
        best_ver: SemVer | None = None
        for item in releases:
            if not isinstance(item, dict):
                continue
            if item.get("draft"):
                continue
            if not include_prerelease and item.get("prerelease"):
                continue
            tag = str(item.get("tag_name") or "").strip()
            if not tag:
                continue
            try:
                ver = parse_semver(tag)
            except ValueError:
                continue
            if best_ver is None or ver > best_ver:
                best_ver = ver
                best_release = item
        if best_release is None or best_ver is None:
            return None
        return best_release, best_ver

    def check_for_updates(
        self,
        current_version: str,
        *,
        repo: str = DEFAULT_UPDATE_REPO,
        include_prerelease: bool = False,
        github_token: str = "",
        mirror_prefix: str = "",
        proxy_url: str | None = None,
        ignored_version: str = "",
        force: bool = False,
        api_base: str = DEFAULT_API_BASE,
        host_os: str | None = None,
        arch: str | None = None,
    ) -> dict[str, Any]:
        """Check GitHub Releases for a newer version of Aether Nebula.

        When ``force=False``, enforces :attr:`_cooldown_seconds` and returns the
        cached release result with ``from_cache=True`` while within cooldown.
        """
        try:
            current_semver = parse_semver(current_version)
        except ValueError as exc:
            raise UpdaterError(f"Invalid current_version: {current_version!r}") from exc
        current_ver_str = str(current_semver)

        repo_clean = str(repo or "").strip()
        if not _REPO_RE.match(repo_clean):
            raise UpdaterError(f"Invalid GitHub repository format (expected owner/repo): {repo!r}")

        base_clean = str(api_base or "").strip().rstrip("/")
        parsed_base = urlsplit(base_clean)
        if parsed_base.scheme.lower() not in ("http", "https") or not parsed_base.netloc:
            raise UpdaterError(f"Invalid api_base URL: {api_base!r}")

        detected_os, detected_arch = (
            detect_platform_arch() if (host_os is None or arch is None) else ("", "")
        )
        resolved_os = _normalize_os(host_os) if host_os is not None else detected_os
        resolved_arch = _normalize_arch(arch) if arch is not None else detected_arch

        mirror_clean = str(mirror_prefix or "").strip()
        cache_key = (
            repo_clean,
            bool(include_prerelease),
            base_clean,
            resolved_os,
            resolved_arch,
            mirror_clean,
        )

        now_mono = self._clock()
        if not force:
            with self._lock:
                if (
                    self._check_cache_result is not None
                    and self._check_cache_key == cache_key
                    and (now_mono - self._check_cache_mono) < self._cooldown_seconds
                ):
                    return self._clone_check_result(
                        self._check_cache_result,
                        current_version=current_ver_str,
                        ignored_version=ignored_version,
                        from_cache=True,
                    )

        api_headers: dict[str, str] = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": DEFAULT_USER_AGENT,
        }
        token_clean = str(github_token or "").strip()
        if token_clean:
            api_headers["Authorization"] = f"Bearer {token_clean}"

        selected_release: dict[str, Any] | None = None
        selected_semver: SemVer | None = None

        try:
            with _build_http_client(
                proxy_url=proxy_url,
                timeout=self._request_timeout,
                headers=api_headers,
                target_url=base_clean,
            ) as client:
                if include_prerelease:
                    endpoint = f"{base_clean}/repos/{repo_clean}/releases?per_page=10"
                    resp = client.get(endpoint)
                    self._raise_for_github_status(resp, endpoint)
                    payload = resp.json()
                    if not isinstance(payload, list):
                        raise UpdaterError("Unexpected GitHub releases payload (expected JSON list)")
                    picked = self._select_highest_semver_release(payload, include_prerelease=True)
                    if picked is not None:
                        selected_release, selected_semver = picked
                else:
                    endpoint = f"{base_clean}/repos/{repo_clean}/releases/latest"
                    resp = client.get(endpoint)
                    self._raise_for_github_status(resp, endpoint)
                    payload = resp.json()
                    if not isinstance(payload, dict):
                        raise UpdaterError("Unexpected GitHub latest release payload (expected JSON object)")
                    tag = str(payload.get("tag_name") or "").strip()
                    if not payload.get("draft") and tag:
                        try:
                            selected_semver = parse_semver(tag)
                            selected_release = payload
                        except ValueError:
                            # E.g. repo's latest tag is a non-app release like kernel-158.0.8127.36-v158.
                            # Fall back to scanning recent releases for the newest valid SemVer stable release.
                            list_ep = f"{base_clean}/repos/{repo_clean}/releases?per_page=10"
                            list_resp = client.get(list_ep)
                            self._raise_for_github_status(list_resp, list_ep)
                            list_payload = list_resp.json()
                            if isinstance(list_payload, list):
                                picked = self._select_highest_semver_release(
                                    list_payload,
                                    include_prerelease=False,
                                )
                                if picked is not None:
                                    selected_release, selected_semver = picked

                asset_info: dict[str, Any] | None = None
                if selected_release is not None and selected_semver is not None:
                    raw_assets = selected_release.get("assets")
                    if not isinstance(raw_assets, list):
                        raw_assets = []
                    matched_asset = match_release_asset(raw_assets, resolved_os, resolved_arch)
                    if matched_asset is not None:
                        sha256_hex = resolve_asset_sha256(
                            matched_asset,
                            raw_assets,
                            mirror_prefix=mirror_clean,
                            proxy_url=proxy_url,
                            github_token=token_clean,
                            timeout=self._request_timeout,
                        )
                        raw_dl = str(matched_asset.get("browser_download_url") or "").strip()
                        dl_url = (
                            apply_mirror_prefix(raw_dl, mirror_clean)
                            if (raw_dl and mirror_clean)
                            else raw_dl
                        )
                        asset_info = {
                            "name": str(matched_asset.get("name") or ""),
                            "size": int(matched_asset.get("size") or 0),
                            "download_url": dl_url,
                            "sha256": sha256_hex,
                        }
        except UpdaterError:
            raise
        except httpx.HTTPError as exc:
            raise UpdaterError(f"Failed to query update releases: {exc}") from exc
        except ValueError as exc:
            raise UpdaterError(f"Invalid JSON returned by update server: {exc}") from exc

        checked_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if selected_release is None or selected_semver is None:
            result: dict[str, Any] = {
                "checked_at": checked_at,
                "current_version": current_ver_str,
                "latest_version": current_ver_str,
                "has_update": False,
                "ignored": False,
                "release_name": "",
                "release_notes": "",
                "release_url": "",
                "published_at": "",
                "prerelease": False,
                "asset": None,
                "from_cache": False,
            }
        else:
            latest_ver_str = str(selected_semver)
            is_newer = is_newer_version(selected_semver, current_semver)
            is_ignored = bool(is_newer and self._is_version_ignored(latest_ver_str, ignored_version))
            result = {
                "checked_at": checked_at,
                "current_version": current_ver_str,
                "latest_version": latest_ver_str,
                "has_update": is_newer,
                "ignored": is_ignored,
                "release_name": str(
                    selected_release.get("name")
                    or selected_release.get("tag_name")
                    or f"v{latest_ver_str}"
                ),
                "release_notes": str(selected_release.get("body") or ""),
                "release_url": str(selected_release.get("html_url") or ""),
                "published_at": str(selected_release.get("published_at") or ""),
                "prerelease": bool(selected_release.get("prerelease", False)),
                "asset": asset_info,
                "from_cache": False,
            }

        with self._lock:
            self._check_cache_key = cache_key
            self._check_cache_mono = self._clock()
            self._check_cache_result = self._clone_check_result(
                result,
                current_version=current_ver_str,
                ignored_version="",
                from_cache=False,
            )

        return result

    @staticmethod
    def _raise_for_github_status(resp: httpx.Response, endpoint: str) -> None:
        if resp.status_code < 400:
            return
        if resp.status_code == 403 and resp.headers.get("x-ratelimit-remaining") == "0":
            raise UpdaterError(
                "GitHub API rate limit exceeded (HTTP 403). Configure a github_token or try again later."
            )
        raise UpdaterError(f"Update server returned HTTP {resp.status_code} for {endpoint}")

    def get_download_status(self) -> dict[str, Any]:
        """Return a thread-safe snapshot of the current download status."""
        with self._lock:
            return dict(self._download_state)

    def start_download(
        self,
        download_url: str,
        filename: str,
        *,
        expected_sha256: str = "",
        download_dir: str | Path | None = None,
        mirror_prefix: str = "",
        proxy_url: str | None = None,
        github_token: str = "",
    ) -> dict[str, Any]:
        """Start a background streaming download into ``<download_dir>/<filename>.part``.

        Streams chunks while incrementally computing SHA-256. When complete, verifies
        ``expected_sha256`` (if supplied), deleting any corrupted file and entering
        ``state="error"`` on mismatch; otherwise atomically renames ``.part`` to the
        final filename and enters ``state="ready"``.
        """
        safe_name = _sanitize_download_filename(filename)
        effective_url = apply_mirror_prefix(download_url, mirror_prefix)
        norm_proxy = _normalize_proxy_url(proxy_url)

        expected_norm = ""
        if str(expected_sha256 or "").strip():
            expected_norm = _normalize_sha256(expected_sha256)
            if not expected_norm:
                raise UpdaterError(f"Invalid expected_sha256 value: {expected_sha256!r}")

        target_dir = Path(download_dir) if download_dir is not None else self._default_download_dir
        try:
            target_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise UpdaterError(f"Failed to prepare download directory {target_dir}: {exc}") from exc

        part_path = target_dir / f"{safe_name}.part"
        final_path = target_dir / safe_name

        use_mirror = bool(str(mirror_prefix or "").strip())
        headers: dict[str, str] = {"User-Agent": DEFAULT_USER_AGENT}
        if github_token and not use_mirror:
            headers["Authorization"] = f"Bearer {github_token.strip()}"

        with self._lock:
            if (
                self._download_thread is not None
                and self._download_thread.is_alive()
                and self._download_state["state"] in ("downloading", "verifying")
            ):
                raise UpdaterError("An update download is already in progress")

            self._download_seq += 1
            run_id = self._download_seq
            cancel_event = threading.Event()
            self._cancel_event = cancel_event
            self._active_response = None
            self._active_part_path = part_path
            self._download_state = {
                "state": "downloading",
                "downloaded_bytes": 0,
                "total_bytes": 0,
                "percent": 0.0,
                "speed_bps": 0.0,
                "filename": safe_name,
                "file_path": "",
                "sha256": "",
                "expected_sha256": expected_norm,
                "error": None,
            }

            worker = threading.Thread(
                target=self._download_worker,
                name=f"nebula-updater-dl-{run_id}",
                daemon=True,
                kwargs={
                    "run_id": run_id,
                    "url": effective_url,
                    "part_path": part_path,
                    "final_path": final_path,
                    "expected_sha256": expected_norm,
                    "proxy_url": norm_proxy,
                    "headers": headers,
                    "cancel_event": cancel_event,
                },
            )
            self._download_thread = worker
            snapshot = dict(self._download_state)

        worker.start()
        return snapshot

    def _download_worker(
        self,
        *,
        run_id: int,
        url: str,
        part_path: Path,
        final_path: Path,
        expected_sha256: str,
        proxy_url: str | None,
        headers: dict[str, str],
        cancel_event: threading.Event,
    ) -> None:
        hasher = hashlib.sha256()
        downloaded = 0
        total_bytes = 0
        start_time = time.monotonic()

        try:
            with _build_http_client(
                proxy_url=proxy_url,
                timeout=self._download_timeout,
                headers=headers,
                target_url=url,
            ) as client:
                with client.stream("GET", url) as resp:
                    with self._lock:
                        if self._download_seq == run_id:
                            self._active_response = resp

                    if cancel_event.is_set():
                        self._finalize_cancelled(run_id, part_path)
                        return

                    resp.raise_for_status()

                    raw_len = resp.headers.get("content-length")
                    if raw_len and raw_len.isdigit():
                        total_bytes = int(raw_len)
                        with self._lock:
                            if self._download_seq == run_id:
                                self._download_state["total_bytes"] = total_bytes

                    with part_path.open("wb") as out_fh:
                        for chunk in resp.iter_bytes(chunk_size=DOWNLOAD_CHUNK_SIZE):
                            if cancel_event.is_set():
                                break
                            if not chunk:
                                continue
                            out_fh.write(chunk)
                            hasher.update(chunk)
                            downloaded += len(chunk)

                            elapsed = max(time.monotonic() - start_time, 1e-6)
                            speed_bps = round(downloaded / elapsed, 2)
                            percent = (
                                round(min(100.0, (downloaded * 100.0) / total_bytes), 2)
                                if total_bytes > 0
                                else 0.0
                            )
                            with self._lock:
                                if self._download_seq == run_id:
                                    self._download_state["downloaded_bytes"] = downloaded
                                    self._download_state["speed_bps"] = speed_bps
                                    self._download_state["percent"] = percent
                        out_fh.flush()

            if cancel_event.is_set():
                self._finalize_cancelled(run_id, part_path)
                return

            actual_sha256 = hasher.hexdigest()
            with self._lock:
                if self._download_seq == run_id:
                    self._download_state["state"] = "verifying"
                    self._download_state["sha256"] = actual_sha256

            if expected_sha256 and not hmac.compare_digest(actual_sha256, expected_sha256):
                part_path.unlink(missing_ok=True)
                err_msg = (
                    f"SHA-256 checksum mismatch for {final_path.name}: "
                    f"expected {expected_sha256}, got {actual_sha256}"
                )
                with self._lock:
                    if self._download_seq == run_id:
                        self._download_state["state"] = "error"
                        self._download_state["file_path"] = ""
                        self._download_state["sha256"] = actual_sha256
                        self._download_state["error"] = err_msg
                return

            if cancel_event.is_set():
                self._finalize_cancelled(run_id, part_path)
                return

            os.replace(part_path, final_path)
            final_total = total_bytes if total_bytes > 0 else downloaded
            elapsed = max(time.monotonic() - start_time, 1e-6)
            with self._lock:
                if self._download_seq == run_id:
                    self._download_state["state"] = "ready"
                    self._download_state["downloaded_bytes"] = downloaded
                    self._download_state["total_bytes"] = final_total
                    self._download_state["percent"] = 100.0
                    self._download_state["speed_bps"] = round(downloaded / elapsed, 2)
                    self._download_state["file_path"] = str(final_path.resolve())
                    self._download_state["sha256"] = actual_sha256
                    self._download_state["error"] = None

        except Exception as exc:
            try:
                part_path.unlink(missing_ok=True)
            except OSError:
                pass
            if cancel_event.is_set():
                self._finalize_cancelled(run_id, part_path)
            else:
                with self._lock:
                    if self._download_seq == run_id:
                        self._download_state["state"] = "error"
                        self._download_state["file_path"] = ""
                        self._download_state["error"] = str(exc)
        finally:
            with self._lock:
                if self._download_seq == run_id:
                    self._active_response = None
                    self._active_part_path = None

    def _finalize_cancelled(self, run_id: int, part_path: Path) -> None:
        try:
            part_path.unlink(missing_ok=True)
        except OSError:
            pass
        with self._lock:
            if self._download_seq == run_id:
                self._download_state["state"] = "cancelled"
                self._download_state["file_path"] = ""
                self._download_state["error"] = None

    def cancel_download(self, *, timeout: float = 5.0) -> dict[str, Any]:
        """Abort an in-progress download cleanly and remove its ``.part`` file."""
        with self._lock:
            cancel_event = self._cancel_event
            resp = self._active_response
            worker = self._download_thread
            part_path = self._active_part_path
            run_id = self._download_seq
            is_active = self._download_state["state"] in ("downloading", "verifying")

        if not is_active:
            return self.get_download_status()

        if cancel_event is not None:
            cancel_event.set()

        if resp is not None:
            try:
                net_stream = resp.extensions.get("network_stream")
                if net_stream is not None and hasattr(net_stream, "get_extra_info"):
                    raw_sock = net_stream.get_extra_info("socket")
                    if raw_sock is not None:
                        raw_sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                resp.close()
            except Exception:
                pass

        if worker is not None and worker.is_alive() and worker is not threading.current_thread():
            worker.join(timeout=timeout)

        if part_path is not None:
            try:
                part_path.unlink(missing_ok=True)
            except OSError:
                pass

        with self._lock:
            if self._download_seq == run_id and self._download_state["state"] in (
                "downloading",
                "verifying",
            ):
                self._download_state["state"] = "cancelled"
                self._download_state["file_path"] = ""
                self._download_state["error"] = None
            return dict(self._download_state)

    def wait_for_download(self, timeout: float | None = None) -> dict[str, Any]:
        """Wait for the active background download thread (if any) to finish."""
        with self._lock:
            worker = self._download_thread
        if worker is not None and worker.is_alive() and worker is not threading.current_thread():
            worker.join(timeout=timeout)
        return self.get_download_status()

    def apply_downloaded_update(
        self,
        *,
        on_before_exit: Callable[[], Any] | None = None,
        host_os: str | None = None,
        app_dir: str | Path | None = None,
        silent: bool = False,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Verify and launch the downloaded update package with graceful shutdown handoff.

        Steps:
        1. Verify current download state is ``"ready"`` and installer file exists.
        2. Re-verify file SHA-256 (against ``expected_sha256`` or recorded download hash);
           on mismatch, immediately deletes the tampered file, marks state ``"error"``,
           and raises :class:`UpdateChecksumError` WITHOUT calling ``on_before_exit``.
        3. Build platform-specific install plan via :meth:`build_install_plan`.
        4. Invoke ``on_before_exit()`` gracefully (to close browsers, Xray/Mihomo, DB).
        5. Launch the detached installer/handoff subprocess (skipped when ``dry_run=True``).
        """
        with self._lock:
            status = dict(self._download_state)

        if status["state"] != "ready" or not status["file_path"]:
            raise UpdaterError(
                f"No verified update ready to apply (current state: {status['state']!r})"
            )

        installer_path = Path(status["file_path"])
        if not installer_path.is_file():
            with self._lock:
                self._download_state["state"] = "error"
                self._download_state["file_path"] = ""
                self._download_state["error"] = f"Installer file missing: {installer_path}"
            raise UpdaterError(f"Downloaded installer file is missing: {installer_path}")

        verify_digest = status["expected_sha256"] or status["sha256"]
        if verify_digest:
            try:
                verify_file_sha256(installer_path, verify_digest)
            except UpdateChecksumError as exc:
                with self._lock:
                    self._download_state["state"] = "error"
                    self._download_state["file_path"] = ""
                    self._download_state["error"] = str(exc)
                raise

        plan = self.build_install_plan(
            installer_path,
            host_os=host_os,
            app_dir=app_dir,
            silent=silent,
        )

        before_exit_called = False
        if callable(on_before_exit):
            on_before_exit()
            before_exit_called = True

        launched = False
        pid: int | None = None

        if not dry_run:
            if (
                plan["action"] == "run_linux_helper"
                and plan["script_path"]
                and plan["script_content"]
            ):
                script_file = Path(plan["script_path"])
                script_file.write_text(plan["script_content"], encoding="utf-8")
                os.chmod(script_file, 0o700)

            popen_kwargs: dict[str, Any] = {
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
                "close_fds": True,
            }
            if os.name == "nt":
                detached = getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
                new_group = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
                popen_kwargs["creationflags"] = detached | new_group
            else:
                popen_kwargs["start_new_session"] = True

            try:
                proc = subprocess.Popen(plan["cmd"], **popen_kwargs)
            except OSError as exc:
                raise UpdaterError(f"Failed to launch update installer: {exc}") from exc
            launched = True
            pid = proc.pid

        return {
            "applied": True,
            "dry_run": bool(dry_run),
            "launched": launched,
            "pid": pid,
            "before_exit_called": before_exit_called,
            "verified_sha256": verify_digest,
            "installer_path": str(installer_path),
            "plan": plan,
        }


__all__ = [
    "DEFAULT_UPDATE_REPO",
    "DEFAULT_CHECK_COOLDOWN_SECONDS",
    "DEFAULT_API_BASE",
    "UpdaterError",
    "UpdateChecksumError",
    "SemVer",
    "parse_semver",
    "compare_semver",
    "is_newer_version",
    "detect_platform_arch",
    "match_release_asset",
    "parse_sha256sums_text",
    "resolve_asset_sha256",
    "compute_file_sha256",
    "verify_file_sha256",
    "apply_mirror_prefix",
    "build_install_plan",
    "UpdateManager",
]
