"""Anti-leak Chromium launcher and cross-platform graceful process lifecycle manager.

Assembles all required fingerprint-chromium anti-leak flags without any
third-party browser extensions, tracks running PIDs per profile, and shuts down
browsers gracefully (Windows ``WM_CLOSE`` / non-forced ``taskkill``, macOS/POSIX
``SIGTERM``) before falling back to forced termination so Chromium's SQLite
Cookie DBs stay intact.
"""

from __future__ import annotations

from collections.abc import Mapping
import ctypes
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import plistlib
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from typing import Any
import urllib.request
from xml.sax.saxutils import escape as xml_escape

if os.name == "nt":
    from ctypes import wintypes
else:
    wintypes = None  # type: ignore[assignment]


_CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
_WM_CLOSE: int = 0x0010
_SW_RESTORE: int = 9

ALLOWED_BROWSER_BRANDS: frozenset[str] = frozenset({"chrome", "edge", "opera", "vivaldi"})
ALLOWED_COLOR_SCHEMES: frozenset[str] = frozenset({"auto", "light", "dark"})
DEFAULT_BRAND_VERSIONS: dict[str, str] = {
    "opera": "118.0.0.0",
    "vivaldi": "7.3.3635.9",
}
_FONT_FILE_SUFFIXES: frozenset[str] = frozenset({".ttf", ".otf", ".ttc", ".otc"})
_SCREEN_RES_RE = re.compile(r"^(\d{3,4})\s*[xX×*,]\s*(\d{3,4})$")
_WINDOW_SIZE_RE = re.compile(r"^(\d{3,5})\s*[,xX×*]\s*(\d{3,5})$")

GENERIC_FONT_SCRIPT_KEYS: tuple[str, ...] = ("Zyyy", "Hans", "Hant", "Jpan", "Kore")

# Locked Chromium generic CSS font family mappings per spoofed target platform.
# Every family is present in patch 008's platform core allowlist and intentionally
# NEVER maps `sansserif` to "Arial" so canvas.measureText("'Arial', sans-serif")
# vs "sans-serif" never collapses Arial detection on different host locales.
PLATFORM_GENERIC_FONTS: dict[str, dict[str, str]] = {
    "windows": {
        "standard": "Times New Roman",
        "sansserif": "Segoe UI",
        "serif": "Times New Roman",
        "fixed": "Consolas",
    },
    "macos": {
        "standard": "Times",
        "sansserif": "Helvetica Neue",
        "serif": "Times",
        "fixed": "Menlo",
    },
    "linux": {
        "standard": "DejaVu Serif",
        "sansserif": "DejaVu Sans",
        "serif": "DejaVu Serif",
        "fixed": "DejaVu Sans Mono",
    },
}

# Windows Scheme A (default): native Microsoft D3D11 WARP software rasterizer +
# pure CPU 2D Canvas. Keeps DirectComposition SwapChain on the exact same WARP
# ID3D11Device (with Skia Graphite automatically disabled -> zero black screen),
# preserves WebGL1/WebGL2 & WebGPU (with patch 004 exempting --enable-unsafe-webgpu
# from bad_flags_prompt and patch 011 spoofing GPU/WebGL/WebGPU metadata), and
# yields bit-identical canvas/glimg across NVIDIA, AMD, and Intel Windows hosts.
STRICT_SOFTWARE_RASTER_FLAGS_WINDOWS: tuple[str, ...] = (
    "--use-gl=angle",
    "--use-angle=d3d11-warp",
    "--enable-unsafe-webgpu",
    "--disable-accelerated-2d-canvas",
)

# Windows Scheme B (explicit opt-in via NEBULA_WIN_STRICT_RASTER_BACKEND=swiftshader):
# disables GPU compositing to bypass DirectComposition SwapChain deadlock while
# routing WebGL through SwiftShader and 2D Canvas through CPU Skia.
STRICT_SOFTWARE_RASTER_FLAGS_WINDOWS_SWIFTSHADER: tuple[str, ...] = (
    "--disable-gpu",
    "--disable-gpu-compositing",
    "--enable-unsafe-swiftshader",
    "--disable-accelerated-2d-canvas",
)

# Linux: ANGLE SwiftShader + CPU 2D Canvas + software window compositing to avoid
# desktop compositor artifacts while keeping WebGL1/WebGL2 + patch 011 intact.
STRICT_SOFTWARE_RASTER_FLAGS_LINUX: tuple[str, ...] = (
    "--use-gl=angle",
    "--use-angle=swiftshader",
    "--enable-unsafe-swiftshader",
    "--disable-accelerated-2d-canvas",
    "--disable-gpu-compositing",
)

# Backwards-compatible alias referencing the Linux SwiftShader tuple.
STRICT_SOFTWARE_RASTER_FLAGS: tuple[str, ...] = STRICT_SOFTWARE_RASTER_FLAGS_LINUX

# Safe GPU shader cache directories relative to a profile root.
# Strictly excludes Cookies, Preferences, Local Storage, IndexedDB, History, and Bookmarks.
_PROFILE_GPU_CACHE_RELDIRS: tuple[tuple[str, ...], ...] = (
    ("Default", "GPUCache"),
    ("Default", "DawnGraphiteCache"),
    ("Default", "DawnWebGPUCache"),
    ("GrShaderCache",),
    ("GraphiteDawnCache",),
    ("ShaderCache",),
)
_RASTER_MODE_MARKER = ".nebula_raster_mode"


def default_generic_fonts_for_platform(platform: str | None) -> dict[str, dict[str, str]]:
    """Return nested ``webkit.webprefs.fonts`` dict locked for target ``platform``."""
    plat = str(platform or "windows").strip().lower()
    if plat not in PLATFORM_GENERIC_FONTS:
        plat = "windows"
    families = PLATFORM_GENERIC_FONTS[plat]
    return {
        generic_key: {script_key: family_name for script_key in GENERIC_FONT_SCRIPT_KEYS}
        for generic_key, family_name in families.items()
    }


def _parse_bool_flag(raw: Any, *, default: bool = False) -> bool:
    """Parse profile boolean flags consistently from bool/int/string values."""
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, int):
        return raw != 0
    if isinstance(raw, str):
        stripped = raw.strip().lower()
        if not stripped:
            return default
        if stripped in ("0", "false", "no", "off"):
            return False
        if stripped in ("1", "true", "yes", "on"):
            return True
    return bool(raw)


def get_strict_software_raster_flags(
    enabled: Any,
    *,
    host_platform: str | None = None,
    env: Mapping[str, str] | None = None,
) -> list[str]:
    """Return OS-appropriate software-rasterization flags for cross-GPU pixel parity.

    - Windows (default): D3D11 WARP + ``--enable-unsafe-webgpu`` + unaccelerated 2D Canvas
      (fully compatible with DirectComposition, zero black screen, WebGL1/2 & WebGPU active,
      patch 011 spoofs GPU/WebGL/WebGPU cleanly, zero bad-flags banner). Setting
      ``NEBULA_WIN_STRICT_RASTER_BACKEND=swiftshader`` selects the ``--disable-gpu
      --disable-gpu-compositing`` SwiftShader fallback.
    - Linux: ANGLE SwiftShader + ``--disable-accelerated-2d-canvas`` + ``--disable-gpu-compositing``.
    - macOS: ``[]``.
    """
    if not _parse_bool_flag(enabled, default=False):
        return []
    plat = (host_platform or sys.platform).lower()
    if plat == "darwin":
        return []
    if plat.startswith("win") or plat in ("nt", "cygwin", "msys"):
        env_map = os.environ if env is None else env
        win_backend = str(env_map.get("NEBULA_WIN_STRICT_RASTER_BACKEND") or "").strip().lower()
        if win_backend == "swiftshader":
            return list(STRICT_SOFTWARE_RASTER_FLAGS_WINDOWS_SWIFTSHADER)
        return list(STRICT_SOFTWARE_RASTER_FLAGS_WINDOWS)
    return list(STRICT_SOFTWARE_RASTER_FLAGS_LINUX)


def clear_profile_gpu_caches(profile_dir: Path) -> list[str]:
    """Safely remove stale GPU/Dawn/GrShader cache directories inside ``profile_dir``.

    Prevents black screens or rendering glitches when switching a profile between
    physical GPU hardware acceleration and software rasterization (WARP / SwiftShader).
    Never removes Cookies, Preferences, Local Storage, IndexedDB, History, or Bookmarks.
    """
    root = Path(profile_dir)
    if not root.is_dir():
        return []
    removed: list[str] = []
    for parts in _PROFILE_GPU_CACHE_RELDIRS:
        target = root.joinpath(*parts)
        if not target.exists():
            continue
        try:
            if target.is_dir() and not target.is_symlink():
                shutil.rmtree(target)
                removed.append("/".join(parts))
        except OSError:
            pass
    return removed


def _sync_profile_raster_cache_state(
    profile_dir: Path,
    *,
    strict_software_raster: bool,
) -> list[str]:
    """Clear stale GPU shader caches on strict-raster startup or hardware<->software toggles."""
    root = Path(profile_dir)
    root.mkdir(parents=True, exist_ok=True)
    marker = root / _RASTER_MODE_MARKER
    desired = "software" if strict_software_raster else "hardware"
    previous: str | None = None
    try:
        if marker.is_file():
            previous = marker.read_text(encoding="utf-8").strip().lower() or None
    except OSError:
        previous = None

    removed: list[str] = []
    # Always purge stale hardware GPU/Graphite shader caches before launching in
    # strict software raster mode OR whenever transitioning back to hardware mode.
    if strict_software_raster or (previous is not None and previous != desired):
        removed = clear_profile_gpu_caches(root)

    if previous != desired:
        try:
            marker.write_text(desired + "\n", encoding="utf-8")
        except OSError:
            pass
    return removed


def parse_screen_resolution(raw: Any) -> tuple[int, int] | None:
    """Parse ``screen_resolution`` into ``(width, height)`` or ``None`` for ``'auto'``."""
    if raw is None:
        return None
    cleaned = str(raw).strip()
    if not cleaned or cleaned.lower() == "auto":
        return None
    match = _SCREEN_RES_RE.match(cleaned)
    if not match:
        raise ValueError(
            f"屏幕分辨率格式无效 (screen_resolution): {raw!r}，应为 'auto' 或 '宽x高'（如 1920x1080）"
        )
    w, h = int(match.group(1)), int(match.group(2))
    if not (800 <= w <= 7680 and 600 <= h <= 4320):
        raise ValueError(
            f"屏幕分辨率超出有效范围 (screen_resolution, 800..7680 x 600..4320): {raw!r}"
        )
    return w, h


def parse_device_scale_factor(raw: Any) -> str | None:
    """Parse ``device_scale_factor`` into a normalized string (0.5..4.0) or ``None`` for ``'auto'``."""
    if raw is None:
        return None
    if isinstance(raw, bool):
        raise ValueError(f"无效的屏幕缩放倍率 (device_scale_factor): {raw!r}")
    cleaned = str(raw).strip()
    if not cleaned or cleaned.lower() == "auto":
        return None
    try:
        val = float(cleaned)
    except ValueError as exc:
        raise ValueError(
            f"屏幕缩放倍率 (device_scale_factor) 必须为 'auto' 或 0.5–4.0 的数字: {raw!r}"
        ) from exc
    if not math.isfinite(val) or not (0.5 <= val <= 4.0):
        raise ValueError(f"屏幕缩放倍率超出有效范围 (device_scale_factor, 0.5–4.0): {raw!r}")
    return f"{val:g}"


def compute_spoofed_avail_size(width: int, height: int, platform: str) -> tuple[int, int]:
    """Compute spoofed ``availWidth x availHeight`` matching Chromium patch 016."""
    plat = str(platform or "windows").strip().lower()
    if plat == "macos":
        return width, max(400, height - 25 - 64)
    if plat == "linux":
        return width, max(400, height - 27)
    return width, max(400, height - 48)


def clamp_window_size_to_screen(
    window_size: str,
    screen_width: int,
    screen_height: int,
    platform: str,
) -> str:
    """Clamp ``--window-size`` inside spoofed ``availWidth x availHeight``."""
    avail_w, avail_h = compute_spoofed_avail_size(screen_width, screen_height, platform)
    match = _WINDOW_SIZE_RE.match(str(window_size or "").strip())
    if not match:
        return window_size
    win_w = int(match.group(1))
    win_h = int(match.group(2))
    clamped_w = max(320, min(win_w, avail_w))
    clamped_h = max(240, min(win_h, avail_h))
    return f"{clamped_w},{clamped_h}"


def _dir_has_font_files(directory: Path) -> bool:
    """Return True if ``directory`` exists and directly contains font files."""
    if not directory.is_dir():
        return False
    try:
        return any(
            child.is_file() and child.suffix.lower() in _FONT_FILE_SUFFIXES
            for child in directory.iterdir()
        )
    except OSError:
        return False


def resolve_fonts_root(chrome_exe: str | Path) -> Path | None:
    """Locate the bundled ``bin/fonts`` directory adjacent to ``chrome_exe``."""
    raw_path = Path(chrome_exe)
    resolved_exe = resolve_chromium_executable(raw_path)
    candidates: list[Path] = []
    for base in (resolved_exe, raw_path):
        for parent in base.parents:
            if parent.name.lower() == "bin":
                candidates.append(parent / "fonts")
                break
        if base.parent.parent != base.parent:
            candidates.append(base.parent.parent / "fonts")
    candidates.append(Path(__file__).resolve().parent / "bin" / "fonts")

    seen: set[Path] = set()
    for cand in candidates:
        try:
            norm = cand.resolve()
        except OSError:
            norm = cand
        if norm in seen:
            continue
        seen.add(norm)
        if norm.is_dir() and any(
            (norm / sub).is_dir() for sub in ("windows", "macos", "linux", "common")
        ):
            return norm
    return None


def collect_platform_font_dirs(fonts_root: Path | None, platform: str) -> list[Path]:
    """Return ordered font directories to inject for ``platform`` (target first, common second)."""
    if fonts_root is None or not fonts_root.is_dir():
        return []
    plat = str(platform or "").strip().lower()
    if plat not in ("windows", "macos", "linux"):
        return []
    dirs: list[Path] = []
    for sub in (plat, "common"):
        cand = fonts_root / sub
        if _dir_has_font_files(cand):
            dirs.append(cand.resolve())
    return dirs


def _write_linux_fontconfig(profile_dir: Path, font_dirs: list[Path]) -> Path | None:
    """Write an isolated per-profile Fontconfig XML file prioritizing ``font_dirs``."""
    if not sys.platform.startswith("linux") or not font_dirs:
        return None
    dir_entries = "\n".join(
        f"  <dir>{xml_escape(str(d))}</dir>" for d in font_dirs
    )
    xml_body = (
        '<?xml version="1.0"?>\n'
        '<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">\n'
        "<fontconfig>\n"
        f"{dir_entries}\n"
        '  <include ignore_missing="yes">/etc/fonts/fonts.conf</include>\n'
        "</fontconfig>\n"
    )
    fc_path = profile_dir / "fonts.conf"
    profile_dir.mkdir(parents=True, exist_ok=True)
    tmp_path = profile_dir / f".fonts.conf.{os.getpid()}.tmp"
    try:
        tmp_path.write_text(xml_body, encoding="utf-8")
        os.replace(tmp_path, fc_path)
        return fc_path
    except OSError:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        return None


def get_os_crypt_launch_flags(
    host_platform: str | None = None,
    env: Mapping[str, str] | None = None,
) -> list[str]:
    """Return unified deterministic OSCrypt launch flags for the current host OS.

    - macOS: ``--use-mock-keychain`` uses Chromium's ``FakeKeychainV2`` with constant
      ``"mock_password"`` (persistent across restarts/upgrades/re-signing and immune to
      Keychain ACL ``OSStatus -25337`` errors), unless ``NEBULA_MACOS_SYSTEM_KEYCHAIN=1``.
    - Linux: ``--password-store=basic`` uses deterministic ``"peanuts"`` without blocking
      on GNOME Keyring / KWallet, unless ``NEBULA_LINUX_SYSTEM_KEYRING=1``.
    - Windows / others: ``[]`` (native DPAPI).
    """
    plat = (host_platform or sys.platform).lower()
    env_map = os.environ if env is None else env
    if plat == "darwin":
        if str(env_map.get("NEBULA_MACOS_SYSTEM_KEYCHAIN") or "").strip() == "1":
            return []
        return ["--use-mock-keychain"]
    if plat.startswith("linux"):
        if str(env_map.get("NEBULA_LINUX_SYSTEM_KEYRING") or "").strip() == "1":
            return []
        return ["--password-store=basic"]
    return []


def _has_accessible_linux_dri_render_node(dri_dir: Path = Path("/dev/dri")) -> bool:
    """Return True if Linux ``/dev/dri`` exposes an accessible ``renderD*`` GPU node."""
    try:
        if not dri_dir.is_dir():
            return False
        for entry in dri_dir.iterdir():
            if entry.name.startswith("renderD") and os.access(entry, os.R_OK | os.W_OK):
                return True
    except OSError:
        return False
    return False


def get_linux_gpu_fallback_flags(
    host_platform: str | None = None,
    env: Mapping[str, str] | None = None,
    *,
    dri_dir: Path = Path("/dev/dri"),
) -> list[str]:
    """Return Linux WebGL/WebGPU fallback flags that preserve hardware priority safely.

    Chromium 137+/158 disables automatic SwiftShader WebGL fallback unless
    ``--enable-unsafe-swiftshader`` is enabled, and gates Linux WebGPU behind
    ``--enable-unsafe-webgpu`` (exempted from ``bad_flags_prompt.cc`` by patch 004).

    - Non-Linux hosts: ``[]``.
    - ``NEBULA_LINUX_DISABLE_SWIFTSHADER=1``: ``[]`` (explicit opt-out).
    - ``NEBULA_LINUX_FORCE_SWIFTSHADER=1`` or no accessible ``/dev/dri/renderD*`` node:
      ANGLE SwiftShader WebGL + Vulkan SwiftShader WebGPU flags.
    - Physical Linux host with an accessible ``/dev/dri/renderD*`` GPU node:
      ``["--enable-unsafe-swiftshader", "--enable-unsafe-webgpu"]`` (keeps hardware
      GPU #1 priority for smooth rendering/rAF while enabling WebGPU & safe fallback).
    """
    plat = (host_platform or sys.platform).lower()
    if not plat.startswith("linux"):
        return []
    env_map = os.environ if env is None else env
    if str(env_map.get("NEBULA_LINUX_DISABLE_SWIFTSHADER") or "").strip() == "1":
        return []
    force_sw = str(env_map.get("NEBULA_LINUX_FORCE_SWIFTSHADER") or "").strip() == "1"
    if force_sw or not _has_accessible_linux_dri_render_node(dri_dir):
        return [
            "--use-gl=angle",
            "--use-angle=swiftshader",
            "--enable-unsafe-swiftshader",
            "--enable-unsafe-webgpu",
            "--use-vulkan=swiftshader",
            "--use-webgpu-adapter=swiftshader",
        ]
    return [
        "--enable-unsafe-swiftshader",
        "--enable-unsafe-webgpu",
    ]


def get_linux_vulkan_icd_env(
    chrome_exe: str | Path,
    host_platform: str | None = None,
    env: Mapping[str, str] | None = None,
    *,
    dri_dir: Path = Path("/dev/dri"),
) -> dict[str, str]:
    """Return Linux SwiftShader Vulkan ICD env vars ONLY when software fallback is needed.

    Never overrides physical Vulkan hardware drivers when ``/dev/dri/renderD*`` is
    accessible unless explicitly forced via ``NEBULA_LINUX_FORCE_SWIFTSHADER=1`` or
    ``NEBULA_LINUX_FORCE_SWIFTSHADER_VK=1``.
    """
    plat = (host_platform or sys.platform).lower()
    if not plat.startswith("linux"):
        return {}
    env_map = os.environ if env is None else env
    if str(env_map.get("NEBULA_LINUX_DISABLE_SWIFTSHADER") or "").strip() == "1":
        return {}
    force_sw = (
        str(env_map.get("NEBULA_LINUX_FORCE_SWIFTSHADER") or "").strip() == "1"
        or str(env_map.get("NEBULA_LINUX_FORCE_SWIFTSHADER_VK") or "").strip() == "1"
    )
    if not force_sw and _has_accessible_linux_dri_render_node(dri_dir):
        return {}
    exe_dir = resolve_chromium_executable(chrome_exe).parent
    icd_path = exe_dir / "vk_swiftshader_icd.json"
    if not icd_path.is_file():
        return {}
    resolved = str(icd_path.resolve())
    out: dict[str, str] = {}
    if not str(env_map.get("VK_ICD_FILENAMES") or "").strip():
        out["VK_ICD_FILENAMES"] = resolved
    if not str(env_map.get("VK_DRIVER_FILES") or "").strip():
        out["VK_DRIVER_FILES"] = resolved
    return out


def resolve_chromium_executable(chrome_exe: str | Path) -> Path:
    """Resolve a Chromium executable path, unwrapping macOS ``*.app`` bundles if given."""
    path = Path(chrome_exe)
    if path.is_dir() and path.suffix.lower() == ".app":
        macos_dir = path / "Contents" / "MacOS"
        plist_path = path / "Contents" / "Info.plist"
        if plist_path.is_file():
            try:
                info = plistlib.loads(plist_path.read_bytes())
                bundle_exe = str(info.get("CFBundleExecutable") or "").strip()
                if bundle_exe:
                    candidate = macos_dir / bundle_exe
                    if candidate.is_file():
                        return candidate
            except Exception:
                pass
        for name in ("Chromium", "Google Chrome", "Chrome"):
            candidate = macos_dir / name
            if candidate.is_file():
                return candidate
        if macos_dir.is_dir():
            for child in sorted(macos_dir.iterdir()):
                if child.is_file() and not child.name.startswith("."):
                    return child
    return path


def _normalize_lang_parts(raw_lang: str | None) -> tuple[str, str, str]:
    """Normalize a BCP-47 language tag into ``(bcp47, accept_languages, posix_locale)``.

    Examples:
        ``"en-US"`` -> ``("en-US", "en-US,en", "en_US")``
        ``"ja-JP"`` -> ``("ja-JP", "ja-JP,ja", "ja_JP")``
        ``"en"``    -> ``("en-US", "en-US,en", "en_US")``
    """
    cleaned = str(raw_lang or "en-US").strip().replace("_", "-")
    if not cleaned:
        cleaned = "en-US"
    parts = [p for p in cleaned.split("-") if p]
    primary = parts[0].lower()
    if len(parts) >= 2:
        region = parts[1].upper() if len(parts[1]) == 2 else parts[1]
        bcp47 = f"{primary}-{region}"
        accept_languages = f"{bcp47},{primary}"
        posix_locale = f"{primary}_{region}"
    else:
        default_regions = {
            "en": "US",
            "ja": "JP",
            "ko": "KR",
            "de": "DE",
            "fr": "FR",
            "es": "ES",
            "it": "IT",
            "nl": "NL",
            "zh": "CN",
        }
        reg = default_regions.get(primary)
        if reg:
            bcp47 = f"{primary}-{reg}"
            accept_languages = f"{bcp47},{primary}"
            posix_locale = f"{primary}_{reg}"
        else:
            bcp47 = primary
            accept_languages = primary
            posix_locale = primary
    return bcp47, accept_languages, posix_locale


def _deep_merge_dict(target: dict[str, Any], updates: Mapping[str, Any]) -> bool:
    """Recursively merge ``updates`` into ``target`` without clobbering sibling keys."""
    changed = False
    for key, val in updates.items():
        if isinstance(val, Mapping):
            cur = target.get(key)
            if not isinstance(cur, dict):
                cur = {}
                target[key] = cur
                changed = True
            if _deep_merge_dict(cur, val):
                changed = True
        else:
            if target.get(key) != val:
                target[key] = val
                changed = True
    return changed


def _merge_json_file(path: Path, updates: Mapping[str, Any]) -> None:
    """Safely deep-merge nested dict keys into a Chromium JSON pref file atomically."""
    data: dict[str, Any] = {}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8-sig"))
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
            # Do not clobber a corrupt/locked file unexpectedly; still write valid prefs if unreadable
            return
    changed = _deep_merge_dict(data, updates)
    if not changed and path.is_file():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.{os.getpid()}.tmp"
    try:
        tmp_path.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp_path, path)
    except OSError:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass


def _clamp_saved_window_placement(
    prefs_path: Path,
    *,
    screen_dims: tuple[int, int] | None,
    platform: str,
) -> None:
    """Clamp oversized or maximized ``browser.window_placement`` inside spoofed screen bounds."""
    if screen_dims is None or not prefs_path.is_file():
        return
    try:
        data = json.loads(prefs_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
        return
    if not isinstance(data, dict):
        return
    browser_sec = data.get("browser")
    if not isinstance(browser_sec, dict):
        return
    placement = browser_sec.get("window_placement")
    if not isinstance(placement, dict):
        return

    avail_w, avail_h = compute_spoofed_avail_size(screen_dims[0], screen_dims[1], platform)
    changed = False

    if placement.get("maximized") is True:
        placement["maximized"] = False
        changed = True

    try:
        left = int(placement.get("left", 0))
        top = int(placement.get("top", 0))
        right = int(placement.get("right", avail_w))
        bottom = int(placement.get("bottom", avail_h))
    except (TypeError, ValueError):
        left, top, right, bottom = 0, 0, min(1366, avail_w), min(768, avail_h)
        changed = True

    cur_w = max(320, right - left)
    cur_h = max(240, bottom - top)
    new_w = min(cur_w, avail_w)
    new_h = min(cur_h, avail_h)
    new_left = max(0, min(left, max(0, avail_w - new_w)))
    new_top = max(0, min(top, max(0, avail_h - new_h)))
    new_right = new_left + new_w
    new_bottom = new_top + new_h

    if (left, top, right, bottom) != (new_left, new_top, new_right, new_bottom):
        placement["left"] = new_left
        placement["top"] = new_top
        placement["right"] = new_right
        placement["bottom"] = new_bottom
        changed = True

    if not changed:
        return

    tmp_path = prefs_path.parent / f".{prefs_path.name}.{os.getpid()}.tmp"
    try:
        tmp_path.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp_path, prefs_path)
    except OSError:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass


def _sync_profile_locale_prefs(
    profile_dir: Path,
    lang: str,
    *,
    platform: str | None = None,
    screen_dims: tuple[int, int] | None = None,
) -> None:
    """Persist target locale, locked generic font mappings, and window placement bounds.

    1. Writes ``intl.accept_languages`` / ``intl.selected_languages`` / ``app_locale`` so
       macOS/Windows/Linux hosts never leak host OS language into ``Accept-Language``.
    2. Locks ``webkit.webprefs.fonts.{standard,sansserif,serif,fixed}`` across
       ``Zyyy/Hans/Hant/Jpan/Kore`` per target ``platform`` so ``sans-serif`` never
       resolves to ``Arial`` on different Windows locales (preventing ``Arial`` font-probe
       loss and ``fontfp`` / ``hwid`` divergence across machines).
    3. Clamps any previously saved oversized/maximized ``browser.window_placement`` within
       the spoofed ``availWidth x availHeight`` when ``screen_dims`` is configured.
    """
    bcp47, accept_languages, _ = _normalize_lang_parts(lang)
    default_platform = "macos" if sys.platform == "darwin" else "windows"
    eff_platform = str(platform or default_platform).strip().lower() or default_platform
    prefs_path = profile_dir / "Default" / "Preferences"
    _merge_json_file(
        prefs_path,
        {
            "intl": {
                "accept_languages": accept_languages,
                "selected_languages": accept_languages,
            },
            "spellcheck": {
                "dictionaries": [bcp47],
            },
            "webkit": {
                "webprefs": {
                    "fonts": default_generic_fonts_for_platform(eff_platform),
                },
            },
        },
    )
    _clamp_saved_window_placement(
        prefs_path,
        screen_dims=screen_dims,
        platform=eff_platform,
    )
    _merge_json_file(
        profile_dir / "Local State",
        {
            "intl": {
                "app_locale": bcp47,
            },
        },
    )


def _resolve_macos_bundle_id(exe_path: Path) -> str | None:
    """Return ``CFBundleIdentifier`` for an enclosing macOS ``*.app`` bundle, if any."""
    for parent in exe_path.parents:
        if parent.suffix.lower() == ".app":
            plist_path = parent / "Contents" / "Info.plist"
            if plist_path.is_file():
                try:
                    info = plistlib.loads(plist_path.read_bytes())
                    bid = str(info.get("CFBundleIdentifier") or "").strip()
                    if bid:
                        return bid
                except Exception:
                    return None
            break
    return None


def _apply_macos_bundle_locale(exe_path: Path, lang: str) -> None:
    """Legacy opt-in helper to align macOS Cocoa ``AppleLanguages`` & ``AppleLocale``.

    Now legacy opt-in only (via ``NEBULA_LEGACY_MACOS_PLIST_LOCALE=1``) because
    custom patch 029 handles per-process ``--lang`` isolation natively on macOS
    without mutating the shared ``org.chromium.Chromium`` plist domain across
    concurrent multi-language profiles. Retained for direct tests and older
    binaries built without patch 029.
    """
    if sys.platform != "darwin":
        return
    bundle_id = _resolve_macos_bundle_id(exe_path)
    if not bundle_id:
        return
    bcp47, accept_languages, posix_locale = _normalize_lang_parts(lang)
    langs = [x.strip() for x in accept_languages.split(",") if x.strip()] or [bcp47]
    try:
        subprocess.run(
            ["defaults", "write", bundle_id, "AppleLanguages", "-array", *langs],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3.0,
            check=False,
        )
        subprocess.run(
            ["defaults", "write", bundle_id, "AppleLocale", "-string", posix_locale],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3.0,
            check=False,
        )
    except Exception:
        pass


def _build_child_env(
    lang: str,
    tz: str,
    *,
    chrome_exe: str | Path | None = None,
    host_platform: str | None = None,
    base_env: Mapping[str, str] | None = None,
    dri_dir: Path = Path("/dev/dri"),
) -> dict[str, str] | None:
    """Return per-process locale/timezone/Vulkan-ICD environment overrides on POSIX hosts."""
    plat = (host_platform or sys.platform).lower()
    if (host_platform is None and os.name == "nt") or plat.startswith("win"):
        return None
    bcp47, _, posix_locale = _normalize_lang_parts(lang)
    env = dict(os.environ if base_env is None else base_env)
    utf8_locale = f"{posix_locale}.UTF-8"
    env["LANG"] = utf8_locale
    env["LC_ALL"] = utf8_locale
    env["LC_MESSAGES"] = utf8_locale
    env["LANGUAGE"] = bcp47
    if tz:
        env["TZ"] = tz
    if chrome_exe is not None:
        vk_env = get_linux_vulkan_icd_env(
            chrome_exe, host_platform=plat, env=env, dri_dir=dri_dir
        )
        env.update(vk_env)
    return env


def _ensure_posix_executable(exe_path: Path) -> None:
    """Ensure ``exe_path`` has execute permission and no macOS quarantine block."""
    if os.name == "nt" or not exe_path.is_file():
        return
    if sys.platform == "darwin":
        # Strip com.apple.quarantine on Chromium.app bundle (if inside one) or binary
        target = exe_path
        for parent in exe_path.parents:
            if parent.suffix.lower() == ".app":
                target = parent
                break
        try:
            subprocess.run(
                ["xattr", "-cr", str(target)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10.0,
                check=False,
            )
        except Exception:
            pass
    if os.access(exe_path, os.X_OK):
        return
    try:
        os.chmod(exe_path, exe_path.stat().st_mode | 0o755)
    except OSError as exc:
        raise PermissionError(
            f"Chromium 可执行文件缺少执行权限 ({exe_path})，请运行: chmod +x {exe_path}"
        ) from exc


def _send_wm_close_to_pid(pid: int) -> int:
    """Post ``WM_CLOSE`` to all top-level windows belonging to ``pid`` on Windows.

    Returns the number of windows signaled.
    """
    if os.name != "nt" or wintypes is None:
        return 0
    try:
        user32 = ctypes.windll.user32
    except AttributeError:
        return 0

    signaled = 0
    enum_proc_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _callback(hwnd: int, _lparam: int) -> bool:
        nonlocal signaled
        win_pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(win_pid))
        if win_pid.value == pid and user32.IsWindowVisible(hwnd):
            user32.PostMessageW(hwnd, _WM_CLOSE, 0, 0)
            signaled += 1
        return True

    user32.EnumWindows(enum_proc_type(_callback), 0)
    return signaled


def _focus_window_by_pid(pid: int) -> bool:
    """Best-effort restore and bring a running Chromium window to the foreground."""
    if sys.platform == "darwin":
        script = (
            'tell application "System Events" to '
            f"set frontmost of (first process whose unix id is {int(pid)}) to true"
        )
        try:
            res = subprocess.run(
                ["osascript", "-e", script],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3.0,
                check=False,
            )
            return res.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    if os.name != "nt" or wintypes is None:
        return False
    try:
        user32 = ctypes.windll.user32
    except AttributeError:
        return False

    focused = False
    enum_proc_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _callback(hwnd: int, _lparam: int) -> bool:
        nonlocal focused
        win_pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(win_pid))
        if win_pid.value == pid and user32.IsWindowVisible(hwnd):
            if user32.IsIconic(hwnd):
                user32.ShowWindow(hwnd, _SW_RESTORE)
            user32.SetForegroundWindow(hwnd)
            focused = True
            return False
        return True

    user32.EnumWindows(enum_proc_type(_callback), 0)
    return focused


def _taskkill(pid: int, *, force: bool = False) -> None:
    """Invoke Windows ``taskkill`` hidden (no console flash)."""
    if os.name != "nt":
        return
    cmd = ["taskkill", "/PID", str(pid)]
    if force:
        cmd.extend(["/T", "/F"])
    try:
        subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=_CREATE_NO_WINDOW,
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def _parse_positive_int(
    value: Any,
    field_name: str,
    *,
    max_val: int | None = None,
) -> int:
    """Parse and validate that ``value`` is a strictly positive integer.

    Protects upstream ``fingerprint-chromium`` patches (which call ``std::stoul``
    / ``std::stoull`` on CLI flags) against zero, negative, or non-integer values.
    """
    if isinstance(value, bool):
        raise ValueError(f"{field_name} 必须为正整数: {value!r}")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            raise ValueError(f"{field_name} 必须为正整数: {value!r}")
        try:
            parsed = int(stripped)
        except ValueError as exc:
            raise ValueError(f"{field_name} 必须为正整数: {value!r}") from exc
    else:
        raise ValueError(f"{field_name} 必须为正整数: {value!r}")

    if parsed <= 0 or (max_val is not None and parsed > max_val):
        bound = f"1-{max_val}" if max_val is not None else "> 0"
        raise ValueError(f"{field_name} 超出有效范围 ({bound}): {value!r}")
    return parsed


def _allocate_loopback_port() -> int:
    """Allocate an ephemeral free TCP port bound to ``127.0.0.1``."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _validate_start_url(start_url: str | None) -> str | None:
    """Validate optional browser start URL (allow only ``about:blank`` or ``https://``)."""
    if start_url is None:
        return None
    cleaned = str(start_url).strip()
    if not cleaned:
        return None
    if cleaned == "about:blank" or cleaned.lower().startswith("https://"):
        if any(ch in cleaned for ch in ("\r", "\n", "\x00")):
            raise ValueError("启动 URL 包含非法控制字符")
        return cleaned
    raise ValueError(f"不支持的浏览器启动 URL（仅允许 about:blank 或 https://）: {cleaned!r}")


class BrowserLauncher:
    """Launches and manages isolated fingerprint-chromium instances."""

    def __init__(self, chrome_exe: str | Path, vault_root: str | Path) -> None:
        self.chrome_exe = Path(chrome_exe)
        self.vault_root = Path(vault_root)
        self.profiles_dir = self.vault_root / "profiles"
        self._lock = threading.RLock()
        self._running: dict[int, dict[str, Any]] = {}

    def resolve_executable(self) -> Path:
        """Resolve the actual Chromium executable (unwrapping macOS ``.app`` bundles)."""
        return resolve_chromium_executable(self.chrome_exe)

    def resolve_fonts_root(self) -> Path | None:
        """Locate the bundled three-OS font pack root (``bin/fonts``), if present."""
        return resolve_fonts_root(self.chrome_exe)

    def binary_exists(self) -> bool:
        """Return True if the configured Chromium executable exists on disk."""
        return self.resolve_executable().is_file()

    def resolve_webdriver(self) -> Path | None:
        """Locate bundled ``chromedriver`` alongside Chromium if available."""
        exe = self.resolve_executable()
        names = ("chromedriver.exe", "chromedriver") if os.name == "nt" else ("chromedriver",)
        search_dirs = [exe.parent, self.chrome_exe.parent]
        for d in search_dirs:
            for name in names:
                cand = d / name
                if cand.is_file():
                    return cand.resolve()
        return None

    @staticmethod
    def query_cdp_version(cdp_port: int, timeout: float = 5.0) -> dict[str, Any]:
        """Poll ``http://127.0.0.1:<cdp_port>/json/version`` until DevTools is ready."""
        url = f"http://127.0.0.1:{int(cdp_port)}/json/version"
        deadline = time.monotonic() + max(0.2, float(timeout))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        while True:
            try:
                req = urllib.request.Request(url, headers={"Accept": "application/json"})
                with opener.open(req, timeout=0.6) as resp:
                    raw = resp.read().decode("utf-8", errors="replace")
                    parsed = json.loads(raw)
                    if isinstance(parsed, dict) and parsed.get("webSocketDebuggerUrl"):
                        return {
                            "ws_endpoint": str(parsed["webSocketDebuggerUrl"]),
                            "browser_version": str(parsed.get("Browser") or ""),
                            "protocol_version": str(parsed.get("Protocol-Version") or ""),
                        }
            except Exception:
                pass
            if time.monotonic() >= deadline:
                break
            time.sleep(0.12)
        return {}

    def build_launch_args(
        self,
        profile: dict[str, Any],
        *,
        cdp_port: int | None = None,
        start_url: str | None = None,
        direct_mode: bool = False,
        headless: bool = False,
    ) -> list[str]:
        """Assemble strict anti-leak Chromium launch arguments for ``profile``.

        Enforces all flags mandated by Security Red Line #7 without requiring
        any third-party browser extensions, includes ``--fingerprint-brand=chrome``
        so ``Sec-CH-UA`` advertises Google Chrome (never passing
        ``--fingerprint-brand-version``), and validates numeric flags are
        strictly positive integers.
        """
        code = str(profile.get("code") or "").strip()
        if not code:
            raise ValueError("环境缺少编号 (code)")

        local_port: int | None = None
        if not direct_mode:
            raw_local_port = profile.get("local_port")
            if raw_local_port is None:
                raise ValueError(f"环境 {code} 未分配本地代理端口 (local_port)，禁止直连启动")
            local_port = _parse_positive_int(raw_local_port, "local_port", max_val=65535)

        raw_seed = profile.get("fingerprint_seed")
        if raw_seed is None:
            raise ValueError(f"环境 {code} 缺少永久指纹种子 (fingerprint_seed)")
        fingerprint_seed = _parse_positive_int(raw_seed, "fingerprint_seed")

        raw_cpu_cores = profile.get("cpu_cores")
        if raw_cpu_cores is None or (isinstance(raw_cpu_cores, str) and not raw_cpu_cores.strip()):
            cpu_cores = 8
        else:
            cpu_cores = _parse_positive_int(raw_cpu_cores, "cpu_cores", max_val=96)

        raw_brand = str(profile.get("browser_brand") or "chrome").strip().lower() or "chrome"
        if raw_brand not in ALLOWED_BROWSER_BRANDS:
            raise ValueError(
                f"不支持的浏览器标识 (browser_brand): {raw_brand!r}，"
                f"允许值: {', '.join(sorted(ALLOWED_BROWSER_BRANDS))}"
            )
        brand_version = str(profile.get("brand_version") or "").strip()

        target_dir = self.profiles_dir / code
        if not target_dir.is_absolute():
            target_dir = target_dir.resolve()
        user_data_dir = target_dir.as_posix()
        default_platform = "macos" if sys.platform == "darwin" else "windows"
        platform = str(profile.get("platform") or default_platform).strip().lower() or default_platform
        tz = str(profile.get("timezone") or "America/Los_Angeles").strip() or "America/Los_Angeles"
        lang = str(profile.get("lang") or "en-US").strip() or "en-US"
        window_size = str(profile.get("window_size") or "1366,768").strip() or "1366,768"
        screen_dims = parse_screen_resolution(profile.get("screen_resolution"))
        dpr_str = parse_device_scale_factor(profile.get("device_scale_factor"))
        if screen_dims is not None:
            window_size = clamp_window_size_to_screen(
                window_size, screen_dims[0], screen_dims[1], platform
            )

        exe_path = self.resolve_executable()
        args = [
            str(exe_path),
            f"--user-data-dir={user_data_dir}",
            "--profile-directory=Default",
            f"--fingerprint={fingerprint_seed}",
            f"--fingerprint-brand={raw_brand}",
            f"--fingerprint-platform={platform}",
            f"--fingerprint-hardware-concurrency={cpu_cores}",
            f"--timezone={tz}",
            f"--lang={lang}",
            f"--window-size={window_size}",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        ]
        if screen_dims is not None:
            args.extend(
                [
                    f"--fingerprint-screen-width={screen_dims[0]}",
                    f"--fingerprint-screen-height={screen_dims[1]}",
                ]
            )
        if dpr_str is not None:
            args.extend(
                [
                    f"--fingerprint-device-scale-factor={dpr_str}",
                    f"--force-device-scale-factor={dpr_str}",
                ]
            )
        if not direct_mode and local_port is not None:
            args.extend(
                [
                    f"--proxy-server=socks5://127.0.0.1:{local_port}",
                    "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
                ]
            )
        args.extend(
            [
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-mode",
            ]
        )
        args.extend(get_os_crypt_launch_flags())
        args.extend(get_linux_gpu_fallback_flags())
        for sw_flag in get_strict_software_raster_flags(
            profile.get("strict_software_raster", False)
        ):
            if sw_flag not in args:
                args.append(sw_flag)

        raw_color_scheme = str(profile.get("color_scheme") or "auto").strip().lower() or "auto"
        if raw_color_scheme not in ALLOWED_COLOR_SCHEMES:
            raise ValueError(
                f"不支持的页面主题模式 (color_scheme): {raw_color_scheme!r}，"
                f"允许值: {', '.join(sorted(ALLOWED_COLOR_SCHEMES))}"
            )
        if raw_color_scheme == "dark":
            args.extend(["--force-dark-mode", "--blink-settings=preferredColorScheme=0"])
        elif raw_color_scheme == "light":
            args.append("--blink-settings=preferredColorScheme=1")

        effective_brand_version = brand_version or DEFAULT_BRAND_VERSIONS.get(raw_brand, "")
        if effective_brand_version:
            args.append(f"--fingerprint-brand-version={effective_brand_version}")

        refresh_rate = profile.get("refresh_rate")
        if refresh_rate is not None and not (isinstance(refresh_rate, str) and not refresh_rate.strip()):
            validated_rr = _parse_positive_int(refresh_rate, "refresh_rate")
            args.append(f"--fingerprint-refresh-rate={validated_rr}")

        raw_disable_noise = profile.get("disable_canvas_audio_noise", False)
        if raw_disable_noise is None:
            disable_noise = False
        elif isinstance(raw_disable_noise, str):
            stripped = raw_disable_noise.strip().lower()
            disable_noise = bool(stripped) and stripped not in ("0", "false", "no", "off")
        else:
            disable_noise = bool(raw_disable_noise)
        if disable_noise:
            args.append("--disable-spoofing=canvas,audio")

        font_dirs = collect_platform_font_dirs(self.resolve_fonts_root(), platform)
        if font_dirs:
            args.append(f"--fingerprint-font-dir={'|'.join(str(d) for d in font_dirs)}")

        if headless:
            args.append("--headless=new")

        if cdp_port is not None:
            validated_cdp = _parse_positive_int(cdp_port, "cdp_port", max_val=65535)
            args.extend(
                [
                    "--remote-debugging-address=127.0.0.1",
                    f"--remote-debugging-port={validated_cdp}",
                    f"--remote-allow-origins=http://127.0.0.1:{validated_cdp}",
                ]
            )

        validated_url = _validate_start_url(start_url)
        if validated_url:
            args.append(validated_url)

        return args

    def _prune_exited(self) -> None:
        """Remove tracked entries whose Chromium process has already terminated."""
        exited_ids = [
            pid_key
            for pid_key, info in self._running.items()
            if info["process"].poll() is not None
        ]
        for pid_key in exited_ids:
            self._running.pop(pid_key, None)

    def get_running_map(self) -> dict[int, dict[str, Any]]:
        """Return ``{profile_id: {"pid": int, "code": str, "started_at": str, ...}}``."""
        with self._lock:
            self._prune_exited()
            out: dict[int, dict[str, Any]] = {}
            for profile_id, info in self._running.items():
                entry: dict[str, Any] = {
                    "pid": int(info["pid"]),
                    "code": str(info["code"]),
                    "started_at": str(info["started_at"]),
                }
                if info.get("cdp_port") is not None:
                    entry["cdp_port"] = int(info["cdp_port"])
                out[profile_id] = entry
            return out

    def get_running_info(self, profile_id: int) -> dict[str, Any] | None:
        """Return live process metadata for ``profile_id`` if running, else None."""
        with self._lock:
            self._prune_exited()
            info = self._running.get(int(profile_id))
            if info is None:
                return None
            res: dict[str, Any] = {
                "profile_id": int(profile_id),
                "pid": int(info["pid"]),
                "code": str(info["code"]),
                "started_at": str(info["started_at"]),
            }
            if info.get("cdp_port") is not None:
                res["cdp_port"] = int(info["cdp_port"])
            return res

    def is_running(self, profile_id: int) -> bool:
        """Return True if ``profile_id`` currently has a live browser process."""
        with self._lock:
            self._prune_exited()
            return int(profile_id) in self._running

    def launch(
        self,
        profile: dict[str, Any],
        *,
        start_url: str | None = None,
        direct_mode: bool = False,
    ) -> dict[str, Any]:
        """Launch Chromium for ``profile`` or bring an existing instance to front."""
        return self._launch_internal(
            profile,
            cdp_port=None,
            start_url=start_url,
            reject_if_running=False,
            direct_mode=direct_mode,
        )

    def launch_with_cdp(
        self,
        profile: dict[str, Any],
        *,
        start_url: str = "about:blank",
        direct_mode: bool = False,
    ) -> dict[str, Any]:
        """Launch Chromium with an ephemeral loopback-only CDP port for Mod automation."""
        cdp_port = _allocate_loopback_port()
        return self._launch_internal(
            profile,
            cdp_port=cdp_port,
            start_url=start_url,
            reject_if_running=True,
            direct_mode=direct_mode,
        )

    def launch_automation(
        self,
        profile: dict[str, Any],
        *,
        cdp: bool = True,
        headless: bool = False,
        start_url: str | None = None,
        direct_mode: bool = False,
        restart_for_cdp: bool = False,
    ) -> dict[str, Any]:
        """Launch or attach to ``profile`` for Local HTTP API automation."""
        if "id" not in profile or profile["id"] is None:
            raise ValueError("profile 缺少 id 字段")
        profile_id = int(profile["id"])

        with self._lock:
            self._prune_exited()
            existing = self._running.get(profile_id)
            if existing is not None:
                existing_cdp = existing.get("cdp_port")
                if not cdp or existing_cdp is not None:
                    res: dict[str, Any] = {
                        "launched": False,
                        "already_running": True,
                        "profile_id": profile_id,
                        "pid": int(existing["pid"]),
                        "code": str(existing["code"]),
                        "started_at": str(existing["started_at"]),
                    }
                    if existing_cdp is not None:
                        res["cdp_port"] = int(existing_cdp)
                    return res
                if not restart_for_cdp:
                    raise RuntimeError(
                        f"环境 {profile.get('code') or profile_id} 已在无调试端口模式下运行；"
                        "请先关闭该窗口，或在请求中传入 restart_for_cdp=true 自动重启并开启 CDP"
                    )

        if restart_for_cdp:
            self.stop(profile_id)

        allocated_cdp = _allocate_loopback_port() if cdp else None
        return self._launch_internal(
            profile,
            cdp_port=allocated_cdp,
            start_url=start_url,
            reject_if_running=False,
            direct_mode=direct_mode,
            headless=headless,
        )

    def _launch_internal(
        self,
        profile: dict[str, Any],
        *,
        cdp_port: int | None,
        start_url: str | None,
        reject_if_running: bool,
        direct_mode: bool = False,
        headless: bool = False,
    ) -> dict[str, Any]:
        if "id" not in profile or profile["id"] is None:
            raise ValueError("profile 缺少 id 字段")
        profile_id = int(profile["id"])

        with self._lock:
            self._prune_exited()
            if profile_id in self._running:
                existing = self._running[profile_id]
                if reject_if_running:
                    raise RuntimeError(
                        f"环境 {profile.get('code') or profile_id} 正在运行中，请先关闭后再执行注入上号"
                    )
                if bool(existing.get("direct_mode", False)) != bool(direct_mode):
                    cur_mode = "本机直连(裸连)" if existing.get("direct_mode") else "专属代理"
                    req_mode = "本机直连(裸连)" if direct_mode else "专属代理"
                    raise RuntimeError(
                        f"环境 {profile.get('code') or profile_id} 当前正在以「{cur_mode}」模式运行，"
                        f"无法直接切换为「{req_mode}」模式；请先关闭该窗口再重新打开"
                    )
                _focus_window_by_pid(int(existing["pid"]))
                res_existing: dict[str, Any] = {
                    "launched": False,
                    "already_running": True,
                    "profile_id": profile_id,
                    "pid": int(existing["pid"]),
                    "code": str(existing["code"]),
                    "started_at": str(existing["started_at"]),
                }
                if existing.get("cdp_port") is not None:
                    res_existing["cdp_port"] = int(existing["cdp_port"])
                return res_existing

            exe_path = self.resolve_executable()
            if not exe_path.is_file():
                raise FileNotFoundError(f"未找到 Chromium 可执行文件: {self.chrome_exe}")

            _ensure_posix_executable(exe_path)
            args = self.build_launch_args(
                profile,
                cdp_port=cdp_port,
                start_url=start_url,
                direct_mode=direct_mode,
                headless=headless,
            )
            code = str(profile["code"]).strip()
            profile_dir = self.profiles_dir / code
            profile_dir.mkdir(parents=True, exist_ok=True)

            lang = str(profile.get("lang") or "en-US").strip() or "en-US"
            tz = str(profile.get("timezone") or "America/Los_Angeles").strip() or "America/Los_Angeles"
            default_platform = "macos" if sys.platform == "darwin" else "windows"
            target_platform = (
                str(profile.get("platform") or default_platform).strip().lower()
                or default_platform
            )
            screen_dims = parse_screen_resolution(profile.get("screen_resolution"))
            _sync_profile_locale_prefs(
                profile_dir,
                lang,
                platform=target_platform,
                screen_dims=screen_dims,
            )
            _sync_profile_raster_cache_state(
                profile_dir,
                strict_software_raster=_parse_bool_flag(
                    profile.get("strict_software_raster", False),
                    default=False,
                ),
            )
            # Patch 029 provides per-process --lang isolation natively on macOS;
            # avoid mutating the shared org.chromium.Chromium plist domain across
            # concurrent multi-language profiles unless explicitly requested.
            if os.environ.get("NEBULA_LEGACY_MACOS_PLIST_LOCALE") == "1":
                _apply_macos_bundle_locale(exe_path, lang)

            popen_kwargs: dict[str, Any] = {
                "cwd": str(exe_path.parent),
            }
            if os.name != "nt":
                popen_kwargs["start_new_session"] = True
                child_env = _build_child_env(lang, tz, chrome_exe=exe_path)
                font_dirs = collect_platform_font_dirs(
                    self.resolve_fonts_root(), target_platform
                )
                fc_path = _write_linux_fontconfig(profile_dir, font_dirs)
                if fc_path is not None and child_env is not None:
                    child_env["FONTCONFIG_FILE"] = str(fc_path)
                if child_env is not None:
                    popen_kwargs["env"] = child_env

            proc = subprocess.Popen(args, **popen_kwargs)
            started_at = datetime.now(timezone.utc).isoformat()
            self._running[profile_id] = {
                "process": proc,
                "pid": proc.pid,
                "code": code,
                "started_at": started_at,
                "cdp_port": cdp_port,
                "direct_mode": bool(direct_mode),
            }
            result: dict[str, Any] = {
                "launched": True,
                "already_running": False,
                "profile_id": profile_id,
                "pid": proc.pid,
                "code": code,
                "started_at": started_at,
            }
            if cdp_port is not None:
                result["cdp_port"] = cdp_port
            return result

    @staticmethod
    def _signal_graceful_close(proc: subprocess.Popen[Any]) -> None:
        """Send a non-destructive close request so Chromium flushes SQLite DBs."""
        if proc.poll() is not None:
            return
        if os.name == "nt":
            signaled = _send_wm_close_to_pid(proc.pid)
            if signaled == 0:
                _taskkill(proc.pid, force=False)
        else:
            try:
                proc.terminate()
            except OSError:
                pass

    @staticmethod
    def _force_kill(proc: subprocess.Popen[Any]) -> None:
        """Force-terminate an unresponsive browser process tree."""
        if proc.poll() is not None:
            return
        if os.name == "nt":
            _taskkill(proc.pid, force=True)
        elif hasattr(os, "killpg"):
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=3.0)
        except (subprocess.TimeoutExpired, OSError):
            pass

    def stop(self, profile_id: int, timeout: float = 8.0) -> dict[str, Any]:
        """Gracefully close a single profile's browser, force-killing on timeout."""
        pid_key = int(profile_id)
        with self._lock:
            self._prune_exited()
            info = self._running.pop(pid_key, None)

        if info is None:
            return {
                "stopped": True,
                "was_running": False,
                "forced": False,
                "profile_id": pid_key,
                "pid": None,
            }

        proc: subprocess.Popen[Any] = info["process"]
        pid = int(info["pid"])
        code = str(info["code"])
        forced = False

        if proc.poll() is None:
            self._signal_graceful_close(proc)
            try:
                proc.wait(timeout=max(0.1, float(timeout)))
            except subprocess.TimeoutExpired:
                forced = True
                self._force_kill(proc)

        return {
            "stopped": True,
            "was_running": True,
            "forced": forced,
            "profile_id": pid_key,
            "pid": pid,
            "code": code,
        }

    def stop_all(self, timeout: float = 8.0) -> dict[str, Any]:
        """Gracefully close all running browser instances in parallel."""
        with self._lock:
            self._prune_exited()
            items = list(self._running.items())
            self._running.clear()

        if not items:
            return {"stopped_count": 0, "forced_count": 0, "results": []}

        for _profile_id, info in items:
            self._signal_graceful_close(info["process"])

        deadline = time.monotonic() + max(0.1, float(timeout))
        results: list[dict[str, Any]] = []

        for profile_id, info in items:
            proc: subprocess.Popen[Any] = info["process"]
            pid = int(info["pid"])
            code = str(info["code"])
            forced = False

            if proc.poll() is None:
                remaining = deadline - time.monotonic()
                if remaining > 0:
                    try:
                        proc.wait(timeout=remaining)
                    except subprocess.TimeoutExpired:
                        pass
                if proc.poll() is None:
                    forced = True
                    self._force_kill(proc)

            results.append(
                {
                    "stopped": True,
                    "was_running": True,
                    "forced": forced,
                    "profile_id": int(profile_id),
                    "pid": pid,
                    "code": code,
                }
            )

        return {
            "stopped_count": len(results),
            "forced_count": sum(1 for r in results if r["forced"]),
            "results": results,
        }


__all__ = [
    "ALLOWED_COLOR_SCHEMES",
    "BrowserLauncher",
    "clamp_window_size_to_screen",
    "compute_spoofed_avail_size",
    "get_linux_gpu_fallback_flags",
    "get_linux_vulkan_icd_env",
    "get_os_crypt_launch_flags",
    "parse_device_scale_factor",
    "parse_screen_resolution",
    "resolve_chromium_executable",
]
