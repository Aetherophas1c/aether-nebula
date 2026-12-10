"""Comprehensive unit and simulation tests for Aether Nebula v1.4.1 cross-machine parity.

Covers all 5 v1.4.1 fixes:
1. Locked Chrome default generic font mappings (``webkit.webprefs.fonts``) across platforms
   and preservation through ``.nebula`` transfer & cloud sync.
2. Synchronized ``--force-device-scale-factor`` with ``--fingerprint-device-scale-factor``,
   ``browser.window_placement`` clamping, and patch 016 browser/Win32 max-size invariants.
3. Patch 017 decoupling of default ``48000 Hz`` AudioContext sample rate from pure mode
   (``--disable-spoofing=canvas,audio``), skipping only on explicit ``audio_samplerate``.
4. Patch 013 high-refresh rAF throttling algorithm simulation across 60/75/120/144/165/240/278 Hz
   displays converging to 60 Hz with low jitter, strict monotonicity, and zero future timestamps,
   plus default ``refresh_rate=60`` on new profiles and legacy unset warnings.
5. Optional ``strict_software_raster`` ("跨机严格同像素模式") switch across SQLite migration,
   launcher flag assembly/deduplication, API, ``.nebula`` export/import, cloud sync, MCP, and UI.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import random
import re
import sqlite3
import statistics
from typing import Any
from unittest.mock import patch

import pytest

from PrivateBrowserManager.api import ManagerAPI
import PrivateBrowserManager.browser_launcher as bl
from PrivateBrowserManager.browser_launcher import (
    BrowserLauncher,
    GENERIC_FONT_SCRIPT_KEYS,
    PLATFORM_GENERIC_FONTS,
    STRICT_SOFTWARE_RASTER_FLAGS,
    STRICT_SOFTWARE_RASTER_FLAGS_LINUX,
    STRICT_SOFTWARE_RASTER_FLAGS_WINDOWS,
    STRICT_SOFTWARE_RASTER_FLAGS_WINDOWS_SWIFTSHADER,
    _sync_profile_locale_prefs,
    _sync_profile_raster_cache_state,
    clear_profile_gpu_caches,
    default_generic_fonts_for_platform,
    get_strict_software_raster_flags,
)
from PrivateBrowserManager.db import VaultDB
from PrivateBrowserManager.mcp_server import NebulaMCPServer
from PrivateBrowserManager.profile_transfer import (
    export_profile_bundle,
    extract_profile_bundle,
    inspect_profile_bundle,
    sanitize_preferences_bytes,
)


REPO_ROOT = Path(__file__).resolve().parents[2]


def _require_patch_dir() -> Path:
    env_dir = os.environ.get("AETHER_CORE_PATCHES_DIR", "").strip()
    candidates = [Path(env_dir)] if env_dir else []
    candidates.extend([
        REPO_ROOT.parent / "aether-nebula-core" / "chromium-patches" / "v158",
        REPO_ROOT / "chromium-patches" / "v158",
    ])
    for cand in candidates:
        if (cand / "series").is_file():
            return cand
    pytest.skip("Private v1.5.0 Chromium core patches are closed-source and absent in public checkout")


def _sample_profile(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": 1,
        "code": "P-001",
        "name": "Parity Test",
        "local_port": 10001,
        "fingerprint_seed": 22334455,
        "browser_brand": "chrome",
        "brand_version": "",
        "platform": "windows",
        "cpu_cores": 8,
        "memory_gb": 8,
        "timezone": "America/Los_Angeles",
        "lang": "en-US",
        "window_size": "1366,768",
        "screen_resolution": "1920x1080",
        "device_scale_factor": "1",
        "color_scheme": "light",
        "refresh_rate": 60,
        "disable_canvas_audio_noise": 0,
        "strict_software_raster": 0,
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# 1. Locked Generic Font Mappings (webkit.webprefs.fonts)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("platform", ["windows", "macos", "linux"])
def test_default_generic_fonts_cover_all_scripts_and_avoid_arial_collision(platform: str) -> None:
    fonts = default_generic_fonts_for_platform(platform)
    assert set(fonts.keys()) == {"standard", "sansserif", "serif", "fixed"}
    for generic_key, script_map in fonts.items():
        assert set(script_map.keys()) == set(GENERIC_FONT_SCRIPT_KEYS)
        for script_key, family in script_map.items():
            assert isinstance(family, str) and family.strip()
            if generic_key == "sansserif":
                assert family.lower() != "arial", (
                    f"{platform} sansserif[{script_key}] must never resolve to Arial"
                )


def test_generic_font_families_are_whitelisted_in_patch_008() -> None:
    patch_dir = _require_patch_dir()
    p008_text = (patch_dir / "008-font-whitelist-and-platform-isolation.patch").read_text(
        encoding="utf-8"
    ).lower()
    for plat, fam_map in PLATFORM_GENERIC_FONTS.items():
        for fam in fam_map.values():
            assert f'"{fam.lower()}"' in p008_text, (
                f"Locked {plat} generic font {fam!r} missing from patch 008 allowlist"
            )


def test_sync_profile_locale_prefs_injects_fonts_without_clobbering_siblings(
    tmp_path: Path,
) -> None:
    profile_dir = tmp_path / "P-001"
    prefs_path = profile_dir / "Default" / "Preferences"
    prefs_path.parent.mkdir(parents=True, exist_ok=True)
    prefs_path.write_text(
        json.dumps(
            {
                "browser": {"show_home_button": True},
                "webkit": {"webprefs": {"default_font_size": 16}},
                "download": {"default_directory": "C:\\Users\\Alice\\Downloads"},
            }
        ),
        encoding="utf-8",
    )

    for lang in ("zh-CN", "en-US", "ja-JP"):
        _sync_profile_locale_prefs(profile_dir, lang, platform="windows")
        prefs = json.loads(prefs_path.read_text(encoding="utf-8"))
        # Sibling keys preserved
        assert prefs["browser"]["show_home_button"] is True
        assert prefs["webkit"]["webprefs"]["default_font_size"] == 16
        # Locked Windows generic fonts identical across all --lang values
        fonts = prefs["webkit"]["webprefs"]["fonts"]
        assert fonts == default_generic_fonts_for_platform("windows")
        assert fonts["sansserif"]["Zyyy"] == "Segoe UI"
        assert fonts["sansserif"]["Hans"] == "Segoe UI"
        assert fonts["serif"]["Zyyy"] == "Times New Roman"
        assert fonts["fixed"]["Zyyy"] == "Consolas"
        assert fonts["standard"]["Zyyy"] == "Times New Roman"


def test_generic_font_prefs_survive_sanitize_and_nebula_bundle_roundtrip(
    tmp_path: Path,
) -> None:
    src_dir = tmp_path / "src_profile"
    _sync_profile_locale_prefs(src_dir, "en-US", platform="windows")
    prefs_file = src_dir / "Default" / "Preferences"
    raw_prefs = prefs_file.read_bytes()

    sanitized = json.loads(sanitize_preferences_bytes(raw_prefs).decode("utf-8"))
    assert sanitized["webkit"]["webprefs"]["fonts"] == default_generic_fonts_for_platform("windows")

    out_bundle = tmp_path / "out.nebula"
    export_profile_bundle(
        _sample_profile(strict_software_raster=1),
        node=None,
        profile_dir=src_dir,
        output_path=out_bundle,
        vault_root=tmp_path,
        include_node=False,
        include_cookies=False,
        include_user_data=True,
    )

    dst_dir = tmp_path / "dst_profile"
    extract_profile_bundle(
        out_bundle,
        target_profile_dir=dst_dir,
        vault_root=tmp_path,
        restore_cookies=False,
        restore_user_data=True,
    )
    restored_prefs = json.loads((dst_dir / "Default" / "Preferences").read_text(encoding="utf-8"))
    assert restored_prefs["webkit"]["webprefs"]["fonts"] == default_generic_fonts_for_platform(
        "windows"
    )


# ---------------------------------------------------------------------------
# 2. Synchronized --force-device-scale-factor & Window Clamping + Patch 016
# ---------------------------------------------------------------------------


def test_build_launch_args_syncs_force_device_scale_factor_with_dpr(tmp_path: Path) -> None:
    chrome = tmp_path / "chrome"
    chrome.write_text("", encoding="utf-8")
    launcher = BrowserLauncher(chrome, tmp_path / "profiles")

    args_1x = launcher.build_launch_args(_sample_profile(device_scale_factor="1"))
    assert "--fingerprint-device-scale-factor=1" in args_1x
    assert "--force-device-scale-factor=1" in args_1x

    args_15x = launcher.build_launch_args(_sample_profile(device_scale_factor="1.5"))
    assert "--fingerprint-device-scale-factor=1.5" in args_15x
    assert "--force-device-scale-factor=1.5" in args_15x

    args_auto = launcher.build_launch_args(_sample_profile(device_scale_factor="auto"))
    assert not any(a.startswith("--fingerprint-device-scale-factor=") for a in args_auto)
    assert not any(a.startswith("--force-device-scale-factor=") for a in args_auto)


def test_sync_profile_locale_prefs_clamps_oversized_maximized_window_placement(
    tmp_path: Path,
) -> None:
    profile_dir = tmp_path / "P-MAX"
    prefs_path = profile_dir / "Default" / "Preferences"
    prefs_path.parent.mkdir(parents=True, exist_ok=True)
    prefs_path.write_text(
        json.dumps(
            {
                "browser": {
                    "window_placement": {
                        "left": 0,
                        "top": 0,
                        "right": 2560,
                        "bottom": 1400,
                        "maximized": True,
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    _sync_profile_locale_prefs(
        profile_dir,
        "en-US",
        platform="windows",
        screen_dims=(1920, 1080),
    )
    updated = json.loads(prefs_path.read_text(encoding="utf-8"))
    wp = updated["browser"]["window_placement"]
    assert wp["maximized"] is False
    assert (wp["right"] - wp["left"]) <= 1920
    assert (wp["bottom"] - wp["top"]) <= 1032  # 1080 - 48 Win11 taskbar


def test_patch_016_enforces_browser_and_win32_max_window_bounds() -> None:
    patch_dir = _require_patch_dir()
    p016 = (patch_dir / "016-screen-and-display-parity.patch").read_text(encoding="utf-8")
    assert "BrowserFrameView::GetMaximumSize" in p016
    assert "ui/views/widget/widget.cc" in p016
    assert "ui/views/win/hwnd_message_handler.cc" in p016
    assert "minmax_info->ptMaxSize.x > capped_w" in p016
    assert "clamped_min_w" in p016
    assert "clamped_min_h" in p016


# ---------------------------------------------------------------------------
# 3. Patch 017 Audio Sample Rate Parity Decoupled from Pure Mode
# ---------------------------------------------------------------------------


def test_patch_017_decouples_sample_rate_from_audio_noise_switch() -> None:
    patch_dir = _require_patch_dir()
    p017 = (patch_dir / "017-audio-sample-rate-parity.patch").read_text(encoding="utf-8")
    assert 'disabled.find("audio")' not in p017
    assert 'token == "audio_samplerate"' in p017
    assert "base::SplitStringPiece" in p017
    assert "sample_rate = 48000.0f;" in p017
    assert "context_options->hasSampleRate()" in p017


# ---------------------------------------------------------------------------
# 4. Patch 013 rAF Throttle Algorithm Simulation (60 / 75 / 120 / 144 / 165 / 240 / 278 Hz)
# ---------------------------------------------------------------------------


def _simulate_patch_013_raf(
    host_hz: float,
    target_hz: int = 60,
    *,
    n_host_frames: int = 1200,
    jitter_ms: float = 0.25,
    pause_at_frame: int | None = 600,
    gc_stall_frame: int | None = 900,
) -> dict[str, Any]:
    """Exact mirror of the C++ pacing logic in ``013-refresh-rate-throttle.patch``."""
    rng = random.Random(int(host_hz * 100) + int(jitter_ms * 1000))
    host_dt_nom = 1000.0 / float(host_hz)
    target_interval_ms = 1000.0 / float(target_hz)

    last_host_frame_ms = 0.0
    avg_host_interval_ms = 0.0
    host_frame_samples = 0
    has_raf_throttle_state = False
    next_allowed_raf_ms = 0.0
    delivered_raf_time_ms = 0.0
    raf_phase_lead_ms = 0.0

    delivered_times: list[float] = []
    real_times: list[float] = []
    t_nom = 1000.0

    for i in range(n_host_frames):
        if pause_at_frame is not None and i == pause_at_frame:
            t_nom += 5000.0
        elif gc_stall_frame is not None and i == gc_stall_frame:
            t_nom += 28.0
        t_nom += host_dt_nom
        current_frame_time_ms = t_nom + rng.uniform(-jitter_ms, jitter_ms)
        if last_host_frame_ms > 0.0 and current_frame_time_ms <= last_host_frame_ms:
            current_frame_time_ms = last_host_frame_ms + 0.5

        raf_time_ms = current_frame_time_ms

        if last_host_frame_ms > 0.0:
            host_dt = current_frame_time_ms - last_host_frame_ms
            if 0.5 < host_dt < 200.0:
                if host_frame_samples == 0:
                    avg_host_interval_ms = host_dt
                else:
                    avg_host_interval_ms = avg_host_interval_ms * 0.8 + host_dt * 0.2
                if host_frame_samples < 64:
                    host_frame_samples += 1
        last_host_frame_ms = current_frame_time_ms

        if host_frame_samples >= 3 and avg_host_interval_ms >= target_interval_ms * 0.90:
            has_raf_throttle_state = False
            if delivered_raf_time_ms > 0.0 and raf_time_ms <= delivered_raf_time_ms:
                raf_time_ms = min(current_frame_time_ms, delivered_raf_time_ms + 0.001)
            delivered_raf_time_ms = raf_time_ms
        else:
            host_est = (
                avg_host_interval_ms
                if (host_frame_samples > 0 and avg_host_interval_ms > 0.5)
                else 4.0
            )
            lead_ms = min(1.0, host_est * 0.45)

            if not has_raf_throttle_state:
                raf_phase_lead_ms = lead_ms
                anchor = max(0.0, current_frame_time_ms - raf_phase_lead_ms)
                if delivered_raf_time_ms > 0.0 and anchor <= delivered_raf_time_ms:
                    anchor = min(current_frame_time_ms, delivered_raf_time_ms + 0.001)
                delivered_raf_time_ms = anchor
                next_allowed_raf_ms = current_frame_time_ms + target_interval_ms
                has_raf_throttle_state = True
            elif current_frame_time_ms + raf_phase_lead_ms < next_allowed_raf_ms:
                continue
            elif current_frame_time_ms - next_allowed_raf_ms >= target_interval_ms:
                raf_phase_lead_ms = lead_ms
                resync_ts = max(0.0, current_frame_time_ms - raf_phase_lead_ms)
                if resync_ts <= delivered_raf_time_ms:
                    resync_ts = min(current_frame_time_ms, delivered_raf_time_ms + 0.001)
                delivered_raf_time_ms = resync_ts
                next_allowed_raf_ms = current_frame_time_ms + target_interval_ms
            else:
                candidate_ts = delivered_raf_time_ms + target_interval_ms
                if candidate_ts > current_frame_time_ms:
                    candidate_ts = current_frame_time_ms
                if candidate_ts <= delivered_raf_time_ms:
                    candidate_ts = min(current_frame_time_ms, delivered_raf_time_ms + 0.001)
                delivered_raf_time_ms = candidate_ts
                next_allowed_raf_ms += target_interval_ms
            raf_time_ms = delivered_raf_time_ms

        # Strict invariants on EVERY emitted frame
        assert raf_time_ms <= current_frame_time_ms + 1e-9, (
            f"Timestamp leaked into future: {raf_time_ms} > {current_frame_time_ms}"
        )
        if delivered_times:
            assert raf_time_ms > delivered_times[-1], (
                f"Non-monotonic timestamp: {raf_time_ms} <= {delivered_times[-1]}"
            )
        delivered_times.append(raf_time_ms)
        real_times.append(current_frame_time_ms)

    # Steady-state deltas excluding initial warmup & injected pause/GC gaps
    ts_deltas = [
        b - a
        for a, b in zip(delivered_times[6:], delivered_times[7:])
        if (b - a) < 30.0
    ]
    real_deltas = [
        b - a
        for a, b in zip(real_times[6:], real_times[7:])
        if (b - a) < 30.0
    ]
    lags = [r - d for r, d in zip(real_times[6:], delivered_times[6:])]
    return {
        "frames": len(delivered_times),
        "ts_hz": 1000.0 / statistics.mean(ts_deltas),
        "ts_stdev_ms": statistics.stdev(ts_deltas),
        "real_hz": 1000.0 / statistics.mean(real_deltas),
        "max_lag_ms": max(lags),
        "min_lag_ms": min(lags),
    }


@pytest.mark.parametrize("host_hz", [60, 75, 120, 144, 165, 240, 278])
def test_patch_013_raf_simulation_converges_cleanly_to_60hz(host_hz: int) -> None:
    # 1. Steady-state cadence test across all display refresh rates
    steady = _simulate_patch_013_raf(
        host_hz,
        target_hz=60,
        jitter_ms=0.25,
        pause_at_frame=None,
        gc_stall_frame=None,
    )
    assert abs(steady["ts_hz"] - 60.0) < 0.20, f"{host_hz}Hz steady ts_hz={steady}"
    assert abs(steady["real_hz"] - 60.0) < 0.60, f"{host_hz}Hz steady real_hz={steady}"
    assert steady["min_lag_ms"] >= -1e-9
    if host_hz == 60:
        # Native 60Hz bypass must not drop frames
        assert steady["frames"] == 1200
        assert steady["max_lag_ms"] < 0.01
    else:
        # Throttled high-refresh displays must produce rock-solid low-jitter callback timestamps
        assert steady["ts_stdev_ms"] < 0.05, f"{host_hz}Hz stdev too high: {steady}"
        assert steady["max_lag_ms"] <= (1000.0 / host_hz) + 2.0

    # 2. Recovery invariants under 5s background tab pause + 28ms GC stall + heavy jitter
    resilient = _simulate_patch_013_raf(
        host_hz,
        target_hz=60,
        jitter_ms=0.50,
        pause_at_frame=600,
        gc_stall_frame=900,
    )
    assert abs(resilient["ts_hz"] - 60.0) < 0.35, f"{host_hz}Hz resilient={resilient}"
    assert resilient["min_lag_ms"] >= -1e-9
    assert resilient["max_lag_ms"] <= (1000.0 / host_hz) + 2.5


def test_patch_013_source_contains_adaptive_lead_and_monotonic_alignment() -> None:
    patch_dir = _require_patch_dir()
    p013 = (patch_dir / "013-refresh-rate-throttle.patch").read_text(encoding="utf-8")
    assert "current_frame_time_ms_ + 1.5 <" not in p013
    assert "std::min(1.0, host_est * 0.45)" in p013
    assert "delivered_raf_time_ms_" in p013
    assert "raf_phase_lead_ms_" in p013
    assert "avg_host_interval_ms_ >= target_interval_ms * 0.90" in p013


# ---------------------------------------------------------------------------
# 5. strict_software_raster (DB Migration, Launcher, API, Transfer, Cloud Sync, MCP, UI)
# ---------------------------------------------------------------------------


def test_legacy_sqlite_db_migrates_strict_software_raster_without_data_loss(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "legacy_vault.db"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            group_id INTEGER,
            node_id INTEGER,
            local_port INTEGER UNIQUE,
            fingerprint_seed INTEGER NOT NULL UNIQUE,
            platform TEXT DEFAULT 'windows',
            cpu_cores INTEGER DEFAULT 8,
            memory_gb INTEGER DEFAULT 8,
            timezone TEXT DEFAULT 'America/Los_Angeles',
            lang TEXT DEFAULT 'en-US',
            window_size TEXT DEFAULT '1366,768',
            notes TEXT DEFAULT '',
            last_opened_at DATETIME,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        INSERT INTO profiles (code, name, fingerprint_seed) VALUES ('OLD-001', 'Legacy Env', 987654);
        """
    )
    conn.commit()
    conn.close()

    with VaultDB(db_path) as db:
        legacy = db.get_profile_by_code("OLD-001")
        assert legacy is not None
        assert legacy["name"] == "Legacy Env"
        assert legacy["fingerprint_seed"] == 987654
        assert legacy["strict_software_raster"] == 0

        updated = db.update_profile(legacy["id"], {"strict_software_raster": True})
        assert updated["strict_software_raster"] == 1

        fresh = db.create_profile(
            {
                "name": "New Raster Env",
                "strict_software_raster": True,
                "refresh_rate": 60,
            }
        )
        assert fresh["strict_software_raster"] == 1


def test_strict_software_raster_flags_platform_matrix_and_deduplication(tmp_path: Path) -> None:
    assert get_strict_software_raster_flags(False, host_platform="win32") == []
    assert get_strict_software_raster_flags(0, host_platform="linux") == []
    assert get_strict_software_raster_flags("false", host_platform="win32") == []
    assert get_strict_software_raster_flags(True, host_platform="darwin") == []

    # Windows default (Scheme A): D3D11 WARP compatible with DirectComposition (zero black screen)
    win_flags = get_strict_software_raster_flags(True, host_platform="win32", env={})
    assert tuple(win_flags) == STRICT_SOFTWARE_RASTER_FLAGS_WINDOWS
    assert "--use-gl=angle" in win_flags
    assert "--use-angle=d3d11-warp" in win_flags
    assert "--enable-unsafe-webgpu" in win_flags
    assert "--disable-accelerated-2d-canvas" in win_flags
    assert "--use-angle=swiftshader" not in win_flags

    # Windows explicit SwiftShader fallback (Scheme B): disables GPU compositing to avoid DComp deadlock
    win_sw_flags = get_strict_software_raster_flags(
        True,
        host_platform="win32",
        env={"NEBULA_WIN_STRICT_RASTER_BACKEND": "swiftshader"},
    )
    assert tuple(win_sw_flags) == STRICT_SOFTWARE_RASTER_FLAGS_WINDOWS_SWIFTSHADER
    assert "--disable-gpu" in win_sw_flags
    assert "--disable-gpu-compositing" in win_sw_flags
    assert "--enable-unsafe-swiftshader" in win_sw_flags
    assert "--disable-accelerated-2d-canvas" in win_sw_flags

    # Linux: ANGLE SwiftShader + CPU 2D Canvas + software compositing
    linux_flags = get_strict_software_raster_flags(True, host_platform="linux", env={})
    assert tuple(linux_flags) == STRICT_SOFTWARE_RASTER_FLAGS_LINUX
    assert "--use-angle=swiftshader" in linux_flags
    assert "--disable-gpu-compositing" in linux_flags

    chrome = tmp_path / "chrome"
    chrome.write_text("", encoding="utf-8")
    launcher = BrowserLauncher(chrome, tmp_path / "profiles")

    with patch.object(
        bl,
        "get_linux_gpu_fallback_flags",
        return_value=["--enable-unsafe-swiftshader", "--enable-unsafe-webgpu"],
    ):
        with patch.object(
            bl,
            "get_strict_software_raster_flags",
            return_value=list(STRICT_SOFTWARE_RASTER_FLAGS_LINUX),
        ):
            args = launcher.build_launch_args(_sample_profile(strict_software_raster=1))
            for flag in STRICT_SOFTWARE_RASTER_FLAGS_LINUX:
                assert args.count(flag) == 1, f"Expected exactly 1 occurrence of {flag}"

    with patch.object(bl, "get_linux_gpu_fallback_flags", return_value=[]):
        args_off = launcher.build_launch_args(_sample_profile(strict_software_raster=0))
        assert "--disable-accelerated-2d-canvas" not in args_off
        assert "--use-angle=swiftshader" not in args_off
        assert "--use-angle=d3d11-warp" not in args_off


def test_gpu_shader_cache_cleanup_preserves_cookies_and_user_data(tmp_path: Path) -> None:
    prof_dir = tmp_path / "P-GPU"
    # Seed GPU shader caches
    cache_dirs = [
        prof_dir / "Default" / "GPUCache",
        prof_dir / "Default" / "DawnGraphiteCache",
        prof_dir / "Default" / "DawnWebGPUCache",
        prof_dir / "GrShaderCache",
        prof_dir / "GraphiteDawnCache",
        prof_dir / "ShaderCache",
    ]
    for d in cache_dirs:
        d.mkdir(parents=True, exist_ok=True)
        (d / "data_0").write_bytes(b"stale-shader")

    # Seed sensitive user data that MUST NEVER be touched
    cookies = prof_dir / "Default" / "Network" / "Cookies"
    cookies.parent.mkdir(parents=True, exist_ok=True)
    cookies.write_bytes(b"sqlite-cookies-keep")
    prefs = prof_dir / "Default" / "Preferences"
    prefs.write_text('{"keep":true}', encoding="utf-8")
    ls_dir = prof_dir / "Default" / "Local Storage"
    ls_dir.mkdir(parents=True, exist_ok=True)
    (ls_dir / "leveldb").write_bytes(b"keep-ls")

    # Hardware -> Hardware on fresh profile preserves caches
    removed_hw = _sync_profile_raster_cache_state(prof_dir, strict_software_raster=False)
    assert removed_hw == []
    assert (prof_dir / "Default" / "GPUCache").is_dir()

    # Switching to strict_software_raster=True clears ONLY GPU shader caches
    removed_sw = _sync_profile_raster_cache_state(prof_dir, strict_software_raster=True)
    assert "Default/GPUCache" in removed_sw
    assert "GrShaderCache" in removed_sw
    assert "GraphiteDawnCache" in removed_sw
    for d in cache_dirs:
        assert not d.exists()
    assert cookies.read_bytes() == b"sqlite-cookies-keep"
    assert prefs.read_text(encoding="utf-8") == '{"keep":true}'
    assert (ls_dir / "leveldb").read_bytes() == b"keep-ls"

    # Re-create GPUCache and toggle software -> hardware: clears stale software shader cache too
    (prof_dir / "Default" / "GPUCache").mkdir(parents=True, exist_ok=True)
    (prof_dir / "Default" / "GPUCache" / "warp_0").write_bytes(b"warp")
    removed_back = _sync_profile_raster_cache_state(prof_dir, strict_software_raster=False)
    assert "Default/GPUCache" in removed_back
    assert not (prof_dir / "Default" / "GPUCache").exists()
    assert cookies.read_bytes() == b"sqlite-cookies-keep"

    # Direct clear_profile_gpu_caches on nonexistent dir is a safe no-op
    assert clear_profile_gpu_caches(tmp_path / "does_not_exist") == []


def test_api_default_refresh_rate_strict_raster_transfer_and_cloud_sync_hash(
    tmp_path: Path,
) -> None:
    cfg_path = tmp_path / "config.json"
    vault_root = tmp_path / "vault"
    vault_root.mkdir()
    cfg_path.write_text(
        json.dumps(
            {
                "vault_root": str(vault_root),
                "chrome_exe": "bin/chrome/chrome.exe",
                "xray_exe": "bin/xray.exe",
                "port_start": 25001,
                "port_end": 25999,
            }
        ),
        encoding="utf-8",
    )
    api = ManagerAPI(config_path=cfg_path, base_dir=tmp_path, auto_start_xray=False)
    try:
        assert api.get_system_status()["data"]["vault_mounted"] is True

        # New profile defaults refresh_rate=60 and strict_software_raster=0
        c_default = api.create_profile({"name": "Default Profile"})
        assert c_default["ok"] is True
        p_def = c_default["data"]
        assert p_def["refresh_rate"] == 60
        assert p_def["strict_software_raster"] == 0

        # Create profile with strict_software_raster=True and export/import roundtrip
        c_sw = api.create_profile(
            {
                "name": "Pixel Parity Profile",
                "platform": "windows",
                "strict_software_raster": True,
                "refresh_rate": None,  # explicit legacy empty test
            }
        )
        assert c_sw["ok"] is True
        p_sw = c_sw["data"]
        assert p_sw["strict_software_raster"] == 1
        assert p_sw["refresh_rate"] is None

        # Sync hash must detect strict_software_raster toggle
        hash_on = api._compute_profile_local_hash(p_sw)
        p_sw_off = dict(p_sw, strict_software_raster=0)
        hash_off = api._compute_profile_local_hash(p_sw_off)
        assert hash_on != hash_off

        # Seed Preferences + stale GPUCache; toggling strict_software_raster via update_profile clears GPUCache
        prof_dir = vault_root / "profiles" / p_sw["code"]
        (prof_dir / "Default" / "GPUCache").mkdir(parents=True, exist_ok=True)
        (prof_dir / "Default" / "GPUCache" / "data_0").write_bytes(b"stale")
        (prof_dir / "Default" / "Preferences").write_text("{}", encoding="utf-8")
        assert api.update_profile(p_sw["id"], {"strict_software_raster": False})["ok"] is True
        assert not (prof_dir / "Default" / "GPUCache").exists()
        assert (prof_dir / "Default" / "Preferences").is_file()
        assert api.update_profile(p_sw["id"], {"strict_software_raster": True})["ok"] is True

        bundle_path = tmp_path / "pixel_parity.nebula"
        exp = api.export_profile_file(
            p_sw["id"],
            {
                "output_path": str(bundle_path),
                "include_node": False,
                "include_cookies": False,
                "include_user_data": True,
            },
        )
        assert exp["ok"] is True
        assert any("refresh_rate" in w for w in exp["data"]["warnings"])

        inspected = inspect_profile_bundle(bundle_path)
        assert inspected["valid"] is True
        assert inspected["profile"]["strict_software_raster"] == 1
        assert any("refresh_rate" in w for w in inspected["warnings"])

        imp = api.import_profile_package(
            {
                "source_type": "file",
                "file_path": str(bundle_path),
                "restore_cookies": False,
                "restore_user_data": True,
                "bind_node_mode": "none",
                "new_name": "Imported Pixel Parity",
            }
        )
        assert imp["ok"] is True
        imported_prof = imp["data"]["profile"]
        assert imported_prof["strict_software_raster"] == 1
        assert any("refresh_rate" in w for w in imp["data"]["warnings"])

        restored_prefs = json.loads(
            (vault_root / "profiles" / imported_prof["code"] / "Default" / "Preferences").read_text(
                encoding="utf-8"
            )
        )
        assert restored_prefs["webkit"]["webprefs"]["fonts"] == default_generic_fonts_for_platform(
            "windows"
        )

        # MCP create_profile exposes strict_software_raster and defaults refresh_rate=60
        mcp = NebulaMCPServer(api=api)
        mcp_res = mcp.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "create_profile",
                    "arguments": {
                        "name": "MCP Parity Profile",
                        "strict_software_raster": True,
                    },
                },
            }
        )
        assert mcp_res is not None and "result" in mcp_res
        mcp_prof = json.loads(mcp_res["result"]["content"][0]["text"])
        assert mcp_prof["strict_software_raster"] == 1
        assert mcp_prof["refresh_rate"] == 60
    finally:
        api.safe_shutdown_all()


def test_ui_has_strict_software_raster_control_and_zero_external_urls() -> None:
    html = (REPO_ROOT / "PrivateBrowserManager" / "ui" / "index.html").read_text(encoding="utf-8")
    assert "strict_software_raster" in html
    assert "跨机严格同像素模式" in html
    assert "D3D11 WARP" in html
    assert "一键设为 60 Hz" in html
    assert not re.search(r"https?://", html), "UI index.html must contain zero external URLs"

    linux_sh = (REPO_ROOT / "scripts" / "build_linux_app.sh").read_text(encoding="utf-8")
    assert "chrome_crashpad_handler" in linux_sh


def test_all_v158_patches_are_lf_only() -> None:
    patch_dir = _require_patch_dir()
    series = [
        line.strip()
        for line in (patch_dir / "series").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert len(series) == 18
    for name in series:
        raw = (patch_dir / name).read_bytes()
        assert b"\r" not in raw, f"CR byte found in {name}"
