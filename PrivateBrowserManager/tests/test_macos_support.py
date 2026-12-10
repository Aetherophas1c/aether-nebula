"""Cross-platform & macOS support unit tests (runnable on Windows and macOS)."""

from __future__ import annotations

import json
import os
import plistlib
import re
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from PrivateBrowserManager import api as api_module
from PrivateBrowserManager import browser_launcher as launcher_module
from PrivateBrowserManager import main as main_module
from PrivateBrowserManager.api import ManagerAPI, get_default_config, get_host_os
from PrivateBrowserManager.browser_launcher import BrowserLauncher, resolve_chromium_executable

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_webview_gui_and_default_config_per_os() -> None:
    assert main_module.get_webview_gui("darwin") == "cocoa"
    assert main_module.get_webview_gui("win32") == "edgechromium"
    assert main_module.get_webview_gui("linux") is None

    assert get_host_os("darwin") == "macos"
    assert get_host_os("win32") == "windows"
    assert get_host_os("linux") == "linux"

    mac_cfg = get_default_config("darwin")
    assert mac_cfg["vault_root"] == "/Volumes/NebulaVault"
    assert mac_cfg["chrome_exe"] == "bin/chromium/Chromium.app/Contents/MacOS/Chromium"
    assert mac_cfg["xray_exe"] == "bin/xray"
    assert mac_cfg["mihomo_exe"] == "bin/mihomo"

    win_cfg = get_default_config("win32")
    assert win_cfg["vault_root"] == "Z:/"
    assert win_cfg["chrome_exe"] == "bin/chromium/chrome.exe"
    assert win_cfg["xray_exe"] == "bin/xray.exe"
    assert win_cfg["mihomo_exe"] == "bin/mihomo.exe"


def test_resolve_chromium_app_bundle_with_and_without_info_plist(tmp_path: Path) -> None:
    # 1) Custom CFBundleExecutable inside Info.plist
    app_bundle = tmp_path / "CustomBrowser.app"
    macos_dir = app_bundle / "Contents" / "MacOS"
    macos_dir.mkdir(parents=True)
    custom_bin = macos_dir / "FingerprintChromium"
    custom_bin.write_bytes(b"\xcf\xfa\xed\xfe")
    (app_bundle / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps({"CFBundleExecutable": "FingerprintChromium"})
    )

    assert resolve_chromium_executable(app_bundle) == custom_bin

    # 2) Fallback to Chromium when Info.plist is absent
    app_bundle2 = tmp_path / "Chromium.app"
    macos_dir2 = app_bundle2 / "Contents" / "MacOS"
    macos_dir2.mkdir(parents=True)
    default_bin = macos_dir2 / "Chromium"
    default_bin.write_bytes(b"\xcf\xfa\xed\xfe")

    assert resolve_chromium_executable(app_bundle2) == default_bin

    launcher = BrowserLauncher(app_bundle2, tmp_path / "vault")
    assert launcher.binary_exists() is True
    args = launcher.build_launch_args(
        {
            "id": 1,
            "code": "MAC-001",
            "local_port": 20001,
            "fingerprint_seed": 123456,
            "platform": "macos",
        }
    )
    assert args[0] == str(default_bin)
    assert "--fingerprint-platform=macos" in args


def test_macos_default_platform_and_osascript_focus(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    launcher = BrowserLauncher(tmp_path / "Chromium", tmp_path / "vault")
    args = launcher.build_launch_args(
        {
            "id": 1,
            "code": "MAC-002",
            "local_port": 20002,
            "fingerprint_seed": 654321,
        }
    )
    assert "--fingerprint-platform=macos" in args

    fake_res = MagicMock(returncode=0)
    with patch("PrivateBrowserManager.browser_launcher.subprocess.run", return_value=fake_res) as mock_run:
        assert launcher_module._focus_window_by_pid(7788) is True
        cmd = mock_run.call_args.args[0]
        assert cmd[0] == "osascript"
        assert "7788" in cmd[2]


def test_init_local_vault_rejects_macos_system_directories(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.local.json"
    cfg_path.write_text(json.dumps({"vault_root": str(tmp_path / "unmounted")}), encoding="utf-8")
    api = ManagerAPI(config_path=cfg_path, base_dir=tmp_path, auto_start_xray=False)
    try:
        for dangerous in (
            "/",
            "/System",
            "/System/Library",
            "/Library",
            "/Applications",
            "/usr",
            "/usr/local",
            "/etc",
            "/private/etc",
            "/Volumes",
        ):
            resp = api.init_local_vault(dangerous)
            assert resp["ok"] is False, f"Expected dangerous macOS path to be rejected: {dangerous}"
    finally:
        api.safe_shutdown_all()


def test_macos_app_bundle_frozen_path_resolution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Simulate /Applications/Nebula.app/Contents/MacOS/Nebula with bundled Resources/bin/xray
    bundle = tmp_path / "Applications" / "Nebula.app"
    exe = bundle / "Contents" / "MacOS" / "Nebula"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"\xcf\xfa\xed\xfe")

    res_dir = bundle / "Contents" / "Resources"
    (res_dir / "bin").mkdir(parents=True)
    bundled_xray = res_dir / "bin" / "xray"
    bundled_xray.write_bytes(b"\xcf\xfa\xed\xfe")

    fake_home = tmp_path / "fake_home"
    fake_home.mkdir()

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(exe))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    assert main_module.get_bundle_root() == bundle.resolve()
    assert api_module.get_bundle_root() == bundle.resolve()
    expected_app_support = (fake_home / "Library" / "Application Support" / "Nebula").resolve()
    assert main_module.get_app_dir() == expected_app_support
    assert api_module.get_app_dir() == expected_app_support

    vault_dir = tmp_path / "mac_vault"
    vault_dir.mkdir()
    expected_app_support.mkdir(parents=True)
    cfg_path = expected_app_support / "config.local.json"
    cfg_path.write_text(json.dumps({"vault_root": str(vault_dir)}), encoding="utf-8")

    api = ManagerAPI(config_path=cfg_path, base_dir=expected_app_support, auto_start_xray=False)
    try:
        # Relative bin/xray falls back cleanly to Nebula.app/Contents/Resources/bin/xray
        assert api._xray_exe == bundled_xray.resolve()
        status = api.get_system_status()
        assert status["ok"] is True
        assert status["data"]["host_os"] == "macos"
        assert status["data"]["xray_exists"] is True
    finally:
        api.safe_shutdown_all()

    # Portable mode: if config.local.json sits next to Nebula.app, prefer sibling directory
    (tmp_path / "Applications" / "config.local.json").write_text("{}", encoding="utf-8")
    assert main_module.get_app_dir() == (tmp_path / "Applications").resolve()


def test_v158_patch_012_macos_voices_and_valid_unified_diff() -> None:
    env_dir = os.environ.get("AETHER_CORE_PATCHES_DIR", "").strip()
    candidates = [Path(env_dir)] if env_dir else []
    candidates.extend([
        REPO_ROOT.parent / "aether-nebula-core" / "chromium-patches" / "v158",
        REPO_ROOT / "chromium-patches" / "v158",
    ])
    patch_path = next((c / "012-speech-synthesis-voices.patch" for c in candidates if (c / "012-speech-synthesis-voices.patch").is_file()), None)
    if patch_path is None:
        pytest.skip("Private v1.5.0 Chromium core patches are closed-source and absent in public checkout")
    text = patch_path.read_text(encoding="utf-8")
    assert 'platform == "macos"' in text
    assert '"Samantha"' in text
    assert '"Victoria"' in text
    assert '"Daniel"' in text
    assert '"Karen"' in text

    lines = text.splitlines()
    hunk_re = re.compile(r"^@@ -(\d+),(\d+) \+(\d+),(\d+) @@")
    hunk_count = 0
    i = 0
    while i < len(lines):
        m = hunk_re.match(lines[i])
        if m:
            hunk_count += 1
            old_expected, new_expected = int(m.group(2)), int(m.group(4))
            i += 1
            old_actual = 0
            new_actual = 0
            while i < len(lines) and not lines[i].startswith(("@@ ", "diff ", "--- ", "+++ ")):
                ln = lines[i]
                if ln.startswith("+"):
                    new_actual += 1
                elif ln.startswith("-"):
                    old_actual += 1
                else:
                    old_actual += 1
                    new_actual += 1
                i += 1
            assert old_actual == old_expected, f"Hunk {hunk_count} old count mismatch"
            assert new_actual == new_expected, f"Hunk {hunk_count} new count mismatch"
        else:
            i += 1
    assert hunk_count >= 1


def test_macos_scripts_exist_and_use_lf_line_endings() -> None:
    for rel in (
        "scripts/download_macos_cores.sh",
        "scripts/build_macos_app.sh",
    ):
        script_path = REPO_ROOT / rel
        assert script_path.is_file(), f"Missing macOS script: {rel}"
        raw = script_path.read_bytes()
        assert b"\r\n" not in raw, f"CRLF line endings found in {rel} (breaks bash on macOS)"
        assert raw.startswith(b"#!/usr/bin/env bash\n")
