"""Automated tests for PrivateBrowserManager.browser_launcher."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import sys

import pytest

from PrivateBrowserManager.browser_launcher import (
    BrowserLauncher,
    get_os_crypt_launch_flags,
)


def _sample_profile(**overrides) -> dict:
    base = {
        "id": 1,
        "code": "ACC-001",
        "name": "US Main 01",
        "local_port": 20001,
        "fingerprint_seed": 987654321,
        "platform": "windows",
        "cpu_cores": 8,
        "memory_gb": 8,
        "timezone": "America/Los_Angeles",
        "lang": "en-US",
        "window_size": "1440,900",
        "refresh_rate": None,
    }
    base.update(overrides)
    return base


def test_build_launch_args_contains_all_mandatory_anti_leak_flags_and_zero_extensions(
    tmp_path: Path,
) -> None:
    chrome_exe = tmp_path / "bin" / "chromium" / "chrome.exe"
    vault_root = tmp_path / "vault"
    launcher = BrowserLauncher(chrome_exe, vault_root)

    profile = _sample_profile()
    args = launcher.build_launch_args(profile)

    expected_user_data_dir = (vault_root / "profiles" / "ACC-001").as_posix()

    assert args[0] == str(chrome_exe)
    mandatory_flags = [
        f"--user-data-dir={expected_user_data_dir}",
        "--fingerprint=987654321",
        "--fingerprint-brand=chrome",
        "--fingerprint-platform=windows",
        "--fingerprint-hardware-concurrency=8",
        "--timezone=America/Los_Angeles",
        "--lang=en-US",
        "--window-size=1440,900",
        "--proxy-server=socks5://127.0.0.1:20001",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--no-first-run",
        "--no-default-browser-check",
    ]
    for flag in mandatory_flags:
        assert flag in args, f"Missing mandatory anti-leak flag: {flag}"

    # Never emit --fingerprint-brand-version (let Chromium self-report true version)
    assert not any(a.startswith("--fingerprint-brand-version") for a in args)

    # Refresh rate omitted when None
    assert not any(a.startswith("--fingerprint-refresh-rate") for a in args)

    # Zero extension flags allowed (prevents prototype tampering / detection)
    forbidden_extension_prefixes = (
        "--load-extension",
        "--disable-extensions-except",
        "--extensions-on-chrome-urls",
        "--whitelisted-extension-id",
    )
    for arg in args:
        for bad_prefix in forbidden_extension_prefixes:
            assert not arg.lower().startswith(bad_prefix), f"Forbidden extension flag found: {arg}"


def test_build_launch_args_includes_optional_refresh_rate(tmp_path: Path) -> None:
    launcher = BrowserLauncher(tmp_path / "chrome.exe", tmp_path / "vault")
    args = launcher.build_launch_args(_sample_profile(refresh_rate=120))
    assert "--fingerprint-refresh-rate=120" in args


def test_build_launch_args_disable_canvas_audio_noise_flag(tmp_path: Path) -> None:
    launcher = BrowserLauncher(tmp_path / "chrome.exe", tmp_path / "vault")

    # Default (omitted, 0, or False) omits --disable-spoofing=canvas,audio (Patch 026 active)
    args_default = launcher.build_launch_args(_sample_profile())
    assert "--disable-spoofing=canvas,audio" not in args_default

    args_off = launcher.build_launch_args(_sample_profile(disable_canvas_audio_noise=0))
    assert "--disable-spoofing=canvas,audio" not in args_off

    args_false = launcher.build_launch_args(_sample_profile(disable_canvas_audio_noise=False))
    assert "--disable-spoofing=canvas,audio" not in args_false

    # Explicitly 1 / True emits --disable-spoofing=canvas,audio (compat troubleshooting mode)
    args_explicit_on = launcher.build_launch_args(_sample_profile(disable_canvas_audio_noise=1))
    assert "--disable-spoofing=canvas,audio" in args_explicit_on

    args_true = launcher.build_launch_args(_sample_profile(disable_canvas_audio_noise=True))
    assert "--disable-spoofing=canvas,audio" in args_true


def test_refuses_to_build_or_launch_without_local_port(tmp_path: Path) -> None:
    chrome_exe = tmp_path / "chrome.exe"
    chrome_exe.write_bytes(b"fake-chrome")
    launcher = BrowserLauncher(chrome_exe, tmp_path / "vault")

    profile_no_port = _sample_profile(local_port=None)
    with pytest.raises(ValueError, match="local_port"):
        launcher.build_launch_args(profile_no_port)

    with pytest.raises(ValueError, match="local_port"):
        launcher.launch(profile_no_port)


def test_refuses_to_build_without_code_or_fingerprint_seed(tmp_path: Path) -> None:
    launcher = BrowserLauncher(tmp_path / "chrome.exe", tmp_path / "vault")

    with pytest.raises(ValueError, match="code"):
        launcher.build_launch_args(_sample_profile(code=""))

    with pytest.raises(ValueError, match="fingerprint_seed"):
        launcher.build_launch_args(_sample_profile(fingerprint_seed=None))


@pytest.mark.parametrize(
    ("field", "bad_value"),
    [
        ("fingerprint_seed", 0),
        ("fingerprint_seed", -42),
        ("fingerprint_seed", "not-a-number"),
        ("fingerprint_seed", True),
        ("cpu_cores", 0),
        ("cpu_cores", -8),
        ("cpu_cores", 97),
        ("cpu_cores", "eight"),
        ("cpu_cores", False),
        ("browser_brand", "firefox"),
        ("browser_brand", "safari"),
        ("local_port", 0),
        ("local_port", -20001),
        ("local_port", 65536),
        ("local_port", "abc"),
        ("refresh_rate", 0),
        ("refresh_rate", -60),
        ("refresh_rate", "60hz"),
        ("refresh_rate", True),
    ],
)
def test_build_launch_args_rejects_non_positive_or_non_numeric_fields(
    tmp_path: Path, field: str, bad_value: object
) -> None:
    launcher = BrowserLauncher(tmp_path / "chrome.exe", tmp_path / "vault")
    with pytest.raises(ValueError):
        launcher.build_launch_args(_sample_profile(**{field: bad_value}))


def test_build_launch_args_browser_brands_and_cpu_core_bounds(tmp_path: Path) -> None:
    launcher = BrowserLauncher(tmp_path / "chrome.exe", tmp_path / "vault")

    # Edge: emits --fingerprint-brand=edge, omits --fingerprint-brand-version
    args_edge = launcher.build_launch_args(_sample_profile(browser_brand="edge"))
    assert "--fingerprint-brand=edge" in args_edge
    assert not any(a.startswith("--fingerprint-brand-version") for a in args_edge)

    # Opera without explicit version falls back to default 118.0.0.0
    args_opera_def = launcher.build_launch_args(_sample_profile(browser_brand="opera"))
    assert "--fingerprint-brand=opera" in args_opera_def
    assert "--fingerprint-brand-version=118.0.0.0" in args_opera_def

    # Opera with custom version uses custom version
    args_opera_custom = launcher.build_launch_args(
        _sample_profile(browser_brand="opera", brand_version="119.1.2.3")
    )
    assert "--fingerprint-brand=opera" in args_opera_custom
    assert "--fingerprint-brand-version=119.1.2.3" in args_opera_custom

    # Vivaldi without explicit version falls back to default 7.3.3635.9
    args_vivaldi_def = launcher.build_launch_args(_sample_profile(browser_brand="vivaldi"))
    assert "--fingerprint-brand=vivaldi" in args_vivaldi_def
    assert "--fingerprint-brand-version=7.3.3635.9" in args_vivaldi_def

    # Vivaldi with custom version uses custom version
    args_vivaldi_custom = launcher.build_launch_args(
        _sample_profile(browser_brand="vivaldi", brand_version="7.4.3684.50")
    )
    assert "--fingerprint-brand=vivaldi" in args_vivaldi_custom
    assert "--fingerprint-brand-version=7.4.3684.50" in args_vivaldi_custom

    # Valid CPU cores across 1..96
    for cores in (1, 48, 96):
        args_cores = launcher.build_launch_args(_sample_profile(cpu_cores=cores))
        assert f"--fingerprint-hardware-concurrency={cores}" in args_cores


def test_launch_tracks_running_pid_and_stop_cleans_up(tmp_path: Path) -> None:
    chrome_exe = tmp_path / "bin" / "chromium" / "chrome.exe"
    chrome_exe.parent.mkdir(parents=True, exist_ok=True)
    chrome_exe.write_bytes(b"fake-binary")
    vault_root = tmp_path / "vault"
    launcher = BrowserLauncher(chrome_exe, vault_root)

    fake_proc = MagicMock()
    fake_proc.pid = 42424
    fake_proc.poll.return_value = None

    def _finish_wait(timeout=None):
        fake_proc.poll.return_value = 0
        return 0

    fake_proc.wait.side_effect = _finish_wait

    with patch("PrivateBrowserManager.browser_launcher.subprocess.Popen", return_value=fake_proc) as mock_popen, \
         patch("PrivateBrowserManager.browser_launcher._send_wm_close_to_pid", return_value=1), \
         patch("PrivateBrowserManager.browser_launcher._focus_window_by_pid", return_value=True):
        launch_res = launcher.launch(_sample_profile())
        assert launch_res["launched"] is True
        assert launch_res["pid"] == 42424
        assert launcher.is_running(1) is True
        assert 1 in launcher.get_running_map()
        assert (vault_root / "profiles" / "ACC-001").is_dir()

        # Re-launching an already running profile does not spawn a second process
        second_res = launcher.launch(_sample_profile())
        assert second_res["already_running"] is True
        assert second_res["launched"] is False
        assert mock_popen.call_count == 1

        # Graceful stop cleans up running map
        stop_res = launcher.stop(1)
        assert stop_res["stopped"] is True
        assert stop_res["was_running"] is True
        assert stop_res["forced"] is False
        assert launcher.is_running(1) is False
        assert launcher.get_running_map() == {}


def test_build_launch_args_injects_target_platform_font_dir_only(tmp_path: Path) -> None:
    chrome_exe = tmp_path / "bin" / "chromium" / "chrome.exe"
    chrome_exe.parent.mkdir(parents=True, exist_ok=True)
    chrome_exe.write_bytes(b"fake-chrome")
    fonts_root = tmp_path / "bin" / "fonts"
    for sub, fname in (
        ("windows", "Selawik-Regular.ttf"),
        ("macos", "LiberationSans-Regular.ttf"),
        ("linux", "Ubuntu-R.ttf"),
        ("common", "NotoSansCJK-Regular.ttc"),
    ):
        d = fonts_root / sub
        d.mkdir(parents=True, exist_ok=True)
        (d / fname).write_bytes(b"fake-ttf")

    launcher = BrowserLauncher(chrome_exe, tmp_path / "vault")

    for target_plat in ("windows", "macos", "linux"):
        args = launcher.build_launch_args(_sample_profile(platform=target_plat))
        font_flags = [a for a in args if a.startswith("--fingerprint-font-dir=")]
        assert len(font_flags) == 1
        injected = font_flags[0].split("=", 1)[1].split("|")
        assert len(injected) == 2
        assert Path(injected[0]) == (fonts_root / target_plat).resolve()
        assert Path(injected[1]) == (fonts_root / "common").resolve()
        for other in ("windows", "macos", "linux"):
            if other != target_plat:
                assert str((fonts_root / other).resolve()) not in injected


def test_get_os_crypt_launch_flags_platforms_and_overrides() -> None:
    # macOS defaults to --use-mock-keychain, opt-out via NEBULA_MACOS_SYSTEM_KEYCHAIN=1
    assert get_os_crypt_launch_flags("darwin", {}) == ["--use-mock-keychain"]
    assert get_os_crypt_launch_flags("darwin", {"NEBULA_MACOS_SYSTEM_KEYCHAIN": "0"}) == [
        "--use-mock-keychain"
    ]
    assert get_os_crypt_launch_flags("darwin", {"NEBULA_MACOS_SYSTEM_KEYCHAIN": "1"}) == []

    # Linux defaults to --password-store=basic, opt-out via NEBULA_LINUX_SYSTEM_KEYRING=1
    assert get_os_crypt_launch_flags("linux", {}) == ["--password-store=basic"]
    assert get_os_crypt_launch_flags("linux2", {"NEBULA_LINUX_SYSTEM_KEYRING": "0"}) == [
        "--password-store=basic"
    ]
    assert get_os_crypt_launch_flags("linux", {"NEBULA_LINUX_SYSTEM_KEYRING": "1"}) == []

    # Windows uses native DPAPI (no extra CLI flags)
    assert get_os_crypt_launch_flags("win32", {}) == []


def test_build_launch_args_includes_unified_os_crypt_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    launcher = BrowserLauncher(tmp_path / "chrome", tmp_path / "vault")

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.delenv("NEBULA_MACOS_SYSTEM_KEYCHAIN", raising=False)
    args_mac = launcher.build_launch_args(_sample_profile())
    assert "--use-mock-keychain" in args_mac
    assert "--password-store=basic" not in args_mac

    monkeypatch.setenv("NEBULA_MACOS_SYSTEM_KEYCHAIN", "1")
    args_mac_optout = launcher.build_launch_args(_sample_profile())
    assert "--use-mock-keychain" not in args_mac_optout

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.delenv("NEBULA_LINUX_SYSTEM_KEYRING", raising=False)
    args_linux = launcher.build_launch_args(_sample_profile())
    assert "--password-store=basic" in args_linux
    assert "--use-mock-keychain" not in args_linux

    monkeypatch.setenv("NEBULA_LINUX_SYSTEM_KEYRING", "1")
    args_linux_optout = launcher.build_launch_args(_sample_profile())
    assert "--password-store=basic" not in args_linux_optout

    monkeypatch.setattr(sys, "platform", "win32")
    args_win = launcher.build_launch_args(_sample_profile())
    assert "--use-mock-keychain" not in args_win
    assert "--password-store=basic" not in args_win


def test_get_linux_gpu_fallback_flags_hardware_priority_and_overrides(tmp_path: Path) -> None:
    from PrivateBrowserManager.browser_launcher import get_linux_gpu_fallback_flags

    # Non-Linux hosts never receive Linux SwiftShader fallback flags
    assert get_linux_gpu_fallback_flags("win32", {}) == []
    assert get_linux_gpu_fallback_flags("darwin", {}) == []

    # Linux with NO /dev/dri/renderD* -> forces ANGLE SwiftShader + Vulkan SwiftShader WebGPU
    no_render_dir = tmp_path / "dri_empty"
    no_render_dir.mkdir()
    (no_render_dir / "card0").write_bytes(b"")
    assert get_linux_gpu_fallback_flags("linux", {}, dri_dir=no_render_dir) == [
        "--use-gl=angle",
        "--use-angle=swiftshader",
        "--enable-unsafe-swiftshader",
        "--enable-unsafe-webgpu",
        "--use-vulkan=swiftshader",
        "--use-webgpu-adapter=swiftshader",
    ]

    # Linux WITH accessible /dev/dri/renderD128 -> keeps hardware GPU priority, enables WebGPU & safe fallback
    hw_dri = tmp_path / "dri_hw"
    hw_dri.mkdir()
    render_node = hw_dri / "renderD128"
    render_node.write_bytes(b"")
    render_node.chmod(0o666)
    assert get_linux_gpu_fallback_flags("linux", {}, dri_dir=hw_dri) == [
        "--enable-unsafe-swiftshader",
        "--enable-unsafe-webgpu",
    ]

    # Explicit force / disable env overrides
    assert get_linux_gpu_fallback_flags(
        "linux", {"NEBULA_LINUX_FORCE_SWIFTSHADER": "1"}, dri_dir=hw_dri
    ) == [
        "--use-gl=angle",
        "--use-angle=swiftshader",
        "--enable-unsafe-swiftshader",
        "--enable-unsafe-webgpu",
        "--use-vulkan=swiftshader",
        "--use-webgpu-adapter=swiftshader",
    ]
    assert get_linux_gpu_fallback_flags(
        "linux", {"NEBULA_LINUX_DISABLE_SWIFTSHADER": "1"}, dri_dir=no_render_dir
    ) == []


def test_get_linux_vulkan_icd_env_and_build_child_env(tmp_path: Path) -> None:
    from PrivateBrowserManager.browser_launcher import (
        _build_child_env,
        get_linux_vulkan_icd_env,
    )

    chrome_dir = tmp_path / "bin" / "chromium"
    chrome_dir.mkdir(parents=True)
    chrome_exe = chrome_dir / "chrome"
    chrome_exe.write_bytes(b"fake-chrome")
    icd_json = chrome_dir / "vk_swiftshader_icd.json"
    icd_json.write_text('{"file_format_version":"1.0.0"}', encoding="utf-8")

    no_render_dir = tmp_path / "dri_none"
    no_render_dir.mkdir()
    hw_dri = tmp_path / "dri_hw"
    hw_dri.mkdir()
    rnode = hw_dri / "renderD128"
    rnode.write_bytes(b"")
    rnode.chmod(0o666)

    # Non-Linux hosts never receive VK_ICD_FILENAMES
    assert get_linux_vulkan_icd_env(chrome_exe, "win32", {}, dri_dir=no_render_dir) == {}
    assert get_linux_vulkan_icd_env(chrome_exe, "darwin", {}, dri_dir=no_render_dir) == {}

    # Linux without /dev/dri/renderD* -> injects VK_ICD_FILENAMES & VK_DRIVER_FILES
    vk_env = get_linux_vulkan_icd_env(chrome_exe, "linux", {}, dri_dir=no_render_dir)
    assert vk_env == {
        "VK_ICD_FILENAMES": str(icd_json.resolve()),
        "VK_DRIVER_FILES": str(icd_json.resolve()),
    }

    # Linux WITH physical /dev/dri/renderD128 -> does NOT override hardware Vulkan driver
    assert get_linux_vulkan_icd_env(chrome_exe, "linux", {}, dri_dir=hw_dri) == {}

    # Explicit force flag overrides even when DRI node exists
    vk_forced = get_linux_vulkan_icd_env(
        chrome_exe, "linux", {"NEBULA_LINUX_FORCE_SWIFTSHADER": "1"}, dri_dir=hw_dri
    )
    assert vk_forced["VK_ICD_FILENAMES"] == str(icd_json.resolve())

    # Preserves caller-supplied VK_ICD_FILENAMES
    vk_custom = get_linux_vulkan_icd_env(
        chrome_exe,
        "linux",
        {"VK_ICD_FILENAMES": "/custom/icd.json"},
        dri_dir=no_render_dir,
    )
    assert "VK_ICD_FILENAMES" not in vk_custom
    assert vk_custom["VK_DRIVER_FILES"] == str(icd_json.resolve())

    # _build_child_env integrates VK ICD env on Linux fallback
    child_env = _build_child_env(
        "en-SG",
        "Asia/Singapore",
        chrome_exe=chrome_exe,
        host_platform="linux",
        base_env={},
        dri_dir=no_render_dir,
    )
    assert child_env is not None
    assert child_env["VK_ICD_FILENAMES"] == str(icd_json.resolve())
    assert child_env["VK_DRIVER_FILES"] == str(icd_json.resolve())


def test_build_launch_args_screen_resolution_dpr_and_window_size_clamping(
    tmp_path: Path,
) -> None:
    launcher = BrowserLauncher(tmp_path / "chrome", tmp_path / "vault")

    # Auto / omitted emits no screen or dpr flags and leaves window_size untouched
    args_auto = launcher.build_launch_args(
        _sample_profile(screen_resolution="auto", device_scale_factor="auto", window_size="1600,900")
    )
    assert not any(a.startswith("--fingerprint-screen-width=") for a in args_auto)
    assert not any(a.startswith("--fingerprint-screen-height=") for a in args_auto)
    assert not any(a.startswith("--fingerprint-device-scale-factor=") for a in args_auto)
    assert "--window-size=1600,900" in args_auto

    # Windows 1920x1080 -> availHeight = 1080 - 48 = 1032; oversized 2200,1150 clamps to 1920,1032
    args_win = launcher.build_launch_args(
        _sample_profile(
            platform="windows",
            screen_resolution="1920x1080",
            device_scale_factor="1.25",
            window_size="2200,1150",
        )
    )
    assert "--fingerprint-screen-width=1920" in args_win
    assert "--fingerprint-screen-height=1080" in args_win
    assert "--fingerprint-device-scale-factor=1.25" in args_win
    assert "--window-size=1920,1032" in args_win

    # macOS 1440x900 -> availHeight = 900 - 25 - 64 = 811; 1500,880 clamps to 1440,811
    args_mac = launcher.build_launch_args(
        _sample_profile(
            platform="macos",
            screen_resolution="1440x900",
            device_scale_factor="2",
            window_size="1500,880",
        )
    )
    assert "--fingerprint-screen-width=1440" in args_mac
    assert "--fingerprint-screen-height=900" in args_mac
    assert "--fingerprint-device-scale-factor=2" in args_mac
    assert "--window-size=1440,811" in args_mac

    # Invalid screen_resolution / device_scale_factor rejected cleanly
    with pytest.raises(ValueError, match="screen_resolution"):
        launcher.build_launch_args(_sample_profile(screen_resolution="640x480"))
    with pytest.raises(ValueError, match="screen_resolution"):
        launcher.build_launch_args(_sample_profile(screen_resolution="invalid"))
    with pytest.raises(ValueError, match="device_scale_factor"):
        launcher.build_launch_args(_sample_profile(device_scale_factor="9.5"))
    with pytest.raises(ValueError, match="device_scale_factor"):
        launcher.build_launch_args(_sample_profile(device_scale_factor="abc"))


def test_build_launch_args_color_scheme_and_linux_gpu_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    launcher = BrowserLauncher(tmp_path / "chrome", tmp_path / "vault")

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.delenv("NEBULA_LINUX_DISABLE_SWIFTSHADER", raising=False)
    monkeypatch.delenv("NEBULA_LINUX_FORCE_SWIFTSHADER", raising=False)
    args_linux = launcher.build_launch_args(_sample_profile())
    assert "--enable-unsafe-swiftshader" in args_linux

    # color_scheme persistence across auto / light / dark / invalid
    args_auto = launcher.build_launch_args(_sample_profile(color_scheme="auto"))
    assert "--force-dark-mode" not in args_auto
    assert not any(a.startswith("--blink-settings=preferredColorScheme=") for a in args_auto)

    args_dark = launcher.build_launch_args(_sample_profile(color_scheme="dark"))
    assert "--force-dark-mode" in args_dark
    assert "--blink-settings=preferredColorScheme=0" in args_dark

    args_light = launcher.build_launch_args(_sample_profile(color_scheme="light"))
    assert "--force-dark-mode" not in args_light
    assert "--blink-settings=preferredColorScheme=1" in args_light

    with pytest.raises(ValueError, match="color_scheme"):
        launcher.build_launch_args(_sample_profile(color_scheme="sepia"))
