"""Cross-platform (Windows / macOS / Linux × x86-64 / arm64) & HPC build kit tests."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from PrivateBrowserManager.api import ManagerAPI, get_default_config

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_linux_default_config_uses_posix_paths() -> None:
    linux_cfg = get_default_config("linux")
    assert linux_cfg["vault_root"] == "/mnt/NebulaVault"
    assert linux_cfg["chrome_exe"] == "bin/chromium/chrome"
    assert linux_cfg["xray_exe"] == "bin/xray"
    assert linux_cfg["mihomo_exe"] == "bin/mihomo"
    assert linux_cfg["port_start"] == 20001
    assert linux_cfg["port_end"] == 29999


def test_init_local_vault_rejects_linux_system_directories(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.local.json"
    cfg_path.write_text(json.dumps({"vault_root": str(tmp_path / "unmounted")}), encoding="utf-8")
    api = ManagerAPI(config_path=cfg_path, base_dir=tmp_path, auto_start_xray=False)
    try:
        for dangerous in (
            "/",
            "/boot",
            "/proc",
            "/sys",
            "/lib",
            "/lib64",
            "/root",
            "/mnt",
            "/media",
            "/etc",
            "/usr",
        ):
            resp = api.init_local_vault(dangerous)
            assert resp["ok"] is False, f"Expected Linux system path to be rejected: {dangerous}"
    finally:
        api.safe_shutdown_all()


def test_all_posix_shell_scripts_exist_and_use_lf() -> None:
    tracked_scripts = [
        "scripts/download_linux_cores.sh",
        "scripts/build_linux_app.sh",
        "scripts/download_macos_cores.sh",
        "scripts/build_macos_app.sh",
    ]
    for rel in tracked_scripts:
        path = REPO_ROOT / rel
        assert path.is_file(), f"Missing script: {rel}"
        raw = path.read_bytes()
        assert b"\r\n" not in raw, f"CRLF detected in POSIX script: {rel}"
        assert raw.startswith(b"#!/usr/bin/env bash\n"), f"Unexpected shebang in {rel}"


def test_windows_scripts_and_iss_support_x64_and_arm64() -> None:
    dl_ps1 = (REPO_ROOT / "scripts" / "download_windows_cores.ps1").read_text(encoding="utf-8")
    assert "Xray-windows-64.zip" in dl_ps1
    assert "Xray-windows-arm64-v8a.zip" in dl_ps1
    assert "mihomo-windows-amd64" in dl_ps1
    assert "mihomo-windows-arm64" in dl_ps1

    exe_ps1 = (REPO_ROOT / "scripts" / "build_exe.ps1").read_text(encoding="utf-8")
    assert "0x8664" in exe_ps1
    assert "0xAA64" in exe_ps1

    inst_ps1 = (REPO_ROOT / "scripts" / "build_installer.ps1").read_text(encoding="utf-8")
    assert "/DMyAppArch=$Arch" in inst_ps1

    iss = (REPO_ROOT / "installer" / "Nebula.iss").read_text(encoding="utf-8")
    assert "ArchitecturesAllowed=arm64" in iss
    assert "ArchitecturesAllowed=x64compatible" in iss


def _resolve_v158_patch_dir() -> Path | None:
    env_dir = os.environ.get("AETHER_CORE_PATCHES_DIR", "").strip()
    candidates = [Path(env_dir)] if env_dir else []
    candidates.extend([
        REPO_ROOT.parent / "aether-nebula-core" / "chromium-patches" / "v158",
        REPO_ROOT / "chromium-patches" / "v158",
    ])
    for cand in candidates:
        if (cand / "series").is_file():
            return cand
    return None


def test_v158_patch_stack_001_to_019_complete_and_lf_only() -> None:
    v158_dir = _resolve_v158_patch_dir()
    if v158_dir is None:
        pytest.skip("Private v1.5.0 Chromium core patches are closed-source and absent in public checkout")
    series_lines = [
        ln.strip()
        for ln in (v158_dir / "series").read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    # Official Chromium v1.5.0 stack: 001..013 + 015..019 (014 removed as no longer needed without ungoogled/inox)
    expected_indices = [i for i in range(1, 20) if i != 14]
    assert len(series_lines) == len(expected_indices) == 18
    assert not list(v158_dir.glob("014-*.patch")), "014-restore-chrome-default-prefs.patch must be removed on official Chromium"
    for idx in expected_indices:
        prefix = f"{idx:03d}-"
        matches = list(v158_dir.glob(f"{prefix}*.patch"))
        assert len(matches) == 1, f"Expected exactly 1 v158 patch matching {prefix}*.patch"
        assert b"\r\n" not in matches[0].read_bytes(), f"CRLF detected in {matches[0].name}"
        assert matches[0].name in series_lines, f"{matches[0].name} missing from v158/series"

    # Verify key cross-platform parity hardening markers across the v158 official patch stack
    p004 = (v158_dir / "004-headless-and-badflags.patch").read_text(encoding="utf-8")
    assert "chrome/browser/ui/startup/bad_flags_prompt.cc" in p004
    assert "kHostResolverRules" in p004

    p005 = (v158_dir / "005-hardware-concurrency-and-device-memory.patch").read_text(encoding="utf-8")
    assert "8.0f" in p005

    p006 = (v158_dir / "006-timezone-and-locale-isolation.patch").read_text(encoding="utf-8")
    assert "ui/base/l10n/l10n_util_mac.mm" in p006
    assert "ui/base/l10n/l10n_util.cc" in p006
    assert "third_party/blink/renderer/platform/text/locale_mac.mm" in p006

    p008 = (v158_dir / "008-font-whitelist-and-platform-isolation.patch").read_text(encoding="utf-8")
    assert "third_party/blink/renderer/platform/fonts/font_cache.cc" in p008

    p011 = (v158_dir / "011-webgl-webgpu-gpu-parity.patch").read_text(encoding="utf-8")
    assert "components/ungoogled/webgl_config_data.h" in p011
    assert "components/ungoogled/webgpu_config_data.h" in p011
    assert "kLinuxWebGLConfigs" in p011
    assert "kMacOSX86WebGLConfigs" in p011

    p018 = (v158_dir / "018-network-information-parity.patch").read_text(encoding="utf-8")
    assert "network_information.cc" in p018
    assert "netinfo" in p018

    p019 = (v158_dir / "019-device-battery-and-media-parity.patch").read_text(encoding="utf-8")
    assert "battery_manager.cc" in p019
    assert "battery" in p019

    p016 = (v158_dir / "016-screen-and-display-parity.patch").read_text(encoding="utf-8")
    assert "third_party/blink/renderer/core/frame/screen.cc" in p016

    p017 = (v158_dir / "017-audio-sample-rate-parity.patch").read_text(encoding="utf-8")
    assert "48000" in p017

    html = (REPO_ROOT / "PrivateBrowserManager" / "ui" / "index.html").read_text(encoding="utf-8")
    assert "最大固定上报 8 GB" in html
    assert "封顶 32 GB" not in html
    assert "跨系统伪装提示" in html


def test_deleted_profile_code_and_leftover_dir_are_never_reused(tmp_path: Path) -> None:
    vault = tmp_path / "vault_isolation"
    vault.mkdir()
    cfg_path = tmp_path / "config.local.json"
    cfg_path.write_text(json.dumps({"vault_root": str(vault)}), encoding="utf-8")

    api = ManagerAPI(config_path=cfg_path, base_dir=tmp_path, auto_start_xray=False)
    try:
        r1 = api.create_profile({"name": "Old-1"})
        r2 = api.create_profile({"name": "Old-2"})
        assert r1["ok"] and r2["ok"]
        assert r1["data"]["code"] == "ACC-001"
        assert r2["data"]["code"] == "ACC-002"

        # Simulate leftover Chromium data directory (e.g. cookies) from ACC-002
        leftover_dir = vault / "profiles" / "ACC-002"
        leftover_dir.mkdir(parents=True)
        (leftover_dir / "Cookies").write_bytes(b"old-session-cookie")

        # Delete ACC-002 WITHOUT deleting its data directory (default UI behavior)
        del_res = api.delete_profile(int(r2["data"]["id"]), delete_data_dir=False)
        assert del_res["ok"] is True
        assert leftover_dir.is_dir()

        # Creating a brand-new profile MUST NOT reuse ACC-002 (must advance to ACC-003)
        r3 = api.create_profile({"name": "Fresh-Bare"})
        assert r3["ok"] is True
        assert r3["data"]["code"] == "ACC-003"

        # Manual code collision with a leftover non-empty data dir must also be blocked
        coll = api.create_profile({"name": "Hijack-Attempt", "code": "ACC-002"})
        assert coll["ok"] is False
        assert "串环境" in str(coll["error"])

        # Even if an orphaned folder ACC-010 exists on disk from a previous vault/backup, skip past it
        (vault / "profiles" / "ACC-010").mkdir(parents=True)
        r4 = api.create_profile({"name": "After-Orphan"})
        assert r4["ok"] is True
        assert r4["data"]["code"] == "ACC-011"
    finally:
        api.safe_shutdown_all()


def test_bare_launch_isolation_flags_and_mode_switch_guard(tmp_path: Path) -> None:
    from unittest.mock import MagicMock, patch

    from PrivateBrowserManager.browser_launcher import BrowserLauncher

    chrome_exe = tmp_path / "chrome.exe"
    chrome_exe.write_bytes(b"fake-chrome")
    vault = tmp_path / "vault"
    vault.mkdir()
    launcher = BrowserLauncher(chrome_exe, vault)

    prof = {
        "id": 7,
        "code": "ACC-007",
        "local_port": 20007,
        "fingerprint_seed": 777777,
    }
    bare_args = launcher.build_launch_args(prof, direct_mode=True)
    assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in bare_args
    assert "--profile-directory=Default" in bare_args
    assert "--disable-background-mode" in bare_args
    assert not any(a.startswith("--proxy-server=") for a in bare_args)

    # While running in bare mode, requesting proxy mode must refuse instead of focusing bare window
    fake_proc = MagicMock()
    fake_proc.pid = 55123
    fake_proc.poll.return_value = None
    with patch("PrivateBrowserManager.browser_launcher.subprocess.Popen", return_value=fake_proc):
        res_bare = launcher.launch(prof, direct_mode=True)
        assert res_bare["launched"] is True

        import pytest

        with pytest.raises(RuntimeError, match="模式运行"):
            launcher.launch(prof, direct_mode=False)


def test_ui_modals_never_combine_x_show_with_string_dynamic_style() -> None:
    import re

    html = (REPO_ROOT / "PrivateBrowserManager" / "ui" / "index.html").read_text(encoding="utf-8")
    css = (REPO_ROOT / "PrivateBrowserManager" / "assets" / "styles.css").read_text(encoding="utf-8")
    panel_js = (REPO_ROOT / "mods" / "ai_login" / "panel.js").read_text(encoding="utf-8")

    # Modal A (modals.profile) must use class binding, never :style string that wipes display:none
    assert ":class=\"{ 'modal-above-mod': modals.modHost }\"" in html
    assert ":style=\"modals.modHost ? 'z-index: 85;' : ''\"" not in html
    assert ".modal-backdrop.modal-above-mod" in css

    # No element with x-show may use a string :style="..." (object syntax :style="{...}" only)
    for m in re.finditer(r"<[^>]+x-show=[^>]+>", html):
        tag = m.group(0)
        style_m = re.search(r':style="([^"]+)"', tag)
        if style_m:
            expr = style_m.group(1).strip()
            assert expr.startswith("{"), f"x-show element uses string :style which clobbers display:none: {tag}"

    # ai_login panel must not fall back from an unbound account row to Tab 1's form.profile_id
    assert "chosen ? Number(chosen) : form.profile_id" not in panel_js
    assert "(state.selectedProfileId ? Number(state.selectedProfileId) : null)" not in panel_js


def test_macos_locale_prefs_bundle_defaults_and_child_env(
    tmp_path: Path, monkeypatch
) -> None:
    import plistlib
    import sys
    from unittest.mock import MagicMock, patch

    from PrivateBrowserManager import browser_launcher as bl

    # 1. Language normalization
    assert bl._normalize_lang_parts("en-US") == ("en-US", "en-US,en", "en_US")
    assert bl._normalize_lang_parts("ja-JP") == ("ja-JP", "ja-JP,ja", "ja_JP")
    assert bl._normalize_lang_parts("en") == ("en-US", "en-US,en", "en_US")

    # 2. Pre-seeding Default/Preferences & Local State preserves unrelated existing keys
    profile_dir = tmp_path / "profiles" / "ACC-001"
    (profile_dir / "Default").mkdir(parents=True)
    (profile_dir / "Default" / "Preferences").write_text(
        json.dumps({"bookmark_bar": {"show_on_all_tabs": True}}),
        encoding="utf-8",
    )
    (profile_dir / "Local State").write_text(
        json.dumps({"os_crypt": {"encrypted_key": "KEEP_ME"}}),
        encoding="utf-8",
    )

    bl._sync_profile_locale_prefs(profile_dir, "en-US")
    prefs = json.loads((profile_dir / "Default" / "Preferences").read_text(encoding="utf-8"))
    local_state = json.loads((profile_dir / "Local State").read_text(encoding="utf-8"))
    assert prefs["bookmark_bar"]["show_on_all_tabs"] is True
    assert prefs["intl"]["accept_languages"] == "en-US,en"
    assert prefs["intl"]["selected_languages"] == "en-US,en"
    assert prefs["spellcheck"]["dictionaries"] == ["en-US"]
    assert local_state["os_crypt"]["encrypted_key"] == "KEEP_ME"
    assert local_state["intl"]["app_locale"] == "en-US"

    # 3. macOS bundle AppleLanguages & AppleLocale defaults target ONLY bundled Chromium ID
    app_bundle = tmp_path / "Chromium.app"
    exe_path = app_bundle / "Contents" / "MacOS" / "Chromium"
    exe_path.parent.mkdir(parents=True)
    exe_path.write_bytes(b"\xcf\xfa\xed\xfe")
    (app_bundle / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleExecutable": "Chromium",
                "CFBundleIdentifier": "org.chromium.Chromium",
            }
        )
    )

    monkeypatch.setattr(sys, "platform", "darwin")
    with patch("PrivateBrowserManager.browser_launcher.subprocess.run", return_value=MagicMock(returncode=0)) as mock_run:
        bl._apply_macos_bundle_locale(exe_path, "en-US")
        cmds = [c.args[0] for c in mock_run.call_args_list]
        assert ["defaults", "write", "org.chromium.Chromium", "AppleLanguages", "-array", "en-US", "en"] in cmds
        assert ["defaults", "write", "org.chromium.Chromium", "AppleLocale", "-string", "en_US"] in cmds

    # 4. POSIX child env aligns LANG/LC_ALL/LANGUAGE/TZ
    monkeypatch.setattr(bl.os, "name", "posix")
    env = bl._build_child_env("en-US", "America/New_York")
    assert env is not None
    assert env["LANG"] == "en_US.UTF-8"
    assert env["LC_ALL"] == "en_US.UTF-8"
    assert env["LANGUAGE"] == "en-US"
    assert env["TZ"] == "America/New_York"


def test_platform_lowercase_normalization_and_macos_plist_opt_in(
    tmp_path: Path, monkeypatch
) -> None:
    import plistlib
    import sys
    from unittest.mock import MagicMock, patch

    from PrivateBrowserManager import browser_launcher as bl

    app_bundle = tmp_path / "Chromium.app"
    exe_path = app_bundle / "Contents" / "MacOS" / "Chromium"
    exe_path.parent.mkdir(parents=True)
    exe_path.write_bytes(b"\xcf\xfa\xed\xfe")
    exe_path.chmod(0o755)
    (app_bundle / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleExecutable": "Chromium",
                "CFBundleIdentifier": "org.chromium.Chromium",
            }
        )
    )
    vault = tmp_path / "vault"
    vault.mkdir()
    launcher = bl.BrowserLauncher(app_bundle, vault)

    # 1. Mixed-case platform values normalize to lowercase --fingerprint-platform flags
    win_args = launcher.build_launch_args(
        {
            "id": 101,
            "code": "ACC-101",
            "local_port": 20101,
            "fingerprint_seed": 111111,
            "platform": "Windows",
        }
    )
    assert "--fingerprint-platform=windows" in win_args

    mac_args = launcher.build_launch_args(
        {
            "id": 102,
            "code": "ACC-102",
            "local_port": 20102,
            "fingerprint_seed": 222222,
            "platform": "macOS",
        }
    )
    assert "--fingerprint-platform=macos" in mac_args

    # 2. On macOS, launch() must NOT mutate shared plist via _apply_macos_bundle_locale by default
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.delenv("NEBULA_LEGACY_MACOS_PLIST_LOCALE", raising=False)

    fake_proc_1 = MagicMock(pid=61001)
    fake_proc_1.poll.return_value = None
    fake_proc_2 = MagicMock(pid=61002)
    fake_proc_2.poll.return_value = None

    prof_default = {
        "id": 101,
        "code": "ACC-101",
        "local_port": 20101,
        "fingerprint_seed": 111111,
        "platform": "macOS",
        "lang": "en-US",
    }
    prof_legacy = {
        "id": 102,
        "code": "ACC-102",
        "local_port": 20102,
        "fingerprint_seed": 222222,
        "platform": "macOS",
        "lang": "ja-JP",
    }

    with (
        patch("PrivateBrowserManager.browser_launcher._ensure_posix_executable"),
        patch(
            "PrivateBrowserManager.browser_launcher.subprocess.Popen",
            side_effect=[fake_proc_1, fake_proc_2],
        ),
        patch(
            "PrivateBrowserManager.browser_launcher._apply_macos_bundle_locale",
            wraps=bl._apply_macos_bundle_locale,
        ) as spy_plist,
        patch(
            "PrivateBrowserManager.browser_launcher.subprocess.run",
            return_value=MagicMock(returncode=0),
        ) as mock_run,
    ):
        res1 = launcher.launch(prof_default)
        assert res1["launched"] is True
        spy_plist.assert_not_called()
        mock_run.assert_not_called()

        # 3. Opt-in via NEBULA_LEGACY_MACOS_PLIST_LOCALE=1 invokes _apply_macos_bundle_locale
        monkeypatch.setenv("NEBULA_LEGACY_MACOS_PLIST_LOCALE", "1")
        res2 = launcher.launch(prof_legacy)
        assert res2["launched"] is True
        spy_plist.assert_called_once_with(exe_path, "ja-JP")
        cmds = [c.args[0] for c in mock_run.call_args_list]
        assert ["defaults", "write", "org.chromium.Chromium", "AppleLanguages", "-array", "ja-JP", "ja"] in cmds
        assert ["defaults", "write", "org.chromium.Chromium", "AppleLocale", "-string", "ja_JP"] in cmds


def test_profile_file_dialog_types_pass_pywebview_parser_and_macos_empty() -> None:
    import re

    from PrivateBrowserManager.main import build_profile_file_dialog_types

    pywebview_filter_re = re.compile(
        r"^([\w ]+)\((\*(?:\.(?:\w+|\*))*(?:;\*(?:\.(?:\w+|\*))*)*)\)$"
    )
    try:
        from webview.util import parse_file_type  # type: ignore[import-not-found]
    except ImportError:
        parse_file_type = None

    # macOS must return empty tuple for both open and save dialogs
    assert build_profile_file_dialog_types("darwin", mode="open") == ()
    assert build_profile_file_dialog_types("darwin", mode="save") == ()

    for plat in ("win32", "linux"):
        open_types = build_profile_file_dialog_types(plat, mode="open")
        save_types = build_profile_file_dialog_types(plat, mode="save")

        assert isinstance(open_types, tuple) and len(open_types) >= 2
        assert isinstance(save_types, tuple) and len(save_types) >= 2
        assert open_types[0] == "All files (*.*)"
        assert any("*.nebula" in item for item in save_types)

        for entry in (*open_types, *save_types):
            match = pywebview_filter_re.match(entry)
            assert match is not None, f"Filter failed pywebview regex on {plat}: {entry!r}"
            assert "-" not in match.group(2), f"Hyphen forbidden in extension pattern: {entry!r}"
            if parse_file_type is not None:
                desc, exts = parse_file_type(entry)
                assert desc and exts


def test_resolve_profile_dialog_directory_respects_vault_gatekeeper(tmp_path: Path) -> None:
    from PrivateBrowserManager.main import resolve_profile_dialog_directory

    # 1. Existing vault with existing exports/ returns {vault}/exports
    existing_vault = tmp_path / "mounted_vault"
    exports_dir = existing_vault / "exports"
    exports_dir.mkdir(parents=True)
    assert resolve_profile_dialog_directory(existing_vault, create_exports=False) == str(
        exports_dir.resolve()
    )
    assert resolve_profile_dialog_directory(existing_vault, create_exports=True) == str(
        exports_dir.resolve()
    )

    # 2. Existing vault without exports/: create_exports=False returns vault root without creating exports
    vault_no_exports = tmp_path / "vault_no_exports"
    vault_no_exports.mkdir()
    assert resolve_profile_dialog_directory(vault_no_exports, create_exports=False) == str(
        vault_no_exports.resolve()
    )
    assert not (vault_no_exports / "exports").exists()

    # 3. create_exports=True creates exports/ ONLY when vault_root already exists
    assert resolve_profile_dialog_directory(vault_no_exports, create_exports=True) == str(
        (vault_no_exports / "exports").resolve()
    )
    assert (vault_no_exports / "exports").is_dir()

    # 4. Missing/unmounted vault_root must NEVER be created and falls back to Path.home()
    missing_vault = tmp_path / "unmounted_vault"
    assert resolve_profile_dialog_directory(missing_vault, create_exports=False) == str(
        Path.home()
    )
    assert resolve_profile_dialog_directory(missing_vault, create_exports=True) == str(
        Path.home()
    )
    assert not missing_vault.exists()

    # 5. None / empty string falls back to Path.home()
    assert resolve_profile_dialog_directory(None, create_exports=True) == str(Path.home())
    assert resolve_profile_dialog_directory("", create_exports=True) == str(Path.home())


def test_main_file_dialog_does_not_swallow_exceptions() -> None:
    import ast

    main_src = (REPO_ROOT / "PrivateBrowserManager" / "main.py").read_text(encoding="utf-8")
    tree = ast.parse(main_src)

    file_dialog_fn: ast.FunctionDef | None = None
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "_file_dialog":
            file_dialog_fn = node
            break

    assert file_dialog_fn is not None, "_file_dialog helper not found in main.py"
    fn_src = ast.get_source_segment(main_src, file_dialog_fn) or ""

    assert "build_profile_file_dialog_types" in fn_src
    assert "resolve_profile_dialog_directory" in fn_src
    assert "directory=" in fn_src

    # Verify create_file_dialog calls pass directory=
    create_dialog_calls = [
        n
        for n in ast.walk(file_dialog_fn)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "create_file_dialog"
    ]
    assert len(create_dialog_calls) >= 2
    for call in create_dialog_calls:
        kw_names = {kw.arg for kw in call.keywords}
        assert "directory" in kw_names, "create_file_dialog must pass directory="

    # Verify exception handler re-raises instead of silently returning None
    handlers = [n for n in ast.walk(file_dialog_fn) if isinstance(n, ast.ExceptHandler)]
    assert handlers, "_file_dialog must have an explicit exception handler"
    for handler in handlers:
        has_raise = any(isinstance(stmt, ast.Raise) for stmt in ast.walk(handler))
        has_return_none = any(
            isinstance(stmt, ast.Return)
            and (stmt.value is None or (isinstance(stmt.value, ast.Constant) and stmt.value.value is None))
            for stmt in ast.walk(handler)
        )
        assert has_raise, "_file_dialog exception handler must re-raise"
        assert not has_return_none, "_file_dialog must not silently return None on exception"

    # Security red line preserved
    assert "http_server=False" in main_src


def test_main_window_title_uses_dynamic_app_version() -> None:
    from PrivateBrowserManager.api import APP_VERSION
    import PrivateBrowserManager.main as main_mod

    assert f"v{APP_VERSION}" in main_mod.WINDOW_TITLE
    assert "v1.3.3" not in main_mod.WINDOW_TITLE


def test_win10_gamebar_suppression_only_acts_when_handler_missing() -> None:
    import PrivateBrowserManager.main as main_mod

    class _FakeKey:
        def __init__(self, store: dict, path: str) -> None:
            self._store = store
            self._path = path

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    class _FakeWinReg:
        HKEY_CURRENT_USER = "HKCU"
        HKEY_CLASSES_ROOT = "HKCR"
        REG_DWORD = 4

        def __init__(self, existing: dict[tuple[str, str], dict[str, object]], subkeys: dict[tuple[str, str], list[str]] | None = None) -> None:
            self.data: dict[tuple[str, str], dict[str, object]] = {k: dict(v) for k, v in existing.items()}
            self.subkeys: dict[tuple[str, str], list[str]] = dict(subkeys or {})

        def OpenKey(self, root: str, subkey: str):
            key = (root, subkey)
            if key not in self.data and key not in self.subkeys:
                raise OSError("not found")
            return _FakeKey(self.data, f"{root}\\{subkey}")

        def CreateKeyEx(self, root: str, subkey: str):
            key = (root, subkey)
            self.data.setdefault(key, {})
            return _FakeKey(self.data, f"{root}\\{subkey}")

        def EnumKey(self, key_obj: _FakeKey, index: int) -> str:
            root, sub = key_obj._path.split("\\", 1)
            subs = self.subkeys.get((root, sub), [])
            if index >= len(subs):
                raise OSError("no more items")
            return subs[index]

        def QueryValueEx(self, key_obj: _FakeKey, name: str):
            root, sub = key_obj._path.split("\\", 1)
            vals = self.data.get((root, sub), {})
            if name not in vals:
                raise OSError("missing value")
            return vals[name], 1

        def SetValueEx(self, key_obj: _FakeKey, name: str, _reserved: int, _rtype: int, val: object) -> None:
            root, sub = key_obj._path.split("\\", 1)
            self.data.setdefault((root, sub), {})[name] = val

    # 1. Non-Windows host -> no-op
    reg_missing = _FakeWinReg({})
    assert main_mod.suppress_win10_missing_gamebar_popup(platform_name="linux", winreg_mod=reg_missing) is False
    assert reg_missing.data == {}

    # 2. Win10 LTSC / stripped build (no ms-gamingoverlay handler) -> writes HKCU GameDVR disable keys
    assert main_mod.suppress_win10_missing_gamebar_popup(platform_name="win32", winreg_mod=reg_missing, env={}) is True
    assert reg_missing.data[("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR")]["AppCaptureEnabled"] == 0
    assert reg_missing.data[("HKCU", r"System\GameConfigStore")]["GameDVR_Enabled"] == 0
    assert reg_missing.data[("HKCU", r"Software\Microsoft\GameBar")]["UseNexusForGameBarEnabled"] == 0
    assert reg_missing.data[("HKCU", r"Software\Microsoft\GameBar")]["ShowStartupPanel"] == 0

    # 3. Opt-out via NEBULA_SKIP_GAMEDVR_FIX=1 -> does not modify registry
    reg_optout = _FakeWinReg({})
    assert (
        main_mod.suppress_win10_missing_gamebar_popup(
            platform_name="win32",
            winreg_mod=reg_optout,
            env={"NEBULA_SKIP_GAMEDVR_FIX": "1"},
        )
        is False
    )
    assert reg_optout.data == {}

    # 4. System WITH Xbox Gaming Overlay installed -> untouched unless forced
    reg_present = _FakeWinReg(
        {},
        subkeys={
            (
                "HKCU",
                r"Software\Classes\Extensions\ContractId\Windows.Protocol\PackageId",
            ): ["Microsoft.XboxGamingOverlay_7.225.11011.0_x64__8wekyb3d8bbwe"]
        },
    )
    assert main_mod.suppress_win10_missing_gamebar_popup(platform_name="win32", winreg_mod=reg_present, env={}) is False
    assert reg_present.data == {}

    # Direct HKCR command handler also treated as installed
    reg_hkcr = _FakeWinReg({("HKCR", r"ms-gamingoverlay\shell\open\command"): {"DelegateExecute": "{1234}"}})
    assert main_mod.suppress_win10_missing_gamebar_popup(platform_name="win32", winreg_mod=reg_hkcr, env={}) is False


def test_win10_webview2_prerequisites_and_bundled_runtime_detection(tmp_path: Path) -> None:
    import PrivateBrowserManager.main as main_mod

    class _FakeKey:
        def __init__(self, path: tuple[str, str]) -> None:
            self.path = path

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    class _FakeWinReg:
        HKEY_LOCAL_MACHINE = "HKLM"
        HKEY_CURRENT_USER = "HKCU"

        def __init__(self, data: dict[tuple[str, str], dict[str, object]]) -> None:
            self.data = data

        def OpenKey(self, root: str, subkey: str):
            key = (root, subkey)
            if key not in self.data:
                raise OSError("missing")
            return _FakeKey(key)

        def QueryValueEx(self, key_obj: _FakeKey, name: str):
            vals = self.data.get(key_obj.path, {})
            if name not in vals:
                raise OSError("missing val")
            return vals[name], 1

    # 1. Missing .NET Framework 4.6.2+ -> clear error
    reg_no_dotnet = _FakeWinReg({})
    ok, rt, msg = main_mod.check_windows_webview2_prerequisites(
        tmp_path, platform_name="win32", winreg_mod=reg_no_dotnet, env={}
    )
    assert ok is False and rt is None and msg is not None and ".NET Framework" in msg

    # 2. .NET 4.8 present, WebView2 missing -> clear error preventing mshtml IE11 fallback
    reg_no_wv2 = _FakeWinReg(
        {("HKLM", r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full"): {"Release": 528040}}
    )
    ok, rt, msg = main_mod.check_windows_webview2_prerequisites(
        tmp_path, platform_name="win32", winreg_mod=reg_no_wv2, env={}
    )
    assert ok is False and rt is None and msg is not None and "WebView2" in msg

    # 3. Offline Win10 LTSC bundled bin/WebView2Runtime satisfies requirement without system install
    wv2_dir = tmp_path / "bin" / "WebView2Runtime"
    wv2_dir.mkdir(parents=True)
    (wv2_dir / "msedgewebview2.exe").write_bytes(b"MZ")
    ok, rt, msg = main_mod.check_windows_webview2_prerequisites(
        tmp_path, platform_name="win32", winreg_mod=reg_no_wv2, env={}
    )
    assert ok is True and rt == wv2_dir.resolve() and msg is None

    # 4. System WebView2 Runtime installed in WOW6432Node passes
    reg_wv2_ok = _FakeWinReg(
        {
            ("HKLM", r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full"): {"Release": 528040},
            (
                "HKLM",
                r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
            ): {"pv": "131.0.2903.86"},
        }
    )
    empty_app = tmp_path / "empty_app"
    empty_app.mkdir()
    ok, rt, msg = main_mod.check_windows_webview2_prerequisites(
        empty_app, platform_name="win32", winreg_mod=reg_wv2_ok, env={}
    )
    assert ok is True and rt is None and msg is None
