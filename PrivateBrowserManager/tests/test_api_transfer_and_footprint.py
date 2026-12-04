"""ManagerAPI integration tests for Single-Profile Transfer (Item 9) & Browsing Footprint (Item 10)."""

from __future__ import annotations

import io
import json
from pathlib import Path
import sqlite3
import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import PrivateBrowserManager.api as api_mod
from PrivateBrowserManager.api import CLIPBOARD_LARGE_WARNING_CHARS, ManagerAPI
from PrivateBrowserManager.profile_transfer import (
    ProfileTransferError,
    encode_profile_clipboard,
)


SAMPLE_VLESS = (
    "vless://11111111-2222-3333-4444-555555555551@203.0.113.10:443"
    "?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome"
    "&pbk=testPublicKey1234567890123456789012345678901&sid=1a2b&type=tcp#US-Node-01"
)


def _make_api(tmp_path: Path) -> tuple[ManagerAPI, Path]:
    base_dir = tmp_path / "app"
    base_dir.mkdir()
    vault_root = tmp_path / "vault"
    vault_root.mkdir()
    cfg = base_dir / "config.local.json"
    cfg.write_text(
        json.dumps(
            {
                "vault_root": str(vault_root),
                "chrome_exe": "bin/chromium/chrome.exe",
                "xray_exe": "bin/xray.exe",
                "port_start": 28001,
                "port_end": 28999,
            }
        ),
        encoding="utf-8",
    )
    api = ManagerAPI(config_path=cfg, base_dir=base_dir, auto_start_xray=False)
    return api, vault_root


def test_api_generate_profile_footprint_running_guard_and_create_hook(tmp_path: Path) -> None:
    api, vault_root = _make_api(tmp_path)
    try:
        # 1. Create profile with generate_footprint hook
        created = api.create_profile(
            {
                "name": "东京研发号",
                "lang": "ja-JP",
                "timezone": "Asia/Tokyo",
                "generate_footprint": {
                    "style": "dev",
                    "intensity": "light",
                    "days": 14,
                },
            }
        )
        assert created["ok"] is True
        prof = created["data"]
        assert prof["footprint"]["region"] == "jp"
        assert prof["footprint"]["history_visits_added"] >= 15

        pdir = vault_root / "profiles" / prof["code"]
        assert (pdir / "Default" / "History").is_file()
        assert (pdir / "Default" / "Bookmarks").is_file()
        assert (pdir / "Default" / "Top Sites").is_file()

        # Verify locale prefs preserved alongside footprint Preferences merge
        prefs = json.loads((pdir / "Default" / "Preferences").read_text(encoding="utf-8"))
        assert "ja-JP" in prefs["intl"]["accept_languages"]
        assert prefs["bookmark_bar"]["show_on_all_tabs"] is True

        # Verify History version = 70 (Chromium 158)
        conn = sqlite3.connect(str(pdir / "Default" / "History"))
        ver = conn.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()[0]
        conn.close()
        assert ver == "70"

        # 2. Running profile lock guard blocks generation
        assert api._launcher is not None
        with patch.object(api._launcher, "is_running", return_value=True):
            blocked = api.generate_profile_footprint(int(prof["id"]), {"style": "ai"})
            assert blocked["ok"] is False
            assert "正在运行" in (blocked["error"] or "")

        # 3. Batch generate footprint across two stopped profiles
        p2 = api.create_profile({"name": "伦敦电商号", "lang": "en-GB", "timezone": "Europe/London"})["data"]
        batch = api.batch_generate_footprint(
            [int(prof["id"]), int(p2["id"])],
            {"style": "commerce", "intensity": "light", "mode": "append"},
        )
        assert batch["ok"] is True
        assert batch["data"]["succeeded"] == 2
        assert batch["data"]["failed"] == 0
    finally:
        api.safe_shutdown_all()


def test_api_profile_export_inspect_import_and_clipboard_roundtrip(tmp_path: Path) -> None:
    api, vault_root = _make_api(tmp_path)
    try:
        imp = api.import_nodes_batch(SAMPLE_VLESS, auto_create_profiles=True)
        assert imp["ok"] is True
        src_prof = imp["data"]["profiles"][0]
        src_pid = int(src_prof["id"])
        api.quick_update_profile_meta(src_pid, {"name": "北美主号", "notes": "原备注信息"})

        # Seed realistic footprint so profile_data has real Chromium files
        fp = api.generate_profile_footprint(src_pid, {"style": "ai", "intensity": "light"})
        assert fp["ok"] is True

        # 1. Encrypted file export
        bundle_path = tmp_path / "exported_acc.nebula-profile"
        exp = api.export_profile_file(
            src_pid,
            {
                "output_path": str(bundle_path),
                "include_node": True,
                "include_cookies": False,
                "include_user_data": True,
                "password": "secret-pass-42",
            },
        )
        assert exp["ok"] is True
        assert exp["data"]["encrypted"] is True
        assert exp["data"]["user_data_file_count"] >= 3
        assert bundle_path.is_file()

        # 2. Inspect without password -> prompts for password cleanly
        insp_locked = api.inspect_profile_import(
            {"source_type": "file", "file_path": str(bundle_path), "password": ""}
        )
        assert insp_locked["ok"] is True
        assert insp_locked["data"]["requires_password"] is True

        # 3. Inspect with password -> detects seed_conflict & matched_node
        insp = api.inspect_profile_import(
            {"source_type": "file", "file_path": str(bundle_path), "password": "secret-pass-42"}
        )
        assert insp["ok"] is True
        assert insp["data"]["requires_password"] is False
        assert insp["data"]["seed_conflict"] is True
        assert insp["data"]["matched_node_id"] == src_prof["node_id"]

        # 4. Import with seed_mode='keep' rejected due to conflict
        keep_err = api.import_profile_package(
            {
                "source_type": "file",
                "file_path": str(bundle_path),
                "password": "secret-pass-42",
                "seed_mode": "keep",
            }
        )
        assert keep_err["ok"] is False

        # 5. Import with seed_mode='new' & node_mode='dedup' succeeds and restores files
        imported = api.import_profile_package(
            {
                "source_type": "file",
                "file_path": str(bundle_path),
                "password": "secret-pass-42",
                "seed_mode": "new",
                "node_mode": "dedup",
                "name_override": "北美主号-克隆",
            }
        )
        assert imported["ok"] is True
        new_prof = imported["data"]["profile"]
        assert new_prof["code"] != src_prof["code"]
        assert new_prof["fingerprint_seed"] != src_prof["fingerprint_seed"]
        assert new_prof["local_port"] != src_prof["local_port"]
        assert new_prof["name"] == "北美主号-克隆"
        assert new_prof["notes"] == "原备注信息"
        assert imported["data"]["node_reused"] is True
        assert imported["data"]["node_created"] is False
        assert imported["data"]["files_restored"] >= 3
        assert (vault_root / "profiles" / new_prof["code"] / "Default" / "History").is_file()

        # 6. Clipboard capsule round-trip (encrypted)
        clip = api.copy_profile_clipboard(
            src_pid,
            {"scope": "config_node", "password": "clip-pw", "write_clipboard": False},
        )
        assert clip["ok"] is True
        capsule = clip["data"]["capsule"]
        assert capsule.startswith("NEBULA-PROFILE-V1:")

        clip_insp_locked = api.inspect_profile_import(
            {"source_type": "clipboard", "clipboard_text": capsule, "password": ""}
        )
        assert clip_insp_locked["ok"] is True
        assert clip_insp_locked["data"]["requires_password"] is True

        clip_imp = api.import_profile_package(
            {
                "source_type": "clipboard",
                "clipboard_text": capsule,
                "password": "clip-pw",
                "seed_mode": "new",
                "node_mode": "dedup",
                "name_override": "剪贴板粘贴环境",
            }
        )
        assert clip_imp["ok"] is True
        assert clip_imp["data"]["profile"]["name"] == "剪贴板粘贴环境"
        assert clip_imp["data"]["node_reused"] is True
    finally:
        api.safe_shutdown_all()


def test_file_dialog_nebula_extension_initial_dir_compat_and_errors(tmp_path: Path) -> None:
    api, vault_root = _make_api(tmp_path)
    try:
        # 1. 3-arg handler: default .nebula extension & initial_dir prefers vault_root before exports/ exists
        seen_calls: list[tuple[str, str, str]] = []

        def handler_3arg(mode: str, filename: str, initial_dir: str = "") -> str | None:
            seen_calls.append((mode, filename, initial_dir))
            if mode == "save":
                return str(vault_root / filename)
            return str(vault_root / "picked.nebula")

        api.set_file_dialog_handler(handler_3arg)

        res_default = api.pick_export_profile_path()
        assert res_default["ok"] is True
        assert res_default["data"]["cancelled"] is False
        assert seen_calls[-1] == ("save", "profile.nebula", str(vault_root.resolve()))
        assert not (vault_root / "exports").exists()

        # Bare name gets .nebula appended; .nebula-profile and .zip preserved
        api.pick_export_profile_path("US-001")
        assert seen_calls[-1][1] == "US-001.nebula"
        api.pick_export_profile_path("legacy.nebula-profile")
        assert seen_calls[-1][1] == "legacy.nebula-profile"
        api.pick_export_profile_path("archive.zip")
        assert seen_calls[-1][1] == "archive.zip"

        # Once exports/ exists, initial_dir switches to exports/ for both export & import dialogs
        exports_dir = vault_root / "exports"
        exports_dir.mkdir()
        api.pick_export_profile_path("US-002.nebula")
        assert seen_calls[-1] == ("save", "US-002.nebula", str(exports_dir.resolve()))

        imp_pick = api.pick_import_profile_path()
        assert imp_pick["ok"] is True
        assert imp_pick["data"]["path"] == str(vault_root / "picked.nebula")
        assert seen_calls[-1] == ("open", "", str(exports_dir.resolve()))

        # 2. Legacy 2-arg handler backward compatibility
        seen_2arg: list[tuple[str, str]] = []

        def handler_2arg(mode: str, filename: str) -> str | None:
            seen_2arg.append((mode, filename))
            return None

        api.set_file_dialog_handler(handler_2arg)
        c1 = api.pick_export_profile_path("demo")
        assert c1["ok"] is True
        assert c1["data"]["cancelled"] is True
        assert seen_2arg[-1] == ("save", "demo.nebula")

        c2 = api.pick_import_profile_path()
        assert c2["ok"] is True
        assert c2["data"]["cancelled"] is True
        assert seen_2arg[-1] == ("open", "")

        # 3. Dialog exceptions must NOT be swallowed as cancelled=True
        def broken_handler(mode: str, filename: str, initial_dir: str = "") -> str | None:
            raise RuntimeError("GTK portal crashed")

        api.set_file_dialog_handler(broken_handler)
        err_save = api.pick_export_profile_path("acc")
        assert err_save["ok"] is False
        assert "GTK portal crashed" in (err_save["error"] or "")

        err_open = api.pick_import_profile_path()
        assert err_open["ok"] is False
        assert "GTK portal crashed" in (err_open["error"] or "")

        # 4. Unmounted vault yields empty initial_dir and never auto-creates vault path
        unmounted_path = tmp_path / "never_mounted_vault"
        api._vault_mounted = False
        api._config["vault_root"] = str(unmounted_path)
        api.set_file_dialog_handler(handler_3arg)
        api.pick_export_profile_path("x")
        assert seen_calls[-1][2] == ""
        assert not unmounted_path.exists()

        # Restore mounted state and verify auto-generated export_profile_file uses .nebula
        api._vault_mounted = True
        api._config["vault_root"] = str(vault_root)
        prof = api.create_profile({"name": "自动命名环境"})["data"]
        auto_exp = api.export_profile_file(
            int(prof["id"]),
            {"include_cookies": False, "include_user_data": False},
        )
        assert auto_exp["ok"] is True
        exported_file = Path(auto_exp["data"]["output_path"])
        assert exported_file.suffix == ".nebula"
        assert exported_file.parent == exports_dir.resolve()
        assert exported_file.is_file()
    finally:
        api.safe_shutdown_all()


def test_import_profile_package_expected_cookies_and_warnings(tmp_path: Path, monkeypatch) -> None:
    api, vault_root = _make_api(tmp_path)
    try:
        # Provide a fake Chromium binary file so chrome_ready == True
        fake_chrome = tmp_path / "app" / "bin" / "chromium" / "chrome.exe"
        fake_chrome.parent.mkdir(parents=True, exist_ok=True)
        fake_chrome.write_bytes(b"fake-chrome")

        sample_cookies = [
            {"name": "sid", "value": "abc", "domain": ".example.com", "path": "/"},
            {"name": "token", "value": "xyz", "domain": ".example.com", "path": "/"},
        ]
        capsule = encode_profile_clipboard(
            {"name": "Cookie测试号", "lang": "en-US", "timezone": "America/New_York"},
            cookies=sample_cookies,
            scope="config_node_cookies",
        )

        # Case 1: expected_cookies == 2, cookies_restored == 0 -> explicit warning + clean_os_crypt=True
        captured_inject_kwargs: dict[str, object] = {}

        def fake_inject_zero(chrome_exe, profile_dir, cookies, *, timeout=25.0, clean_os_crypt=False):
            captured_inject_kwargs["clean_os_crypt"] = clean_os_crypt
            captured_inject_kwargs["count"] = len(cookies)
            return 0

        monkeypatch.setattr(api_mod, "inject_cookies_via_cdp", fake_inject_zero)
        res_zero = api.import_profile_package(
            {
                "source_type": "clipboard",
                "clipboard_text": capsule,
                "restore_cookies": True,
                "seed_mode": "new",
            }
        )
        assert res_zero["ok"] is True
        assert res_zero["data"]["expected_cookies"] == 2
        assert res_zero["data"]["cookies_restored"] == 0
        assert captured_inject_kwargs["clean_os_crypt"] is True
        assert captured_inject_kwargs["count"] == 2
        assert any("包含 2 条 Cookie，但实际还原 0 条" in w for w in res_zero["data"]["warnings"])

        # Case 2: partial restore (1 of 2) -> explicit partial warning
        def fake_inject_partial(chrome_exe, profile_dir, cookies, *, timeout=25.0, clean_os_crypt=False):
            return 1

        monkeypatch.setattr(api_mod, "inject_cookies_via_cdp", fake_inject_partial)
        res_partial = api.import_profile_package(
            {
                "source_type": "clipboard",
                "clipboard_text": capsule,
                "restore_cookies": True,
                "seed_mode": "new",
            }
        )
        assert res_partial["ok"] is True
        assert res_partial["data"]["expected_cookies"] == 2
        assert res_partial["data"]["cookies_restored"] == 1
        assert any("包含 2 条 Cookie，实际成功还原 1 条" in w for w in res_partial["data"]["warnings"])

        # Case 3: File import with expected_cookies > 0 and cookies_restored == 0 (no skipped reason)
        fake_bundle = tmp_path / "bundle.nebula"
        fake_bundle.write_bytes(b"placeholder")
        monkeypatch.setattr(
            api_mod,
            "inspect_profile_bundle",
            lambda path, password="": {
                "requires_password": False,
                "encrypted": False,
                "profile": {"name": "文件Cookie号", "lang": "en-US", "timezone": "America/New_York"},
                "node": None,
                "cookie_count": 3,
            },
        )
        monkeypatch.setattr(
            api_mod,
            "extract_profile_bundle",
            lambda *args, **kwargs: {
                "user_data_files_restored": 2,
                "cookies_restored": 0,
                "cookies_skipped_reason": None,
            },
        )
        res_file = api.import_profile_package(
            {
                "source_type": "file",
                "file_path": str(fake_bundle),
                "restore_cookies": True,
                "seed_mode": "new",
            }
        )
        assert res_file["ok"] is True
        assert res_file["data"]["expected_cookies"] == 3
        assert res_file["data"]["cookies_restored"] == 0
        assert any("包含 3 条 Cookie，但实际还原 0 条" in w for w in res_file["data"]["warnings"])
    finally:
        api.safe_shutdown_all()


def test_inspect_profile_import_truncated_capsule_not_requires_password(tmp_path: Path, monkeypatch) -> None:
    api, _ = _make_api(tmp_path)
    try:
        # 1. Real intact encrypted capsule with empty password -> requires_password=True
        enc_capsule = encode_profile_clipboard(
            {"name": "加密环境"},
            scope="config_only",
            password="pw-123",
        )
        ok_locked = api.inspect_profile_import(
            {"source_type": "clipboard", "clipboard_text": enc_capsule, "password": ""}
        )
        assert ok_locked["ok"] is True
        assert ok_locked["data"]["requires_password"] is True

        # 2. Truncated non-encrypted capsule -> ok=False (never requires_password)
        plain_capsule = encode_profile_clipboard({"name": "明文环境"}, scope="config_only")
        trunc_plain = plain_capsule[: len("NEBULA-PROFILE-V1:") + 20]
        res_trunc_plain = api.inspect_profile_import(
            {"source_type": "clipboard", "clipboard_text": trunc_plain, "password": ""}
        )
        assert res_trunc_plain["ok"] is False

        # 3. ProfileTransferError (non-auth, e.g., truncated NEBENC01) must NEVER become requires_password=True
        trunc_enc = enc_capsule[: len("NEBULA-PROFILE-V1:") + 24]
        with patch.object(
            api_mod,
            "decode_profile_clipboard",
            side_effect=ProfileTransferError("配置胶囊不完整或已被截断，请完整复制后重试"),
        ):
            res_trunc_contract = api.inspect_profile_import(
                {"source_type": "clipboard", "clipboard_text": trunc_enc, "password": ""}
            )
        assert res_trunc_contract["ok"] is False
        assert "截断" in (res_trunc_contract["error"] or "")

        # 4. End-to-end truncated NEBENC01 capsule against real decode_profile_clipboard
        res_trunc_e2e = api.inspect_profile_import(
            {"source_type": "clipboard", "clipboard_text": trunc_enc, "password": ""}
        )
        assert res_trunc_e2e["ok"] is False
    finally:
        api.safe_shutdown_all()


def test_copy_profile_clipboard_large_capsule_failure_and_cookie_filter_kwargs(
    tmp_path: Path, monkeypatch
) -> None:
    api, _ = _make_api(tmp_path)
    try:
        prof = api.create_profile({"name": "大胶囊测试号"})["data"]
        pid = int(prof["id"])

        huge_capsule = "NEBULA-PROFILE-V1:" + ("A" * CLIPBOARD_LARGE_WARNING_CHARS)
        seen_enc_kwargs: dict[str, object] = {}

        def fake_encode(
            profile,
            *,
            node=None,
            cookies=None,
            scope="config_node",
            password="",
            drop_expired_cookies=False,
            core_cookies_only=False,
        ):
            seen_enc_kwargs["drop_expired_cookies"] = drop_expired_cookies
            seen_enc_kwargs["core_cookies_only"] = core_cookies_only
            return huge_capsule

        with (
            patch.object(api_mod, "encode_profile_clipboard", fake_encode),
            patch.object(
                api_mod,
                "_write_os_clipboard",
                side_effect=OSError("clipboard locked"),
            ),
        ):
            resp = api.copy_profile_clipboard(
                pid,
                {
                    "scope": "config_only",
                    "write_clipboard": True,
                    "drop_expired_cookies": True,
                    "core_cookies_only": True,
                },
            )
        assert resp["ok"] is True
        data = resp["data"]
        assert data["copied"] is False
        assert data["clipboard_error"] == "clipboard locked"
        assert data["large_capsule"] is True
        assert data["length"] >= CLIPBOARD_LARGE_WARNING_CHARS
        assert seen_enc_kwargs == {"drop_expired_cookies": True, "core_cookies_only": True}
        assert any("写入系统剪贴板失败" in w and "clipboard locked" in w for w in data["warnings"])
        assert any("微信/QQ" in w and ".nebula" in w for w in data["warnings"])
    finally:
        api.safe_shutdown_all()

    # End-to-end cookie filtering count verification with real encode_profile_clipboard
    filter_root = tmp_path / "filter_case"
    filter_root.mkdir()
    api2, vault_root2 = _make_api(filter_root)
    try:
        prof2 = api2.create_profile({"name": "过滤Cookie号"})["data"]
        pid2 = int(prof2["id"])
        pdir2 = vault_root2 / "profiles" / prof2["code"]
        pdir2.mkdir(parents=True, exist_ok=True)
        fake_chrome2 = filter_root / "app" / "bin" / "chromium" / "chrome.exe"
        fake_chrome2.parent.mkdir(parents=True, exist_ok=True)
        fake_chrome2.write_bytes(b"fake-chrome")

        extracted_cookies = [
            {"name": "session_id", "value": "alive", "domain": ".example.com", "path": "/", "httpOnly": True, "expires": 4102444800},
            {"name": "old_session", "value": "dead", "domain": ".example.com", "path": "/", "httpOnly": True, "expires": 1000},
            {"name": "_ga", "value": "tracker", "domain": ".example.com", "path": "/", "httpOnly": False, "expires": 4102444800},
        ]
        monkeypatch.setattr(api_mod, "extract_cookies_via_cdp", lambda _c, _d: extracted_cookies)

        filtered_resp = api2.copy_profile_clipboard(
            pid2,
            {
                "scope": "config_node_cookies",
                "write_clipboard": False,
                "drop_expired_cookies": True,
                "core_cookies_only": True,
            },
        )
        assert filtered_resp["ok"] is True
        assert filtered_resp["data"]["cookie_count"] == 1
        assert filtered_resp["data"]["large_capsule"] is False
        assert filtered_resp["data"]["clipboard_error"] is None
    finally:
        api2.safe_shutdown_all()


def test_os_clipboard_windows_retries_and_globalsize_bounded_read(monkeypatch) -> None:
    import ctypes

    # Verify _win32_clipboard_apis configures GlobalSize argtypes/restype
    fake_dlls: dict[str, SimpleNamespace] = {}

    def fake_windll(name: str, use_last_error: bool = False):
        ns = SimpleNamespace(
            OpenClipboard=SimpleNamespace(),
            CloseClipboard=SimpleNamespace(),
            EmptyClipboard=SimpleNamespace(),
            IsClipboardFormatAvailable=SimpleNamespace(),
            GetClipboardData=SimpleNamespace(),
            SetClipboardData=SimpleNamespace(),
            GlobalAlloc=SimpleNamespace(),
            GlobalFree=SimpleNamespace(),
            GlobalLock=SimpleNamespace(),
            GlobalUnlock=SimpleNamespace(),
            GlobalSize=SimpleNamespace(),
        )
        fake_dlls[name] = ns
        return ns

    with patch.object(api_mod.ctypes, "WinDLL", fake_windll, create=True):
        _, k32_cfg = api_mod._win32_clipboard_apis()
    assert k32_cfg.GlobalSize.restype is ctypes.c_size_t
    assert len(k32_cfg.GlobalSize.argtypes) == 1

    monkeypatch.setattr(api_mod.os, "name", "nt")
    sleep_calls: list[float] = []
    monkeypatch.setattr(api_mod.time, "sleep", lambda sec: sleep_calls.append(sec))

    open_attempts = {"read": 0, "write": 0}
    mode = {"current": "read"}

    class FakeUser32:
        def OpenClipboard(self, hwnd):
            open_attempts[mode["current"]] += 1
            return 1 if open_attempts[mode["current"]] >= 12 else 0

        def CloseClipboard(self):
            return 1

        def EmptyClipboard(self):
            return 1

        def IsClipboardFormatAvailable(self, fmt):
            return 1

        def GetClipboardData(self, fmt):
            return 0x1001

        def SetClipboardData(self, fmt, hmem):
            return hmem

    class FakeKernel32:
        def __init__(self, byte_size: int) -> None:
            self.byte_size = byte_size
            self.unlocked = 0

        def GlobalAlloc(self, flags, size):
            return 0x2002

        def GlobalFree(self, hmem):
            return 0

        def GlobalLock(self, hmem):
            return 0x3003

        def GlobalUnlock(self, hmem):
            self.unlocked += 1
            return 1

        def GlobalSize(self, hmem):
            return self.byte_size

    user32 = FakeUser32()
    kernel32 = FakeKernel32(byte_size=18)  # 9 UTF-16 code units
    monkeypatch.setattr(api_mod, "_win32_clipboard_apis", lambda: (user32, kernel32))

    wstring_args: list[tuple[int, int]] = []

    def fake_wstring_at(ptr: int, size: int = -1) -> str:
        wstring_args.append((ptr, size))
        return "hi\r\nok\x00GARBAGE"[:size]

    monkeypatch.setattr(api_mod.ctypes, "wstring_at", fake_wstring_at)
    monkeypatch.setattr(api_mod.ctypes, "memmove", lambda ptr, raw, n: None)

    # Read succeeds on 12th OpenClipboard attempt (> 5) and bounds read to byte_size // 2 == 9
    text = api_mod._read_os_clipboard()
    assert text == "hi\nok"
    assert open_attempts["read"] == 12
    assert wstring_args == [(0x3003, 9)]
    assert sleep_calls[:11] == [0.02] * 11

    # GlobalSize == 0 returns "" without calling wstring_at
    kernel32.byte_size = 0
    open_attempts["read"] = 12
    wstring_args.clear()
    assert api_mod._read_os_clipboard() == ""
    assert wstring_args == []

    # Write also retries > 5 times (succeeds on 12th attempt)
    mode["current"] = "write"
    api_mod._write_os_clipboard("hello\nworld")
    assert open_attempts["write"] == 12


def test_os_clipboard_macos_utf8_env_and_timeout(monkeypatch) -> None:
    monkeypatch.setattr(api_mod.os, "name", "posix")
    monkeypatch.setattr(api_mod.sys, "platform", "darwin")

    captured: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(cmd, **kwargs):
        captured.append((list(cmd), dict(kwargs)))
        if cmd == ["pbpaste"]:
            return SimpleNamespace(returncode=0, stdout="中文\r\n测试".encode("utf-8"), stderr=b"")
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(api_mod.subprocess, "run", fake_run)

    assert api_mod._read_os_clipboard() == "中文\n测试"
    read_cmd, read_kw = captured[-1]
    assert read_cmd == ["pbpaste"]
    assert read_kw["timeout"] == 8
    assert read_kw["env"]["LANG"] == "en_US.UTF-8"
    assert read_kw["env"]["LC_CTYPE"] == "UTF-8"

    api_mod._write_os_clipboard("你好世界")
    write_cmd, write_kw = captured[-1]
    assert write_cmd == ["pbcopy"]
    assert write_kw["input"] == "你好世界".encode("utf-8")
    assert write_kw["timeout"] == 8
    assert write_kw["check"] is True
    assert write_kw["env"]["LANG"] == "en_US.UTF-8"
    assert write_kw["env"]["LC_CTYPE"] == "UTF-8"

    # Non-zero pbpaste exit raises OSError
    monkeypatch.setattr(
        api_mod.subprocess,
        "run",
        lambda cmd, **kw: SimpleNamespace(returncode=1, stdout=b"", stderr=b"pasteboard unavailable"),
    )
    with pytest.raises(OSError):
        api_mod._read_os_clipboard()


def test_os_clipboard_linux_wayland_x11_priority_devnull_and_missing_tools(monkeypatch) -> None:
    monkeypatch.setattr(api_mod.os, "name", "posix")
    monkeypatch.setattr(api_mod.sys, "platform", "linux")

    # 1. Wayland vs X11 tool priority
    wl_read = api_mod._linux_clipboard_read_cmds({"WAYLAND_DISPLAY": "wayland-0", "DISPLAY": ":0"})
    wl_write = api_mod._linux_clipboard_write_cmds({"WAYLAND_DISPLAY": "wayland-0", "DISPLAY": ":0"})
    assert wl_read[0][0] == "wl-paste"
    assert wl_write[0][0] == "wl-copy"

    x11_read = api_mod._linux_clipboard_read_cmds({"DISPLAY": ":0"})
    x11_write = api_mod._linux_clipboard_write_cmds({"DISPLAY": ":0"})
    assert x11_read[0] == ["xclip", "-selection", "clipboard", "-o"]
    assert x11_write[0] == ["xclip", "-selection", "clipboard", "-i"]
    assert x11_write[1][0] == "xsel"
    assert x11_write[2][0] == "wl-copy"

    # 2. X11 write uses Popen with DEVNULL for stdout/stderr (anti-hang) & falls back on tool error
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setattr(api_mod.shutil, "which", lambda name: f"/usr/bin/{name}")

    popen_calls: list[tuple[list[str], dict[str, object], bytes]] = []

    class FakePopen:
        def __init__(self, cmd, **kwargs):
            self.cmd = list(cmd)
            self.kwargs = dict(kwargs)
            self._buf = io.BytesIO()
            self.stdin = self._buf
            self.returncode = 0
            self._written = b""
            orig_close = self._buf.close

            def _record_and_close():
                self._written = self._buf.getvalue()
                orig_close()

            self._buf.close = _record_and_close  # type: ignore[method-assign]

        def wait(self, timeout=None):
            # Simulate xclip failing on first call and xsel succeeding, or xclip succeeding
            self.returncode = 1 if self.cmd[0] == "wl-copy" else 0
            popen_calls.append((self.cmd, self.kwargs, self._written))
            return self.returncode

    monkeypatch.setattr(api_mod.subprocess, "Popen", FakePopen)
    api_mod._write_os_clipboard("NEBULA-PROFILE-V1:test")
    assert len(popen_calls) == 1
    cmd_used, popen_kw, written_bytes = popen_calls[0]
    assert cmd_used == ["xclip", "-selection", "clipboard", "-i"]
    assert popen_kw["stdin"] == subprocess.PIPE
    assert popen_kw["stdout"] == subprocess.DEVNULL
    assert popen_kw["stderr"] == subprocess.DEVNULL
    assert written_bytes == b"NEBULA-PROFILE-V1:test"

    # Wayland where wl-copy fails -> falls back to xclip and succeeds (does NOT fail on wl-copy error)
    popen_calls.clear()
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    api_mod._write_os_clipboard("fallback-ok")
    assert [c[0][0] for c in popen_calls] == ["wl-copy", "xclip"]
    assert popen_calls[1][2] == b"fallback-ok"

    # 3. Empty clipboard via wl-paste (exit 1 + "Nothing is copied") returns "" gracefully
    monkeypatch.setattr(
        api_mod.shutil,
        "which",
        lambda name: "/usr/bin/wl-paste" if name == "wl-paste" else None,
    )
    monkeypatch.setattr(
        api_mod.subprocess,
        "run",
        lambda cmd, **kw: SimpleNamespace(returncode=1, stdout=b"", stderr=b"Nothing is copied\n"),
    )
    assert api_mod._read_os_clipboard() == ""

    # 4. Missing ALL tools raises OSError for both read and write (never silently returns None)
    monkeypatch.setattr(api_mod.shutil, "which", lambda _name: None)
    with pytest.raises(OSError, match="未检测到系统剪贴板工具"):
        api_mod._read_os_clipboard()
    with pytest.raises(OSError, match="未检测到系统剪贴板工具"):
        api_mod._write_os_clipboard("cannot-write")


def test_api_footprint_show_bookmark_bar_and_color_scheme_transfer_parity(tmp_path: Path) -> None:
    api, vault_root = _make_api(tmp_path)
    try:
        # 1. Create profile with color_scheme='dark' and generate_footprint(show_bookmark_bar=False)
        res = api.create_profile(
            {
                "name": "新加坡暗色号",
                "lang": "en-SG",
                "timezone": "Asia/Singapore",
                "color_scheme": "dark",
                "generate_footprint": {
                    "style": "ai",
                    "intensity": "light",
                    "days": 14,
                    "include_history": False,
                    "include_bookmarks": True,
                    "include_shortcuts": True,
                    "show_bookmark_bar": False,
                },
            }
        )
        assert res["ok"] is True
        prof = res["data"]
        assert prof["color_scheme"] == "dark"
        pdir = vault_root / "profiles" / prof["code"]
        prefs = json.loads((pdir / "Default" / "Preferences").read_text(encoding="utf-8"))
        assert prefs["bookmark_bar"]["show_on_all_tabs"] is False
        assert (pdir / "Default" / "Top Sites").is_file()
        assert not (pdir / "Default" / "History").exists()

        # 2. Export & re-import preserves color_scheme across machines
        bundle = tmp_path / "sg_dark.nebula"
        exp = api.export_profile_file(
            int(prof["id"]),
            {"output_path": str(bundle), "include_cookies": False, "include_user_data": False},
        )
        assert exp["ok"] is True
        imp = api.import_profile_package(
            {"source_type": "file", "file_path": str(bundle), "seed_mode": "new", "restore_cookies": False}
        )
        assert imp["ok"] is True
        assert imp["data"]["profile"]["color_scheme"] == "dark"
    finally:
        api.safe_shutdown_all()


def test_api_screen_resolution_dpr_defaults_transfer_and_auto_color_scheme_freeze(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import PrivateBrowserManager.profile_transfer as pt_mod

    api, _vault_root = _make_api(tmp_path)
    try:
        # 1. Platform default screen_resolution & DPR (windows -> 1920x1080/1, macos -> 1440x900/2)
        win_res = api.create_profile(
            {
                "name": "Win 默认屏幕",
                "platform": "windows",
                "color_scheme": "auto",
            }
        )
        assert win_res["ok"] is True
        win_prof = win_res["data"]
        assert win_prof["screen_resolution"] == "1920x1080"
        assert win_prof["device_scale_factor"] == "1"
        assert win_prof["color_scheme"] == "auto"

        mac_res = api.create_profile(
            {
                "name": "Mac 默认屏幕",
                "platform": "macos",
            }
        )
        assert mac_res["ok"] is True
        assert mac_res["data"]["screen_resolution"] == "1440x900"
        assert mac_res["data"]["device_scale_factor"] == "2"

        # Explicit device_scale_factor='auto' is still respected when requested
        auto_dpr_res = api.create_profile(
            {
                "name": "显式自动 DPR",
                "platform": "windows",
                "device_scale_factor": "auto",
            }
        )
        assert auto_dpr_res["ok"] is True
        assert auto_dpr_res["data"]["device_scale_factor"] == "auto"

        # Batch/subscription auto-created profiles also populate explicit cross-OS parity defaults
        batch_node = api._db.create_node(  # type: ignore[union-attr]
            {
                "name": "US-Node",
                "raw_uri": "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443#US-Node",
                "protocol": "vless",
                "host": "1.2.3.4",
                "port": 443,
            }
        )
        batch_profiles = api._create_profiles_for_nodes([batch_node])
        assert len(batch_profiles) == 1
        assert batch_profiles[0]["screen_resolution"] in ("1920x1080", "1440x900")
        assert batch_profiles[0]["device_scale_factor"] in ("1", "2")
        assert batch_profiles[0]["color_scheme"] in ("light", "dark")
        assert batch_profiles[0]["refresh_rate"] == 60

        # 2. Exporting a color_scheme='auto' profile freezes it to the detected host theme
        monkeypatch.setattr(pt_mod, "detect_host_color_scheme", lambda host_platform=None: "dark")
        bundle = tmp_path / "win_auto_freeze.nebula"
        exp = api.export_profile_file(
            int(win_prof["id"]),
            {"output_path": str(bundle), "include_cookies": False, "include_user_data": False},
        )
        assert exp["ok"] is True
        assert exp["data"]["manifest"]["profile"]["color_scheme"] == "dark"
        assert exp["data"]["manifest"]["profile"]["screen_resolution"] == "1920x1080"
        assert exp["data"]["manifest"]["profile"]["device_scale_factor"] == "1"

        # Clipboard capsule also freezes color_scheme='auto' and preserves screen_resolution + DPR
        clip = api.copy_profile_clipboard(
            int(mac_res["data"]["id"]),
            {"scope": "config_only", "write_clipboard": False},
        )
        assert clip["ok"] is True
        decoded = pt_mod.decode_profile_clipboard(clip["data"]["capsule"])
        assert decoded["profile"]["screen_resolution"] == "1440x900"
        assert decoded["profile"]["device_scale_factor"] == "2"

        # 3. Importing preserves screen_resolution, device_scale_factor, and frozen color_scheme
        imp = api.import_profile_package(
            {"source_type": "file", "file_path": str(bundle), "seed_mode": "new", "restore_cookies": False}
        )
        assert imp["ok"] is True
        imported_prof = imp["data"]["profile"]
        assert imported_prof["screen_resolution"] == "1920x1080"
        assert imported_prof["device_scale_factor"] == "1"
        assert imported_prof["color_scheme"] == "dark"
    finally:
        api.safe_shutdown_all()
