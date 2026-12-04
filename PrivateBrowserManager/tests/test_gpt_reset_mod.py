"""Regression & integration tests for the community ``gpt_reset`` Mod and Mod author attribution."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import socket
import struct
import sys
import threading
import time
from typing import Any
from unittest import mock

import pytest

from PrivateBrowserManager.api import ManagerAPI
from PrivateBrowserManager.mod_store import inspect_mod_archive_bytes
from scripts.package_mods import package_single_mod, validate_mod_dir, validate_registry, validate_store_catalog, validate_store_submissions

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
PKG_ROOT = REPO_ROOT / "PrivateBrowserManager"
AI_LOGIN_DIR = REPO_ROOT / "mods" / "ai_login"
GPT_RESET_DIR = REPO_ROOT / "mods" / "gpt_reset"


def _load_gpt_reset_pkg() -> tuple[Any, Any, Any, Any]:
    """Import ``mods/gpt_reset`` as an isolated Python package for unit testing."""
    pkg_name = "test_nebula_mod_gpt_reset"
    if pkg_name not in sys.modules:
        pkg_spec = importlib.util.spec_from_loader(pkg_name, loader=None, is_package=True)
        assert pkg_spec is not None
        pkg_mod = importlib.util.module_from_spec(pkg_spec)
        pkg_mod.__path__ = [str(GPT_RESET_DIR)]
        sys.modules[pkg_name] = pkg_mod

    loaded = []
    for sub in ("cdp", "keepalive", "prompts", "chatgpt", "backend"):
        full = f"{pkg_name}.{sub}"
        if full in sys.modules:
            loaded.append(sys.modules[full])
            continue
        spec = importlib.util.spec_from_file_location(full, GPT_RESET_DIR / f"{sub}.py")
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        sys.modules[full] = mod
        spec.loader.exec_module(mod)
        loaded.append(mod)
    return loaded[0], loaded[1], loaded[3], loaded[4]  # cdp, keepalive, chatgpt, backend


# ---------------------------------------------------------------------------
# 1. Manifests, Authors, Catalogs & Offline UI Hygiene
# ---------------------------------------------------------------------------


def test_authors_catalogs_and_deterministic_packages(tmp_path: Path) -> None:
    # Community Mods must live under top-level mods/, NOT bundled inside PrivateBrowserManager/mods/
    assert not (PKG_ROOT / "mods" / "ai_login").exists()
    assert not (PKG_ROOT / "mods" / "gpt_reset").exists()

    ai_manifest = validate_mod_dir(AI_LOGIN_DIR, enforce_folder_match=True)
    gpt_manifest = validate_mod_dir(GPT_RESET_DIR, enforce_folder_match=True)

    assert ai_manifest["author"] == "余元"
    assert gpt_manifest["author"] == "owlcity"
    assert gpt_manifest["version"] == "1.2.2"
    assert (GPT_RESET_DIR / "NOTICE.md").is_file()

    ai_zip, ai_sha = package_single_mod(AI_LOGIN_DIR, tmp_path)
    gpt_zip, gpt_sha = package_single_mod(GPT_RESET_DIR, tmp_path)

    catalog = validate_store_catalog(REPO_ROOT / "mod-store" / "catalog.json", mods_dir=REPO_ROOT / "mods")
    registry = validate_registry(REPO_ROOT / "registry" / "mods.json", mods_dir=REPO_ROOT / "mods")
    sub_count = validate_store_submissions(REPO_ROOT / "mod-store" / "submissions", mods_dir=REPO_ROOT / "mods")
    assert sub_count >= 2

    cat_by_id = {m["id"]: m for m in catalog["mods"]}
    reg_by_id = {m["id"]: m for m in registry["mods"]}

    assert cat_by_id["ai_login"]["author"] == "余元"
    assert cat_by_id["ai_login"]["bundled"] is False
    assert cat_by_id["ai_login"]["official"] is False
    assert cat_by_id["ai_login"]["verified"] is True
    assert cat_by_id["ai_login"]["sha256"] == ai_sha
    assert cat_by_id["ai_login"]["size_bytes"] == ai_zip.stat().st_size
    assert reg_by_id["ai_login"]["author"] == "余元"
    assert reg_by_id["ai_login"]["bundled"] is False
    assert reg_by_id["ai_login"]["official"] is False
    assert reg_by_id["ai_login"]["sha256"] == ai_sha

    assert cat_by_id["gpt_reset"]["author"] == "owlcity"
    assert cat_by_id["gpt_reset"]["bundled"] is False
    assert cat_by_id["gpt_reset"]["official"] is False
    assert cat_by_id["gpt_reset"]["verified"] is True
    assert cat_by_id["gpt_reset"]["version"] == "1.2.2"
    assert cat_by_id["gpt_reset"]["sha256"] == gpt_sha
    assert cat_by_id["gpt_reset"]["size_bytes"] == gpt_zip.stat().st_size
    assert reg_by_id["gpt_reset"]["author"] == "owlcity"
    assert reg_by_id["gpt_reset"]["sha256"] == gpt_sha

    # Verify Mod Store ZIP security inspection succeeds cleanly
    inspected = inspect_mod_archive_bytes(gpt_zip.read_bytes())
    assert inspected["id"] == "gpt_reset"
    assert inspected["author"] == "owlcity"
    assert inspected["version"] == "1.2.2"
    assert inspected["sha256"] == gpt_sha
    assert inspected["file_count"] >= 10


def test_offline_assets_and_ui_author_display() -> None:
    url_re = re.compile(r"https?://", re.IGNORECASE)
    for asset in (
        GPT_RESET_DIR / "panel.html",
        GPT_RESET_DIR / "panel.css",
        PKG_ROOT / "ui" / "index.html",
        PKG_ROOT / "assets" / "styles.css",
    ):
        assert not url_re.search(asset.read_text(encoding="utf-8")), f"Forbidden external URL in {asset}"

    ui_html = (PKG_ROOT / "ui" / "index.html").read_text(encoding="utf-8")
    assert "'作者：' + m.author" in ui_html
    assert "'作者：' + item.author" in ui_html
    assert "'作者：' + activeMod.author" in ui_html
    assert "'作者：' + inlineMod.mod.author" in ui_html
    assert "directWarnTarget.scene !== 'mod_inject' && directWarnTarget.scene !== 'mod_verify'" in ui_html

    panel_js = (GPT_RESET_DIR / "panel.js").read_text(encoding="utf-8")
    assert "scene: 'launch'" in panel_js
    assert "mod_gpt_reset" not in panel_js


# ---------------------------------------------------------------------------
# 2. Mod Host Integration with ManagerAPI
# ---------------------------------------------------------------------------


def test_gpt_reset_loads_in_nebula_host_alongside_ai_login(tmp_path: Path) -> None:
    import shutil

    base_dir = tmp_path / "app"
    vault_root = tmp_path / "vault"
    vault_root.mkdir(parents=True, exist_ok=True)
    (base_dir / "mods").mkdir(parents=True, exist_ok=True)

    shutil.copytree(AI_LOGIN_DIR, base_dir / "mods" / "ai_login")
    shutil.copytree(GPT_RESET_DIR, base_dir / "mods" / "gpt_reset")

    cfg_path = base_dir / "config.local.json"
    cfg_path.write_text(
        json.dumps(
            {
                "vault_root": str(vault_root),
                "chrome_exe": "bin/chromium/chrome",
                "xray_exe": "bin/xray",
                "port_start": 25001,
                "port_end": 25999,
            }
        ),
        encoding="utf-8",
    )
    api = ManagerAPI(config_path=cfg_path, base_dir=base_dir, auto_start_xray=False)
    try:
        mods_resp = api.list_mods()
        assert mods_resp["ok"] is True
        by_id = {m["id"]: m for m in mods_resp["data"]}
        assert by_id["ai_login"]["loaded"] is True
        assert by_id["ai_login"]["author"] == "余元"
        assert by_id["gpt_reset"]["loaded"] is True
        assert by_id["gpt_reset"]["author"] == "owlcity"

        ov = api.invoke_mod("gpt_reset", "overview", {})
        assert ov["ok"] is True
        assert ov["data"]["profiles"] == []

        ka = api.invoke_mod("gpt_reset", "ka_state", {})
        assert ka["ok"] is True
        assert ka["data"]["bank_size"] > 0

        # Backup hook runs cleanly even before state files exist and after state files exist
        cfg_resp = api.invoke_mod("gpt_reset", "ka_config", {"config": {"enabled": False, "min_hours": 12, "max_hours": 24}})
        assert cfg_resp["ok"] is True
        backup_dir = vault_root / "backups"
        backed = api._mod_manager.on_backup(backup_dir)
        assert any("gpt_reset_keepalive_" in p for p in backed)
    finally:
        api.safe_shutdown_all()


# ---------------------------------------------------------------------------
# 3. Unit Tests for Every Fixed Bug in gpt_reset
# ---------------------------------------------------------------------------


def test_chatgpt_iso_reset_at_and_invalid_timestamps() -> None:
    _cdp, _ka, chatgpt, _backend = _load_gpt_reset_pkg()

    assert chatgpt.iso_utc(1700000000) == "2023-11-14T22:13:20Z"
    assert chatgpt.iso_utc("2026-12-03T10:30:00Z") == "2026-12-03T10:30:00Z"
    assert chatgpt.iso_utc("1700000000") == "2023-11-14T22:13:20Z"
    assert chatgpt.iso_utc("not-a-timestamp") is None
    assert chatgpt.iso_utc(1e20) is None
    assert chatgpt.fmt_local(1e20) == "-"

    win = chatgpt._window({
        "limit_window_seconds": 18000,
        "used_percent": 35.5,
        "reset_at": "2026-12-03T15:00:00+00:00",
    })
    assert win is not None
    assert win["reset_at"] == "2026-12-03T15:00:00Z"
    assert win["left_percent"] == 64.5


def test_cdp_malformed_json_raises_cdperror_and_drain_events() -> None:
    cdp, _ka, _chatgpt, _backend = _load_gpt_reset_pkg()

    s1, s2 = socket.socketpair()
    try:
        sess = object.__new__(cdp.CDPSession)
        sess._sock = s1
        sess._buf = bytearray()
        sess._next_id = 0
        import collections

        sess._events = collections.deque(
            [
                {"method": "Fetch.requestPaused", "params": {"requestId": "1"}},
                {"method": "Network.responseReceived", "params": {}},
                {"method": "Fetch.requestPaused", "params": {"requestId": "2"}},
            ],
            maxlen=100,
        )

        # O(N) drain_events preserves non-matching events in order
        drained = sess.drain_events("Fetch.")
        assert len(drained) == 2
        assert len(sess._events) == 1
        assert sess._events[0]["method"] == "Network.responseReceived"

        # Malformed JSON frame must raise CDPError, not raw JSONDecodeError
        bad_payload = b"{not valid json"
        frame = bytes([0x81, len(bad_payload)]) + bad_payload
        s2.sendall(frame)
        with pytest.raises(cdp.CDPError):
            sess._recv_message(1.0)
    finally:
        s1.close()
        s2.close()


def test_keepalive_atomic_write_retries_permission_error(tmp_path: Path) -> None:
    _cdp, keepalive, _chatgpt, _backend = _load_gpt_reset_pkg()
    target = tmp_path / "nested" / "keepalive.json"

    real_replace = keepalive.os.replace
    calls = {"n": 0}

    def flaky_replace(src: Path, dst: Path) -> None:
        calls["n"] += 1
        if calls["n"] < 3:
            raise PermissionError("simulated AV lock")
        real_replace(src, dst)

    with mock.patch.object(keepalive.os, "replace", side_effect=flaky_replace):
        keepalive.atomic_write_text(target, '{"ok": true}')

    assert calls["n"] == 3
    assert json.loads(target.read_text(encoding="utf-8")) == {"ok": True}
    assert list(target.parent.glob(".*.tmp")) == []


def test_reset_usage_resilient_to_cleanup_and_toast_cdp_errors() -> None:
    cdp, _ka, chatgpt, _backend = _load_gpt_reset_pkg()

    class FakeSession:
        def __init__(self) -> None:
            self.events: list[dict[str, Any]] = []

        def send(self, method: str, params: dict[str, Any] | None = None, *, timeout: float = 20.0) -> dict[str, Any]:
            if method == "Network.disable":
                raise cdp.CDPError("target already closed")
            return {}

        def drain_events(self, prefix: str = "") -> list[dict[str, Any]]:
            return []

        def wait_event(self, pred: Any, *, timeout: float) -> Any:
            return None

    class FakePage:
        def __init__(self) -> None:
            self.session = FakeSession()
            self.closed = False
            self.toast_calls = 0
            self.locate_calls = 0

        def navigate(self, url: str, *, timeout: float = 20.0) -> None:
            pass

        def wait_ready(self, *, timeout: float = 20.0, path_prefix: str | None = None) -> None:
            pass

        def eval(self, expr: str, *, timeout: float = 10.0) -> Any:
            if expr == chatgpt._SESSION_JS:
                return {
                    "httpStatus": 200,
                    "isJson": True,
                    "hasAccessToken": True,
                    "email": "u@example.com",
                    "meStatus": 200,
                }
            if expr == chatgpt._TOASTS_JS:
                self.toast_calls += 1
                if self.toast_calls >= 2:
                    raise cdp.CDPError("context destroyed after reset")
                return []
            return None

        def wait_for(self, expr: str, pred: Any, *, timeout: float, interval: float = 0.3) -> Any:
            self.locate_calls += 1
            if self.locate_calls == 1:
                return {"found": True, "x": 100, "y": 200, "action": "Use reset", "matchedBy": "date"}
            return {"found": True, "x": 120, "y": 220, "action": "Confirm", "matchedBy": "date"}

        def click(self, x: float, y: float) -> None:
            pass

        def close(self) -> None:
            self.closed = True

    before = {
        "windows": [{"kind": "weekly", "left_percent": 10.0}],
        "reset_cards": {
            "usable_count": 1,
            "ui_rows": 1,
            "cards": [{"id": "c1", "title": "Weekly reset", "status": "available", "usable": True, "expires_at": "2026-12-30T00:00:00Z", "ui_index": 0}],
        },
    }
    after = {
        "windows": [{"kind": "weekly", "left_percent": 100.0}],
        "reset_cards": {
            "usable_count": 0,
            "ui_rows": 0,
            "cards": [{"id": "c1", "title": "Weekly reset", "status": "used", "usable": False, "expires_at": "2026-12-30T00:00:00Z", "ui_index": None}],
        },
    }
    fake_page = FakePage()
    read_calls = {"n": 0}

    def fake_read_usage(_page: Any) -> dict[str, Any]:
        read_calls["n"] += 1
        return before if read_calls["n"] == 1 else after

    class FakeWatch:
        def __init__(self, _sess: Any) -> None:
            self.started = False

        def poll(self, timeout: float) -> dict[str, Any] | None:
            if timeout < 1.0:
                return None
            self.started = True
            return {"method": "POST", "path": "/redeem", "status": 200, "json": {"code": "reset"}}

    with (
        mock.patch.object(chatgpt, "_open", return_value=fake_page),
        mock.patch.object(chatgpt, "_read_usage", side_effect=fake_read_usage),
        mock.patch.object(chatgpt, "_RedeemWatch", FakeWatch),
    ):
        res = chatgpt.reset_usage(9222, dry_run=False)

    assert res["ok"] is True
    assert res["status"] == "reset"
    assert fake_page.closed is True


def test_send_keepalive_modern_ui_empty_composer_without_submit_button() -> None:
    _cdp, _ka, chatgpt, _backend = _load_gpt_reset_pkg()

    class FakeSession:
        def __init__(self) -> None:
            self.continued: list[str] = []
            self.sent_methods: list[str] = []
            self.events: list[dict[str, Any]] = [
                {
                    "method": "Fetch.requestPaused",
                    "params": {
                        "requestId": "side-1",
                        "request": {"method": "GET", "url": "https://chatgpt.com/backend-api/conversations"},
                    },
                }
            ]
            self.post_emitted = False

        def send(self, method: str, params: dict[str, Any] | None = None, *, timeout: float = 20.0) -> dict[str, Any]:
            self.sent_methods.append(method)
            if method == "Fetch.continueRequest" and params:
                self.continued.append(params["requestId"])
            return {}

        def drain_events(self, prefix: str = "") -> list[dict[str, Any]]:
            out = [e for e in self.events if str(e.get("method", "")).startswith(prefix)]
            self.events = [e for e in self.events if e not in out]
            return out

        def pump(self, duration: float) -> None:
            pass

        def wait_event(self, pred: Any, *, timeout: float) -> Any:
            if not self.post_emitted:
                self.post_emitted = True
                return {
                    "method": "Fetch.requestPaused",
                    "params": {
                        "requestId": "conv-1",
                        "request": {
                            "method": "POST",
                            "url": "https://chatgpt.com/backend-api/f/conversation",
                            "postData": json.dumps({"history_and_training_disabled": True}),
                        },
                    },
                }
            return None

    class FakePage:
        def __init__(self) -> None:
            self.session = FakeSession()
            self.closed = False
            self.reply_polls = 0

        def navigate(self, url: str, *, timeout: float = 20.0) -> None:
            pass

        def wait_ready(self, *, timeout: float = 20.0, path_prefix: str | None = None) -> None:
            pass

        def click(self, x: float, y: float) -> None:
            pass

        def eval(self, expr: str, *, timeout: float = 10.0) -> Any:
            if expr == chatgpt._SESSION_JS:
                return {"httpStatus": 200, "isJson": True, "hasAccessToken": True, "email": "u@example.com", "meStatus": 200}
            if expr == chatgpt._COMPOSER_JS:
                return {"found": True, "dialog": False, "temporary": True, "tz": "UTC", "offset": 0, "x": 10, "y": 10, "text": "hello"}
            if expr == chatgpt._FOCUS_COMPOSER_JS:
                return True
            if expr == chatgpt._SEND_READY_JS:
                return True
            if expr == chatgpt._REPLY_JS:
                self.reply_polls += 1
                # Modern ChatGPT: submit button absent (voice icon shown), stop button absent after done
                return {"generating": False, "submit": False, "idle": True, "reply": "Here is the answer."}
            return None

        def close(self) -> None:
            self.closed = True

    fake_page = FakePage()
    fake_clock = {"t": 100.0}

    def fake_monotonic() -> float:
        fake_clock["t"] += 1.0
        return fake_clock["t"]

    with (
        mock.patch.object(chatgpt, "_open", return_value=fake_page),
        mock.patch.object(chatgpt, "_type_like_person", lambda page, text, rng, between=None: between() if between else None),
        mock.patch.object(chatgpt.time, "sleep", lambda _s: None),
        mock.patch.object(chatgpt.time, "monotonic", side_effect=fake_monotonic),
    ):
        res = chatgpt.send_keepalive(9222, "hello", timeout=60.0)

    assert res["ok"] is True
    assert res["sent"] is True
    assert res["reply"] == "Here is the answer."
    assert "side-1" in fake_page.session.continued
    assert "conv-1" in fake_page.session.continued
    assert fake_page.reply_polls == 2  # finished immediately after reply stabilized, NOT 150s timeout!
    assert fake_page.closed is True


def test_backend_keepalive_non_retry_config_reschedule_and_lifecycle(tmp_path: Path) -> None:
    _cdp, keepalive, _chatgpt, backend = _load_gpt_reset_pkg()

    class FakeContext:
        def __init__(self, data_dir: Path) -> None:
            self.data_dir = data_dir
            self.mounted = True
            self.profiles: dict[int, dict[str, Any]] = {
                1: {"id": 1, "code": "P-01", "name": "Unbound", "node_id": None, "timezone": "UTC"},
                2: {"id": 2, "code": "P-02", "name": "Bound", "node_id": 10, "timezone": "UTC"},
            }

        def is_vault_mounted(self) -> bool:
            return self.mounted

        def get_data_dir(self) -> Path:
            return self.data_dir

        def list_profiles(self) -> list[dict[str, Any]]:
            return list(self.profiles.values())

        def get_profile(self, pid: int) -> dict[str, Any] | None:
            return self.profiles.get(pid)

    ctx = FakeContext(tmp_path / "mod_data")
    mod = backend.GptResetMod(ctx)
    mod.on_vault_open(ctx.data_dir)
    try:
        # Invalid profile_id raises ValueError cleanly
        with pytest.raises(ValueError):
            mod.handle_action("ka_run", {"profile_id": "bad"})
        with pytest.raises(ValueError):
            mod.handle_action("ka_toggle", {"profile_id": True, "enabled": True})

        # Enable keepalive on profile 1 (unbound) and profile 999 (missing)
        mod.handle_action("ka_toggle", {"profile_id": 1, "enabled": True})
        mod.handle_action("ka_toggle", {"profile_id": 999, "enabled": True})

        # Corrupt next_run_at for profile 2 and check upcoming skips invalid & deleted profiles
        ka_path = ctx.data_dir / backend.KEEPALIVE_FILE
        raw_state = keepalive.load_state(ka_path)
        raw_state["profiles"]["2"] = {"enabled": True, "next_run_at": "invalid-date"}
        keepalive.save_state(ka_path, raw_state)

        pub = mod.handle_action("ka_state", {})
        assert pub["scheduler"]["next"] is not None
        assert pub["scheduler"]["next"]["profile_id"] == 1  # NOT 2 (invalid) and NOT 999 (deleted)

        # Config change reschedules profile 2 (invalid ts) and realigns out-of-window schedule
        pub2 = mod.handle_action(
            "ka_config",
            {"config": {"enabled": True, "min_hours": 24, "max_hours": 36, "active_start": "10:00", "active_end": "14:00"}},
        )
        p2_next = keepalive.parse_ts(pub2["profiles"]["2"]["next_run_at"])
        assert p2_next is not None
        assert keepalive.is_in_active_window(p2_next, 0, pub2["config"])

        # Scheduled run on deleted profile 999 -> status="profile_missing" & auto-disabled
        miss = mod.handle_action("ka_run", {"profile_id": 999, "scheduled": True})
        assert miss["result"]["status"] == "profile_missing"
        assert miss["state"]["profiles"]["999"]["enabled"] is False
        assert miss["state"]["profiles"]["999"]["next_run_at"] is None

        # Scheduled run on unbound profile 1 -> status="no_node" (NOT in RETRY_SOON -> waits >= 24h)
        before_ts = time.time()
        unbound = mod.handle_action("ka_run", {"profile_id": 1, "scheduled": True})
        assert unbound["result"]["status"] == "no_node"
        next_ts = keepalive.parse_ts(unbound["state"]["profiles"]["1"]["next_run_at"])
        assert next_ts is not None
        assert next_ts - before_ts >= 20 * 3600  # normal schedule, NOT 30-90 min spam!

        # Closing vault clears CDP cache and stops scheduler cleanly; tick is a no-op when unmounted
        mod._cdp_ports[2] = 9222
        ctx.mounted = False
        mod.on_vault_close()
        assert mod._cdp_ports == {}
        mod._keepalive_tick(threading.Event())
    finally:
        mod.on_vault_close()
