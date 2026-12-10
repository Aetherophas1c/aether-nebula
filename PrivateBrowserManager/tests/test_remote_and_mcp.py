"""End-to-end offline integration tests for Aether Nebula v1.4.0:
- Version & cross-platform packaging alignment (1.4.0 + PyInstaller hidden imports)
- ModManager user-directory separation, enable/disable persistence, safe uninstall
- Module 5A: Embedded Web Remote Console, PBKDF2-SHA256 auth, session cookie, RPC allowlist,
  brute-force lockout, IP/CIDR allowlist, and zero-CORS invariant
- Module 5B: Dual-mode MCP Server (Streamable HTTP /mcp + stdio + --mcp CLI) and
  all 7 loopback CDP browser control tools
- Cloud Sync (local mock WebDAV) & App Updater ManagerAPI end-to-end integration

100% offline — strictly loopback local servers, mocks, and ``tmp_path``.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import sqlite3
import sys
import threading
from typing import Any
from unittest.mock import patch
from urllib.parse import quote, unquote, urlsplit
from xml.sax.saxutils import escape as xml_escape

import httpx
import pytest

import PrivateBrowserManager
from PrivateBrowserManager import main as main_module
from PrivateBrowserManager import mcp_server as mcp_mod
from PrivateBrowserManager.api import APP_VERSION, ManagerAPI
from PrivateBrowserManager.local_api_server import (
    LocalAPIServer,
    hash_remote_password,
    is_ip_allowed,
    parse_ip_allowlist,
    pick_random_local_api_port,
    verify_remote_password,
)
from PrivateBrowserManager.mcp_server import (
    MCP_RESOURCES,
    MCP_TOOLS,
    ManagedCDPController,
    NebulaMCPServer,
    run_stdio_server,
)
from PrivateBrowserManager.profile_transfer import is_encrypted_bundle

REPO_ROOT = Path(__file__).resolve().parents[2]
PKG_ROOT = Path(__file__).resolve().parents[1]

SAMPLE_SECRET_UUID = "11111111-2222-3333-4444-555555555551"
SAMPLE_SECRET_PBK = "SECRET_PBK_DO_NOT_LEAK_9876543210"
SAMPLE_VLESS = (
    f"vless://{SAMPLE_SECRET_UUID}@edge-secret.example.test:443"
    "?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome"
    f"&pbk={SAMPLE_SECRET_PBK}&sid=aa11&type=tcp#Secret-US-Node"
)

# Valid 1x1 transparent PNG
TINY_PNG_BYTES = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
)


def _create_test_env(tmp_path: Path) -> tuple[ManagerAPI, Path]:
    base_dir = tmp_path / "app"
    base_dir.mkdir(parents=True, exist_ok=True)
    vault = tmp_path / "vault_v140"
    vault.mkdir(parents=True, exist_ok=True)
    cfg = base_dir / "config.local.json"
    cfg.write_text(
        json.dumps(
            {
                "vault_root": str(vault),
                "chrome_exe": "bin/chromium/chrome.exe",
                "xray_exe": "bin/xray.exe",
                "port_start": 28101,
                "port_end": 28999,
            }
        ),
        encoding="utf-8",
    )
    api = ManagerAPI(config_path=cfg, base_dir=base_dir, auto_start_xray=False)
    return api, vault


def _assert_no_cors(headers: Mapping[str, str]) -> None:
    cors_keys = [k for k in headers.keys() if k.lower().startswith("access-control-")]
    assert cors_keys == [], f"Unexpected CORS header(s) leaked: {cors_keys}"


# ---------------------------------------------------------------------------
# 1. Version & Packaging Alignment (v1.4.0)
# ---------------------------------------------------------------------------


def test_version_and_packaging_alignment_v1_4_0() -> None:
    assert PrivateBrowserManager.__version__ == "1.5.0"
    assert APP_VERSION == "1.5.0"
    assert PrivateBrowserManager.__version__ == APP_VERSION

    iss_text = (REPO_ROOT / "installer" / "Nebula.iss").read_text(encoding="utf-8")
    assert '#define MyAppVersion "1.5.0"' in iss_text

    ps_installer = (REPO_ROOT / "scripts" / "build_installer.ps1").read_text(encoding="utf-8")
    assert "Aether-Nebula-Setup-1.5.0" in ps_installer

    linux_sh = (REPO_ROOT / "scripts" / "build_linux_app.sh").read_text(encoding="utf-8")
    assert "1.5.0" in linux_sh

    macos_sh = (REPO_ROOT / "scripts" / "build_macos_app.sh").read_text(encoding="utf-8")
    assert "1.5.0" in macos_sh

    win_exe_ps1 = (REPO_ROOT / "scripts" / "build_exe.ps1").read_text(encoding="utf-8")

    required_hidden_imports = ("cloud_sync", "mod_store", "updater", "mcp_server")
    for script_name, text in (
        ("scripts/build_linux_app.sh", linux_sh),
        ("scripts/build_macos_app.sh", macos_sh),
        ("scripts/build_exe.ps1", win_exe_ps1),
    ):
        for mod_name in required_hidden_imports:
            assert mod_name in text, f"Missing hidden-import {mod_name!r} in {script_name}"


# ---------------------------------------------------------------------------
# 2. ModManager User-Dir Separation & Enable/Disable Persistence
# ---------------------------------------------------------------------------


def _write_sample_user_mod(user_mods_dir: Path, mod_id: str = "sample_user_mod") -> Path:
    mod_dir = user_mods_dir / mod_id
    mod_dir.mkdir(parents=True, exist_ok=True)
    (mod_dir / "mod.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "id": mod_id,
                "name": "Sample User Mod",
                "version": "1.2.3",
                "author": "TestSuite",
                "description": "Offline integration test user mod",
                "platforms": ["windows", "macos", "linux"],
                "backend": "backend.py",
                "permissions": ["vault_storage", "profiles_read"],
                "ui": {
                    "entry": "panel.html",
                    "mount_points": ["topbar"],
                    "topbar_label": "Sample",
                },
            }
        ),
        encoding="utf-8",
    )
    (mod_dir / "panel.html").write_text("<div id='sample-mod'>Hello User Mod</div>", encoding="utf-8")
    (mod_dir / "backend.py").write_text(
        "\n".join(
            [
                "import sqlite3",
                "",
                "class SampleMod:",
                "    def __init__(self, context):",
                "        self.ctx = context",
                "",
                "    def handle_action(self, action, payload):",
                "        if action == 'write_state':",
                "            db_path = self.ctx.get_data_dir() / 'data.db'",
                "            conn = sqlite3.connect(str(db_path))",
                "            try:",
                "                conn.execute('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT)')",
                "                conn.execute('INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)', ('hello', str(payload.get('val', 'ok'))))",
                "                conn.commit()",
                "            finally:",
                "                conn.close()",
                "            return {'saved': True, 'db_path': str(db_path)}",
                "        if action == 'ping':",
                "            return {'pong': True, 'profiles': len(self.ctx.list_profiles())}",
                "        raise ValueError(f'unknown action: {action}')",
                "",
                "def create_mod(context):",
                "    return SampleMod(context)",
            ]
        ),
        encoding="utf-8",
    )
    return mod_dir


def test_mod_manager_user_dir_enable_disable_persistence_and_safe_uninstall(tmp_path: Path) -> None:
    api, vault = _create_test_env(tmp_path)
    try:
        # Fresh client ships with zero bundled Mods (ai_login & gpt_reset are community Mod Store packages)
        assert api.list_mods()["data"] == []

        # Place one mock bundled mod under base_dir/mods and one user-installed mod under vault/installed_mods
        bundled_dir = api._base_dir / "mods"
        _write_sample_user_mod(bundled_dir, "sample_bundled_mod")
        user_mods_dir = vault / "installed_mods"
        installed_mod_dir = _write_sample_user_mod(user_mods_dir, "sample_user_mod")

        reloaded = api.reload_mods()
        assert reloaded["ok"] is True

        mods_by_id = {m["id"]: m for m in api.list_mods()["data"]}
        assert "sample_user_mod" in mods_by_id
        assert "sample_bundled_mod" in mods_by_id

        # User vs Bundled classification
        assert mods_by_id["sample_user_mod"]["source"] == "user"
        assert mods_by_id["sample_user_mod"]["removable"] is True
        assert mods_by_id["sample_user_mod"]["enabled"] is True
        assert mods_by_id["sample_user_mod"]["loaded"] is True

        assert mods_by_id["sample_bundled_mod"]["source"] == "bundled"
        assert mods_by_id["sample_bundled_mod"]["removable"] is False

        # Invoke mod and persist runtime data in {vault}/mods/sample_user_mod/data.db
        inv_write = api.invoke_mod("sample_user_mod", "write_state", {"val": "keep-me-42"})
        assert inv_write["ok"] is True
        runtime_db = vault / "mods" / "sample_user_mod" / "data.db"
        assert runtime_db.is_file()

        ui_ok = api.get_mod_ui("sample_user_mod")
        assert ui_ok["ok"] is True
        assert "Hello User Mod" in ui_ok["data"]["html"]

        # Disable mod -> persisted in vault.db, unloaded, blocks invoke_mod & get_mod_ui, survives reload
        dis_resp = api.set_mod_enabled("sample_user_mod", False)
        assert dis_resp["ok"] is True
        assert dis_resp["data"]["enabled"] is False
        assert api._db is not None
        assert "sample_user_mod" in json.loads(api._db.get_setting("disabled_mods") or "[]")

        mods_disabled = {m["id"]: m for m in api.list_mods()["data"]}
        assert mods_disabled["sample_user_mod"]["enabled"] is False
        assert mods_disabled["sample_user_mod"]["loaded"] is False

        blocked_inv = api.invoke_mod("sample_user_mod", "ping", {})
        assert blocked_inv["ok"] is False
        assert "禁用" in blocked_inv["error"]

        blocked_ui = api.get_mod_ui("sample_user_mod")
        assert blocked_ui["ok"] is False
        assert "禁用" in blocked_ui["error"]

        # Survives reload_mods()
        api.reload_mods()
        mods_after_reload = {m["id"]: m for m in api.list_mods()["data"]}
        assert mods_after_reload["sample_user_mod"]["enabled"] is False
        assert mods_after_reload["sample_user_mod"]["loaded"] is False

        # Re-enabling restores full functionality
        en_resp = api.set_mod_enabled("sample_user_mod", True)
        assert en_resp["ok"] is True
        assert en_resp["data"]["enabled"] is True

        mods_reenabled = {m["id"]: m for m in api.list_mods()["data"]}
        assert mods_reenabled["sample_user_mod"]["enabled"] is True
        assert mods_reenabled["sample_user_mod"]["loaded"] is True
        assert api.invoke_mod("sample_user_mod", "ping", {})["ok"] is True
        assert api.get_mod_ui("sample_user_mod")["ok"] is True

        # Refuses to uninstall bundled mod
        refused = api.uninstall_user_mod("sample_bundled_mod")
        assert refused["ok"] is False
        assert "内置" in refused["error"]

        # Uninstall user mod removes installed_mods/<mod_id> while STRICTLY preserving runtime data.db
        uninst = api.uninstall_user_mod("sample_user_mod")
        assert uninst["ok"] is True
        assert not installed_mod_dir.exists()
        assert runtime_db.is_file()

        conn = sqlite3.connect(str(runtime_db))
        try:
            row = conn.execute("SELECT v FROM kv WHERE k = 'hello'").fetchone()
            assert row == ("keep-me-42",)
        finally:
            conn.close()

        final_mods = {m["id"]: m for m in api.list_mods()["data"]}
        assert "sample_user_mod" not in final_mods
        assert "sample_bundled_mod" in final_mods
    finally:
        api.safe_shutdown_all()


# ---------------------------------------------------------------------------
# 3. Module 5A — Embedded Web Remote Console & Security Controls
# ---------------------------------------------------------------------------


def test_remote_web_console_disabled_by_default_and_rejects_routes(tmp_path: Path) -> None:
    api, _ = _create_test_env(tmp_path)
    port = pick_random_local_api_port()
    try:
        cfg_default = api.get_local_api_config()["data"]
        assert cfg_default["enabled"] is False
        assert cfg_default["remote_web_enabled"] is False
        assert cfg_default["host"] == "127.0.0.1"
        assert cfg_default["has_remote_password"] is False

        # Enable Local API only (remote_web_enabled remains False)
        started = api.configure_local_api({"enabled": True, "port": port})
        assert started["ok"] is True
        base_url = started["data"]["base_url"]
        api_key = started["data"]["api_key"]
        auth = {"Authorization": f"Bearer {api_key}"}

        with httpx.Client(trust_env=False, timeout=5.0) as client:
            r_root_unauth = client.get(f"{base_url}/")
            assert r_root_unauth.status_code == 401
            _assert_no_cors(r_root_unauth.headers)

            r_rpc_unauth = client.post(f"{base_url}/api/v1/rpc", json={"method": "get_system_status"})
            assert r_rpc_unauth.status_code == 401
            _assert_no_cors(r_rpc_unauth.headers)

            r_root_auth = client.get(f"{base_url}/", headers=auth)
            assert r_root_auth.status_code == 404
            _assert_no_cors(r_root_auth.headers)

            r_rpc_auth = client.post(
                f"{base_url}/api/v1/rpc",
                json={"method": "get_system_status", "args": []},
                headers=auth,
            )
            assert r_rpc_auth.status_code == 404
            _assert_no_cors(r_rpc_auth.headers)

            r_opt = client.options(f"{base_url}/api/v1/rpc", headers={"Origin": "https://evil.test"})
            assert r_opt.status_code == 401
            _assert_no_cors(r_opt.headers)
    finally:
        api.safe_shutdown_all()


def test_remote_web_console_auth_shell_rpc_allowlist_logout_and_no_cors(tmp_path: Path) -> None:
    api, _ = _create_test_env(tmp_path)
    port = pick_random_local_api_port()
    secret_pw = "NebulaRemote#2026!"
    try:
        api.create_group("RemoteVisibleGroup", "#10b981")
        api.create_profile({"name": "RemoteVisibleProfile"})

        res = api.configure_local_api(
            {
                "enabled": True,
                "port": port,
                "remote_web_enabled": True,
                "remote_password": secret_pw,
            }
        )
        assert res["ok"] is True, res
        base_url = res["data"]["base_url"]

        # Password stored strictly as pbkdf2_sha256$... in vault.db & NEVER returned in plaintext
        assert api._db is not None
        stored_hash = api._db.get_setting("local_api_remote_password_hash") or ""
        assert stored_hash.startswith("pbkdf2_sha256$")
        assert secret_pw not in stored_hash
        assert verify_remote_password(secret_pw, stored_hash) is True
        assert verify_remote_password("wrong-password", stored_hash) is False

        cfg_out = api.get_local_api_config()["data"]
        assert cfg_out["remote_web_enabled"] is True
        assert cfg_out["has_remote_password"] is True
        assert secret_pw not in json.dumps(cfg_out)
        assert "remote_password" not in cfg_out
        assert "remote_password_hash" not in cfg_out

        with httpx.Client(trust_env=False, timeout=5.0) as client:
            # 1. GET / serves ui/index.html with X-Frame-Options: DENY and zero CORS headers
            r_html = client.get(f"{base_url}/")
            assert r_html.status_code == 200
            assert r_html.headers.get("content-type", "").startswith("text/html")
            assert r_html.headers.get("x-frame-options") == "DENY"
            assert r_html.content == (PKG_ROOT / "ui" / "index.html").read_bytes()
            _assert_no_cors(r_html.headers)

            # 2. GET /assets/styles.css succeeds; path traversal rejected with 404
            r_css = client.get(f"{base_url}/assets/styles.css")
            assert r_css.status_code == 200
            assert r_css.headers.get("content-type", "").startswith("text/css")
            _assert_no_cors(r_css.headers)

            r_trav_enc = client.get(f"{base_url}/assets/%2e%2e/%2e%2e/api.py")
            assert r_trav_enc.status_code == 404
            _assert_no_cors(r_trav_enc.headers)

            # Send raw unnormalized traversal via http.client to ensure server rejects /assets/../../api.py directly
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            try:
                conn.request("GET", "/assets/../../api.py")
                raw_resp = conn.getresponse()
                raw_resp.read()
                assert raw_resp.status == 404
                _assert_no_cors(dict(raw_resp.getheaders()))
            finally:
                conn.close()

            # 3. Auth status before login -> authenticated=False
            r_st0 = client.get(f"{base_url}/api/v1/auth/status")
            assert r_st0.status_code == 200
            assert r_st0.json()["data"]["authenticated"] is False
            assert r_st0.json()["data"]["has_password"] is True
            _assert_no_cors(r_st0.headers)

            # 4. Login with valid password -> HttpOnly; SameSite=Strict; Path=/ cookie
            r_login = client.post(f"{base_url}/api/v1/auth/login", json={"password": secret_pw})
            assert r_login.status_code == 200, r_login.text
            assert r_login.json()["data"]["authenticated"] is True
            _assert_no_cors(r_login.headers)

            set_cookie = r_login.headers.get("set-cookie", "")
            assert "nebula_session=" in set_cookie
            assert "HttpOnly" in set_cookie
            assert "SameSite=Strict" in set_cookie
            assert "Path=/" in set_cookie

            # Extract cookie header explicitly to test invalidation later
            session_pair = set_cookie.split(";", 1)[0].strip()
            cookie_hdr = {"Cookie": session_pair}

            # 5. Authenticated RPC calls with cookie for whitelisted methods
            for method_name in ("get_system_status", "list_profiles", "list_groups"):
                r_rpc = client.post(
                    f"{base_url}/api/v1/rpc",
                    json={"method": method_name, "args": []},
                    headers=cookie_hdr,
                )
                assert r_rpc.status_code == 200, f"{method_name}: {r_rpc.text}"
                assert r_rpc.json()["ok"] is True
                _assert_no_cors(r_rpc.headers)

            # 6. Reject non-whitelisted / private / dangerous RPC methods with 403
            for blocked_method in ("_require_vault", "exit_app", "nonexistent", "_load_config"):
                r_blk = client.post(
                    f"{base_url}/api/v1/rpc",
                    json={"method": blocked_method, "args": []},
                    headers=cookie_hdr,
                )
                assert r_blk.status_code == 403, f"Expected 403 for {blocked_method}, got {r_blk.status_code}"
                assert r_blk.json()["ok"] is False
                _assert_no_cors(r_blk.headers)

            # 7. Logout invalidates the session cookie
            r_logout = client.post(f"{base_url}/api/v1/auth/logout", headers=cookie_hdr)
            assert r_logout.status_code == 200
            assert r_logout.json()["data"]["authenticated"] is False
            _assert_no_cors(r_logout.headers)

            # Replaying old session cookie on /api/v1/rpc is immediately rejected with 401
            r_post_logout = client.post(
                f"{base_url}/api/v1/rpc",
                json={"method": "get_system_status", "args": []},
                headers=cookie_hdr,
            )
            assert r_post_logout.status_code == 401
            _assert_no_cors(r_post_logout.headers)

            # 8. OPTIONS preflight returns 401 with zero CORS headers
            r_opt = client.options(
                f"{base_url}/api/v1/status",
                headers={"Origin": "https://attacker.example"},
            )
            assert r_opt.status_code == 401
            _assert_no_cors(r_opt.headers)
    finally:
        api.safe_shutdown_all()


def test_remote_web_console_brute_force_login_lockout(tmp_path: Path) -> None:
    api, _ = _create_test_env(tmp_path)
    port = pick_random_local_api_port()
    srv = LocalAPIServer(
        api,
        resource_dir=PKG_ROOT,
        login_max_failures=3,
        login_lockout_seconds=120.0,
    )
    try:
        pw = "LockoutTest#2026"
        srv.start(
            port=port,
            api_key="neb_test_lockout_key_123456",
            host="127.0.0.1",
            remote_web_enabled=True,
            remote_password_hash=hash_remote_password(pw, iterations=20_000),
            mcp_enabled=True,
        )
        base_url = f"http://127.0.0.1:{port}"
        with httpx.Client(trust_env=False, timeout=5.0) as client:
            # First 2 wrong passwords -> 401
            for _ in range(2):
                r = client.post(f"{base_url}/api/v1/auth/login", json={"password": "wrong-password"})
                assert r.status_code == 401
                _assert_no_cors(r.headers)

            # 3rd wrong password triggers per-IP lockout -> 429 + Retry-After
            r_lock = client.post(f"{base_url}/api/v1/auth/login", json={"password": "wrong-password"})
            assert r_lock.status_code == 429
            assert int(r_lock.headers.get("retry-after", "0")) >= 1
            assert r_lock.json()["data"]["retry_after"] >= 1
            _assert_no_cors(r_lock.headers)

            # Even the valid password is locked out until lockout expires
            r_still = client.post(f"{base_url}/api/v1/auth/login", json={"password": pw})
            assert r_still.status_code == 429
            assert int(r_still.headers.get("retry-after", "0")) >= 1
            _assert_no_cors(r_still.headers)
    finally:
        srv.stop()
        api.safe_shutdown_all()


def test_ip_allowlist_unit_and_live_http_enforcement(tmp_path: Path) -> None:
    # 1. Unit tests for parse_ip_allowlist & is_ip_allowed
    nets = parse_ip_allowlist("192.168.50.0/24, 10.0.0.5")
    assert len(nets) == 2
    assert is_ip_allowed("127.0.0.1", nets) is True
    assert is_ip_allowed("::1", nets) is True
    assert is_ip_allowed("::ffff:127.0.0.1", nets) is True
    assert is_ip_allowed("192.168.50.123", nets) is True
    assert is_ip_allowed("10.0.0.5", nets) is True
    assert is_ip_allowed("203.0.113.99", nets) is False
    assert is_ip_allowed("192.168.51.1", nets) is False
    assert is_ip_allowed("not-an-ip", nets) is False

    with pytest.raises(ValueError):
        parse_ip_allowlist("999.999.999.999/24")

    # 2. Live HTTP server enforcement with mocked client IP outside vs inside allowlist
    api, _ = _create_test_env(tmp_path)
    port = pick_random_local_api_port()
    try:
        cfg = api.configure_local_api(
            {
                "enabled": True,
                "port": port,
                "ip_allowlist": "192.168.50.0/24",
            }
        )
        assert cfg["ok"] is True
        base_url = cfg["data"]["base_url"]
        auth = {"Authorization": f"Bearer {cfg['data']['api_key']}"}
        assert api._local_api._httpd is not None
        handler_cls = api._local_api._httpd.RequestHandlerClass

        with httpx.Client(trust_env=False, timeout=5.0) as client:
            # Loopback always allowed
            r_loop = client.get(f"{base_url}/api/v1/status", headers=auth)
            assert r_loop.status_code == 200
            _assert_no_cors(r_loop.headers)

            # Client IP inside allowlist CIDR -> allowed
            with patch.object(handler_cls, "_client_ip", return_value="192.168.50.88"):
                r_in = client.get(f"{base_url}/api/v1/status", headers=auth)
                assert r_in.status_code == 200
                _assert_no_cors(r_in.headers)

            # External client IP outside allowlist -> 403 Forbidden
            with patch.object(handler_cls, "_client_ip", return_value="203.0.113.99"):
                r_out = client.get(f"{base_url}/api/v1/status", headers=auth)
                assert r_out.status_code == 403
                assert r_out.json()["ok"] is False
                _assert_no_cors(r_out.headers)
    finally:
        api.safe_shutdown_all()


# ---------------------------------------------------------------------------
# 4. Module 5B — Dual-Mode MCP Server (Streamable HTTP + stdio + 7 CDP Tools)
# ---------------------------------------------------------------------------


def test_mcp_streamable_http_full_lifecycle_tools_resources_and_sse(tmp_path: Path) -> None:
    api, vault = _create_test_env(tmp_path)
    port = pick_random_local_api_port()
    try:
        # Install one sample community mod so nebula://mods & list_mods return a loaded Mod
        _write_sample_user_mod(vault / "installed_mods", "sample_mcp_mod")
        api.reload_mods()
        api.create_group("MCP Ops Group", "#3b82f6")
        imp = api.import_vless_batch(SAMPLE_VLESS, auto_create_profiles=False)
        assert imp["ok"] is True

        cfg = api.configure_local_api({"enabled": True, "port": port, "mcp_enabled": True})
        assert cfg["ok"] is True
        mcp_url = cfg["data"]["mcp_url"]
        api_key = cfg["data"]["api_key"]
        auth = {"Authorization": f"Bearer {api_key}"}

        with httpx.Client(trust_env=False, timeout=5.0) as client:
            # 1. Unauthenticated POST /mcp and OPTIONS /mcp -> 401 with zero CORS headers
            r_unauth = client.post(mcp_url, json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            assert r_unauth.status_code == 401
            _assert_no_cors(r_unauth.headers)

            r_opt = client.options(
                mcp_url,
                headers={**auth, "Origin": "https://evil.example"},
            )
            assert r_opt.status_code == 401
            _assert_no_cors(r_opt.headers)

            # 2. Authenticated GET /mcp -> 405 Method Not Allowed
            r_get = client.get(mcp_url, headers=auth)
            assert r_get.status_code == 405
            _assert_no_cors(r_get.headers)

            # 3. initialize -> 200 + Mcp-Session-Id + protocolVersion + capabilities
            r_init = client.post(
                mcp_url,
                headers=auth,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "clientInfo": {"name": "pytest-client", "version": "1.0"},
                    },
                },
            )
            assert r_init.status_code == 200, r_init.text
            _assert_no_cors(r_init.headers)
            session_id = r_init.headers.get("mcp-session-id", "")
            assert len(session_id) >= 16
            init_res = r_init.json()["result"]
            assert init_res["protocolVersion"] == "2025-03-26"
            assert "tools" in init_res["capabilities"]
            assert "resources" in init_res["capabilities"]
            assert init_res["serverInfo"]["version"] == "1.5.0"

            sess_hdrs = {**auth, "Mcp-Session-Id": session_id}

            # 4. notifications/initialized -> 202 Accepted
            r_notif = client.post(
                mcp_url,
                headers=sess_hdrs,
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            )
            assert r_notif.status_code == 202
            _assert_no_cors(r_notif.headers)

            # 5. tools/list (all 27 tools) & resources/list (all 4 resources)
            r_tools = client.post(
                mcp_url,
                headers=sess_hdrs,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            )
            assert r_tools.status_code == 200
            tools = r_tools.json()["result"]["tools"]
            assert len(tools) == 27
            assert len(MCP_TOOLS) == 27

            r_res_list = client.post(
                mcp_url,
                headers=sess_hdrs,
                json={"jsonrpc": "2.0", "id": 3, "method": "resources/list"},
            )
            assert r_res_list.status_code == 200
            resources = r_res_list.json()["result"]["resources"]
            assert len(resources) == 4
            assert len(MCP_RESOURCES) == 4
            assert {r["uri"] for r in resources} == {
                "nebula://status",
                "nebula://profiles",
                "nebula://nodes",
                "nebula://mods",
            }

            # 6. resources/read for all 4 resources + secret-redaction verification on nebula://nodes
            for uri in ("nebula://status", "nebula://profiles", "nebula://nodes", "nebula://mods"):
                r_read = client.post(
                    mcp_url,
                    headers=sess_hdrs,
                    json={"jsonrpc": "2.0", "id": f"read-{uri}", "method": "resources/read", "params": {"uri": uri}},
                )
                assert r_read.status_code == 200, r_read.text
                _assert_no_cors(r_read.headers)
                contents = r_read.json()["result"]["contents"]
                assert len(contents) == 1
                assert contents[0]["uri"] == uri
                text_body = contents[0]["text"]
                parsed = json.loads(text_body)
                if uri == "nebula://status":
                    assert parsed["app_version"] == "1.5.0"
                elif uri == "nebula://nodes":
                    assert len(parsed) == 1
                    assert "raw_uri" not in parsed[0]
                    assert "uuid" not in parsed[0]
                    assert SAMPLE_SECRET_UUID not in text_body
                    assert SAMPLE_SECRET_PBK not in text_body
                elif uri == "nebula://mods":
                    assert any(m["id"] == "sample_mcp_mod" for m in parsed)

            # 7. SSE negotiation via Accept: text/event-stream
            r_sse = client.post(
                mcp_url,
                headers={**sess_hdrs, "Accept": "text/event-stream"},
                json={"jsonrpc": "2.0", "id": 10, "method": "ping"},
            )
            assert r_sse.status_code == 200
            assert "text/event-stream" in r_sse.headers.get("content-type", "").lower()
            _assert_no_cors(r_sse.headers)
            assert r_sse.text.startswith("event: message\ndata: ")
            assert r_sse.text.endswith("\n\n")
            sse_data_line = r_sse.text.splitlines()[1][len("data: ") :]
            assert json.loads(sse_data_line) == {"jsonrpc": "2.0", "id": 10, "result": {}}

            # Helper for tools/call
            req_counter = 20

            def _call_tool(name: str, arguments: dict[str, Any] | None = None) -> tuple[bool, Any]:
                nonlocal req_counter
                req_counter += 1
                resp = client.post(
                    mcp_url,
                    headers=sess_hdrs,
                    json={
                        "jsonrpc": "2.0",
                        "id": req_counter,
                        "method": "tools/call",
                        "params": {"name": name, "arguments": arguments or {}},
                    },
                )
                assert resp.status_code == 200, resp.text
                _assert_no_cors(resp.headers)
                result = resp.json()["result"]
                txt = result["content"][0]["text"]
                try:
                    payload = json.loads(txt)
                except json.JSONDecodeError:
                    payload = txt
                return bool(result.get("isError")), payload

            # 8. Core CRUD + Batch + Footprint + Sanitized Node tools
            is_err, created = _call_tool("create_profile", {"name": "MCP-Runner", "platform": "linux"})
            assert is_err is False
            prof_code = created["code"]
            prof_id = int(created["id"])

            is_err, listed = _call_tool("list_profiles", {"search": "MCP-Runner"})
            assert is_err is False
            assert listed["total"] == 1
            assert listed["items"][0]["code"] == prof_code

            is_err, got = _call_tool("get_profile", {"profile": prof_code})
            assert is_err is False
            assert got["id"] == prof_id

            is_err, updated = _call_tool(
                "update_profile",
                {"profile": prof_code, "fields": {"notes": "configured-via-mcp"}},
            )
            assert is_err is False
            assert updated["notes"] == "configured-via-mcp"

            # batch_open_profiles & batch_close_profiles (mock launcher)
            assert api._launcher is not None
            with (
                patch.object(
                    api._launcher,
                    "launch_automation",
                    return_value={
                        "launched": True,
                        "already_running": False,
                        "profile_id": prof_id,
                        "pid": 81818,
                        "code": prof_code,
                        "started_at": "2026-12-03T10:00:00Z",
                        "cdp_port": 56789,
                    },
                ),
                patch.object(
                    api._launcher,
                    "query_cdp_version",
                    return_value={
                        "ws_endpoint": "ws://127.0.0.1:56789/devtools/browser/mock",
                        "browser_version": "Chrome/148.0.7778.215",
                    },
                ),
            ):
                is_err, b_open = _call_tool(
                    "batch_open_profiles",
                    {"profile_ids": [prof_code], "interval_ms": 0, "allow_direct": True},
                )
            assert is_err is False
            assert b_open["succeeded"] == 1
            assert b_open["results"][0]["data"]["cdp_port"] == 56789

            with patch.object(
                api._launcher,
                "stop",
                return_value={"stopped": True, "profile_id": prof_id},
            ):
                is_err, b_close = _call_tool("batch_close_profiles", {"profile_ids": [prof_code]})
            assert is_err is False
            assert b_close["succeeded"] == 1

            is_err, groups = _call_tool("list_groups")
            assert is_err is False
            assert any(g["name"] == "MCP Ops Group" for g in groups)

            is_err, nodes = _call_tool("list_nodes")
            assert is_err is False
            assert len(nodes) == 1
            nodes_dump = json.dumps(nodes)
            assert "raw_uri" not in nodes[0]
            assert "uuid" not in nodes[0]
            assert SAMPLE_SECRET_UUID not in nodes_dump
            assert SAMPLE_SECRET_PBK not in nodes_dump

            is_err, mods = _call_tool("list_mods")
            assert is_err is False
            assert any(m["id"] == "sample_mcp_mod" for m in mods)

            is_err, fp = _call_tool(
                "generate_footprint",
                {"profile": prof_code, "style": "dev", "intensity": "light", "days": 5},
            )
            assert is_err is False
            assert (vault / "profiles" / prof_code / "Default" / "History").is_file()

            is_err, deleted = _call_tool(
                "delete_profile",
                {"profile": prof_code, "delete_data_dir": True},
            )
            assert is_err is False
            assert deleted["deleted"] is True
            assert not (vault / "profiles" / prof_code).exists()

            # 9. DELETE /mcp closes session -> 200; subsequent DELETE -> 404
            r_del1 = client.delete(mcp_url, headers=sess_hdrs)
            assert r_del1.status_code == 200
            assert r_del1.json()["closed"] is True
            _assert_no_cors(r_del1.headers)

            r_del2 = client.delete(mcp_url, headers=sess_hdrs)
            assert r_del2.status_code == 404
            _assert_no_cors(r_del2.headers)
    finally:
        api.safe_shutdown_all()


def test_mcp_seven_loopback_cdp_browser_control_tools(tmp_path: Path) -> None:
    api, _ = _create_test_env(tmp_path)
    try:
        prof = api.create_profile({"name": "CDP-Control-Profile"})["data"]
        pid = int(prof["id"])
        code = str(prof["code"])
        cdp_port = 55123

        recorded_calls: list[tuple[str, dict[str, Any]]] = []

        class _FakeCDPClient:
            def __init__(self, ws_url: str, expected_port: int, timeout: float = 15.0) -> None:
                assert ws_url.startswith(f"ws://127.0.0.1:{expected_port}/")
                self.ws_url = ws_url
                self.expected_port = expected_port
                self.timeout = timeout

            def __enter__(self) -> "_FakeCDPClient":
                return self

            def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
                return None

            def send(self, method: str, params: dict[str, Any] | None = None, timeout: float = 15.0) -> dict[str, Any]:
                p = dict(params or {})
                recorded_calls.append((method, p))

                if method == "Page.enable":
                    return {}
                if method == "Page.navigate":
                    return {"frameId": "FRAME-1", "loaderId": "LOADER-1"}
                if method == "Page.getLayoutMetrics":
                    return {"cssContentSize": {"width": 1280, "height": 2400}}
                if method == "Page.captureScreenshot":
                    return {"data": base64.b64encode(TINY_PNG_BYTES).decode("ascii")}
                if method == "Runtime.evaluate":
                    expr = str(p.get("expression") or "")
                    if "rawText = (document.body" in expr:
                        return {
                            "result": {
                                "type": "object",
                                "value": {
                                    "url": "https://example.com/page",
                                    "title": "Example Page",
                                    "text": "A" * 1500,
                                    "truncated": True,
                                    "html": "<html>" + ("B" * 1500) + "</html>",
                                    "html_truncated": True,
                                },
                            }
                        }
                    if "document.querySelector(\"#submit-btn\")" in expr:
                        return {
                            "result": {
                                "type": "object",
                                "value": {
                                    "found": True,
                                    "x": 120.5,
                                    "y": 240.0,
                                    "width": 80,
                                    "height": 32,
                                    "tag": "button",
                                },
                            }
                        }
                    if "document.querySelector(\"#email-input\")" in expr:
                        return {
                            "result": {
                                "type": "object",
                                "value": {"found": True, "tag": "input"},
                            }
                        }
                    if expr == "1 + 41":
                        return {"result": {"type": "number", "value": 42}}
                    return {"result": {"type": "string", "value": "ok"}}
                if method in ("Input.dispatchMouseEvent", "Input.insertText", "Input.dispatchKeyEvent"):
                    return {}
                raise AssertionError(f"Unexpected CDP method: {method}")

        def _fake_targets(port: int, timeout: float = 5.0) -> list[dict[str, Any]]:
            assert port == cdp_port
            return [
                {
                    "id": "TAB-1",
                    "type": "page",
                    "title": "Initial Tab",
                    "url": "https://example.com/",
                    "webSocketDebuggerUrl": f"ws://127.0.0.1:{cdp_port}/devtools/page/TAB-1",
                },
                {
                    "id": "EXT-BG",
                    "type": "background_page",
                    "title": "Extension Worker",
                    "url": "chrome-extension://abc/bg.html",
                    "webSocketDebuggerUrl": f"ws://127.0.0.1:{cdp_port}/devtools/page/EXT-BG",
                },
            ]

        ctrl = ManagedCDPController(
            api,
            cdp_client_factory=_FakeCDPClient,
            targets_fetcher=_fake_targets,
        )
        server = NebulaMCPServer(api, cdp_controller=ctrl)

        def _rpc_tool(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
            resp = server.handle_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": tool_name,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": arguments},
                }
            )
            assert isinstance(resp, dict) and "result" in resp, resp
            return resp["result"]

        assert api._launcher is not None
        running_map = {
            pid: {
                "pid": 42424,
                "code": code,
                "cdp_port": cdp_port,
                "started_at": "2026-12-03T10:00:00Z",
            }
        }
        with patch.object(api._launcher, "get_running_map", return_value=running_map):
            # 1. browser_list_tabs
            r_tabs = _rpc_tool("browser_list_tabs", {"profile": code})
            assert r_tabs["isError"] is False
            tabs_data = json.loads(r_tabs["content"][0]["text"])
            assert tabs_data["count"] == 1
            assert tabs_data["tabs"][0]["id"] == "TAB-1"

            # 2. browser_navigate (valid https succeeds; dangerous schemes rejected BEFORE CDP)
            r_nav_ok = _rpc_tool(
                "browser_navigate",
                {"profile": code, "url": "https://example.com", "wait_ms": 0},
            )
            assert r_nav_ok["isError"] is False
            nav_data = json.loads(r_nav_ok["content"][0]["text"])
            assert nav_data["url"] == "https://example.com"
            assert ("Page.navigate", {"url": "https://example.com"}) in recorded_calls

            calls_before_bad = len(recorded_calls)
            for bad_url in ("file:///etc/passwd", "javascript:alert(1)", "chrome://settings"):
                r_bad = _rpc_tool("browser_navigate", {"profile": code, "url": bad_url, "wait_ms": 0})
                assert r_bad["isError"] is True, f"Expected isError=True for dangerous URL {bad_url}"
            assert len(recorded_calls) == calls_before_bad

            # 3. browser_screenshot -> MCP image content block with image/png + base64 PNG
            r_shot = _rpc_tool("browser_screenshot", {"profile": code, "full_page": True})
            assert r_shot["isError"] is False
            img_block = r_shot["content"][0]
            assert img_block["type"] == "image"
            assert img_block["mimeType"] == "image/png"
            assert base64.b64decode(img_block["data"]) == TINY_PNG_BYTES
            shot_meta = json.loads(r_shot["content"][1]["text"])
            assert shot_meta["full_page"] is True
            assert shot_meta["bytes"] == len(TINY_PNG_BYTES)

            # 4. browser_get_page_content -> truncates cleanly to max_chars
            r_content = _rpc_tool(
                "browser_get_page_content",
                {"profile": code, "max_chars": 600, "include_html": True},
            )
            assert r_content["isError"] is False
            content_data = json.loads(r_content["content"][0]["text"])
            assert len(content_data["text"]) == 600
            assert content_data["truncated"] is True
            assert len(content_data["html"]) == 600
            assert content_data["html_truncated"] is True

            # 5. browser_click -> CSS selector AND explicit (x, y) (non-humanized instant mode)
            recorded_calls.clear()
            r_click_sel = _rpc_tool("browser_click", {"profile": code, "selector": "#submit-btn", "humanize": False})
            assert r_click_sel["isError"] is False
            click_sel_data = json.loads(r_click_sel["content"][0]["text"])
            assert click_sel_data["clicked"] is True
            assert click_sel_data["humanized"] is False
            assert click_sel_data["x"] == 120.5 and click_sel_data["y"] == 240.0
            assert click_sel_data["tag"] == "button"
            mouse_types = [p["type"] for m, p in recorded_calls if m == "Input.dispatchMouseEvent"]
            assert mouse_types == ["mouseMoved", "mousePressed", "mouseReleased"]

            recorded_calls.clear()
            r_click_xy = _rpc_tool("browser_click", {"profile": code, "x": 310, "y": 420, "humanize": False})
            assert r_click_xy["isError"] is False
            click_xy_data = json.loads(r_click_xy["content"][0]["text"])
            assert click_xy_data["clicked"] is True
            assert click_xy_data["x"] == 310.0 and click_xy_data["y"] == 420.0
            assert not any(m == "Runtime.evaluate" for m, _ in recorded_calls)

            # 6. browser_type -> selector + clear_first + press_enter (non-humanized instant mode)
            recorded_calls.clear()
            r_type = _rpc_tool(
                "browser_type",
                {
                    "profile": code,
                    "selector": "#email-input",
                    "text": "agent@example.test",
                    "clear_first": True,
                    "press_enter": True,
                    "humanize": False,
                },
            )
            assert r_type["isError"] is False
            type_data = json.loads(r_type["content"][0]["text"])
            assert type_data["typed"] is True
            assert type_data["clear_first"] is True
            assert type_data["press_enter"] is True
            assert ("Input.insertText", {"text": "agent@example.test"}) in recorded_calls
            key_events = [p["type"] for m, p in recorded_calls if m == "Input.dispatchKeyEvent" and p.get("key") == "Enter"]
            assert key_events == ["rawKeyDown", "keyUp"]

            # 7. browser_eval_js -> returns evaluated JSON value
            r_eval = _rpc_tool("browser_eval_js", {"profile": code, "expression": "1 + 41"})
            assert r_eval["isError"] is False
            eval_data = json.loads(r_eval["content"][0]["text"])
            assert eval_data["type"] == "number"
            assert eval_data["value"] == 42
    finally:
        api.safe_shutdown_all()


def test_mcp_stdio_transport_and_main_cli_dispatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    api, vault = _create_test_env(tmp_path)
    try:
        prof = api.create_profile({"name": "Stdio-MCP-Profile"})["data"]
        server = NebulaMCPServer(api)

        in_lines = "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}),
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
                json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_profiles", "arguments": {}}}),
            ]
        ) + "\n"
        out_buf = io.StringIO()
        err_buf = io.StringIO()

        rc = run_stdio_server(server, stdin=io.StringIO(in_lines), stdout=out_buf, stderr=err_buf)
        assert rc == 0
        assert err_buf.getvalue() == ""

        # Strict newline-delimited JSON-RPC responses with zero stdout pollution
        out_lines = out_buf.getvalue().splitlines()
        assert len(out_lines) == 3
        msgs = [json.loads(line) for line in out_lines]
        assert msgs[0]["id"] == 1
        assert msgs[0]["result"]["serverInfo"]["name"] == "aether-nebula"
        assert msgs[1]["id"] == 2
        assert len(msgs[1]["result"]["tools"]) == 27
        assert msgs[2]["id"] == 3
        assert msgs[2]["result"]["isError"] is False
        listed = json.loads(msgs[2]["result"]["content"][0]["text"])
        assert any(item["code"] == prof["code"] for item in listed["items"])
    finally:
        api.safe_shutdown_all()

    # Verify main.py _maybe_run_mcp_cli dispatches to mcp_server.main without importing/starting webview
    assert main_module._maybe_run_mcp_cli(["--not-mcp"]) is None

    captured_argv: list[list[str]] = []

    def _fake_mcp_main(argv: list[str] | None = None) -> int:
        captured_argv.append(list(argv or []))
        return 0

    # Block webview import to prove --mcp never touches PyWebView
    monkeypatch.setitem(sys.modules, "webview", None)
    with patch.object(mcp_mod, "main", side_effect=_fake_mcp_main):
        rc_helper = main_module._maybe_run_mcp_cli(["--mcp", "--headless-vault", str(vault)])
        assert rc_helper == 0
        rc_main = main_module.main(["--mcp", "--headless-vault", str(vault)])
        assert rc_main == 0

    assert captured_argv == [
        ["--stdio", "--headless-vault", str(vault)],
        ["--stdio", "--headless-vault", str(vault)],
    ]


def test_get_mcp_client_configs_snippets(tmp_path: Path) -> None:
    api, _ = _create_test_env(tmp_path)
    port = pick_random_local_api_port()
    try:
        cfg = api.configure_local_api({"enabled": True, "port": port, "mcp_enabled": True})
        assert cfg["ok"] is True
        api_key = cfg["data"]["api_key"]
        expected_endpoint = f"http://127.0.0.1:{port}/mcp"

        resp = api.get_mcp_client_configs()
        assert resp["ok"] is True
        data = resp["data"]
        assert data["http_endpoint"] == expected_endpoint
        assert data["api_running"] is True

        clients = data["snippets"]["clients"]
        assert set(clients.keys()) == {"antigravity", "claude_desktop", "cursor"}

        for client_name, entry in clients.items():
            stdio_cfg = json.loads(entry["stdio_json"])
            http_cfg = json.loads(entry["streamable_http_json"])
            assert stdio_cfg == entry["stdio"]
            assert http_cfg == entry["streamable_http"]

            stdio_srv = stdio_cfg["mcpServers"]["aether-nebula"]
            assert stdio_srv["command"]
            assert isinstance(stdio_srv["args"], list) and len(stdio_srv["args"]) >= 1
            assert stdio_srv["env"]["NEBULA_API_KEY"] == api_key
            assert stdio_srv["env"]["NEBULA_API_URL"] == f"http://127.0.0.1:{port}"

            http_srv = http_cfg["mcpServers"]["aether-nebula"]
            url_key = "serverUrl" if client_name == "antigravity" else "url"
            assert http_srv[url_key] == expected_endpoint
            assert http_srv["headers"]["Authorization"] == f"Bearer {api_key}"
    finally:
        api.safe_shutdown_all()


# ---------------------------------------------------------------------------
# 5. Cloud Sync & Updater ManagerAPI End-to-End Integration
# ---------------------------------------------------------------------------


class _LocalMockWebDAVServer:
    """Minimal self-contained loopback WebDAV server (Basic Auth) for offline E2E tests."""

    def __init__(self, *, username: str = "davuser", password: str = "davsecret!2026") -> None:
        self.username = username
        self.password = password
        self.base_prefix = "/dav"
        self.lock = threading.Lock()
        self.dirs: set[str] = {""}
        self.files: dict[str, dict[str, Any]] = {}
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._make_handler())
        self.port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}{self.base_prefix}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _read_body(self) -> bytes:
                length = int(self.headers.get("Content-Length") or "0")
                return self.rfile.read(length) if length > 0 else b""

            def _send(self, code: int, body: bytes = b"", headers: Mapping[str, str] | None = None) -> None:
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                if body and self.command != "HEAD":
                    self.wfile.write(body)

            def _check_auth(self) -> bool:
                expected = "Basic " + base64.b64encode(
                    f"{outer.username}:{outer.password}".encode("utf-8")
                ).decode("ascii")
                if hmac.compare_digest(self.headers.get("Authorization") or "", expected):
                    return True
                self._send(401, b"Unauthorized", {"WWW-Authenticate": 'Basic realm="MockDAV"'})
                return False

            def _rel(self) -> str | None:
                raw_path = unquote(urlsplit(self.path).path)
                if raw_path in (outer.base_prefix, outer.base_prefix + "/"):
                    return ""
                if not raw_path.startswith(outer.base_prefix + "/"):
                    return None
                return raw_path[len(outer.base_prefix) + 1 :].strip("/")

            def do_MKCOL(self) -> None:
                self._read_body()
                if not self._check_auth():
                    return
                rel = self._rel()
                if rel is None:
                    self._send(404)
                    return
                with outer.lock:
                    if rel in outer.dirs or rel in outer.files:
                        self._send(405)
                        return
                    parent = rel.rsplit("/", 1)[0] if "/" in rel else ""
                    if parent not in outer.dirs:
                        self._send(409)
                        return
                    outer.dirs.add(rel)
                self._send(201)

            def do_PUT(self) -> None:
                body = self._read_body()
                if not self._check_auth():
                    return
                rel = self._rel()
                if not rel:
                    self._send(400)
                    return
                with outer.lock:
                    parent = rel.rsplit("/", 1)[0] if "/" in rel else ""
                    if parent not in outer.dirs:
                        self._send(409)
                        return
                    etag = hashlib.md5(body).hexdigest()
                    outer.files[rel] = {
                        "data": body,
                        "etag": f'"{etag}"',
                        "content_type": self.headers.get("Content-Type", "application/octet-stream"),
                        "last_modified": "Thu, 03 Dec 2026 10:00:00 GMT",
                    }
                self._send(201, b"", {"ETag": f'"{etag}"'})

            def do_GET(self) -> None:
                self._read_body()
                if not self._check_auth():
                    return
                rel = self._rel()
                with outer.lock:
                    entry = outer.files.get(rel or "")
                if entry is None:
                    self._send(404)
                    return
                self._send(
                    200,
                    entry["data"],
                    {
                        "Content-Type": entry["content_type"],
                        "ETag": entry["etag"],
                        "Last-Modified": entry["last_modified"],
                    },
                )

            def do_HEAD(self) -> None:
                self._read_body()
                if not self._check_auth():
                    return
                rel = self._rel()
                with outer.lock:
                    entry = outer.files.get(rel or "")
                if entry is None:
                    self._send(404)
                    return
                self._send(
                    200,
                    b"",
                    {
                        "Content-Length": str(len(entry["data"])),
                        "Content-Type": entry["content_type"],
                        "ETag": entry["etag"],
                    },
                )

            def do_DELETE(self) -> None:
                self._read_body()
                if not self._check_auth():
                    return
                rel = self._rel()
                with outer.lock:
                    if rel in outer.files:
                        del outer.files[rel]
                        self._send(204)
                        return
                    if rel in outer.dirs:
                        outer.dirs.discard(rel)
                        self._send(204)
                        return
                self._send(404)

            def do_PROPFIND(self) -> None:
                self._read_body()
                if not self._check_auth():
                    return
                rel = self._rel()
                if rel is None:
                    self._send(404)
                    return
                depth = (self.headers.get("Depth") or "1").strip()
                with outer.lock:
                    is_dir = rel in outer.dirs
                    is_file = rel in outer.files
                    if not is_dir and not is_file:
                        self._send(404)
                        return
                    items: list[tuple[str, bool, dict[str, Any] | None]] = []
                    if is_dir:
                        items.append((rel, True, None))
                        if depth != "0":
                            prefix = f"{rel}/" if rel else ""
                            for d in sorted(outer.dirs):
                                if d and d != rel and d.startswith(prefix) and "/" not in d[len(prefix) :]:
                                    items.append((d, True, None))
                            for f, meta in sorted(outer.files.items()):
                                if f.startswith(prefix) and "/" not in f[len(prefix) :]:
                                    items.append((f, False, meta))
                    else:
                        items.append((rel, False, outer.files[rel]))

                parts = ['<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">']
                for item_rel, item_is_dir, meta in items:
                    enc = "/".join(quote(seg, safe="-_.~") for seg in item_rel.split("/")) if item_rel else ""
                    href = f"{outer.base_prefix}/{enc}" if enc else f"{outer.base_prefix}/"
                    if item_is_dir and not href.endswith("/"):
                        href += "/"
                    parts.append(f"<D:response><D:href>{xml_escape(href)}</D:href><D:propstat><D:prop>")
                    if item_is_dir:
                        parts.append("<D:resourcetype><D:collection/></D:resourcetype>")
                    else:
                        assert meta is not None
                        parts.append("<D:resourcetype/>")
                        parts.append(f"<D:getcontentlength>{len(meta['data'])}</D:getcontentlength>")
                        parts.append(f"<D:getetag>{xml_escape(meta['etag'])}</D:getetag>")
                        parts.append(f"<D:getlastmodified>{xml_escape(meta['last_modified'])}</D:getlastmodified>")
                    parts.append("</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>")
                parts.append("</D:multistatus>")
                self._send(207, "".join(parts).encode("utf-8"), {"Content-Type": "application/xml; charset=utf-8"})

        return Handler

    def __enter__(self) -> "_LocalMockWebDAVServer":
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


def test_cloud_sync_config_masking_and_vault_backup_restore_e2e(tmp_path: Path) -> None:
    api, _ = _create_test_env(tmp_path)
    try:
        with _LocalMockWebDAVServer() as dav:
            # 1. Save Cloud Sync config and verify secret masking
            save_resp = api.save_cloud_sync_config(
                {
                    "enabled": True,
                    "provider": "webdav",
                    "prefix": "nebula-e2e-bkp",
                    "webdav_url": dav.base_url,
                    "webdav_username": dav.username,
                    "webdav_password": dav.password,
                    "passphrase": "ZeroKnowledgePassphrase!2026",
                    "proxy_mode": "direct",
                }
            )
            assert save_resp["ok"] is True, save_resp
            cfg_ui = api.get_cloud_sync_config()["data"]
            assert cfg_ui["has_webdav_password"] is True
            assert cfg_ui["has_passphrase"] is True
            assert "webdav_password" not in cfg_ui
            assert "passphrase" not in cfg_ui
            assert dav.password not in json.dumps(cfg_ui)
            assert "ZeroKnowledgePassphrase!2026" not in json.dumps(cfg_ui)

            # 2. Partial update preserves existing secrets
            partial = api.save_cloud_sync_config({"backup_retain_count": 7})
            assert partial["ok"] is True
            assert partial["data"]["backup_retain_count"] == 7
            assert partial["data"]["has_webdav_password"] is True
            assert partial["data"]["has_passphrase"] is True

            # Connectivity test uses preserved password cleanly
            t_conn = api.test_cloud_sync()
            assert t_conn["ok"] is True, t_conn

            # 3. Create baseline profile -> cloud_backup_vault -> mutate -> restore_cloud_backup
            baseline = api.create_profile({"name": "Pre-Backup-Baseline", "notes": "baseline-data"})["data"]
            baseline_code = str(baseline["code"])

            bkp_resp = api.cloud_backup_vault()
            assert bkp_resp["ok"] is True, bkp_resp
            backups_list = api.list_cloud_backups()
            assert backups_list["ok"] is True
            assert len(backups_list["data"]) >= 1
            backup_filename = backups_list["data"][0]["filename"]

            # Verify stored backup on WebDAV is E2E encrypted
            bkp_key = f"nebula-e2e-bkp/backups/{backup_filename}"
            assert bkp_key in dav.files
            assert is_encrypted_bundle(dav.files[bkp_key]["data"]) is True

            # Create an ephemeral profile AFTER backup
            ephemeral = api.create_profile({"name": "Post-Backup-Ephemeral"})["data"]
            ephemeral_code = str(ephemeral["code"])
            assert api.resolve_profile_identifier(ephemeral_code)["ok"] is True

            # Restore backup -> ephemeral profile disappears, baseline profile restored
            restore_resp = api.restore_cloud_backup(backup_filename)
            assert restore_resp["ok"] is True, restore_resp
            assert Path(restore_resp["data"]["pre_restore_backup_path"]).is_file()
            assert api.resolve_profile_identifier(baseline_code)["ok"] is True
            assert api.resolve_profile_identifier(ephemeral_code)["ok"] is False
    finally:
        api.safe_shutdown_all()


def test_cloud_sync_profile_push_status_and_pull_save_as_new_e2e(tmp_path: Path) -> None:
    api, _ = _create_test_env(tmp_path)
    try:
        with _LocalMockWebDAVServer() as dav:
            save_resp = api.save_cloud_sync_config(
                {
                    "enabled": True,
                    "provider": "webdav",
                    "prefix": "nebula-e2e",
                    "webdav_url": dav.base_url,
                    "webdav_username": dav.username,
                    "webdav_password": dav.password,
                    "passphrase": "ZeroKnowledgePassphrase!2026",
                    "proxy_mode": "direct",
                }
            )
            assert save_resp["ok"] is True, save_resp

            # Create profile + footprint -> cloud_push_profile -> get_cloud_sync_status
            prof = api.create_profile({"name": "Cloud-Primary", "notes": "important-cloud-secret-note"})["data"]
            pid = int(prof["id"])
            code = str(prof["code"])
            assert api.generate_profile_footprint(pid, {"style": "dev", "intensity": "light", "days": 5})["ok"] is True

            push_resp = api.cloud_push_profile(pid, {"include_cookies": False})
            assert push_resp["ok"] is True, push_resp
            assert push_resp["data"]["code"] == code
            assert push_resp["data"]["meta"]["revision"] == 1

            # Verify stored WebDAV blob is E2E encrypted (NEBENC01)
            blob_key = f"nebula-e2e/profiles/{code}.nebula"
            assert blob_key in dav.files
            blob_bytes = dav.files[blob_key]["data"]
            assert is_encrypted_bundle(blob_bytes) is True
            assert b"important-cloud-secret-note" not in blob_bytes

            status_resp = api.get_cloud_sync_status()
            assert status_resp["ok"] is True, status_resp
            assert status_resp["data"]["configured"] is True
            assert status_resp["data"]["remote_error"] is None
            assert status_resp["data"]["summary"]["synced"] >= 1
            by_code = {item["code"]: item for item in status_resp["data"]["items"]}
            assert by_code[code]["sync_status"] == "synced"

            # cloud_pull_profile(code, "save_as_new") imports a distinct copy
            pull_resp = api.cloud_pull_profile(code, "save_as_new")
            assert pull_resp["ok"] is True, pull_resp
            assert pull_resp["data"]["strategy"] == "save_as_new"
            cloned = pull_resp["data"]["profile"]
            assert cloned["code"] != code
            assert int(cloned["id"]) != pid
            assert "云端副本" in cloned["name"]
    finally:
        api.safe_shutdown_all()


def test_updater_manager_api_config_masking_and_ignore_version(tmp_path: Path) -> None:
    api, _ = _create_test_env(tmp_path)
    try:
        secret_tok = "ghp_secret_updater_token_1234567890"
        save_resp = api.save_updater_config(
            {
                "repo": "Aetherophasic/Aether-Nebula",
                "github_token": secret_tok,
                "proxy_mode": "direct",
                "auto_check_on_startup": True,
            }
        )
        assert save_resp["ok"] is True
        cfg_data = api.get_updater_config()["data"]
        assert cfg_data["current_version"] == "1.5.0"
        assert cfg_data["has_github_token"] is True
        assert "github_token" not in cfg_data
        assert secret_tok not in json.dumps(cfg_data)

        # Partial update preserves masked github_token
        upd2 = api.save_updater_config({"include_prerelease": False})
        assert upd2["ok"] is True
        assert upd2["data"]["has_github_token"] is True

        # Ignore version 1.5.1 and verify persistence
        ign_resp = api.ignore_update_version("1.5.1")
        assert ign_resp["ok"] is True
        assert ign_resp["data"]["ignored_version"] == "1.5.1"
        assert api.get_updater_config()["data"]["ignored_version"] == "1.5.1"

        # Offline mock GitHub Releases check verifies token header and ignored=True for 1.5.1
        seen_auth: list[str] = []
        fake_sha = "a" * 64

        def _mock_transport_handler(request: httpx.Request) -> httpx.Response:
            seen_auth.append(request.headers.get("authorization", ""))
            if request.url.path.endswith("/releases/latest"):
                return httpx.Response(
                    200,
                    json={
                        "tag_name": "v1.5.1",
                        "name": "Aether Nebula v1.5.1",
                        "draft": False,
                        "prerelease": False,
                        "published_at": "2026-12-10T12:00:00Z",
                        "html_url": "https://github.com/Aetherophasic/Aether-Nebula/releases/tag/v1.5.1",
                        "body": "Patch release notes",
                        "assets": [
                            {
                                "name": "Aether-Nebula-v1.5.1-linux-x64.tar.gz",
                                "size": 1024,
                                "digest": f"sha256:{fake_sha}",
                                "browser_download_url": "https://github.com/Aetherophasic/Aether-Nebula/releases/download/v1.5.1/Aether-Nebula-v1.5.1-linux-x64.tar.gz",
                            },
                            {
                                "name": "Aether-Nebula-v1.5.1-linux-arm64.tar.gz",
                                "size": 1024,
                                "digest": f"sha256:{fake_sha}",
                                "browser_download_url": "https://github.com/Aetherophasic/Aether-Nebula/releases/download/v1.5.1/Aether-Nebula-v1.5.1-linux-arm64.tar.gz",
                            },
                        ],
                    },
                )
            return httpx.Response(404, json={"message": "Not Found"})

        def _fake_http_client(*, headers: dict[str, str] | None = None, **kwargs: Any) -> httpx.Client:
            return httpx.Client(
                transport=httpx.MockTransport(_mock_transport_handler),
                headers=headers or {},
                trust_env=False,
            )

        with patch("PrivateBrowserManager.updater._build_http_client", side_effect=_fake_http_client):
            chk_ignored = api.check_app_update(force=True)
            assert chk_ignored["ok"] is True, chk_ignored
            assert chk_ignored["data"]["latest_version"] == "1.5.1"
            assert chk_ignored["data"]["has_update"] is True
            assert chk_ignored["data"]["ignored"] is True
            assert seen_auth == [f"Bearer {secret_tok}"]

            # Clearing ignored_version flips ignored -> False (even from cache)
            api.ignore_update_version("")
            chk_unignored = api.check_app_update(force=False)
            assert chk_unignored["ok"] is True
            assert chk_unignored["data"]["has_update"] is True
            assert chk_unignored["data"]["ignored"] is False
    finally:
        api.safe_shutdown_all()
