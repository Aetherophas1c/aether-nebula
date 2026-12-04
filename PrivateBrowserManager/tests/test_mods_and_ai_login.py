"""Automated tests for Nebula's pluggable Mod host system and the ``ai_login`` Mod."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import socket
import struct
import sys
import threading
import time
from unittest.mock import MagicMock, patch

import pytest

from PrivateBrowserManager.api import ManagerAPI
from PrivateBrowserManager.browser_launcher import BrowserLauncher


PKG_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = PKG_ROOT.parent
AI_LOGIN_SRC_DIR = REPO_ROOT / "mods" / "ai_login"


def _load_ai_login_submod(name: str):
    pkg_name = "test_community_mod_ai_login"
    if pkg_name not in sys.modules:
        pkg_spec = importlib.util.spec_from_loader(pkg_name, loader=None, is_package=True)
        assert pkg_spec is not None
        pkg_mod = importlib.util.module_from_spec(pkg_spec)
        pkg_mod.__path__ = [str(AI_LOGIN_SRC_DIR)]
        sys.modules[pkg_name] = pkg_mod
    full = f"{pkg_name}.{name}"
    if full in sys.modules:
        return sys.modules[full]
    spec = importlib.util.spec_from_file_location(full, AI_LOGIN_SRC_DIR / f"{name}.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[full] = mod
    spec.loader.exec_module(mod)
    return mod


_cdp_mod = _load_ai_login_submod("cdp_injector")
CDPInjectionError = _cdp_mod.CDPInjectionError
LoopbackCDPClient = _cdp_mod.LoopbackCDPClient
_assert_loopback_ws_url = _cdp_mod._assert_loopback_ws_url

_parsers_mod = _load_ai_login_submod("parsers")
TokenParseError = _parsers_mod.TokenParseError
classify_probe_response = _parsers_mod.classify_probe_response
parse_platform_credential = _parsers_mod.parse_platform_credential
redact_sensitive_text = _parsers_mod.redact_sensitive_text
SAMPLE_VLESS = (
    "vless://11111111-2222-3333-4444-555555555551@203.0.113.10:443"
    "?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome"
    "&pbk=testPublicKey1234567890123456789012345678901&sid=1a2b&type=tcp#US-Node"
)


def _b64url(obj: dict) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _make_grok_jwt(*, exp: int | None = None, alg: str = "HS256", session_id: str = "sess_abc123") -> str:
    header = {"alg": alg, "typ": "JWT"}
    payload: dict = {"session_id": session_id}
    if exp is not None:
        payload["exp"] = exp
    return f"{_b64url(header)}.{_b64url(payload)}.signature_part_xyz"


def _make_chatgpt_json(
    *,
    token: str = "st_sample_token_abcdef1234567890",
    expires: str = "2099-01-01T00:00:00.000Z",
    email: str = "alice@example.com",
    access_token: str | None = "at_sample_123456",
    error: str | None = None,
) -> str:
    data: dict = {
        "sessionToken": token,
        "expires": expires,
        "user": {"email": email},
    }
    if access_token is not None:
        data["accessToken"] = access_token
    if error is not None:
        data["error"] = error
    return json.dumps(data)


def _setup_api_with_ai_login(tmp_path: Path, *, mount_vault: bool = True) -> tuple[ManagerAPI, Path]:
    base_dir = tmp_path / "app"
    base_dir.mkdir()
    shutil.copytree(AI_LOGIN_SRC_DIR, base_dir / "mods" / "ai_login")

    vault_root = tmp_path / "vault"
    if mount_vault:
        vault_root.mkdir()

    cfg_path = base_dir / "config.local.json"
    cfg_path.write_text(
        json.dumps(
            {
                "vault_root": str(vault_root),
                "chrome_exe": "bin/chromium/chrome.exe",
                "xray_exe": "bin/xray.exe",
                "port_start": 25001,
                "port_end": 25999,
            }
        ),
        encoding="utf-8",
    )
    api = ManagerAPI(config_path=cfg_path, base_dir=base_dir, auto_start_xray=False)
    return api, vault_root


# ----------------------------------------------------------------------
# 1. Four-Platform Credential Parsers & Redaction
# ----------------------------------------------------------------------


def test_chatgpt_parser_valid_chunking_and_stale_expiry() -> None:
    # Single cookie
    spec = parse_platform_credential("chatgpt", _make_chatgpt_json())
    assert spec.platform == "chatgpt"
    assert spec.email == "alice@example.com"
    assert spec.local_expiry_stale is False
    assert len(spec.cookies) == 1
    assert spec.cookies[0]["name"] == "__Secure-next-auth.session-token"
    assert spec.cookies[0]["domain"] == ".chatgpt.com"
    assert spec.cookies[0]["secure"] is True and spec.cookies[0]["httpOnly"] is True

    # >3800 chars triggers chunking (.0, .1)
    long_st = "x" * 5000
    chunked = parse_platform_credential("chatgpt", _make_chatgpt_json(token=long_st))
    assert len(chunked.cookies) == 2
    assert chunked.cookies[0]["name"] == "__Secure-next-auth.session-token.0"
    assert chunked.cookies[1]["name"] == "__Secure-next-auth.session-token.1"
    assert chunked.cookies[0]["value"] + chunked.cookies[1]["value"] == long_st

    # Stale local expires still parses for recovery login
    stale = parse_platform_credential(
        "chatgpt",
        _make_chatgpt_json(expires="2020-01-01T00:00:00Z", error="RefreshAccessTokenError"),
    )
    assert stale.local_expiry_stale is True
    assert stale.has_access_token is False
    assert len(stale.warnings) >= 1

    # Invalid inputs rejected
    with pytest.raises(TokenParseError):
        parse_platform_credential("chatgpt", "not-json")
    with pytest.raises(TokenParseError):
        parse_platform_credential("chatgpt", json.dumps({"expires": "2099-01-01T00:00:00Z"}))


def test_grok_claude_gemini_parsers_and_probe_classifier() -> None:
    # Grok
    grok_jwt = _make_grok_jwt(exp=int(time.time()) + 3600)
    grok = parse_platform_credential("grok", grok_jwt)
    assert [c["name"] for c in grok.cookies] == ["sso", "sso-rw"]
    assert grok.domain == ".grok.com"

    with pytest.raises(TokenParseError):
        parse_platform_credential("grok", _make_grok_jwt(exp=1000))
    with pytest.raises(TokenParseError):
        parse_platform_credential("grok", _make_grok_jwt(alg="RS256"))

    # Claude
    claude = parse_platform_credential("claude", "sk-ant-sid01-ValidSessionKey_12345")
    assert len(claude.cookies) == 1
    assert claude.cookies[0]["name"] == "sessionKey"
    with pytest.raises(TokenParseError):
        parse_platform_credential("claude", "sk-ant-api03-not-a-session-key")

    # Gemini: JSON, key=value, and raw 2-line formats
    psid = "g.a000" + "A" * 30
    psidts = "sidts-" + "B" * 30
    for variant in (
        json.dumps({"__Secure-1PSID": psid, "__Secure-1PSIDTS": psidts}),
        f"__Secure-1PSID={psid}\n__Secure-1PSIDTS={psidts}",
        f"{psid}\n{psidts}",
    ):
        gem = parse_platform_credential("gemini", variant)
        assert [c["name"] for c in gem.cookies] == ["__Secure-1PSID", "__Secure-1PSIDTS"]
        assert gem.domain == ".google.com"

    with pytest.raises(TokenParseError):
        parse_platform_credential("gemini", "too-short\nonly-short")

    # Probe classification
    assert classify_probe_response("grok", 200, json.dumps({"status": "authenticated"}))["ok"] is True
    assert classify_probe_response("claude", 200, json.dumps([{"uuid": "org-1"}]))["ok"] is True
    assert classify_probe_response("gemini", 200, "<html>SNlM0e</html>")["ok"] is True
    assert classify_probe_response("chatgpt", 401, "{}")["status"] == "invalid"
    assert classify_probe_response("claude", 403, "")["status"] == "challenge"

    # Sensitive text redaction
    redacted = redact_sensitive_text("Authorization: Bearer secret_at_123 sk-ant-sid01-secretXYZ")
    assert "secret_at_123" not in redacted
    assert "secretXYZ" not in redacted


# ----------------------------------------------------------------------
# 2. BrowserLauncher CDP Args & Loopback WebSocket Client
# ----------------------------------------------------------------------


def test_browser_launcher_cdp_args_and_url_guard(tmp_path: Path) -> None:
    chrome = tmp_path / "chrome.exe"
    chrome.write_bytes(b"")
    launcher = BrowserLauncher(chrome, tmp_path)
    profile = {
        "id": 1,
        "code": "ENV-001",
        "local_port": 20001,
        "fingerprint_seed": 123456,
        "platform": "windows",
        "cpu_cores": 8,
    }
    args = launcher.build_launch_args(profile, cdp_port=41234, start_url="about:blank")
    assert "--remote-debugging-address=127.0.0.1" in args
    assert "--remote-debugging-port=41234" in args
    assert "--remote-allow-origins=http://127.0.0.1:41234" in args
    assert "--proxy-server=socks5://127.0.0.1:20001" in args
    assert "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1" in args
    assert args[-1] == "about:blank"

    with pytest.raises(ValueError):
        launcher.build_launch_args(profile, start_url="javascript:alert(1)")
    with pytest.raises(ValueError):
        launcher.build_launch_args(profile, start_url="http://example.com")


def test_loopback_cdp_client_rejects_remote_host_and_roundtrips_local_ws() -> None:
    with pytest.raises(CDPInjectionError):
        _assert_loopback_ws_url("ws://192.168.1.5:9222/devtools/page/1", 9222)
    with pytest.raises(CDPInjectionError):
        _assert_loopback_ws_url("ws://127.0.0.1:9999/devtools/page/1", 9222)

    # Spin up a tiny loopback RFC 6455 echo/mock CDP server
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    port = server.getsockname()[1]
    server.listen(1)

    def _serve_once() -> None:
        conn, _ = server.accept()
        try:
            req = conn.recv(4096).decode("latin-1")
            ws_key = ""
            for line in req.split("\r\n"):
                if line.lower().startswith("sec-websocket-key:"):
                    ws_key = line.split(":", 1)[1].strip()
            accept = base64.b64encode(
                hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
            ).decode("ascii")
            conn.sendall(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
            )
            # Read one masked client frame
            hdr = conn.recv(2)
            length = hdr[1] & 0x7F
            if length == 126:
                (length,) = struct.unpack("!H", conn.recv(2))
            mask = conn.recv(4)
            data = bytearray()
            while len(data) < length:
                data.extend(conn.recv(length - len(data)))
            plain = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
            msg = json.loads(plain.decode("utf-8"))
            reply = json.dumps({"id": msg["id"], "result": {"echoMethod": msg["method"]}}).encode("utf-8")
            frame = bytes([0x81, len(reply)]) + reply
            conn.sendall(frame)
            time.sleep(0.05)
        finally:
            conn.close()
            server.close()

    t = threading.Thread(target=_serve_once, daemon=True)
    t.start()

    with LoopbackCDPClient(f"ws://127.0.0.1:{port}/devtools/page/1", port, timeout=5.0) as client:
        res = client.send("Network.enable")
        assert res == {"echoMethod": "Network.enable"}
    t.join(timeout=2.0)


# ----------------------------------------------------------------------
# 3. Mod Host Isolation, Permissions, Vault Gatekeeper & ai_login Flow
# ----------------------------------------------------------------------


def test_mod_host_gatekeeper_and_broken_mod_isolation(tmp_path: Path) -> None:
    # Unmounted vault blocks invoke_mod cleanly
    case1 = tmp_path / "case1"
    case1.mkdir()
    api, _vault = _setup_api_with_ai_login(case1, mount_vault=False)
    try:
        mods_resp = api.list_mods()
        assert mods_resp["ok"] is True
        assert any(m["id"] == "ai_login" and m["loaded"] for m in mods_resp["data"])

        blocked = api.invoke_mod("ai_login", "get_overview", {})
        assert blocked["ok"] is False
        assert "未挂载" in blocked["error"]
    finally:
        api.safe_shutdown_all()

    # Broken/malicious Mod does not crash Nebula or healthy Mods
    case2 = tmp_path / "case2"
    case2.mkdir()
    api2, _vault2 = _setup_api_with_ai_login(case2, mount_vault=True)
    try:
        mods_root = case2 / "app" / "mods"
        bad_dir = mods_root / "bad_mod"
        bad_dir.mkdir(parents=True)
        (bad_dir / "mod.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "id": "bad_mod",
                    "name": "Bad",
                    "version": "1.0.0",
                    "permissions": ["unknown_perm"],
                }
            ),
            encoding="utf-8",
        )
        # Traversal UI mod
        trav_dir = mods_root / "trav_mod"
        trav_dir.mkdir(parents=True)
        (trav_dir / "mod.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "id": "trav_mod",
                    "name": "Trav",
                    "version": "1.0.0",
                    "backend": "backend.py",
                    "ui": {"entry": "../ai_login/mod.json"},
                    "permissions": [],
                }
            ),
            encoding="utf-8",
        )
        (trav_dir / "backend.py").write_text(
            "class M:\n"
            "  def __init__(self, ctx): self.ctx = ctx\n"
            "  def handle_action(self, a, p):\n"
            "    if a == 'leak': return str(self.ctx.get_data_dir())\n"
            "    return {'ok': True}\n"
            "def create_mod(ctx): return M(ctx)\n",
            encoding="utf-8",
        )

        reloaded = api2.reload_mods()
        assert reloaded["ok"] is True
        by_id = {m["id"]: m for m in reloaded["data"]}
        assert by_id["ai_login"]["loaded"] is True
        assert by_id["bad_mod"]["loaded"] is False
        assert by_id["trav_mod"]["loaded"] is True

        # Path traversal blocked in get_mod_ui
        ui_resp = api2.get_mod_ui("trav_mod")
        assert ui_resp["ok"] is False
        assert "越界" in ui_resp["error"]

        # Undeclared permission blocked in invoke_mod
        perm_resp = api2.invoke_mod("trav_mod", "leak", {})
        assert perm_resp["ok"] is False
        assert "权限" in perm_resp["error"]
    finally:
        api2.safe_shutdown_all()


def test_ai_login_vault_crud_backup_and_clean_reopen_injection(tmp_path: Path) -> None:
    api, vault_root = _setup_api_with_ai_login(tmp_path, mount_vault=True)
    try:
        # UI bundle loads cleanly
        ui_resp = api.get_mod_ui("ai_login")
        assert ui_resp["ok"] is True
        assert "data-ailogin-root" in ui_resp["data"]["html"]
        assert "NebulaMods.register" in ui_resp["data"]["js"]

        # Create a bound Nebula profile for injection tests
        imp = api.import_nodes_batch(SAMPLE_VLESS, auto_create_profiles=True)
        assert imp["ok"] is True
        profiles_resp = api.list_profiles()
        profile_id = profiles_resp["data"]["items"][0]["id"]

        # Overview action returns platforms, counts, and Nebula profiles cleanly
        ov = api.invoke_mod("ai_login", "get_overview", {})
        assert ov["ok"] is True
        assert len(ov["data"]["platforms"]) == 4
        assert len(ov["data"]["profiles"]) == 1
        assert ov["data"]["profiles"][0]["id"] == profile_id

        # Local token validation action
        val = api.invoke_mod(
            "ai_login",
            "validate_token",
            {"platform": "chatgpt", "credential": _make_chatgpt_json(email="team@example.com")},
        )
        assert val["ok"] is True
        assert val["data"]["valid"] is True
        assert val["data"]["email"] == "team@example.com"

        # Save ChatGPT, Grok, Claude, Gemini accounts into encrypted Vault DB
        r1 = api.invoke_mod(
            "ai_login",
            "save_account",
            {
                "platform": "chatgpt",
                "credential": _make_chatgpt_json(email="team@example.com"),
                "notes": "Plus 账号",
                "bound_profile_id": profile_id,
            },
        )
        assert r1["ok"] is True
        acc_id = r1["data"]["account"]["id"]
        assert "credential_raw" not in r1["data"]["account"]
        assert (vault_root / "mods" / "ai_login" / "accounts.db").is_file()

        # Re-saving same ChatGPT email updates in place (dedup)
        r1_dup = api.invoke_mod(
            "ai_login",
            "save_account",
            {
                "platform": "chatgpt",
                "credential": _make_chatgpt_json(
                    token="st_newer_token_999999999999",
                    email="team@example.com",
                ),
            },
        )
        assert r1_dup["ok"] is True
        assert r1_dup["data"]["account"]["id"] == acc_id

        assert api.invoke_mod(
            "ai_login",
            "save_account",
            {"platform": "claude", "credential": "sk-ant-sid01-TestKey_98765"},
        )["ok"] is True
        assert api.invoke_mod(
            "ai_login",
            "save_account",
            {"platform": "grok", "credential": _make_grok_jwt(exp=int(time.time()) + 3600)},
        )["ok"] is True

        listed = api.invoke_mod("ai_login", "list_accounts", {})
        assert listed["ok"] is True
        assert listed["data"]["counts"]["total"] == 3
        for item in listed["data"]["items"]:
            assert "credential_raw" not in item
            assert item["credential_masked"]

        # Vault backup also snapshots Mod DB
        bak = api.backup_vault()
        assert bak["ok"] is True
        assert len(bak["data"]["mod_backups"]) == 1
        assert Path(bak["data"]["mod_backups"][0]).is_file()

        # Mocked E2E inject_login with clean_reopen=True
        fake_xray = MagicMock()
        fake_xray.status.return_value = {"running": True, "binary_exists": True}
        api._xray = fake_xray  # noqa: SLF001

        mock_launcher = MagicMock()
        mock_launcher.is_running.return_value = False
        mock_launcher.launch_with_cdp.return_value = {
            "launched": True,
            "profile_id": profile_id,
            "pid": 4001,
            "code": "ENV-001",
            "cdp_port": 43210,
        }
        mock_launcher.stop.return_value = {"stopped": True, "was_running": True}
        mock_launcher.launch.return_value = {
            "launched": True,
            "profile_id": profile_id,
            "pid": 4002,
            "code": "ENV-001",
        }
        api._launcher = mock_launcher  # noqa: SLF001

        with patch(
            "nebula_mods.ai_login.backend.inject_cookies_and_verify",
            return_value={
                "injected_cookies": 1,
                "start_url": "https://chatgpt.com/",
                "probe": {
                    "ok": True,
                    "status": "valid",
                    "email": "team@example.com",
                    "message": "ChatGPT 会话已确认登录",
                },
            },
        ) as mock_inject:
            inj = api.invoke_mod(
                "ai_login",
                "inject_login",
                {
                    "account_id": acc_id,
                    "profile_id": profile_id,
                    "clean_reopen": True,
                    "verify_in_page": True,
                },
            )
            assert inj["ok"] is True
            assert inj["data"]["reopened_clean"] is True
            assert inj["data"]["pid"] == 4002
            assert inj["data"]["account"]["status"] == "valid"
            mock_inject.assert_called_once()
            mock_launcher.launch_with_cdp.assert_called_once()
            mock_launcher.stop.assert_called_once_with(profile_id)
            mock_launcher.launch.assert_called_once()

        # Running profile refused when force_restart_if_running=False
        mock_launcher.is_running.return_value = True
        conflict = api.invoke_mod(
            "ai_login",
            "inject_login",
            {"account_id": acc_id, "profile_id": profile_id, "force_restart_if_running": False},
        )
        assert conflict["ok"] is False
        assert "正在运行中" in conflict["error"]

        # Delete account
        del_resp = api.invoke_mod("ai_login", "delete_account", {"account_id": acc_id})
        assert del_resp["ok"] is True
        assert del_resp["data"]["counts"]["total"] == 2
    finally:
        api.safe_shutdown_all()


def test_ai_login_unbound_profile_requires_allow_direct_and_cleans_up_freedom(tmp_path: Path) -> None:
    base_dir = tmp_path / "app_bare"
    base_dir.mkdir()
    shutil.copytree(AI_LOGIN_SRC_DIR, base_dir / "mods" / "ai_login")

    bin_dir = base_dir / "bin"
    chrom_dir = bin_dir / "chromium"
    chrom_dir.mkdir(parents=True)
    fake_xray = bin_dir / "xray.exe"
    fake_xray.write_bytes(b"fake-xray")
    fake_chrome = chrom_dir / "chrome.exe"
    fake_chrome.write_bytes(b"fake-chrome")

    vault = tmp_path / "vault_bare"
    vault.mkdir()

    cfg_path = base_dir / "config.local.json"
    cfg_path.write_text(
        json.dumps(
            {
                "vault_root": str(vault),
                "chrome_exe": "bin/chromium/chrome.exe",
                "xray_exe": "bin/xray.exe",
                "port_start": 25001,
                "port_end": 25999,
            }
        ),
        encoding="utf-8",
    )

    api = ManagerAPI(config_path=cfg_path, base_dir=base_dir, auto_start_xray=False)
    try:
        created = api.create_profile({"name": "Unbound-AI"})
        assert created["ok"] is True
        pid = created["data"]["id"]
        code = created["data"]["code"]
        port = created["data"]["local_port"]

        cred = _make_chatgpt_json(email="bare@example.com")

        # 1. Without allow_direct, both online check and inject_login MUST reject unbound profile
        blocked_val = api.invoke_mod(
            "ai_login",
            "validate_token",
            {"platform": "chatgpt", "credential": cred, "online_check": True, "profile_id": pid},
        )
        assert blocked_val["ok"] is False
        assert "尚未绑定代理节点" in blocked_val["error"]

        blocked_inj = api.invoke_mod(
            "ai_login",
            "inject_login",
            {"platform": "chatgpt", "credential": cred, "profile_id": pid},
        )
        assert blocked_inj["ok"] is False
        assert "尚未绑定代理节点" in blocked_inj["error"]

        assert api._xray is not None and api._launcher is not None

        # 2. Online check with allow_direct=True uses native/system proxy without touching Xray
        class _FakeResp:
            status_code = 200

            @staticmethod
            def json() -> dict:
                return {"accounts": {"acc-1": {"account": {"account_id": "acc-1", "plan_type": "plus"}}}}

        with patch.object(api._xray, "reload") as mock_xray_reload:
            import httpx

            def fake_get(self_client: httpx.Client, url: str, **kwargs: object) -> _FakeResp:
                return _FakeResp()

            with patch.object(httpx.Client, "get", fake_get):
                ok_val = api.invoke_mod(
                    "ai_login",
                    "validate_token",
                    {
                        "platform": "chatgpt",
                        "credential": cred,
                        "online_check": True,
                        "profile_id": pid,
                        "allow_direct": True,
                    },
                )
            assert ok_val["ok"] is True
            assert ok_val["data"]["online"]["ok"] is True
            mock_xray_reload.assert_not_called()

            # 3. inject_login with allow_direct=True + clean_reopen=True passes direct_mode=True to Chromium
            running_state = {"running": False}
            seen_direct_flags: list[bool] = []

            def fake_launch_cdp(prof: dict, **kw: object) -> dict:
                seen_direct_flags.append(bool(kw.get("direct_mode")))
                running_state["running"] = True
                return {"launched": True, "profile_id": pid, "pid": 5101, "code": code, "cdp_port": 44321}

            def fake_stop(_pid: int) -> dict:
                running_state["running"] = False
                return {"stopped": True, "profile_id": pid}

            def fake_launch_clean(prof: dict, **kw: object) -> dict:
                seen_direct_flags.append(bool(kw.get("direct_mode")))
                running_state["running"] = True
                return {"launched": True, "profile_id": pid, "pid": 5102, "code": code}

            with (
                patch.object(api._launcher, "is_running", side_effect=lambda _p: running_state["running"]),
                patch.object(api._launcher, "launch_with_cdp", side_effect=fake_launch_cdp),
                patch.object(api._launcher, "stop", side_effect=fake_stop),
                patch.object(api._launcher, "launch", side_effect=fake_launch_clean),
                patch(
                    "nebula_mods.ai_login.backend.inject_cookies_and_verify",
                    return_value={
                        "injected_cookies": 1,
                        "start_url": "https://chatgpt.com/",
                        "probe": {"ok": True, "status": "valid", "email": "bare@example.com", "message": "已登录"},
                    },
                ),
            ):
                ok_inj = api.invoke_mod(
                    "ai_login",
                    "inject_login",
                    {
                        "platform": "chatgpt",
                        "credential": cred,
                        "profile_id": pid,
                        "clean_reopen": True,
                        "verify_in_page": True,
                        "allow_direct": True,
                    },
                )
                assert ok_inj["ok"] is True
                assert ok_inj["data"]["direct_mode"] is True
                assert ok_inj["data"]["pid"] == 5102
                assert seen_direct_flags == [True, True]
                mock_xray_reload.assert_not_called()

                stopped = api.stop_profile(pid)
                assert stopped["ok"] is True
    finally:
        api.safe_shutdown_all()
