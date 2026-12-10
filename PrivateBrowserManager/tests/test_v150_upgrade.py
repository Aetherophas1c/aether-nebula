"""Comprehensive offline test suite for Aether Nebula v1.5.0 upgrade (Modules 0–5).

Covers:
- Module 0 & Closed-Source Core Policy:
  - Public repository tracks ZERO ``.patch`` files; ``chromium-patches/README.md`` documents
    the v1.5.0 official-base closed-source engine & v1.4.1 MIT archive.
  - Private core patch stack (when present via ``AETHER_CORE_PATCHES_DIR`` or sibling
    ``../aether-nebula-core/chromium-patches/v158``): 18 LF-only patches (``001``–``013``,
    ``015``–``019``; ``014`` deleted), zero ``.qjz9zk`` / ungoogled leftovers, ``018``
    NetworkInformation parity, and ``019`` BatteryManager/GPU parity.
- Module 1.3: MCP ``browser_click`` / ``browser_type`` behavioral humanization (Bézier cursor
  trajectory, cursor persistence, grapheme typing cadence, ``humanize=False`` instant mode).
- Module 2: Xray TCP ``sockopt`` (``tcpNoDelay`` + ``tcpKeepAliveInterval``) preserving
  ``dialerProxy`` without touching UDP/WireGuard/Hysteria2/mKCP/blackhole; non-blocking
  SOCKS5-only ``warmup_profile_proxy`` capped at ``<= 2.5s``; masked network settings.
- Module 3: Additive SQLite migration of ``nodes`` IP-quality columns; ``evaluate_ip_quality``
  across residential / mobile / commercial / datacenter / proxy + partial-source degradation;
  SOCKS5-only multi-source ``probe_profile`` without persisting API keys; strict IP validation
  in ``open_ip2location_in_profile``.
- Module 4: Single-query batched node occupancy (zero N+1) + ``occupancy`` filter across DB,
  API, Local HTTP ``/api/v1/nodes``, and MCP ``list_nodes``; ``batch_assign_profiles_node``
  ``prefer_unused`` (default) and ``only_unused`` strict anti-duplicate mode.
- Module 5: Version ``1.5.0`` alignment and 100% offline UI / v1.5.0 modal checks.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import random
import re
import sqlite3
import subprocess
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

import PrivateBrowserManager
from PrivateBrowserManager.api import (
    APP_VERSION,
    PROXY_WARMUP_MAX_TIMEOUT,
    ManagerAPI,
    evaluate_ip_quality,
    warmup_profile_proxy,
)
from PrivateBrowserManager.db import VaultDB
from PrivateBrowserManager.local_api_server import ALLOWED_REMOTE_RPC_METHODS, LocalAPIServer
from PrivateBrowserManager.mcp_server import (
    ManagedCDPController,
    NebulaMCPServer,
    generate_bezier_mouse_path,
)
from PrivateBrowserManager.xray_manager import (
    XrayManager,
    _apply_tcp_sockopt,
    _build_xray_stream_settings,
)


REPO_ROOT = Path(__file__).resolve().parents[2]
SAMPLE_UUID_1 = "11111111-2222-3333-4444-555555555551"
SAMPLE_UUID_2 = "11111111-2222-3333-4444-555555555552"
SAMPLE_UUID_3 = "11111111-2222-3333-4444-555555555553"


def _resolve_private_patch_dir() -> Path | None:
    env_dir = os.environ.get("AETHER_CORE_PATCHES_DIR", "").strip()
    candidates = [Path(env_dir)] if env_dir else []
    candidates.extend(
        [
            REPO_ROOT.parent / "aether-nebula-core" / "chromium-patches" / "v158",
            REPO_ROOT / "chromium-patches" / "v158",
        ]
    )
    for cand in candidates:
        if (cand / "series").is_file():
            return cand
    return None


def _make_api(tmp_path: Path) -> tuple[ManagerAPI, Path]:
    vault_root = tmp_path / "vault"
    vault_root.mkdir(parents=True, exist_ok=True)
    cfg_path = tmp_path / "config.local.json"
    cfg_path.write_text(
        json.dumps(
            {
                "vault_root": str(vault_root),
                "chrome_exe": "bin/chromium/chrome",
                "xray_exe": "bin/xray",
                "port_start": 24001,
                "port_end": 24999,
            }
        ),
        encoding="utf-8",
    )
    api = ManagerAPI(config_path=cfg_path, base_dir=tmp_path, auto_start_xray=False)
    return api, vault_root


def _vless_uri(idx: int, name: str) -> str:
    uid = f"11111111-2222-3333-4444-{idx:012d}"
    return (
        f"vless://{uid}@node{idx}.example.com:443"
        f"?security=reality&sni=www.apple.com&pbk=PBK{idx}&sid=aa{idx:02d}&type=tcp#{name}"
    )


# ---------------------------------------------------------------------------
# Module 0: Closed-Source Core Hygiene & Official Chromium Patch Stack
# ---------------------------------------------------------------------------


def test_public_repo_tracks_zero_patch_files_and_keeps_core_policy_readme() -> None:
    # Ensure no .patch files live inside REPO_ROOT/chromium-patches/
    patches_root = REPO_ROOT / "chromium-patches"
    assert (patches_root / "README.md").is_file()
    readme_text = (patches_root / "README.md").read_text(encoding="utf-8")
    assert "v1.5.0" in readme_text
    assert "v1.4.1" in readme_text
    assert list(patches_root.rglob("*.patch")) == [], (
        "Public repository must contain ZERO .patch files starting in v1.5.0"
    )

    if (REPO_ROOT / ".git").exists():
        tracked_patches = subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "ls-files", "*.patch"],
            text=True,
        ).splitlines()
        assert tracked_patches == [], (
            f"Forbidden tracked .patch files in public repository: {tracked_patches}"
        )


def test_private_official_chromium_patch_stack_001_to_019() -> None:
    pdir = _resolve_private_patch_dir()
    if pdir is None:
        pytest.skip("Private v1.5.0 Chromium core patches are closed-source and absent in public CI")

    series = [
        ln.strip()
        for ln in (pdir / "series").read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    assert len(series) == 18
    assert not any(name.startswith("014-") for name in series)
    assert "018-network-information-parity.patch" in series
    assert "019-device-battery-and-media-parity.patch" in series

    for name in series:
        raw = (pdir / name).read_bytes()
        assert b"\r" not in raw, f"CR byte found in {name}"
        text = raw.decode("utf-8")
        assert ".qjz9zk" not in text, f"Ungoogled domain substitution residue found in {name}"

    p001 = (pdir / "001-fingerprint-switches.patch").read_text(encoding="utf-8")
    assert "components/ungoogled/BUILD.gn" in p001
    assert "components/ungoogled/ungoogled_switches.h" in p001

    p009 = (pdir / "009-canvas-and-measuretext-noise.patch").read_text(encoding="utf-8")
    assert "FingerprintingCanvasMeasureTextNoiseEnabled" not in p009

    p010 = (pdir / "010-client-rects-deterministic-offset.patch").read_text(encoding="utf-8")
    assert "FingerprintingClientRectsNoiseEnabled" not in p010

    p018 = (pdir / "018-network-information-parity.patch").read_text(encoding="utf-8")
    assert "third_party/blink/renderer/modules/netinfo/network_information.cc" in p018
    assert '"netinfo"' in p018
    assert "WebEffectiveConnectionType::kType4G" in p018
    assert "10.0" in p018

    p019 = (pdir / "019-device-battery-and-media-parity.patch").read_text(encoding="utf-8")
    assert "third_party/blink/renderer/modules/battery/battery_manager.cc" in p019
    assert '"battery"' in p019


# ---------------------------------------------------------------------------
# Module 1.3: MCP Behavioral Humanization
# ---------------------------------------------------------------------------


def test_generate_bezier_mouse_path_properties_and_determinism() -> None:
    p1 = generate_bezier_mouse_path(10.0, 20.0, 420.0, 310.0, rng=random.Random(42))
    p2 = generate_bezier_mouse_path(10.0, 20.0, 420.0, 310.0, rng=random.Random(42))
    assert p1 == p2
    assert len(p1) >= 6
    assert p1[0] == (10.0, 20.0)
    assert p1[-1] == (420.0, 310.0)
    # Curve should not collapse to a single point and should have smooth finite coords
    for x, y in p1:
        assert abs(x) < 10000 and abs(y) < 10000

    short_path = generate_bezier_mouse_path(100.0, 100.0, 101.0, 101.0, rng=random.Random(7))
    assert len(short_path) >= 2
    assert short_path[-1] == (101.0, 101.0)


def test_mcp_humanized_click_and_type_dispatch_bezier_and_graphemes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NEBULA_MCP_HUMANIZE_FAST", "1")
    api, _ = _make_api(tmp_path)
    try:
        prof = api.create_profile({"name": "Humanize Profile"})["data"]
        pid = prof["id"]
        code = prof["code"]
        cdp_port = 9222

        recorded: list[tuple[str, dict[str, Any]]] = []

        class _FakeCDP:
            def __init__(self, ws_url: str, *args: Any, **kwargs: Any) -> None:
                self.ws_url = ws_url

            def __enter__(self) -> "_FakeCDP":
                return self

            def __exit__(self, *args: Any) -> None:
                pass

            def send(self, method: str, params: dict[str, Any] | None = None, timeout: float = 10.0) -> dict[str, Any]:
                recorded.append((method, dict(params or {})))
                if method == "Runtime.evaluate":
                    expr = (params or {}).get("expression", "")
                    if "getBoundingClientRect" in expr:
                        return {
                            "result": {
                                "type": "object",
                                "value": {
                                    "found": True,
                                    "x": 200.0,
                                    "y": 300.0,
                                    "left": 150.0,
                                    "top": 280.0,
                                    "width": 100.0,
                                    "height": 40.0,
                                    "tag": "button",
                                    "text": "Submit",
                                },
                            }
                        }
                    return {"result": {"type": "object", "value": {"found": True, "tag": "input"}}}
                return {}

        def _fake_targets(port: int, timeout: float = 5.0) -> list[dict[str, Any]]:
            assert port == cdp_port
            return [
                {
                    "id": "TAB-1",
                    "type": "page",
                    "title": "Test",
                    "url": "https://example.test/",
                    "webSocketDebuggerUrl": f"ws://127.0.0.1:{cdp_port}/devtools/page/TAB-1",
                }
            ]

        ctrl = ManagedCDPController(api, cdp_client_factory=_FakeCDP, targets_fetcher=_fake_targets)
        srv = NebulaMCPServer(api, cdp_controller=ctrl)

        def _rpc_tool(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
            resp = srv.handle_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": tool_name,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": arguments},
                }
            )
            assert isinstance(resp, dict) and "result" in resp, resp
            return resp["result"]

        running_map = {pid: {"pid": 42424, "code": code, "cdp_port": cdp_port, "started_at": "2026-12-10T00:00:00Z"}}
        assert api._launcher is not None
        with patch.object(api._launcher, "get_running_map", return_value=running_map):
            # 1. Humanized click (default humanize=True)
            res_click = _rpc_tool("browser_click", {"profile": code, "selector": "#btn"})
            assert res_click["isError"] is False
            data_click = json.loads(res_click["content"][0]["text"])
            assert data_click["clicked"] is True
            assert data_click["humanized"] is True
            # Click lands inside central 40% of [150..250] x [280..320] => x in [180,220], y in [292,308]
            assert 179.9 <= data_click["x"] <= 220.1
            assert 291.9 <= data_click["y"] <= 308.1
            mouse_events = [p for m, p in recorded if m == "Input.dispatchMouseEvent"]
            moved_events = [p for p in mouse_events if p["type"] == "mouseMoved"]
            assert len(moved_events) >= 6, "Humanized click must emit multi-step Bézier mouseMoved trajectory"
            assert mouse_events[-2]["type"] == "mousePressed"
            assert mouse_events[-1]["type"] == "mouseReleased"

            # Cursor state persisted for next humanized move on same (profile, tab)
            recorded.clear()
            res_click2 = _rpc_tool("browser_click", {"profile": code, "x": 450, "y": 500})
            assert res_click2["isError"] is False
            moved2 = [p for m, p in recorded if m == "Input.dispatchMouseEvent" and p["type"] == "mouseMoved"]
            assert len(moved2) >= 6
            assert abs(moved2[0]["x"] - data_click["x"]) < 1.0
            assert abs(moved2[-1]["x"] - 450.0) < 0.01

            # 2. Humanized type (default humanize=True) with ASCII + CJK + emoji
            recorded.clear()
            res_type = _rpc_tool(
                "browser_type",
                {
                    "profile": code,
                    "selector": "#box",
                    "text": "Hi 你好🚀",
                    "clear_first": True,
                    "press_enter": True,
                },
            )
            assert res_type["isError"] is False
            data_type = json.loads(res_type["content"][0]["text"])
            assert data_type["typed"] is True
            assert data_type["humanized"] is True
            inserted = "".join(p["text"] for m, p in recorded if m == "Input.insertText")
            key_chars = "".join(
                p.get("text", "")
                for m, p in recorded
                if m == "Input.dispatchKeyEvent" and p.get("type") in ("keyDown", "char") and p.get("text")
            )
            assert inserted + key_chars == "Hi 你好🚀" or "Hi 你好🚀" in (inserted + key_chars)
            assert len([m for m, _ in recorded if m in ("Input.insertText", "Input.dispatchKeyEvent")]) >= 6
    finally:
        api.safe_shutdown_all()


# ---------------------------------------------------------------------------
# Module 2: Xray TCP Sockopt & Pre-Launch Proxy Warmup
# ---------------------------------------------------------------------------


def test_xray_tcp_sockopt_helper_and_non_tcp_exclusions(tmp_path: Path) -> None:
    ss_tcp = {"network": "tcp", "security": "reality"}
    out_tcp = _apply_tcp_sockopt(ss_tcp, dialer_proxy="out-relay")
    assert out_tcp["sockopt"] == {
        "dialerProxy": "out-relay",
        "tcpNoDelay": True,
        "tcpKeepAliveInterval": 30,
    }

    # Non-TCP transports built via _build_xray_stream_settings must NOT get TCP sockopt
    out_kcp = _build_xray_stream_settings({"transport": "kcp"}, {}, default_network="kcp")
    assert "sockopt" not in out_kcp
    out_kcp_dialer = _build_xray_stream_settings({"transport": "kcp"}, {}, default_network="kcp", dialer_proxy="out-relay")
    assert out_kcp_dialer["sockopt"] == {"dialerProxy": "out-relay"}

    # WireGuard outbound in XrayManager.build_config stays untouched (no TCP streamSettings)
    mgr = XrayManager(tmp_path / "xray", tmp_path / "vault")
    wg_entry = {
        "code": "WG-01",
        "local_port": 21001,
        "protocol": "wireguard",
        "host": "198.51.100.1",
        "port": 51820,
        "extra_json": json.dumps(
            {
                "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
                "address": ["10.0.0.2/32"],
            }
        ),
    }
    cfg = mgr.build_config([wg_entry])
    assert cfg["outbounds"][0] == {"tag": "block", "protocol": "blackhole"}
    wg_ob = next(ob for ob in cfg["outbounds"] if ob["tag"] == "out-WG-01")
    assert wg_ob["protocol"] == "wireguard"
    assert "streamSettings" not in wg_ob


def test_warmup_profile_proxy_enforces_socks5_and_timeout_cap() -> None:
    bad = warmup_profile_proxy(0)
    assert bad["warmup_ok"] is False

    captured_kwargs: dict[str, Any] = {}

    class _FakeClient:
        def __init__(self, **kwargs: Any) -> None:
            captured_kwargs.update(kwargs)

        def __enter__(self) -> "_FakeClient":
            return self

        def __exit__(self, *args: Any) -> None:
            pass

        def get(self, url: str) -> MagicMock:
            resp = MagicMock()
            resp.status_code = 204
            return resp

    with patch("PrivateBrowserManager.api.httpx.Client", _FakeClient):
        res = warmup_profile_proxy(20123, timeout=99.0)

    assert res["warmup_ok"] is True
    assert res["proxy"] == "socks5://127.0.0.1:20123"
    assert captured_kwargs["proxy"] == "socks5://127.0.0.1:20123"
    assert captured_kwargs["trust_env"] is False
    assert captured_kwargs["timeout"] <= PROXY_WARMUP_MAX_TIMEOUT <= 2.5

    # Network failure never raises
    with patch("PrivateBrowserManager.api.httpx.Client", side_effect=RuntimeError("timeout")):
        fail_res = warmup_profile_proxy(20123)
    assert fail_res["warmup_ok"] is False
    assert "timeout" in (fail_res["error"] or "")


def test_network_settings_masking_persistence_and_clear(tmp_path: Path) -> None:
    api, _ = _make_api(tmp_path)
    try:
        # Default: warmup ON, no IP2Location key
        r0 = api.get_network_settings()
        assert r0["ok"] is True
        assert r0["data"]["proxy_warmup_on_launch"] is True
        assert r0["data"]["has_ip2location_api_key"] is False
        assert r0["data"]["ip2location_api_key_masked"] == ""

        # Save key + turn off warmup; plaintext key MUST NOT be returned
        secret_key = "IP2LOC_SUPER_SECRET_KEY_9876"
        r1 = api.update_network_settings(
            {
                "proxy_warmup_on_launch": False,
                "ip2location_api_key": secret_key,
            }
        )
        assert r1["ok"] is True
        assert r1["data"]["proxy_warmup_on_launch"] is False
        assert r1["data"]["has_ip2location_api_key"] is True
        assert r1["data"]["ip2location_api_key_masked"].endswith("9876")
        assert secret_key not in json.dumps(r1)

        # Clear key
        r2 = api.update_network_settings({"clear_ip2location_api_key": True})
        assert r2["ok"] is True
        assert r2["data"]["has_ip2location_api_key"] is False
        assert r2["data"]["ip2location_api_key_masked"] == ""
    finally:
        api.safe_shutdown_all()


# ---------------------------------------------------------------------------
# Module 3: Multi-Source IP Quality Evaluation, DB Migration & Probe
# ---------------------------------------------------------------------------


def test_legacy_nodes_db_migrates_ip_quality_columns_losslessly(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_v141.db"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE nodes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            protocol TEXT NOT NULL DEFAULT 'vless',
            server TEXT NOT NULL,
            port INTEGER NOT NULL,
            uuid TEXT NOT NULL DEFAULT '',
            sni TEXT NOT NULL DEFAULT '',
            pbk TEXT NOT NULL DEFAULT '',
            sid TEXT NOT NULL DEFAULT '',
            fingerprint TEXT NOT NULL DEFAULT 'chrome',
            flow TEXT NOT NULL DEFAULT '',
            transport TEXT NOT NULL DEFAULT 'tcp',
            raw_uri TEXT NOT NULL DEFAULT '',
            extra_json TEXT NOT NULL DEFAULT '',
            subscription_id INTEGER,
            group_id INTEGER,
            relay_node_id INTEGER,
            last_ip TEXT,
            last_country TEXT,
            last_city TEXT,
            last_timezone TEXT,
            last_latency_ms INTEGER,
            last_checked_at TEXT,
            created_at TEXT NOT NULL
        );
        INSERT INTO nodes (name, server, port, last_ip, created_at)
        VALUES ('Legacy-US', '203.0.113.10', 443, '203.0.113.10', '2026-01-01T00:00:00Z');
        """
    )
    conn.commit()
    conn.close()

    vdb = VaultDB(db_path)
    nodes = vdb.list_nodes()
    assert len(nodes) == 1
    assert nodes[0]["name"] == "Legacy-US"
    assert nodes[0]["last_ip"] == "203.0.113.10"
    for col in (
        "last_asn",
        "last_isp",
        "last_usage_type",
        "last_is_proxy",
        "last_is_hosting",
        "last_cf_colo",
        "last_ip_risk",
        "last_probe_json",
    ):
        assert col in nodes[0]


def test_evaluate_ip_quality_classifications_and_degradation() -> None:
    # 1. Clean residential IP matching profile timezone/lang
    res_q = evaluate_ip_quality(
        {
            "clientIp": "73.15.20.1",
            "country": "US",
            "region": "California",
            "city": "Los Angeles",
            "asn": 7922,
            "asOrganization": "Comcast Cable Communications",
            "colo": "LAX",
            "cf_latency_ms": 42,
        },
        {
            "ip": "73.15.20.1",
            "country_code": "US",
            "asn": "7922",
            "as": "Comcast Cable Communications",
            "is_proxy": False,
            "usage_type": "ISP",
        },
        {
            "status": "success",
            "query": "73.15.20.1",
            "countryCode": "US",
            "timezone": "America/Los_Angeles",
            "isp": "Comcast Cable",
            "org": "Comcast",
            "hosting": False,
            "proxy": False,
            "mobile": False,
        },
        profile_timezone="America/Los_Angeles",
        profile_lang="en-US",
    )
    assert res_q["ip_type"] == "residential"
    assert res_q["risk_level"] == "low"
    assert res_q["cf_colo"] == "LAX"
    assert res_q["timezone_match"] is True
    assert res_q["lang_match"] is True
    assert set(res_q["sources_used"]) == {"cloudflare", "ip2location", "ip-api"}

    # 2. Datacenter / hosting IP -> high risk + Chinese warning mentioning Claude/Google
    dc_q = evaluate_ip_quality(
        {"clientIp": "45.33.32.156", "country": "US", "asn": 63949, "asOrganization": "Linode", "colo": "EWR"},
        {"ip": "45.33.32.156", "is_proxy": True, "usage_type": "DCH"},
        {"status": "success", "query": "45.33.32.156", "countryCode": "US", "timezone": "America/New_York", "hosting": True, "proxy": True, "mobile": False},
        profile_timezone="Asia/Tokyo",
        profile_lang="ja-JP",
    )
    assert dc_q["ip_type"] == "datacenter"
    assert dc_q["risk_level"] == "high"
    assert dc_q["timezone_match"] is False
    assert dc_q["lang_match"] is False
    assert any("Claude" in r or "机房" in r for r in dc_q["risk_reasons"])

    # 3. Graceful degradation when IP2Location & ip-api fail (CF /meta alone)
    cf_only = evaluate_ip_quality(
        {"clientIp": "198.51.100.5", "country": "JP", "city": "Tokyo", "colo": "NRT", "asn": 2516, "asOrganization": "KDDI"},
        None,
        None,
        profile_timezone="Asia/Tokyo",
        profile_lang="ja-JP",
    )
    assert cf_only["ip"] == "198.51.100.5"
    assert cf_only["sources_used"] == ["cloudflare"]
    assert cf_only["cf_colo"] == "NRT"


def test_probe_profile_multisource_socks5_only_and_never_leaks_api_key(tmp_path: Path) -> None:
    api, _ = _make_api(tmp_path)
    try:
        secret_key = "IP2LOC_DO_NOT_SAVE_ME_4321"
        api.update_network_settings({"ip2location_api_key": secret_key})

        imp = api.import_vless_batch(_vless_uri(1, "JP-Res"), auto_create_profiles=True)
        assert imp["ok"] is True
        prof = imp["data"]["profiles"][0]
        node = imp["data"]["nodes"][0]

        requested_urls: list[str] = []
        proxy_used: list[str] = []
        trust_env_flags: list[bool] = []

        class _MockResp:
            def __init__(self, status_code: int, payload: dict[str, Any]) -> None:
                self.status_code = status_code
                self._payload = payload

            def raise_for_status(self) -> None:
                if self.status_code >= 400:
                    raise RuntimeError(f"HTTP {self.status_code}")

            def json(self) -> dict[str, Any]:
                return self._payload

        class _MockClient:
            def __init__(self, **kwargs: Any) -> None:
                proxy_used.append(kwargs.get("proxy", ""))
                trust_env_flags.append(bool(kwargs.get("trust_env", True)))

            def __enter__(self) -> "_MockClient":
                return self

            def __exit__(self, *args: Any) -> None:
                pass

            def get(self, url: str, **kwargs: Any) -> _MockResp:
                requested_urls.append(url)
                if "speed.cloudflare.com/meta" in url:
                    return _MockResp(
                        200,
                        {
                            "clientIp": "126.10.20.30",
                            "country": "JP",
                            "region": "Tokyo",
                            "city": "Tokyo",
                            "asn": 17676,
                            "asOrganization": "SoftBank BB Corp.",
                            "colo": "NRT",
                        },
                    )
                if "api.ip2location.io" in url:
                    return _MockResp(
                        200,
                        {
                            "ip": "126.10.20.30",
                            "country_code": "JP",
                            "country_name": "Japan",
                            "asn": "17676",
                            "as": "SoftBank BB Corp.",
                            "is_proxy": False,
                            "usage_type": "ISP",
                        },
                    )
                if "ip-api.com" in url:
                    return _MockResp(
                        200,
                        {
                            "status": "success",
                            "query": "126.10.20.30",
                            "country": "Japan",
                            "countryCode": "JP",
                            "regionName": "Tokyo",
                            "city": "Tokyo",
                            "timezone": "Asia/Tokyo",
                            "isp": "SoftBank BB Corp.",
                            "org": "SoftBank BB",
                            "as": "AS17676 SoftBank BB Corp.",
                            "hosting": False,
                            "proxy": False,
                            "mobile": False,
                        },
                    )
                return _MockResp(404, {})

        assert api._xray is not None
        with (
            patch.object(api._xray, "status", return_value={"running": True, "binary_exists": True}),
            patch("PrivateBrowserManager.api.httpx.Client", _MockClient),
        ):
            res = api.probe_profile(prof["id"], sync_timezone=True)

        assert res["ok"] is True
        data = res["data"]
        assert data["ip"] == "126.10.20.30"
        assert data["ip_type"] == "residential"
        assert data["risk_level"] == "low"
        assert data["cf_colo"] == "NRT"
        assert data["country_code"] == "JP"
        assert data["timezone"] == "Asia/Tokyo"

        # Every single HTTP client used local SOCKS5 & trust_env=False
        expected_proxy = f"socks5://127.0.0.1:{prof['local_port']}"
        assert proxy_used and all(p == expected_proxy for p in proxy_used)
        assert trust_env_flags and all(flag is False for flag in trust_env_flags)
        assert any("api.ip2location.io" in u and f"key={secret_key}" in u for u in requested_urls)

        # Persisted DB node & probe JSON must NEVER contain the API key
        refreshed_node = api._db.get_node(node["id"])
        assert refreshed_node is not None
        assert refreshed_node["last_cf_colo"] == "NRT"
        assert refreshed_node["last_ip_risk"] == "low"
        assert refreshed_node["last_usage_type"] == "ISP"
        assert secret_key not in (refreshed_node["last_probe_json"] or "")
        assert secret_key not in json.dumps(res)
    finally:
        api.safe_shutdown_all()


def test_open_ip2location_in_profile_validates_ip_strictly(tmp_path: Path) -> None:
    api, _ = _make_api(tmp_path)
    try:
        imp = api.import_vless_batch(_vless_uri(9, "IP2Loc-Node"), auto_create_profiles=True)
        prof = imp["data"]["profiles"][0]

        # Reject invalid / injection inputs BEFORE launching anything
        for bad_ip in ("not-an-ip", "1.2.3.4/../../admin", "javascript:alert(1)", "http://evil.test"):
            r_bad = api.open_ip2location_in_profile(prof["id"], bad_ip)
            assert r_bad["ok"] is False

        # Reject unbound profile (no direct-IP leak allowed)
        unbound = api.create_profile({"name": "Unbound"})["data"]
        assert api.open_ip2location_in_profile(unbound["id"], "8.8.8.8")["ok"] is False

        # Valid IPv4 on bound profile launches isolated profile browser with https://www.ip2location.com/demo/<ip>
        assert api._xray is not None and api._launcher is not None
        with (
            patch.object(api._xray, "status", return_value={"running": True, "binary_exists": True}),
            patch("PrivateBrowserManager.api.warmup_profile_proxy", return_value={"warmup_ok": True, "warmup_ms": 5}),
            patch.object(api._launcher, "launch", return_value={"pid": 12345, "cdp_port": 9333}) as mock_launch,
        ):
            r_ok = api.open_ip2location_in_profile(prof["id"], "8.8.8.8")
        assert r_ok["ok"] is True, r_ok
        assert r_ok["data"]["url"] == "https://www.ip2location.com/demo/8.8.8.8"
        mock_launch.assert_called_once()
        passed_url = mock_launch.call_args.kwargs.get("start_url")
        assert passed_url == "https://www.ip2location.com/demo/8.8.8.8"
    finally:
        api.safe_shutdown_all()


# ---------------------------------------------------------------------------
# Module 4: Node Occupancy Aggregation (Zero N+1) & Anti-Duplicate Assignment
# ---------------------------------------------------------------------------


def test_node_occupancy_single_batched_query_and_filters(tmp_path: Path) -> None:
    api, _ = _make_api(tmp_path)
    try:
        uris = "\n".join(_vless_uri(i, f"Node-{i:02d}") for i in range(1, 22))
        imp = api.import_vless_batch(uris, auto_create_profiles=False)
        assert imp["ok"] is True
        nodes = imp["data"]["nodes"]
        assert len(nodes) == 21

        # Bind 2 profiles to node[0], 1 profile to node[1], leave 19 nodes unused
        p1 = api.create_profile({"name": "Alpha", "node_id": nodes[0]["id"]})["data"]
        p2 = api.create_profile({"name": "Beta", "node_id": nodes[0]["id"]})["data"]
        p3 = api.create_profile({"name": "Gamma", "node_id": nodes[1]["id"]})["data"]

        # Count SQL SELECT queries executed by db.list_nodes() -> MUST be <= 2 (no N+1!)
        sql_log: list[str] = []
        assert api._db is not None
        api._db._conn.set_trace_callback(sql_log.append)
        try:
            all_nodes = api._db.list_nodes()
        finally:
            api._db._conn.set_trace_callback(None)
        select_queries = [q for q in sql_log if q.strip().upper().startswith("SELECT")]
        assert len(select_queries) <= 2, f"Expected batched occupancy query (<=2 SELECTs), got {len(select_queries)}"

        by_id = {n["id"]: n for n in all_nodes}
        assert by_id[nodes[0]["id"]]["bound_profile_count"] == 2
        assert [b["code"] for b in by_id[nodes[0]["id"]]["bound_profiles"]] == [p1["code"], p2["code"]]
        assert by_id[nodes[1]["id"]]["bound_profile_count"] == 1
        assert [b["code"] for b in by_id[nodes[1]["id"]]["bound_profiles"]] == [p3["code"]]
        assert by_id[nodes[2]["id"]]["bound_profile_count"] == 0
        assert by_id[nodes[2]["id"]]["bound_profiles"] == []

        # Occupancy filter across DB & API
        unused = api.list_nodes(occupancy="unused")["data"]
        used = api.list_nodes(occupancy="used")["data"]
        assert len(unused) == 19
        assert len(used) == 2
        assert all(n["bound_profile_count"] == 0 for n in unused)
        assert all(n["bound_profile_count"] > 0 for n in used)

        # Single node fetch also includes occupancy
        single = api._db.get_node(nodes[0]["id"])
        assert single is not None
        assert single["bound_profile_count"] == 2

        # MCP list_nodes exposes occupancy filter + bound_profile_count/codes
        srv = NebulaMCPServer(api)
        mcp_resp = srv.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": "list_nodes",
                "method": "tools/call",
                "params": {"name": "list_nodes", "arguments": {"occupancy": "used"}},
            }
        )
        assert isinstance(mcp_resp, dict) and "result" in mcp_resp
        mcp_used = json.loads(mcp_resp["result"]["content"][0]["text"])
        mcp_nodes = mcp_used["nodes"] if isinstance(mcp_used, dict) else mcp_used
        assert len(mcp_nodes) == 2
        assert all(n["bound_profile_count"] >= 1 for n in mcp_nodes)
        assert all("bound_profile_codes" in n for n in mcp_nodes)
    finally:
        api.safe_shutdown_all()


def test_batch_assign_profiles_node_prefer_unused_and_only_unused(tmp_path: Path) -> None:
    api, _ = _make_api(tmp_path)
    try:
        grp = api.create_node_group("Pool-US", "#10b981")["data"]
        uris = "\n".join(_vless_uri(i, f"US-{i}") for i in range(1, 4))  # 3 nodes in group
        imp = api.import_vless_batch(uris, auto_create_profiles=False, node_group_id=grp["id"])
        nodes = imp["data"]["nodes"]
        assert len(nodes) == 3

        # Pre-occupy node[0] with existing profile
        p_existing = api.create_profile({"name": "Existing", "node_id": nodes[0]["id"]})["data"]
        assert p_existing["node_id"] == nodes[0]["id"]

        # Create 3 unassigned profiles; with only_unused=True, only 2 unused nodes exist -> 2 assigned, 1 skipped
        p_a = api.create_profile({"name": "A"})["data"]
        p_b = api.create_profile({"name": "B"})["data"]
        p_c = api.create_profile({"name": "C"})["data"]

        r_strict = api.batch_assign_profiles_node(
            [p_a["id"], p_b["id"], p_c["id"]],
            {
                "mode": "group_sequential",
                "node_group_id": grp["id"],
                "prefer_unused": True,
                "only_unused": True,
            },
        )
        assert r_strict["ok"] is True, r_strict
        sdata = r_strict["data"]
        assert sdata["succeeded"] == 2
        assert sdata["skipped_count"] == 1
        assert len(sdata["skipped_items"]) == 1
        assigned_node_ids = {
            api._db.get_profile(p_a["id"])["node_id"],
            api._db.get_profile(p_b["id"])["node_id"],
        }
        assert assigned_node_ids == {nodes[1]["id"], nodes[2]["id"]}
        assert api._db.get_profile(p_c["id"])["node_id"] is None

        # With prefer_unused=True & only_unused=False, surplus profile gets balanced least-bound node
        r_prefer = api.batch_assign_profiles_node(
            [p_c["id"]],
            {
                "mode": "group_sequential",
                "node_group_id": grp["id"],
                "prefer_unused": True,
                "only_unused": False,
            },
        )
        assert r_prefer["ok"] is True
        assert r_prefer["data"]["succeeded"] == 1
        assert api._db.get_profile(p_c["id"])["node_id"] in {n["id"] for n in nodes}
    finally:
        api.safe_shutdown_all()


# ---------------------------------------------------------------------------
# Module 5: Version 1.5.0, Local API RPC Allowlist & Offline UI Checks
# ---------------------------------------------------------------------------


def test_v150_version_rpc_allowlist_and_offline_ui_markers() -> None:
    assert PrivateBrowserManager.__version__ == "1.5.0"
    assert APP_VERSION == "1.5.0"

    for method in (
        "get_network_settings",
        "update_network_settings",
        "open_ip2location_in_profile",
    ):
        assert method in ALLOWED_REMOTE_RPC_METHODS

    html = (REPO_ROOT / "PrivateBrowserManager" / "ui" / "index.html").read_text(encoding="utf-8")
    css = (REPO_ROOT / "PrivateBrowserManager" / "assets" / "styles.css").read_text(encoding="utf-8")

    assert not re.search(r"https?://", html), "index.html must remain 100% offline (zero external URLs)"
    assert not re.search(r"https?://", css), "styles.css must remain 100% offline (zero external URLs)"
    assert "backdrop-filter" not in html.lower()
    assert "backdrop-filter" not in css.lower()
    assert "1.4.1" not in html

    # Verify key v1.5.0 UI bindings exist
    for marker in (
        "modals.networkSettings",
        "modals.ipReport",
        "proxy_warmup_on_launch",
        "ip2location_api_key",
        "open_ip2location_in_profile",
        "profileNodeOnlyUnused",
        "prefer_unused",
        "only_unused",
    ):
        assert marker in html, f"Expected v1.5.0 UI binding {marker!r} in index.html"


def test_macos_build_script_enforces_target_arch_and_pre_dmg_lipo_gate() -> None:
    mac_sh = (REPO_ROOT / "scripts" / "build_macos_app.sh").read_text(encoding="utf-8")
    assert b"\r" not in (REPO_ROOT / "scripts" / "build_macos_app.sh").read_bytes()
    assert '--target-arch "$ARCH"' in mac_sh
    assert "verify_macho_arch" in mac_sh
    assert "lipo -archs" in mac_sh
    assert 'verify_macho_arch "$PY_REAL_EXE" "$ARCH"' in mac_sh
    assert 'verify_macho_arch "$APP_MAIN_BIN" "$ARCH"' in mac_sh
    assert 'verify_macho_arch "$CHROMIUM_BIN" "$ARCH"' in mac_sh
    assert 'verify_macho_arch "$XRAY_BIN" "$ARCH"' in mac_sh
    assert 'verify_macho_arch "$MIHOMO_BIN" "$ARCH"' in mac_sh
    # Architecture gate MUST execute BEFORE hdiutil create
    assert mac_sh.index('verify_macho_arch "$APP_MAIN_BIN"') < mac_sh.index("hdiutil create")
    assert mac_sh.index('verify_macho_arch "$MIHOMO_BIN"') < mac_sh.index("hdiutil create")

    rel_yml = (REPO_ROOT / ".github" / "workflows" / "build-release.yml").read_text(encoding="utf-8")
    assert "--arch arm64" in rel_yml
    arm_yml = (REPO_ROOT / ".github" / "workflows" / "build-macos-arm64-launcher.yml").read_text(encoding="utf-8")
    assert "--arch arm64" in arm_yml
    assert "lipo -archs" in arm_yml
