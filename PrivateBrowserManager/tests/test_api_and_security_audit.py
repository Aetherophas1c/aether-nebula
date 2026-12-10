"""Automated tests for ManagerAPI lifecycle, Vault Gatekeeper, and Static Security Audit."""

from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import sys
from unittest.mock import MagicMock, patch

import pytest

from PrivateBrowserManager import api as api_module
from PrivateBrowserManager import main as main_module
from PrivateBrowserManager.api import ManagerAPI, resolve_timezone_from_geo

PKG_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_UUID_1 = "11111111-2222-3333-4444-555555555551"
SAMPLE_UUID_2 = "11111111-2222-3333-4444-555555555552"


def _assert_api_response(resp: dict, *, expect_ok: bool) -> None:
    assert isinstance(resp, dict)
    assert set(resp.keys()) == {"ok", "data", "error"}
    assert resp["ok"] is expect_ok
    if expect_ok:
        assert resp["error"] is None
    else:
        assert resp["data"] is None
        assert isinstance(resp["error"], str) and len(resp["error"]) > 0


# ----------------------------------------------------------------------
# 1. Vault Gatekeeper Security Tests
# ----------------------------------------------------------------------


def test_vault_gatekeeper_rejects_unmounted_z_without_creating_directory(tmp_path: Path) -> None:
    # Always test a guaranteed non-existent path inside tmp_path (and Z:/ when unmounted)
    unmounted_target = tmp_path / "never_created_vault_Z"
    assert not unmounted_target.exists()

    cfg_path = tmp_path / "config.local.json"
    cfg_path.write_text(
        json.dumps({"vault_root": str(unmounted_target)}),
        encoding="utf-8",
    )

    api = ManagerAPI(config_path=cfg_path, base_dir=tmp_path, auto_start_xray=False)

    # Gatekeeper must NEVER create the missing vault directory
    assert not unmounted_target.exists()

    status_resp = api.get_system_status()
    _assert_api_response(status_resp, expect_ok=True)
    assert status_resp["data"]["vault_mounted"] is False
    assert status_resp["data"]["vault_error"]

    # All vault-backed operations must be rejected cleanly with unified ApiResponse
    for resp in (
        api.list_groups(),
        api.create_group("Blocked"),
        api.list_nodes(),
        api.list_profiles(),
        api.backup_vault(),
    ):
        _assert_api_response(resp, expect_ok=False)

    # Explicitly test "Z:/" when Z: drive is not mounted on this machine
    if not Path("Z:/").exists():
        z_cfg = tmp_path / "config.z.json"
        z_cfg.write_text(json.dumps({"vault_root": "Z:/"}), encoding="utf-8")
        z_api = ManagerAPI(config_path=z_cfg, base_dir=tmp_path, auto_start_xray=False)
        z_status = z_api.get_system_status()
        _assert_api_response(z_status, expect_ok=True)
        assert z_status["data"]["vault_mounted"] is False
        assert not Path("Z:/").exists()


# ----------------------------------------------------------------------
# 2. Full ManagerAPI Lifecycle on Temporary Vault
# ----------------------------------------------------------------------


def test_manager_api_full_lifecycle(tmp_path: Path) -> None:
    vault_root = tmp_path / "mounted_vault"
    vault_root.mkdir()
    cfg_path = tmp_path / "config.local.json"
    cfg_path.write_text(
        json.dumps(
            {
                "vault_root": str(vault_root),
                "chrome_exe": "bin/chromium/chrome.exe",
                "xray_exe": "bin/xray.exe",
                "port_start": 24001,
                "port_end": 24999,
            }
        ),
        encoding="utf-8",
    )

    api = ManagerAPI(config_path=cfg_path, base_dir=tmp_path, auto_start_xray=False)
    try:
        # System status ready
        sys_resp = api.get_system_status()
        _assert_api_response(sys_resp, expect_ok=True)
        assert sys_resp["data"]["vault_mounted"] is True
        assert sys_resp["data"]["app_version"] == "1.5.0"

        # Group CRUD
        g_create = api.create_group("US Shops", "#10b981")
        _assert_api_response(g_create, expect_ok=True)
        group_id = g_create["data"]["id"]

        g_list = api.list_groups()
        _assert_api_response(g_list, expect_ok=True)
        assert len(g_list["data"]) == 1

        # Batch VLESS import with auto_create_profiles=True
        vless_text = "\n".join(
            [
                "# Batch import test",
                f"vless://{SAMPLE_UUID_1}@us1.example.com:443?security=reality&sni=www.microsoft.com&pbk=PBK1&sid=aa11&type=tcp#US-Node-1",
                f"vless://{SAMPLE_UUID_2}@jp1.example.com:443?security=reality&sni=www.apple.com&pbk=PBK2&sid=bb22&type=tcp#JP-Node-2",
                "vmess://bad-line-should-report-error",
            ]
        )
        imp_resp = api.import_vless_batch(
            vless_text,
            auto_create_profiles=True,
            group_id=group_id,
        )
        _assert_api_response(imp_resp, expect_ok=True)
        assert imp_resp["data"]["imported_count"] == 2
        assert imp_resp["data"]["profiles_created"] == 2
        assert len(imp_resp["data"]["errors"]) == 1
        assert imp_resp["data"]["errors"][0]["line"] == 4

        # Verify xray_config.json generated inside vault with blackhole first
        xray_cfg_path = vault_root / "xray_config.json"
        assert xray_cfg_path.is_file()
        xray_cfg = json.loads(xray_cfg_path.read_text(encoding="utf-8"))
        assert xray_cfg["outbounds"][0] == {"tag": "block", "protocol": "blackhole"}
        assert len(xray_cfg["inbounds"]) == 2

        profiles = imp_resp["data"]["profiles"]
        assert all(p["disable_canvas_audio_noise"] == 0 for p in profiles)
        p1_id = profiles[0]["id"]
        p1_port = profiles[0]["local_port"]
        p2_id = profiles[1]["id"]

        # Explicit create_profile defaults disable_canvas_audio_noise to 0, while explicit 1 is preserved
        manual_p_default = api.create_profile({"name": "Default-Smart-026"})
        _assert_api_response(manual_p_default, expect_ok=True)
        assert manual_p_default["data"]["disable_canvas_audio_noise"] == 0
        manual_p_compat = api.create_profile({"name": "Compat-Disable-Noise", "disable_canvas_audio_noise": 1})
        _assert_api_response(manual_p_compat, expect_ok=True)
        assert manual_p_compat["data"]["disable_canvas_audio_noise"] == 1
        _assert_api_response(api.delete_profile(manual_p_default["data"]["id"]), expect_ok=True)
        _assert_api_response(api.delete_profile(manual_p_compat["data"]["id"]), expect_ok=True)

        # Pagination + running / stopped status filter
        assert api._launcher is not None
        with patch.object(
            api._launcher,
            "get_running_map",
            return_value={p1_id: {"pid": 99991, "code": profiles[0]["code"], "started_at": "2026-11-20T00:00:00Z"}},
        ):
            all_p = api.list_profiles(group_id=group_id, status="all", page=1, page_size=1)
            _assert_api_response(all_p, expect_ok=True)
            assert all_p["data"]["total"] == 2
            assert len(all_p["data"]["items"]) == 1

            running_p = api.list_profiles(status="running", page=1, page_size=50)
            _assert_api_response(running_p, expect_ok=True)
            assert running_p["data"]["total"] == 1
            assert running_p["data"]["items"][0]["id"] == p1_id
            assert running_p["data"]["items"][0]["is_running"] is True
            assert running_p["data"]["items"][0]["pid"] == 99991

            stopped_p = api.list_profiles(status="stopped", page=1, page_size=50)
            _assert_api_response(stopped_p, expect_ok=True)
            assert stopped_p["data"]["total"] == 1
            assert stopped_p["data"]["items"][0]["id"] == p2_id
            assert stopped_p["data"]["items"][0]["is_running"] is False

        # Mocked probe_profile syncing timezone & lang via local SOCKS5 proxy
        mock_http_resp = MagicMock()
        mock_http_resp.raise_for_status.return_value = None
        mock_http_resp.json.return_value = {
            "status": "success",
            "query": "198.51.100.25",
            "country": "Japan",
            "countryCode": "JP",
            "city": "Tokyo",
            "timezone": "Asia/Tokyo",
        }
        mock_client_instance = MagicMock()
        mock_client_instance.__enter__.return_value = mock_client_instance
        mock_client_instance.__exit__.return_value = False
        mock_client_instance.get.return_value = mock_http_resp

        with patch("PrivateBrowserManager.api.httpx.Client", return_value=mock_client_instance) as mock_client_cls:
            probe_resp = api.probe_profile(p1_id, sync_timezone=True)
            _assert_api_response(probe_resp, expect_ok=True)
            assert mock_client_cls.call_args.kwargs["proxy"] == f"socks5://127.0.0.1:{p1_port}"
            assert probe_resp["data"]["ip"] == "198.51.100.25"
            assert probe_resp["data"]["timezone"] == "Asia/Tokyo"
            assert probe_resp["data"]["lang"] == "ja-JP"
            assert probe_resp["data"]["synced"] is True

        # Verify profile timezone & lang were persisted in DB
        assert api._db is not None
        p1_reloaded = api._db.get_profile(p1_id)
        assert p1_reloaded is not None
        assert p1_reloaded["timezone"] == "Asia/Tokyo"
        assert p1_reloaded["lang"] == "ja-JP"
        assert p1_reloaded["node_last_ip"] == "198.51.100.25"

        # Backup vault
        backup_resp = api.backup_vault()
        _assert_api_response(backup_resp, expect_ok=True)
        backup_file = Path(backup_resp["data"]["backup_path"])
        assert backup_file.is_file()
        assert backup_file.parent.resolve() == (vault_root / "backups").resolve()

        # Safe shutdown all
        shutdown_resp = api.safe_shutdown_all()
        _assert_api_response(shutdown_resp, expect_ok=True)
        assert shutdown_resp["data"]["xray_stopped"] is True
        assert shutdown_resp["data"]["db_closed"] is True
        assert "VeraCrypt" in shutdown_resp["data"]["reminder"]

        # Verify get_system_status reflects unmounted + db_closed after safe_shutdown_all
        post_status = api.get_system_status()
        _assert_api_response(post_status, expect_ok=True)
        assert post_status["data"]["vault_mounted"] is False
        assert post_status["data"]["db_closed"] is True

        # Subsequent vault call is blocked after safe_shutdown_all until re-mounted
        post_shutdown = api.list_profiles()
        _assert_api_response(post_shutdown, expect_ok=False)

        # Calling retry_vault_mount() cleanly restores vault_mounted=True and db_closed=False
        remount_resp = api.retry_vault_mount()
        _assert_api_response(remount_resp, expect_ok=True)
        assert remount_resp["data"]["vault_mounted"] is True
        assert remount_resp["data"]["db_closed"] is False

        remounted_status = api.get_system_status()
        _assert_api_response(remounted_status, expect_ok=True)
        assert remounted_status["data"]["vault_mounted"] is True
        assert remounted_status["data"]["db_closed"] is False

        restored_profiles = api.list_profiles()
        _assert_api_response(restored_profiles, expect_ok=True)
        assert restored_profiles["data"]["total"] == 2
    finally:
        api.safe_shutdown_all()


# ----------------------------------------------------------------------
# 2b. Cloudflare GeoIP, Batch Probe, Auto-Sync Launch & PyInstaller Paths
# ----------------------------------------------------------------------


def test_cloudflare_geoip_resolve_timezone_and_meta_parsing() -> None:
    # Exact Cloudflare Colorado / Englewood case -> America/Denver
    assert resolve_timezone_from_geo("US", "Colorado", "Englewood") == "America/Denver"
    assert resolve_timezone_from_geo("US", "California", "San Jose") == "America/Los_Angeles"
    assert resolve_timezone_from_geo("JP", "Tokyo", "Tokyo") == "Asia/Tokyo"
    assert resolve_timezone_from_geo("HK", "", "Hong Kong") == "Asia/Hong_Kong"

    parsed = ManagerAPI._parse_probe_json(
        {
            "clientIp": "204.202.1.63",
            "country": "US",
            "region": "Colorado",
            "city": "Englewood",
            "latitude": "39.57",
            "longitude": "-104.88",
            "colo": {"iata": "DEN", "cca2": "US"},
        }
    )
    assert parsed["ip"] == "204.202.1.63"
    assert parsed["country"] == "United States"
    assert parsed["country_code"] == "US"
    assert parsed["region"] == "Colorado"
    assert parsed["city"] == "Englewood"
    assert parsed["timezone"] == "America/Denver"
    assert parsed["source"] == "cloudflare"


def test_probe_all_profiles_and_launch_auto_sync_timezone(tmp_path: Path) -> None:
    vault_root = tmp_path / "vault_cf"
    vault_root.mkdir()
    cfg_path = tmp_path / "config.local.json"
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

    api = ManagerAPI(config_path=cfg_path, base_dir=tmp_path, auto_start_xray=False)
    try:
        vless_text = "\n".join(
            [
                f"vless://{SAMPLE_UUID_1}@us-co.example.com:443?security=reality&sni=www.microsoft.com&pbk=PBK1&sid=aa11&type=tcp#US-CO",
                f"vless://{SAMPLE_UUID_2}@jp-tyo.example.com:443?security=reality&sni=www.apple.com&pbk=PBK2&sid=bb22&type=tcp#JP-TYO",
            ]
        )
        imp = api.import_vless_batch(vless_text, auto_create_profiles=True)
        _assert_api_response(imp, expect_ok=True)
        profiles = imp["data"]["profiles"]
        p1, p2 = profiles[0], profiles[1]
        p1_port = p1["local_port"]
        p2_port = p2["local_port"]

        def _fake_client_factory(*, proxy: str, **kwargs):
            client = MagicMock()
            client.__enter__.return_value = client
            client.__exit__.return_value = False

            resp = MagicMock()
            resp.raise_for_status.return_value = None
            if proxy.endswith(f":{p1_port}"):
                resp.json.return_value = {
                    "clientIp": "204.202.1.63",
                    "country": "US",
                    "region": "Colorado",
                    "city": "Englewood",
                    "latitude": "39.57",
                    "longitude": "-104.88",
                }
            elif proxy.endswith(f":{p2_port}"):
                resp.json.return_value = {
                    "clientIp": "160.16.120.125",
                    "country": "JP",
                    "region": "Tokyo",
                    "city": "Tokyo",
                }
            else:
                raise RuntimeError(f"Unexpected proxy: {proxy}")
            client.get.return_value = resp
            return client

        # 1) probe_all_profiles(sync_timezone=True)
        with patch("PrivateBrowserManager.api.httpx.Client", side_effect=_fake_client_factory):
            batch_resp = api.probe_all_profiles(sync_timezone=True)
            _assert_api_response(batch_resp, expect_ok=True)
            assert batch_resp["data"]["total"] == 2
            assert batch_resp["data"]["succeeded"] == 2
            assert batch_resp["data"]["failed"] == 0

            by_code = {r["code"]: r for r in batch_resp["data"]["results"]}
            assert by_code[p1["code"]]["timezone"] == "America/Denver"
            assert by_code[p1["code"]]["lang"] == "en-US"
            assert by_code[p1["code"]]["source"] == "cloudflare"
            assert by_code[p2["code"]]["timezone"] == "Asia/Tokyo"
            assert by_code[p2["code"]]["lang"] == "ja-JP"

        # 2) launch_profile(auto_sync_timezone=True) syncs timezone BEFORE spawning browser
        assert api._db is not None and api._xray is not None and api._launcher is not None
        api._db.update_profile(p1["id"], {"timezone": "America/New_York", "lang": "fr-FR"})

        captured_launch_profile: dict = {}

        def _fake_launch(prof: dict) -> dict:
            captured_launch_profile.update(prof)
            return {
                "launched": True,
                "already_running": False,
                "profile_id": prof["id"],
                "pid": 54321,
                "code": prof["code"],
                "started_at": "2026-11-20T00:00:00Z",
            }

        with (
            patch("PrivateBrowserManager.api.httpx.Client", side_effect=_fake_client_factory),
            patch.object(
                api._xray,
                "status",
                return_value={
                    "running": True,
                    "pid": 12345,
                    "config_path": str(vault_root / "xray_config.json"),
                    "inbound_count": 2,
                    "binary_exists": True,
                    "last_error": None,
                },
            ),
            patch.object(api._launcher, "launch", side_effect=_fake_launch),
        ):
            launch_resp = api.launch_profile(p1["id"], auto_sync_timezone=True)
            _assert_api_response(launch_resp, expect_ok=True)
            assert launch_resp["data"]["launched"] is True
            assert launch_resp["data"]["probe_synced"] is True
            assert launch_resp["data"]["probe"]["timezone"] == "America/Denver"
            # Browser received freshly synced Cloudflare timezone & lang
            assert captured_launch_profile["timezone"] == "America/Denver"
            assert captured_launch_profile["lang"] == "en-US"
    finally:
        api.safe_shutdown_all()


def test_pyinstaller_frozen_meipass_path_resolution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    meipass_dir = tmp_path / "meipass_bundle"
    (meipass_dir / "ui").mkdir(parents=True)
    (meipass_dir / "ui" / "index.html").write_text("<html></html>", encoding="utf-8")

    app_dir = tmp_path / "portable_app"
    app_dir.mkdir(parents=True)
    fake_exe = app_dir / "PrivateBrowserManager.exe"
    fake_exe.write_bytes(b"MZ")

    vault_dir = tmp_path / "frozen_vault"
    vault_dir.mkdir()
    (app_dir / "config.local.json").write_text(
        json.dumps({"vault_root": str(vault_dir)}),
        encoding="utf-8",
    )

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(meipass_dir), raising=False)
    monkeypatch.setattr(sys, "executable", str(fake_exe))

    assert main_module.get_resource_dir() == meipass_dir.resolve()
    assert main_module.get_app_dir() == app_dir.resolve()
    assert api_module.get_resource_dir() == meipass_dir.resolve()
    assert api_module.get_app_dir() == app_dir.resolve()

    api, index_html = main_module.create_app(auto_start_xray=False)
    try:
        assert index_html == (meipass_dir / "ui" / "index.html").resolve()
        assert api._base_dir == app_dir.resolve()
        assert api._config_path == (app_dir / "config.local.json")
        status = api.get_system_status()
        _assert_api_response(status, expect_ok=True)
        assert status["data"]["vault_mounted"] is True
    finally:
        api.safe_shutdown_all()


def test_init_local_vault_rejects_system_dirs_and_initializes_safe_dir(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.local.json"
    cfg_path.write_text(json.dumps({"vault_root": str(tmp_path / "unmounted")}), encoding="utf-8")
    api = ManagerAPI(config_path=cfg_path, base_dir=tmp_path, auto_start_xray=False)
    try:
        for dangerous in ("C:\\", "C:/", "C:\\Windows", "C:/Windows/System32", ""):
            resp = api.init_local_vault(dangerous)
            _assert_api_response(resp, expect_ok=False)

        safe_local = tmp_path / "LocalUserVault"
        assert not safe_local.exists()
        ok_resp = api.init_local_vault(str(safe_local))
        _assert_api_response(ok_resp, expect_ok=True)
        assert ok_resp["data"]["vault_mounted"] is True
        assert safe_local.is_dir()
        assert (safe_local / "vault.db").is_file()
    finally:
        api.safe_shutdown_all()


def test_update_node_relay_and_cycle_rejection_via_api(tmp_path: Path) -> None:
    vault_root = tmp_path / "vault_relay"
    vault_root.mkdir()
    cfg_path = tmp_path / "config.local.json"
    cfg_path.write_text(
        json.dumps(
            {
                "vault_root": str(vault_root),
                "chrome_exe": "bin/chromium/chrome.exe",
                "xray_exe": "bin/xray.exe",
                "port_start": 26001,
                "port_end": 26999,
            }
        ),
        encoding="utf-8",
    )
    api = ManagerAPI(config_path=cfg_path, base_dir=tmp_path, auto_start_xray=False)
    try:
        vless_text = "\n".join(
            [
                f"vless://{SAMPLE_UUID_1}@relay.example.com:443?security=reality&sni=www.apple.com&pbk=PBK1&sid=aa11&type=tcp#Relay-Node",
                f"vless://{SAMPLE_UUID_2}@landing.example.com:443?security=reality&sni=www.microsoft.com&pbk=PBK2&sid=bb22&type=tcp#Landing-Node",
            ]
        )
        imp = api.import_vless_batch(vless_text, auto_create_profiles=True)
        _assert_api_response(imp, expect_ok=True)
        n_relay, n_landing = imp["data"]["nodes"][0], imp["data"]["nodes"][1]

        # Wire landing -> relay and verify xray_config.json regenerated with dialerProxy
        upd = api.update_node(n_landing["id"], {"relay_node_id": n_relay["id"]})
        _assert_api_response(upd, expect_ok=True)
        assert upd["data"]["relay_node_id"] == n_relay["id"]
        assert upd["data"]["relay_node_name"] == "Relay-Node"

        xray_cfg = json.loads((vault_root / "xray_config.json").read_text(encoding="utf-8"))
        assert xray_cfg["outbounds"][0] == {"tag": "block", "protocol": "blackhole"}
        by_tag = {ob["tag"]: ob for ob in xray_cfg["outbounds"]}
        landing_code = imp["data"]["profiles"][1]["code"]
        assert f"out-{landing_code}-relay" in by_tag
        assert by_tag[f"out-{landing_code}"]["streamSettings"]["sockopt"] == {
            "dialerProxy": f"out-{landing_code}-relay",
            "tcpNoDelay": True,
            "tcpKeepAliveInterval": 30,
        }

        # Self-reference and 2-hop cycle rejected cleanly via _err(...)
        self_err = api.update_node(n_relay["id"], {"relay_node_id": n_relay["id"]})
        _assert_api_response(self_err, expect_ok=False)

        cycle_err = api.update_node(n_relay["id"], {"relay_node_id": n_landing["id"]})
        _assert_api_response(cycle_err, expect_ok=False)
    finally:
        api.safe_shutdown_all()


def test_exit_app_runs_safe_shutdown_and_triggers_callback(tmp_path: Path) -> None:
    import threading

    vault_root = tmp_path / "vault_exit"
    vault_root.mkdir()
    cfg_path = tmp_path / "config.local.json"
    cfg_path.write_text(json.dumps({"vault_root": str(vault_root)}), encoding="utf-8")

    api = ManagerAPI(config_path=cfg_path, base_dir=tmp_path, auto_start_xray=False)
    cb_fired = threading.Event()
    api.set_exit_callback(cb_fired.set)

    resp = api.exit_app()
    _assert_api_response(resp, expect_ok=True)
    assert resp["data"]["exiting"] is True
    assert resp["data"]["xray_stopped"] is True
    assert resp["data"]["db_closed"] is True

    # Callback fires shortly after (~0.15s timer)
    assert cb_fired.wait(timeout=2.0) is True

    status = api.get_system_status()
    _assert_api_response(status, expect_ok=True)
    assert status["data"]["vault_mounted"] is False
    assert status["data"]["db_closed"] is True


def test_create_and_update_profile_brands_and_hardware_validation(tmp_path: Path) -> None:
    vault_root = tmp_path / "vault_hw"
    vault_root.mkdir()
    cfg_path = tmp_path / "config.local.json"
    cfg_path.write_text(json.dumps({"vault_root": str(vault_root)}), encoding="utf-8")

    api = ManagerAPI(config_path=cfg_path, base_dir=tmp_path, auto_start_xray=False)
    try:
        # Edge + 96 cores + 192 GB RAM
        r_edge = api.create_profile(
            {
                "name": "Edge-96C-192G",
                "browser_brand": "edge",
                "cpu_cores": 96,
                "memory_gb": 192,
                "refresh_rate": 240,
            }
        )
        _assert_api_response(r_edge, expect_ok=True)
        assert r_edge["data"]["browser_brand"] == "edge"
        assert r_edge["data"]["brand_version"] == ""
        assert r_edge["data"]["cpu_cores"] == 96
        assert r_edge["data"]["memory_gb"] == 192
        assert r_edge["data"]["refresh_rate"] == 240

        # Update to Opera with custom version, 1 core, 4 GB RAM
        r_opera = api.update_profile(
            r_edge["data"]["id"],
            {
                "browser_brand": "opera",
                "brand_version": "118.0.0.0",
                "cpu_cores": 1,
                "memory_gb": 4,
            },
        )
        _assert_api_response(r_opera, expect_ok=True)
        assert r_opera["data"]["browser_brand"] == "opera"
        assert r_opera["data"]["brand_version"] == "118.0.0.0"
        assert r_opera["data"]["cpu_cores"] == 1
        assert r_opera["data"]["memory_gb"] == 4

        # Update to Vivaldi with 48 cores and 64 GB RAM
        r_viv = api.update_profile(
            r_edge["data"]["id"],
            {
                "browser_brand": "vivaldi",
                "brand_version": "7.3.3635.9",
                "cpu_cores": 48,
                "memory_gb": 64,
            },
        )
        _assert_api_response(r_viv, expect_ok=True)
        assert r_viv["data"]["browser_brand"] == "vivaldi"
        assert r_viv["data"]["brand_version"] == "7.3.3635.9"
        assert r_viv["data"]["cpu_cores"] == 48
        assert r_viv["data"]["memory_gb"] == 64

        # Reject out-of-range CPU cores (0, 97), RAM (3, 193), and unsupported brands
        for bad_payload in (
            {"name": "BadCPU0", "cpu_cores": 0},
            {"name": "BadCPU97", "cpu_cores": 97},
            {"name": "BadRAM3", "memory_gb": 3},
            {"name": "BadRAM193", "memory_gb": 193},
            {"name": "BadBrand", "browser_brand": "firefox"},
        ):
            bad_resp = api.create_profile(bad_payload)
            _assert_api_response(bad_resp, expect_ok=False)

        for bad_update in (
            {"cpu_cores": 0},
            {"cpu_cores": 97},
            {"memory_gb": 2},
            {"memory_gb": 256},
            {"browser_brand": "safari"},
        ):
            bad_upd = api.update_profile(r_edge["data"]["id"], bad_update)
            _assert_api_response(bad_upd, expect_ok=False)
    finally:
        api.safe_shutdown_all()


# ----------------------------------------------------------------------
# 3. Static Security Audit Assertions
# ----------------------------------------------------------------------


def test_static_audit_zero_external_urls_in_ui_and_css() -> None:
    url_pattern = re.compile(r"https?://", re.IGNORECASE)
    for rel_path in ("ui/index.html", "assets/styles.css"):
        file_path = PKG_ROOT / rel_path
        assert file_path.is_file(), f"Expected frontend asset missing: {file_path}"
        content = file_path.read_text(encoding="utf-8")
        matches = url_pattern.findall(content)
        assert matches == [], f"External URL reference(s) found in {rel_path}: {matches}"


def test_static_audit_zero_http_server_imports_and_http_server_false() -> None:
    forbidden_modules = {"flask", "fastapi", "aiohttp", "http.server", "uvicorn"}

    for filename in ("main.py", "api.py"):
        src_path = PKG_ROOT / filename
        source = src_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(src_path))

        imported_names: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_names.add(alias.name.lower())
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_names.add(node.module.lower())

        for forbidden in forbidden_modules:
            for mod in imported_names:
                assert mod != forbidden and not mod.startswith(f"{forbidden}."), (
                    f"Forbidden HTTP server import {mod!r} found in {filename}"
                )

    # Verify main.py explicitly calls webview.start(..., http_server=False, ...)
    main_source = (PKG_ROOT / "main.py").read_text(encoding="utf-8")
    main_tree = ast.parse(main_source, filename="main.py")
    found_http_server_false = False
    for node in ast.walk(main_tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if (
                    kw.arg == "http_server"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is False
                ):
                    found_http_server_false = True
    assert found_http_server_false, "main.py must explicitly pass http_server=False to webview.start()"


def test_static_audit_config_local_json_contains_zero_secrets() -> None:
    from PrivateBrowserManager.api import get_default_config

    cfg_path = PKG_ROOT / "config.local.json"
    raw = cfg_path.read_text(encoding="utf-8") if cfg_path.is_file() else json.dumps(get_default_config())
    parsed = json.loads(raw)

    allowed_keys = {
        "vault_root",
        "chrome_exe",
        "xray_exe",
        "mihomo_exe",
        "port_start",
        "port_end",
        "ip_check_url",
    }
    assert set(parsed.keys()).issubset(allowed_keys)

    uuid_re = re.compile(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        re.IGNORECASE,
    )
    assert "vless://" not in raw.lower()
    assert "vmess://" not in raw.lower()
    assert "trojan://" not in raw.lower()
    assert not uuid_re.search(raw), "UUID secret detected in config.local.json"
    for sensitive_key in ("password", "secret", "public_key", "private_key", "token", "uuid"):
        assert sensitive_key not in raw.lower(), f"Sensitive keyword {sensitive_key!r} found in config.local.json"


def test_clipboard_ipc_and_modal_backdrop_drag_guard(tmp_path: Path, monkeypatch) -> None:
    import PrivateBrowserManager.api as api_mod

    buf = {"text": ""}
    monkeypatch.setattr(api_mod, "_write_os_clipboard", lambda t: buf.__setitem__("text", t))
    monkeypatch.setattr(api_mod, "_read_os_clipboard", lambda: buf["text"])

    vault = tmp_path / "vault"
    vault.mkdir()
    cfg = tmp_path / "config.local.json"
    cfg.write_text(json.dumps({"vault_root": str(vault)}), encoding="utf-8")

    api = ManagerAPI(config_path=cfg, base_dir=tmp_path, auto_start_xray=False)
    try:
        w = api.set_clipboard_text("sutchtadt@gmail.com")
        assert w == {"ok": True, "data": {"copied": True}, "error": None}
        r = api.get_clipboard_text()
        assert r == {"ok": True, "data": {"text": "sutchtadt@gmail.com"}, "error": None}
    finally:
        api.safe_shutdown_all()

    index_html = (PKG_ROOT / "ui" / "index.html").read_text(encoding="utf-8")
    backdrop_lines = [
        line.strip()
        for line in index_html.splitlines()
        if 'class="modal-backdrop"' in line
    ]
    assert len(backdrop_lines) >= 11
    for line in backdrop_lines:
        assert "onBackdropPointerDown($event, $el)" in line
        assert "onBackdropPointerUp($event, $el)" in line
        assert "consumeBackdropClick($el)" in line
    assert 'class="input-ctx-menu"' in index_html
    for label in ("复制", "剪切", "粘贴", "全选"):
        assert f"<span>{label}</span>" in index_html


def test_bare_launch_uses_native_direct_mode_without_xray_conflict_and_single_instance_lock(
    tmp_path: Path,
) -> None:
    from PrivateBrowserManager.main import acquire_single_instance_lock
    import socket as _sock
    import uuid as _uuid

    # 1. Single-instance lock prevents duplicate controller window from launching
    lock_id = f"NebulaTestSingleton_{_uuid.uuid4().hex}"
    ok1, rel1 = acquire_single_instance_lock(lock_id)
    assert ok1 is True
    try:
        ok2, rel2 = acquire_single_instance_lock(lock_id)
        assert ok2 is False
        rel2()
    finally:
        rel1()
    ok3, rel3 = acquire_single_instance_lock(lock_id)
    assert ok3 is True
    rel3()

    vault = tmp_path / "vault_direct"
    vault.mkdir()
    bin_dir = tmp_path / "bin"
    chrom_dir = bin_dir / "chromium"
    chrom_dir.mkdir(parents=True)
    fake_xray = bin_dir / "xray.exe"
    fake_xray.write_bytes(b"fake-xray")
    fake_chrome = chrom_dir / "chrome.exe"
    fake_chrome.write_bytes(b"fake-chrome")

    cfg = tmp_path / "config.local.json"
    cfg.write_text(
        json.dumps(
            {
                "vault_root": str(vault),
                "chrome_exe": str(fake_chrome),
                "xray_exe": str(fake_xray),
                "port_start": 25001,
                "port_end": 25999,
            }
        ),
        encoding="utf-8",
    )

    api = ManagerAPI(config_path=cfg, base_dir=tmp_path, auto_start_xray=False)
    try:
        c1 = api.create_profile({"name": "Bare-1"})
        c2 = api.create_profile({"name": "Bare-2"})
        _assert_api_response(c1, expect_ok=True)
        _assert_api_response(c2, expect_ok=True)
        pid1, code1 = c1["data"]["id"], c1["data"]["code"]
        pid2, code2 = c2["data"]["id"], c2["data"]["code"]

        # Default launch_profile without allow_direct MUST still reject unbound profile
        blocked = api.launch_profile(pid1)
        _assert_api_response(blocked, expect_ok=False)
        assert "尚未绑定代理节点" in blocked["error"]

        assert api._xray is not None and api._launcher is not None

        # Bare-launching MULTIPLE profiles uses native direct_mode=True and NEVER restarts Xray
        with (
            patch.object(api._xray, "reload") as mock_reload,
            patch.object(api._xray, "start") as mock_start,
            patch.object(
                api._launcher,
                "launch",
                side_effect=lambda prof, **kw: {
                    "launched": True,
                    "already_running": False,
                    "profile_id": prof["id"],
                    "pid": 42000 + int(prof["id"]),
                    "code": prof["code"],
                    "started_at": "2026-11-23T00:00:00Z",
                },
            ) as mock_launch,
        ):
            r1 = api.launch_profile(pid1, False, True)
            r2 = api.launch_profile(pid2, False, True)
            _assert_api_response(r1, expect_ok=True)
            _assert_api_response(r2, expect_ok=True)
            assert r1["data"]["direct_mode"] is True
            assert r2["data"]["direct_mode"] is True
            assert mock_launch.call_count == 2
            assert mock_launch.call_args_list[0].kwargs.get("direct_mode") is True
            assert mock_launch.call_args_list[1].kwargs.get("direct_mode") is True
            mock_reload.assert_not_called()
            mock_start.assert_not_called()

        # Occupied bound port auto-healing: if an external socket holds a bound profile's local_port,
        # _heal_occupied_bound_ports reallocates a fresh port before starting Xray
        vless = f"vless://{SAMPLE_UUID_1}@203.0.113.10:443?security=reality&sni=www.apple.com&pbk=PBK1&sid=aa11&type=tcp#Bound-1"
        imp = api.import_vless_batch(vless, auto_create_profiles=True)
        _assert_api_response(imp, expect_ok=True)
        bound_prof = imp["data"]["profiles"][0]
        old_port = int(bound_prof["local_port"])

        blocker = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
        blocker.bind(("127.0.0.1", old_port))
        blocker.listen(1)
        try:
            api._heal_occupied_bound_ports()  # noqa: SLF001
            updated_prof = api.get_profile(int(bound_prof["id"]))["data"]
            assert int(updated_prof["local_port"]) != old_port
        finally:
            blocker.close()
    finally:
        api.safe_shutdown_all()


# ----------------------------------------------------------------------
# 6. Windows Non-ASCII / GBK config.local.json Recovery & Inno Setup Guard
# ----------------------------------------------------------------------


def test_load_config_recovers_gbk_chinese_path_and_auto_rewrites_utf8(tmp_path: Path) -> None:
    """Legacy GBK-encoded config.local.json (e.g. Chinese Windows username with 0xc1 byte)
    must never crash ManagerAPI startup and must auto-heal to clean UTF-8 without BOM."""
    chinese_vault = tmp_path / "林明_用户" / "AppData" / "Local" / "Nebula" / "Vault"
    chinese_vault.mkdir(parents=True)
    cfg_path = tmp_path / "config.local.json"

    gbk_payload = json.dumps(
        {
            "vault_root": str(chinese_vault),
            "chrome_exe": "bin/chromium/chrome.exe",
            "xray_exe": "bin/xray.exe",
            "port_start": 24101,
            "port_end": 24199,
        },
        ensure_ascii=False,
        indent=2,
    )
    raw_gbk = gbk_payload.encode("gbk")
    # Confirm raw bytes contain 0xc1 (same invalid UTF-8 start byte reported on Windows)
    assert b"\xc1" in raw_gbk
    cfg_path.write_bytes(raw_gbk)

    api = ManagerAPI(config_path=cfg_path, base_dir=tmp_path, auto_start_xray=False)
    try:
        sys_resp = api.get_system_status()
        _assert_api_response(sys_resp, expect_ok=True)
        assert sys_resp["data"]["vault_mounted"] is True
        assert Path(sys_resp["data"]["vault_root"]) == chinese_vault
        assert api._port_start == 24101  # noqa: SLF001
        assert api._port_end == 24199  # noqa: SLF001

        # Verify config.local.json was atomically rewritten as UTF-8 without BOM
        healed_bytes = cfg_path.read_bytes()
        assert not healed_bytes.startswith(b"\xef\xbb\xbf")
        healed_obj = json.loads(healed_bytes.decode("utf-8"))
        assert Path(healed_obj["vault_root"]) == chinese_vault
    finally:
        api.safe_shutdown_all()


def test_load_config_gbk_write_failure_does_not_block_startup(tmp_path: Path) -> None:
    """If auto-healing write back fails (e.g. read-only directory), startup must still succeed."""
    chinese_vault = tmp_path / "张林Vault"
    chinese_vault.mkdir(parents=True)
    cfg_path = tmp_path / "config.local.json"
    cfg_path.write_bytes(
        json.dumps({"vault_root": str(chinese_vault)}, ensure_ascii=False).encode("gbk")
    )

    with patch.object(ManagerAPI, "_write_config_dict", side_effect=PermissionError("read-only")):
        api = ManagerAPI(config_path=cfg_path, base_dir=tmp_path, auto_start_xray=False)
        try:
            sys_resp = api.get_system_status()
            _assert_api_response(sys_resp, expect_ok=True)
            assert sys_resp["data"]["vault_mounted"] is True
            assert Path(sys_resp["data"]["vault_root"]) == chinese_vault
        finally:
            api.safe_shutdown_all()


def test_load_config_handles_utf8_bom_and_corrupt_binary_without_crashing(tmp_path: Path) -> None:
    """UTF-8 BOM config loads & normalizes cleanly; corrupt binary config falls back without crash."""
    chinese_vault = tmp_path / "中文目录Vault"
    chinese_vault.mkdir(parents=True)

    bom_cfg = tmp_path / "bom_config.local.json"
    bom_bytes = (
        b"\xef\xbb\xbf"
        + json.dumps({"vault_root": str(chinese_vault)}, ensure_ascii=False).encode("utf-8")
    )
    bom_cfg.write_bytes(bom_bytes)

    api_bom = ManagerAPI(config_path=bom_cfg, base_dir=tmp_path, auto_start_xray=False)
    try:
        resp = api_bom.get_system_status()
        _assert_api_response(resp, expect_ok=True)
        assert resp["data"]["vault_mounted"] is True
        assert Path(resp["data"]["vault_root"]) == chinese_vault
        rewritten = bom_cfg.read_bytes()
        assert not rewritten.startswith(b"\xef\xbb\xbf")
        assert Path(json.loads(rewritten.decode("utf-8"))["vault_root"]) == chinese_vault
    finally:
        api_bom.safe_shutdown_all()

    # Corrupt binary bytes must never raise UnicodeDecodeError or clobber the file
    corrupt_cfg = tmp_path / "corrupt_config.local.json"
    corrupt_raw = b"\xff\xfe\x00\xc1\x80\x81not-valid-json\x99"
    corrupt_cfg.write_bytes(corrupt_raw)

    api_corrupt = ManagerAPI(config_path=corrupt_cfg, base_dir=tmp_path, auto_start_xray=False)
    try:
        resp = api_corrupt.get_system_status()
        _assert_api_response(resp, expect_ok=True)
        assert corrupt_cfg.read_bytes() == corrupt_raw
    finally:
        api_corrupt.safe_shutdown_all()


def test_inno_setup_iss_escapes_non_ascii_and_writes_utf8_without_bom() -> None:
    """Static guard on installer/Nebula.iss + Python round-trip check for JsonEscapePath logic."""
    iss_path = Path(__file__).resolve().parents[2] / "installer" / "Nebula.iss"
    iss_text = iss_path.read_text(encoding="utf-8-sig")

    assert "SaveStringsToUTF8FileWithoutBOM(" in iss_text
    assert "SaveStringToFile(" not in iss_text
    assert "(Code < 32) or (Code > 127)" in iss_text
    assert r"Format('\u%.4x', [Code])" in iss_text

    # Simulate exact JsonEscapePath UTF-16 code-unit escaping for Chinese/Unicode Windows paths
    def _simulate_iss_escape(raw_path: str) -> str:
        utf16 = raw_path.encode("utf-16-le")
        out: list[str] = []
        for idx in range(0, len(utf16), 2):
            code = int.from_bytes(utf16[idx : idx + 2], "little")
            if code == ord("\\"):
                out.append("/")
            elif code == ord('"'):
                out.append('\\"')
            elif code == 8:
                out.append("\\b")
            elif code == 9:
                out.append("\\t")
            elif code == 10:
                out.append("\\n")
            elif code == 12:
                out.append("\\f")
            elif code == 13:
                out.append("\\r")
            elif code < 32 or code > 127:
                out.append(f"\\u{code:04x}")
            else:
                out.append(chr(code))
        return "".join(out)

    sample = r'C:\Users\林明_テスト\AppData\Local\Nebula\Vault\\'
    escaped = _simulate_iss_escape(sample)
    assert escaped.isascii()
    parsed = json.loads('{"vault_root": "' + escaped + '"}')
    assert parsed["vault_root"] == "C:/Users/林明_テスト/AppData/Local/Nebula/Vault//"


def test_browser_launcher_merge_json_file_ignores_corrupt_non_utf8_without_crash(tmp_path: Path) -> None:
    """Audited Chromium Preferences reader must not crash on invalid UTF-8 bytes."""
    from PrivateBrowserManager.browser_launcher import _merge_json_file

    prefs = tmp_path / "Preferences"
    bad_bytes = b"\xc1\x80\xffcorrupt-prefs"
    prefs.write_bytes(bad_bytes)
    _merge_json_file(prefs, {"intl": {"accept_languages": "en-US,en"}})
    assert prefs.read_bytes() == bad_bytes
