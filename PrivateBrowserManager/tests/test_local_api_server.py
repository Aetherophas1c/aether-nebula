"""Integration & security tests for the on-demand loopback Local HTTP API."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest

from PrivateBrowserManager.api import ManagerAPI
from PrivateBrowserManager.local_api_server import (
    FORBIDDEN_FINGERPRINTED_PORTS,
    pick_random_local_api_port,
)


def _create_test_env(tmp_path: Path) -> ManagerAPI:
    vault = tmp_path / "vault_local_api"
    vault.mkdir()
    bin_dir = tmp_path / "bin"
    chrom_dir = bin_dir / "chromium"
    chrom_dir.mkdir(parents=True)
    (bin_dir / "xray.exe").write_bytes(b"fake-xray")
    (chrom_dir / "chrome.exe").write_bytes(b"fake-chrome")
    (chrom_dir / "chromedriver.exe").write_bytes(b"fake-driver")
    (chrom_dir / "chromedriver").write_bytes(b"fake-driver")

    cfg = tmp_path / "config.local.json"
    cfg.write_text(
        json.dumps(
            {
                "vault_root": str(vault),
                "chrome_exe": str(chrom_dir / "chrome.exe"),
                "xray_exe": str(bin_dir / "xray.exe"),
                "port_start": 26001,
                "port_end": 26999,
            }
        ),
        encoding="utf-8",
    )
    return ManagerAPI(config_path=cfg, base_dir=tmp_path, auto_start_xray=False)


def test_local_api_default_disabled_and_forbids_fingerprinted_ports(tmp_path: Path) -> None:
    api = _create_test_env(tmp_path)
    try:
        status = api.get_system_status()
        assert status["ok"] is True
        lapi = status["data"]["local_api"]
        assert lapi["enabled"] is False
        assert lapi["running"] is False

        cfg_resp = api.get_local_api_config()
        assert cfg_resp["ok"] is True
        assert cfg_resp["data"]["enabled"] is False
        assert cfg_resp["data"]["running"] is False
        assert cfg_resp["data"]["api_key"].startswith("neb_")

        for fp_port in FORBIDDEN_FINGERPRINTED_PORTS:
            bad = api.configure_local_api({"enabled": True, "port": fp_port})
            assert bad["ok"] is False
            assert "特征端口" in bad["error"]
    finally:
        api.safe_shutdown_all()


def test_local_api_end_to_end_auth_crud_open_close_and_persistence(tmp_path: Path) -> None:
    api = _create_test_env(tmp_path)
    port = pick_random_local_api_port()
    try:
        enabled_resp = api.configure_local_api({"enabled": True, "port": port})
        assert enabled_resp["ok"] is True, enabled_resp
        cfg = enabled_resp["data"]
        assert cfg["enabled"] is True
        assert cfg["running"] is True
        assert cfg["port"] == port
        api_key = cfg["api_key"]
        base_url = cfg["base_url"]

        with httpx.Client(trust_env=False, timeout=5.0) as client:
            # 1. Reject unauthenticated, bad key, and OPTIONS preflight without CORS leak
            r_noauth = client.get(f"{base_url}/api/v1/status")
            assert r_noauth.status_code == 401
            assert "access-control-allow-origin" not in {k.lower() for k in r_noauth.headers.keys()}

            r_bad = client.get(
                f"{base_url}/api/v1/status",
                headers={"Authorization": "Bearer wrong_secret_key_123"},
            )
            assert r_bad.status_code == 401

            r_opt = client.options(
                f"{base_url}/api/v1/status",
                headers={"Origin": "https://evil.example"},
            )
            assert r_opt.status_code == 401
            assert "access-control-allow-origin" not in {k.lower() for k in r_opt.headers.keys()}

            # 2. Authenticated status & group/profile CRUD via Bearer & X-API-Key
            auth_headers = {"Authorization": f"Bearer {api_key}"}
            r_ok = client.get(f"{base_url}/api/v1/status", headers=auth_headers)
            assert r_ok.status_code == 200
            assert r_ok.json()["data"]["local_api"]["running"] is True

            r_grp = client.post(
                f"{base_url}/api/v1/groups",
                json={"name": "Stripe Auto", "color": "#10b981"},
                headers={"X-API-Key": api_key},
            )
            assert r_grp.status_code == 200
            gid = r_grp.json()["data"]["id"]

            r_prof = client.post(
                f"{base_url}/api/v1/profiles",
                json={"name": "Checkout Worker 1", "group_id": gid},
                headers=auth_headers,
            )
            assert r_prof.status_code == 200
            prof = r_prof.json()["data"]
            code = prof["code"]
            pid = prof["id"]

            # Lookup by code (case-insensitive)
            r_get_code = client.get(f"{base_url}/api/v1/profiles/{code.lower()}", headers=auth_headers)
            assert r_get_code.status_code == 200
            assert r_get_code.json()["data"]["id"] == pid

            r_patch = client.patch(
                f"{base_url}/api/v1/profiles/{code}",
                json={"notes": "automated via local api"},
                headers=auth_headers,
            )
            assert r_patch.status_code == 200
            assert r_patch.json()["data"]["notes"] == "automated via local api"

            # 3. Open profile for CDP automation (with mocked Xray & launcher)
            assert api._xray is not None and api._launcher is not None
            with (
                patch.object(
                    api._xray,
                    "reload",
                    return_value={"running": True, "inbound_count": 1, "last_error": None},
                ),
                patch.object(
                    api._launcher,
                    "launch_automation",
                    return_value={
                        "launched": True,
                        "already_running": False,
                        "profile_id": pid,
                        "pid": 51515,
                        "code": code,
                        "started_at": "2026-11-22T00:00:00Z",
                        "cdp_port": 54321,
                    },
                ),
                patch.object(
                    api._launcher,
                    "query_cdp_version",
                    return_value={
                        "ws_endpoint": "ws://127.0.0.1:54321/devtools/browser/mock-guid",
                        "browser_version": "Chrome/148.0.7778.215",
                    },
                ),
            ):
                # Without allow_direct on unbound profile -> 400
                r_open_blocked = client.post(
                    f"{base_url}/api/v1/profiles/open",
                    json={"code": code},
                    headers=auth_headers,
                )
                assert r_open_blocked.status_code == 400

                # With allow_direct=True -> 200 with full CDP & proxy metadata
                r_open = client.post(
                    f"{base_url}/api/v1/profiles/open",
                    json={"code": code, "allow_direct": True},
                    headers=auth_headers,
                )
                assert r_open.status_code == 200, r_open.text
                open_data = r_open.json()["data"]
                assert open_data["cdp_port"] == 54321
                assert open_data["http_endpoint"] == "http://127.0.0.1:54321"
                assert open_data["ws_endpoint"] == "ws://127.0.0.1:54321/devtools/browser/mock-guid"
                assert open_data["direct_mode"] is True
                assert open_data["local_proxy"] == ""
                assert Path(open_data["webdriver_path"]).stem == "chromedriver"

            with (
                patch.object(api._xray, "reload", return_value={"running": True, "inbound_count": 0, "last_error": None}),
                patch.object(api._launcher, "stop", return_value={"stopped": True, "profile_id": pid}),
            ):
                r_close = client.post(
                    f"{base_url}/api/v1/profiles/{code}/close",
                    headers=auth_headers,
                )
                assert r_close.status_code == 200
                assert r_close.json()["data"]["stopped"] is True

            # 4. Rotate API key live -> old key immediately rejected, new key accepted
            rot = api.configure_local_api({"rotate_key": True})
            assert rot["ok"] is True
            new_key = rot["data"]["api_key"]
            assert new_key != api_key

            assert client.get(f"{base_url}/api/v1/status", headers=auth_headers).status_code == 401
            new_headers = {"Authorization": f"Bearer {new_key}"}
            assert client.get(f"{base_url}/api/v1/status", headers=new_headers).status_code == 200

            # 4b. Batch profile creation (count > 1) and DELETE with delete_data_dir
            r_batch = client.post(
                f"{base_url}/api/v1/profiles",
                json={"name": "BatchAuto", "platform": "macos", "count": 2},
                headers=new_headers,
            )
            assert r_batch.status_code == 200, r_batch.text
            batch_data = r_batch.json()["data"]
            assert batch_data["count"] == 2
            assert len(batch_data["created"]) == 2
            b_codes = [item["code"] for item in batch_data["created"]]
            assert b_codes[0] != b_codes[1]
            assert batch_data["created"][0]["name"] == "BatchAuto-1"
            assert batch_data["created"][1]["name"] == "BatchAuto-2"

            # Delete one batch profile with delete_data_dir=true (and verify delete_files alias too)
            p_dir = tmp_path / "vault_local_api" / "profiles" / b_codes[0]
            p_dir.mkdir(parents=True, exist_ok=True)
            (p_dir / "marker.txt").write_text("ok", encoding="utf-8")
            r_del1 = client.delete(
                f"{base_url}/api/v1/profiles/{b_codes[0]}?delete_data_dir=true",
                headers=new_headers,
            )
            assert r_del1.status_code == 200, r_del1.text
            assert r_del1.json()["data"]["deleted"] is True
            assert r_del1.json()["data"]["data_dir_deleted"] is True
            assert not p_dir.exists()

            r_del2 = client.delete(
                f"{base_url}/api/v1/profiles/{b_codes[1]}?delete_files=false",
                headers=new_headers,
            )
            assert r_del2.status_code == 200, r_del2.text
            assert r_del2.json()["data"]["deleted"] is True

        # 5. Safe shutdown stops listening immediately; remounting Vault auto-restores Local API!
        api.safe_shutdown_all()
        assert api._local_api.running is False
        with pytest.raises((httpx.ConnectError, httpx.ConnectTimeout)):
            with httpx.Client(trust_env=False, timeout=0.6) as client:
                client.get(f"{base_url}/api/v1/status", headers={"Authorization": f"Bearer {new_key}"})

        api2 = ManagerAPI(config_path=tmp_path / "config.local.json", base_dir=tmp_path, auto_start_xray=False)
        try:
            remount = api2.get_system_status()
            assert remount["ok"] is True
            assert remount["data"]["local_api"]["running"] is True
            with httpx.Client(trust_env=False, timeout=5.0) as client:
                r_resumed = client.get(
                    f"{base_url}/api/v1/status",
                    headers={"Authorization": f"Bearer {new_key}"},
                )
                assert r_resumed.status_code == 200
        finally:
            api2.safe_shutdown_all()
    finally:
        api.safe_shutdown_all()
