"""Integration tests for Module 2: Batch Profile Operations (ManagerAPI IPC & LocalAPIServer REST).

All tests are 100% offline (loopback-only local servers, mocks, and ``tmp_path``)
with zero external network requests.
"""

from __future__ import annotations

import json
from pathlib import Path
import threading
import time
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
import pytest

from PrivateBrowserManager.api import ManagerAPI
from PrivateBrowserManager.local_api_server import pick_random_local_api_port
from PrivateBrowserManager.profile_transfer import (
    inspect_profile_bundle,
    is_encrypted_bundle,
)

SAMPLE_UUID_1 = "11111111-2222-3333-4444-555555555551"
SAMPLE_UUID_2 = "11111111-2222-3333-4444-555555555552"
SAMPLE_UUID_3 = "11111111-2222-3333-4444-555555555553"
SAMPLE_UUID_4 = "11111111-2222-3333-4444-555555555554"

VLESS_1 = (
    f"vless://{SAMPLE_UUID_1}@us-west.example.test:443"
    "?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome"
    "&pbk=PBK_BATCH_0001_TESTKEY&sid=aa11&type=tcp#US-Batch-1"
)
VLESS_2 = (
    f"vless://{SAMPLE_UUID_2}@jp-tokyo.example.test:443"
    "?encryption=none&security=reality&sni=www.apple.com&fp=chrome"
    "&pbk=PBK_BATCH_0002_TESTKEY&sid=bb22&type=tcp#JP-Batch-2"
)
VLESS_3 = (
    f"vless://{SAMPLE_UUID_3}@sg-edge.example.test:443"
    "?encryption=none&security=reality&sni=www.cloudflare.com&fp=chrome"
    "&pbk=PBK_BATCH_0003_TESTKEY&sid=cc33&type=tcp#SG-Batch-3"
)
VLESS_4 = (
    f"vless://{SAMPLE_UUID_4}@de-fra.example.test:443"
    "?encryption=none&security=reality&sni=www.mozilla.org&fp=chrome"
    "&pbk=PBK_BATCH_0004_TESTKEY&sid=dd44&type=tcp#DE-Other-4"
)


def _create_batch_env(tmp_path: Path) -> tuple[ManagerAPI, Path]:
    base_dir = tmp_path / "app"
    base_dir.mkdir(parents=True, exist_ok=True)
    vault = tmp_path / "vault_batch"
    vault.mkdir(parents=True, exist_ok=True)

    cfg = base_dir / "config.local.json"
    cfg.write_text(
        json.dumps(
            {
                "vault_root": str(vault),
                "chrome_exe": "bin/chromium/chrome.exe",
                "xray_exe": "bin/xray.exe",
                "port_start": 27001,
                "port_end": 27999,
            }
        ),
        encoding="utf-8",
    )
    api = ManagerAPI(config_path=cfg, base_dir=base_dir, auto_start_xray=False)
    return api, vault


def _assert_unified_result_item(item: dict[str, Any]) -> None:
    for required_key in ("profile_id", "code", "ok", "error", "data"):
        assert required_key in item, f"Missing key {required_key!r} in batch item: {item}"
    if item["ok"]:
        assert item["error"] is None
    else:
        assert isinstance(item["error"], str) and len(item["error"]) > 0
        assert item["data"] is None


# ---------------------------------------------------------------------------
# 1. batch_open_profiles
# ---------------------------------------------------------------------------


def test_batch_open_profiles_sequential_skip_running_and_fault_isolation(tmp_path: Path) -> None:
    api, vault = _create_batch_env(tmp_path)
    try:
        imp = api.import_vless_batch(f"{VLESS_1}\n{VLESS_2}", auto_create_profiles=True)
        assert imp["ok"] is True
        p1, p2 = imp["data"]["profiles"][0], imp["data"]["profiles"][1]
        p1_id, p2_id = int(p1["id"]), int(p2["id"])

        p_unbound = api.create_profile({"name": "Unbound-Profile"})["data"]
        p_unbound_id = int(p_unbound["id"])

        assert api._xray is not None and api._launcher is not None

        xray_running_status = {
            "running": True,
            "pid": 12340,
            "config_path": str(vault / "xray_config.json"),
            "inbound_count": 2,
            "binary_exists": True,
            "last_error": None,
        }

        launched_order: list[int] = []

        def _fake_launch(prof: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
            pid_num = int(prof["id"])
            launched_order.append(pid_num)
            return {
                "launched": True,
                "already_running": False,
                "profile_id": pid_num,
                "pid": 61000 + pid_num,
                "code": prof["code"],
                "started_at": "2026-12-03T10:00:00Z",
            }

        # Case A: mix of already-running profile (skipped), valid stopped profile,
        # unbound profile (rejected without allow_direct), and missing profile IDs/codes.
        with (
            patch.object(api._xray, "status", return_value=xray_running_status),
            patch.object(api._launcher, "is_running", side_effect=lambda pid: int(pid) == p1_id),
            patch.object(api._launcher, "launch", side_effect=_fake_launch),
            patch("PrivateBrowserManager.api.time.sleep") as mock_sleep,
        ):
            resp = api.batch_open_profiles(
                [p1_id, p2_id, p_unbound_id, 999999, "NO-SUCH-CODE"],
                {"interval_ms": 120, "skip_running": True, "allow_direct": False},
            )

        assert resp["ok"] is True
        data = resp["data"]
        assert set(data.keys()) == {"total", "succeeded", "failed", "skipped", "results"}
        assert data["total"] == 5
        assert data["succeeded"] == 2
        assert data["skipped"] == 1
        assert data["failed"] == 3
        assert launched_order == [p2_id]
        # p1 was skipped, so p2 was launched first (launched_count==0), then p_unbound had launched_count==1
        mock_sleep.assert_called_once_with(pytest.approx(0.12))

        results = data["results"]
        assert len(results) == 5
        for item in results:
            _assert_unified_result_item(item)

        assert results[0]["profile_id"] == p1_id
        assert results[0]["code"] == p1["code"]
        assert results[0]["ok"] is True
        assert results[0].get("skipped") is True
        assert results[0]["data"]["already_running"] is True

        assert results[1]["profile_id"] == p2_id
        assert results[1]["code"] == p2["code"]
        assert results[1]["ok"] is True
        assert results[1]["data"]["launched"] is True

        assert results[2]["profile_id"] == p_unbound_id
        assert results[2]["ok"] is False
        assert "未绑定代理节点" in results[2]["error"]

        assert results[3]["profile_id"] == 999999
        assert results[3]["ok"] is False
        assert "不存在" in results[3]["error"]

        assert results[4]["profile_id"] is None
        assert results[4]["code"] == "NO-SUCH-CODE"
        assert results[4]["ok"] is False
        assert "不存在" in results[4]["error"]

        # Case B: sequential interval_ms between two actual launches + allow_direct=True for unbound
        launched_order.clear()
        with (
            patch.object(api._xray, "status", return_value=xray_running_status),
            patch.object(api._launcher, "is_running", return_value=False),
            patch.object(api._launcher, "launch", side_effect=_fake_launch),
            patch("PrivateBrowserManager.api.time.sleep") as mock_sleep_seq,
        ):
            resp2 = api.batch_open_profiles(
                [p1["code"], p2["code"], p_unbound["code"]],
                {"interval_ms": 250, "skip_running": True, "allow_direct": True},
            )

        assert resp2["ok"] is True
        assert resp2["data"]["total"] == 3
        assert resp2["data"]["succeeded"] == 3
        assert resp2["data"]["failed"] == 0
        assert resp2["data"]["skipped"] == 0
        assert launched_order == [p1_id, p2_id, p_unbound_id]
        assert mock_sleep_seq.call_count == 2
        for call in mock_sleep_seq.call_args_list:
            assert call.args[0] == pytest.approx(0.25)

        # Case C: empty profile_ids list returns clean empty summary
        empty_resp = api.batch_open_profiles([], {"interval_ms": 0})
        assert empty_resp["ok"] is True
        assert empty_resp["data"] == {"total": 0, "succeeded": 0, "failed": 0, "skipped": 0, "results": []}
    finally:
        api.safe_shutdown_all()


# ---------------------------------------------------------------------------
# 2. batch_close_profiles
# ---------------------------------------------------------------------------


def test_batch_close_profiles_and_fault_isolation(tmp_path: Path) -> None:
    api, _ = _create_batch_env(tmp_path)
    try:
        p1 = api.create_profile({"name": "Close-One"})["data"]
        p2 = api.create_profile({"name": "Close-Two"})["data"]
        p1_id, p2_id = int(p1["id"]), int(p2["id"])

        assert api._launcher is not None
        stopped_ids: list[int] = []

        def _fake_stop(pid: int) -> dict[str, Any]:
            stopped_ids.append(int(pid))
            return {"stopped": True, "profile_id": int(pid)}

        with (
            patch.object(api._launcher, "is_running", side_effect=lambda pid: int(pid) == p1_id),
            patch.object(api._launcher, "stop", side_effect=_fake_stop),
        ):
            resp = api.batch_close_profiles([p1_id, p2["code"], 888888, "MISSING-999"])

        assert resp["ok"] is True
        data = resp["data"]
        assert data["total"] == 4
        assert data["succeeded"] == 2
        assert data["failed"] == 2
        assert stopped_ids == [p1_id, p2_id]

        results = data["results"]
        for item in results:
            _assert_unified_result_item(item)

        assert results[0]["profile_id"] == p1_id and results[0]["ok"] is True
        assert results[0]["data"]["stopped"] is True
        assert results[1]["profile_id"] == p2_id and results[1]["ok"] is True
        assert results[2]["profile_id"] == 888888 and results[2]["ok"] is False
        assert results[3]["code"] == "MISSING-999" and results[3]["ok"] is False
    finally:
        api.safe_shutdown_all()


# ---------------------------------------------------------------------------
# 3. batch_move_profiles_group
# ---------------------------------------------------------------------------


def test_batch_move_profiles_group_move_ungroup_and_validation(tmp_path: Path) -> None:
    api, _ = _create_batch_env(tmp_path)
    try:
        g1 = api.create_group("Alpha Team", "#10b981")["data"]
        g2 = api.create_group("Beta Team", "#3b82f6")["data"]
        p1 = api.create_profile({"name": "Member-1"})["data"]
        p2 = api.create_profile({"name": "Member-2"})["data"]
        p3 = api.create_profile({"name": "Untouched-3"})["data"]
        p1_id, p2_id, p3_id = int(p1["id"]), int(p2["id"]), int(p3["id"])

        # Move p1 & p2 (mixed ID & code) + invalid ID into g1
        r_move = api.batch_move_profiles_group([p1_id, p2["code"], 777777], g1["id"])
        assert r_move["ok"] is True
        assert r_move["data"]["total"] == 3
        assert r_move["data"]["succeeded"] == 2
        assert r_move["data"]["failed"] == 1
        assert r_move["data"]["group_id"] == g1["id"]
        for item in r_move["data"]["results"]:
            _assert_unified_result_item(item)
        assert r_move["data"]["results"][2]["ok"] is False

        assert api._db is not None
        assert api._db.get_profile(p1_id)["group_id"] == g1["id"]
        assert api._db.get_profile(p2_id)["group_id"] == g1["id"]
        assert api._db.get_profile(p3_id)["group_id"] is None

        # Re-assign p1 & p2 to g2
        r_move2 = api.batch_move_profiles_group([p1_id, p2_id], g2["id"])
        assert r_move2["ok"] is True
        assert r_move2["data"]["succeeded"] == 2
        assert api._db.get_profile(p1_id)["group_id"] == g2["id"]
        assert api._db.get_profile(p2_id)["group_id"] == g2["id"]

        # Ungroup with None
        r_ungroup = api.batch_move_profiles_group([p1_id, p2_id], None)
        assert r_ungroup["ok"] is True
        assert r_ungroup["data"]["succeeded"] == 2
        assert r_ungroup["data"]["group_id"] is None
        assert api._db.get_profile(p1_id)["group_id"] is None
        assert api._db.get_profile(p2_id)["group_id"] is None

        # Reject nonexistent group_id cleanly
        r_bad_grp = api.batch_move_profiles_group([p1_id], 999888)
        assert r_bad_grp["ok"] is False
        assert "不存在" in r_bad_grp["error"]
    finally:
        api.safe_shutdown_all()


# ---------------------------------------------------------------------------
# 4. batch_assign_profiles_node
# ---------------------------------------------------------------------------


def test_batch_assign_profiles_node_single_sequential_random_and_clear(tmp_path: Path) -> None:
    api, _ = _create_batch_env(tmp_path)
    try:
        ng1 = api.create_node_group("US/JP/SG Pool")["data"]
        ng_empty = api.create_node_group("Empty Pool")["data"]

        imp = api.import_vless_batch(
            "\n".join([VLESS_1, VLESS_2, VLESS_3, VLESS_4]),
            auto_create_profiles=False,
        )
        assert imp["ok"] is True
        nodes = imp["data"]["nodes"]
        n1, n2, n3, n_other = nodes[0], nodes[1], nodes[2], nodes[3]
        pool_ids = {int(n1["id"]), int(n2["id"]), int(n3["id"])}

        mv = api.batch_update_nodes_group([int(n1["id"]), int(n2["id"]), int(n3["id"])], int(ng1["id"]))
        assert mv["ok"] is True

        profiles = [api.create_profile({"name": f"Worker-{i}"})["data"] for i in range(1, 6)]
        pids = [int(p["id"]) for p in profiles]

        assert api._db is not None

        # 4a. mode="single" binds all profiles to n1 and allocates unique local_ports
        r_single = api.batch_assign_profiles_node(
            [*pids, 999999],
            {"mode": "single", "node_id": int(n1["id"])},
        )
        assert r_single["ok"] is True
        assert r_single["data"]["strategy"] == "single"
        assert r_single["data"]["total"] == 6
        assert r_single["data"]["succeeded"] == 5
        assert r_single["data"]["failed"] == 1
        for item in r_single["data"]["results"]:
            _assert_unified_result_item(item)

        ports_after_single: set[int] = set()
        for pid in pids:
            row = api._db.get_profile(pid)
            assert row is not None
            assert row["node_id"] == int(n1["id"])
            assert isinstance(row["local_port"], int) and row["local_port"] > 0
            ports_after_single.add(int(row["local_port"]))
        assert len(ports_after_single) == 5

        # 4b. mode="group_sequential" distributes round-robin in node group order
        expected_group_order = [
            int(n["id"]) for n in api._db.list_nodes() if n.get("group_id") == int(ng1["id"])
        ]
        assert set(expected_group_order) == pool_ids
        assert len(expected_group_order) == 3

        r_seq = api.batch_assign_profiles_node(
            pids,
            {"mode": "group_sequential", "node_group_id": int(ng1["id"])},
        )
        assert r_seq["ok"] is True
        assert r_seq["data"]["strategy"] == "sequential"
        assert r_seq["data"]["succeeded"] == 5
        assert r_seq["data"]["failed"] == 0

        assigned_seq = [int(api._db.get_profile(pid)["node_id"]) for pid in pids]
        expected_rr = [expected_group_order[i % len(expected_group_order)] for i in range(len(pids))]
        assert assigned_seq == expected_rr

        # 4c. mode="group_random" assigns only nodes belonging to ng1 (never n_other)
        r_rand = api.batch_assign_profiles_node(
            pids,
            {"mode": "group_random", "node_group_id": int(ng1["id"])},
        )
        assert r_rand["ok"] is True
        assert r_rand["data"]["strategy"] == "random"
        assert r_rand["data"]["succeeded"] == 5
        for pid in pids:
            row = api._db.get_profile(pid)
            assert row is not None
            assert int(row["node_id"]) in pool_ids
            assert int(row["node_id"]) != int(n_other["id"])

        # 4d. mode="clear" unbinds all selected profiles cleanly
        r_clear = api.batch_assign_profiles_node(pids, {"mode": "clear"})
        assert r_clear["ok"] is True
        assert r_clear["data"]["strategy"] == "clear"
        assert r_clear["data"]["succeeded"] == 5
        for pid in pids:
            row = api._db.get_profile(pid)
            assert row is not None
            assert row["node_id"] is None

        # 4e. Empty node group is rejected cleanly
        r_empty = api.batch_assign_profiles_node(
            pids,
            {"mode": "group_sequential", "node_group_id": int(ng_empty["id"])},
        )
        assert r_empty["ok"] is False
    finally:
        api.safe_shutdown_all()


# ---------------------------------------------------------------------------
# 5. batch_probe_profiles
# ---------------------------------------------------------------------------


def test_batch_probe_profiles_bounded_concurrency_sync_and_isolation(tmp_path: Path) -> None:
    api, _ = _create_batch_env(tmp_path)
    try:
        imp = api.import_vless_batch(
            "\n".join([VLESS_1, VLESS_2, VLESS_3]),
            auto_create_profiles=True,
        )
        assert imp["ok"] is True
        p1, p2, p3 = imp["data"]["profiles"]
        p_unbound = api.create_profile({"name": "No-Proxy-Probe"})["data"]

        p1_port = int(p1["local_port"])
        p2_port = int(p2["local_port"])
        p3_port = int(p3["local_port"])

        lock = threading.Lock()
        active = 0
        peak_active = 0

        def _fake_client_factory(*, proxy: str | None = None, **kwargs: Any) -> MagicMock:
            client = MagicMock()
            client.__enter__.return_value = client
            client.__exit__.return_value = False

            def _fake_get(url: str, *args: Any, **kw: Any) -> MagicMock:
                nonlocal active, peak_active
                with lock:
                    active += 1
                    peak_active = max(peak_active, active)
                try:
                    time.sleep(0.03)
                    resp = MagicMock()
                    resp.raise_for_status.return_value = None
                    if proxy and proxy.endswith(f":{p1_port}"):
                        resp.json.return_value = {
                            "clientIp": "198.51.100.11",
                            "country": "JP",
                            "region": "Tokyo",
                            "city": "Tokyo",
                        }
                        return resp
                    if proxy and proxy.endswith(f":{p2_port}"):
                        resp.json.return_value = {
                            "clientIp": "204.202.1.63",
                            "country": "US",
                            "region": "Colorado",
                            "city": "Englewood",
                            "latitude": "39.57",
                            "longitude": "-104.88",
                        }
                        return resp
                    if proxy and proxy.endswith(f":{p3_port}"):
                        raise httpx.ConnectError("simulated offline proxy timeout")
                    raise RuntimeError(f"Unexpected proxy URL: {proxy}")
                finally:
                    with lock:
                        active -= 1

            client.get.side_effect = _fake_get
            return client

        with patch("PrivateBrowserManager.api.httpx.Client", side_effect=_fake_client_factory):
            resp = api.batch_probe_profiles(
                [int(p1["id"]), int(p2["id"]), int(p3["id"]), int(p_unbound["id"]), 999999],
                sync_timezone=True,
                max_workers=2,
            )

        assert resp["ok"] is True
        data = resp["data"]
        assert data["total"] == 5
        assert data["succeeded"] == 2
        assert data["failed"] == 3
        assert peak_active <= 2

        results = data["results"]
        for item in results:
            _assert_unified_result_item(item)

        # Input ordering is preserved even under concurrent ThreadPoolExecutor
        assert results[0]["profile_id"] == int(p1["id"]) and results[0]["ok"] is True
        assert results[0]["data"]["ip"] == "198.51.100.11"
        assert results[0]["data"]["timezone"] == "Asia/Tokyo"
        assert results[0]["data"]["lang"] == "ja-JP"
        assert results[0]["data"]["synced"] is True

        assert results[1]["profile_id"] == int(p2["id"]) and results[1]["ok"] is True
        assert results[1]["data"]["ip"] == "204.202.1.63"
        assert results[1]["data"]["timezone"] == "America/Denver"
        assert results[1]["data"]["lang"] == "en-US"
        assert results[1]["data"]["synced"] is True

        assert results[2]["profile_id"] == int(p3["id"]) and results[2]["ok"] is False
        assert results[3]["profile_id"] == int(p_unbound["id"]) and results[3]["ok"] is False
        assert results[4]["profile_id"] == 999999 and results[4]["ok"] is False

        # Verify DB persistence of exit IP, latency, timezone, and lang
        assert api._db is not None
        p1_db = api._db.get_profile(int(p1["id"]))
        p2_db = api._db.get_profile(int(p2["id"]))
        assert p1_db is not None and p2_db is not None
        assert p1_db["node_last_ip"] == "198.51.100.11"
        assert isinstance(p1_db["node_latency_ms"], int) and p1_db["node_latency_ms"] >= 0
        n1_db = api._db.get_node(int(p1_db["node_id"]))
        assert n1_db is not None and n1_db["last_ip"] == "198.51.100.11"
        assert isinstance(n1_db["last_latency_ms"], int) and n1_db["last_latency_ms"] >= 0
        assert p1_db["timezone"] == "Asia/Tokyo"
        assert p1_db["lang"] == "ja-JP"

        assert p2_db["node_last_ip"] == "204.202.1.63"
        assert isinstance(p2_db["node_latency_ms"], int) and p2_db["node_latency_ms"] >= 0
        n2_db = api._db.get_node(int(p2_db["node_id"]))
        assert n2_db is not None and n2_db["last_ip"] == "204.202.1.63"
        assert isinstance(n2_db["last_latency_ms"], int) and n2_db["last_latency_ms"] >= 0
        assert p2_db["timezone"] == "America/Denver"
        assert p2_db["lang"] == "en-US"
    finally:
        api.safe_shutdown_all()


# ---------------------------------------------------------------------------
# 6. batch_export_or_sync_profiles
# ---------------------------------------------------------------------------


def test_batch_export_or_sync_profiles_encrypted_export_and_cloud_push(tmp_path: Path) -> None:
    api, _ = _create_batch_env(tmp_path)
    try:
        p1 = api.create_profile({"name": "Export-One", "notes": "export note 1"})["data"]
        p2 = api.create_profile({"name": "Export-Two", "notes": "export note 2"})["data"]
        p1_id, p2_id = int(p1["id"]), int(p2["id"])

        fp = api.generate_profile_footprint(p1_id, {"style": "dev", "intensity": "light", "days": 5})
        assert fp["ok"] is True

        # 6a. mode="export" writes encrypted .nebula files per profile and isolates errors
        export_dir = tmp_path / "batch_exports"
        export_pw = "BatchSecretPass!2026"
        exp_resp = api.batch_export_or_sync_profiles(
            [p1_id, p2["code"], 999999],
            {
                "mode": "export",
                "output_dir": str(export_dir),
                "password": export_pw,
                "include_cookies": False,
                "include_user_data": True,
            },
        )
        assert exp_resp["ok"] is True
        exp_data = exp_resp["data"]
        assert exp_data["mode"] == "export"
        assert exp_data["total"] == 3
        assert exp_data["succeeded"] == 2
        assert exp_data["failed"] == 1
        for item in exp_data["results"]:
            _assert_unified_result_item(item)
        assert exp_data["results"][2]["ok"] is False

        f1 = export_dir / f"{p1['code']}.nebula"
        f2 = export_dir / f"{p2['code']}.nebula"
        assert f1.is_file() and f2.is_file()
        assert is_encrypted_bundle(f1.read_bytes()) is True
        assert is_encrypted_bundle(f2.read_bytes()) is True

        inspected1 = inspect_profile_bundle(f1, password=export_pw)
        assert inspected1["profile"]["name"] == "Export-One"
        inspected2 = inspect_profile_bundle(f2, password=export_pw)
        assert inspected2["profile"]["name"] == "Export-Two"

        # 6b. mode="cloud_push" delegates cleanly to cloud_push_profiles_batch / push_profile_encrypted
        save_cfg = api.save_cloud_sync_config(
            {
                "enabled": True,
                "provider": "webdav",
                "webdav_url": "http://127.0.0.1:19998/dav",
                "webdav_username": "tester",
                "webdav_password": "dav-password",
                "passphrase": "CloudSyncPassphrase!2026",
                "proxy_mode": "direct",
            }
        )
        assert save_cfg["ok"] is True

        pushed_codes: list[str] = []

        def _fake_push(
            cfg: Any,
            *,
            code: str,
            name: str,
            bundle_bytes: bytes,
            local_revision: int,
            host_os: str,
            resolved_proxy_url: str | None = None,
        ) -> dict[str, Any]:
            assert len(bundle_bytes) > 0
            pushed_codes.append(code)
            return {
                "code": code,
                "name": name,
                "revision": local_revision + 1,
                "sha256": f"sha256-{code}",
                "updated_at": "2026-12-03T10:00:00Z",
            }

        with patch("PrivateBrowserManager.api.push_profile_encrypted", side_effect=_fake_push):
            push_resp = api.batch_export_or_sync_profiles(
                [p1_id, p2_id, 888888],
                {"mode": "cloud_push", "include_cookies": False},
            )

        assert push_resp["ok"] is True
        push_data = push_resp["data"]
        assert push_data["mode"] == "cloud_push"
        assert push_data["total"] == 3
        assert push_data["succeeded"] == 2
        assert push_data["failed"] == 1
        assert pushed_codes == [p1["code"], p2["code"]]
        for item in push_data["results"]:
            _assert_unified_result_item(item)
        assert push_data["results"][2]["ok"] is False
    finally:
        api.safe_shutdown_all()


# ---------------------------------------------------------------------------
# 7. batch_delete_profiles
# ---------------------------------------------------------------------------


def test_batch_delete_profiles_preserve_vs_remove_data_dir(tmp_path: Path) -> None:
    api, vault = _create_batch_env(tmp_path)
    try:
        p1 = api.create_profile({"name": "Del-Preserve-1"})["data"]
        p2 = api.create_profile({"name": "Del-Preserve-2"})["data"]
        p3 = api.create_profile({"name": "Del-Purge-3"})["data"]
        p4 = api.create_profile({"name": "Del-Purge-4"})["data"]

        dirs: dict[str, Path] = {}
        for prof in (p1, p2, p3, p4):
            d = vault / "profiles" / prof["code"]
            d.mkdir(parents=True, exist_ok=True)
            (d / "marker.txt").write_text(prof["code"], encoding="utf-8")
            dirs[prof["code"]] = d

        # delete_data_dir=False -> DB rows removed, on-disk data dirs preserved
        r_keep = api.batch_delete_profiles([int(p1["id"]), p2["code"], 999999], delete_data_dir=False)
        assert r_keep["ok"] is True
        assert r_keep["data"]["total"] == 3
        assert r_keep["data"]["succeeded"] == 2
        assert r_keep["data"]["failed"] == 1
        for item in r_keep["data"]["results"]:
            _assert_unified_result_item(item)

        assert api._db is not None
        assert api._db.get_profile(int(p1["id"])) is None
        assert api._db.get_profile(int(p2["id"])) is None
        assert (dirs[p1["code"]] / "marker.txt").is_file()
        assert (dirs[p2["code"]] / "marker.txt").is_file()

        # delete_data_dir=True -> DB rows AND on-disk data dirs removed
        r_purge = api.batch_delete_profiles([int(p3["id"]), p4["code"]], delete_data_dir=True)
        assert r_purge["ok"] is True
        assert r_purge["data"]["total"] == 2
        assert r_purge["data"]["succeeded"] == 2
        assert r_purge["data"]["failed"] == 0
        assert api._db.get_profile(int(p3["id"])) is None
        assert api._db.get_profile(int(p4["id"])) is None
        assert not dirs[p3["code"]].exists()
        assert not dirs[p4["code"]].exists()
    finally:
        api.safe_shutdown_all()


# ---------------------------------------------------------------------------
# 8. LocalAPIServer REST /api/v1/profiles/batch/*
# ---------------------------------------------------------------------------


def test_rest_batch_endpoints_auth_validation_and_end_to_end(tmp_path: Path) -> None:
    api, vault = _create_batch_env(tmp_path)
    port = pick_random_local_api_port()
    try:
        cfg_resp = api.configure_local_api({"enabled": True, "port": port})
        assert cfg_resp["ok"] is True, cfg_resp
        api_key = cfg_resp["data"]["api_key"]
        base_url = cfg_resp["data"]["base_url"]
        auth_headers = {"Authorization": f"Bearer {api_key}"}

        g1 = api.create_group("REST Batch Group")["data"]
        ng1 = api.create_node_group("REST Node Pool")["data"]
        imp = api.import_vless_batch(f"{VLESS_1}\n{VLESS_2}", auto_create_profiles=False)
        assert imp["ok"] is True
        n1, n2 = imp["data"]["nodes"]
        api.batch_update_nodes_group([int(n1["id"]), int(n2["id"])], int(ng1["id"]))

        p1 = api.create_profile({"name": "REST-P1"})["data"]
        p2 = api.create_profile({"name": "REST-P2"})["data"]
        p1_id, p2_id = int(p1["id"]), int(p2["id"])

        batch_actions = ("open", "close", "group", "node", "probe", "delete", "export", "footprint")

        with httpx.Client(trust_env=False, timeout=5.0) as client:
            # 1. Reject unauthenticated requests with 401 on every batch endpoint
            for action in batch_actions:
                r_unauth = client.post(
                    f"{base_url}/api/v1/profiles/batch/{action}",
                    json={"profile_ids": [p1_id]},
                )
                assert r_unauth.status_code == 401, f"Expected 401 for {action}, got {r_unauth.status_code}"

            # 2. Reject empty or missing profile_ids with 400
            for action in batch_actions:
                r_empty = client.post(
                    f"{base_url}/api/v1/profiles/batch/{action}",
                    json={"profile_ids": []},
                    headers=auth_headers,
                )
                assert r_empty.status_code == 400, f"Expected 400 on empty profile_ids for {action}"
                r_missing = client.post(
                    f"{base_url}/api/v1/profiles/batch/{action}",
                    json={},
                    headers=auth_headers,
                )
                assert r_missing.status_code == 400, f"Expected 400 on missing profile_ids for {action}"

            # 3. POST /api/v1/profiles/batch/group
            r_grp = client.post(
                f"{base_url}/api/v1/profiles/batch/group",
                json={"profile_ids": [p1_id, p2["code"]], "group_id": g1["id"]},
                headers=auth_headers,
            )
            assert r_grp.status_code == 200, r_grp.text
            assert r_grp.json()["data"]["succeeded"] == 2
            assert api._db is not None
            assert api._db.get_profile(p1_id)["group_id"] == g1["id"]
            assert api._db.get_profile(p2_id)["group_id"] == g1["id"]

            # 4. POST /api/v1/profiles/batch/node
            r_node = client.post(
                f"{base_url}/api/v1/profiles/batch/node",
                json={
                    "profile_ids": [p1_id, p2_id],
                    "mode": "group_sequential",
                    "node_group_id": int(ng1["id"]),
                },
                headers=auth_headers,
            )
            assert r_node.status_code == 200, r_node.text
            assert r_node.json()["data"]["succeeded"] == 2
            p1_port = int(api._db.get_profile(p1_id)["local_port"])
            p2_port = int(api._db.get_profile(p2_id)["local_port"])
            assert p1_port != p2_port

            # 5. POST /api/v1/profiles/batch/probe (mock only SOCKS5 probe client)
            orig_httpx_client = httpx.Client

            def _probe_client_factory(*args: Any, **kwargs: Any) -> Any:
                proxy = kwargs.get("proxy")
                if not (isinstance(proxy, str) and proxy.startswith("socks5://")):
                    return orig_httpx_client(*args, **kwargs)
                mc = MagicMock()
                mc.__enter__.return_value = mc
                mc.__exit__.return_value = False
                resp = MagicMock()
                resp.raise_for_status.return_value = None
                if proxy.endswith(f":{p1_port}"):
                    resp.json.return_value = {
                        "clientIp": "198.51.100.51",
                        "country": "JP",
                        "region": "Tokyo",
                        "city": "Tokyo",
                    }
                else:
                    resp.json.return_value = {
                        "clientIp": "204.202.1.63",
                        "country": "US",
                        "region": "Colorado",
                        "city": "Englewood",
                    }
                mc.get.return_value = resp
                return mc

            with patch("PrivateBrowserManager.api.httpx.Client", side_effect=_probe_client_factory):
                r_probe = client.post(
                    f"{base_url}/api/v1/profiles/batch/probe",
                    json={"profile_ids": [p1_id, p2_id], "sync_timezone": True, "max_workers": 2},
                    headers=auth_headers,
                )
            assert r_probe.status_code == 200, r_probe.text
            assert r_probe.json()["data"]["succeeded"] == 2
            assert api._db.get_profile(p1_id)["timezone"] == "Asia/Tokyo"
            assert api._db.get_profile(p2_id)["timezone"] == "America/Denver"

            # 6. POST /api/v1/profiles/batch/footprint
            r_fp = client.post(
                f"{base_url}/api/v1/profiles/batch/footprint",
                json={"profile_ids": [p1_id, p2_id], "style": "dev", "intensity": "light", "days": 7},
                headers=auth_headers,
            )
            assert r_fp.status_code == 200, r_fp.text
            assert r_fp.json()["data"]["succeeded"] == 2
            assert (vault / "profiles" / p1["code"] / "Default" / "History").is_file()
            assert (vault / "profiles" / p2["code"] / "Default" / "History").is_file()

            # 7. POST /api/v1/profiles/batch/export
            rest_export_dir = tmp_path / "rest_batch_exports"
            r_exp = client.post(
                f"{base_url}/api/v1/profiles/batch/export",
                json={
                    "profile_ids": [p1_id, p2["code"]],
                    "mode": "export",
                    "output_dir": str(rest_export_dir),
                    "password": "RestBatchPassword!2026",
                    "include_cookies": False,
                },
                headers=auth_headers,
            )
            assert r_exp.status_code == 200, r_exp.text
            assert r_exp.json()["data"]["succeeded"] == 2
            assert (rest_export_dir / f"{p1['code']}.nebula").is_file()
            assert (rest_export_dir / f"{p2['code']}.nebula").is_file()

            # 8. POST /api/v1/profiles/batch/open
            assert api._xray is not None and api._launcher is not None
            xray_ok = {
                "running": True,
                "pid": 22222,
                "config_path": str(vault / "xray_config.json"),
                "inbound_count": 2,
                "binary_exists": True,
                "last_error": None,
            }

            def _fake_launch_auto(prof: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
                pid_num = int(prof["id"])
                return {
                    "launched": True,
                    "already_running": False,
                    "profile_id": pid_num,
                    "pid": 71000 + pid_num,
                    "code": prof["code"],
                    "started_at": "2026-12-03T10:00:00Z",
                    "cdp_port": 55000 + pid_num,
                }

            with (
                patch.object(api._xray, "status", return_value=xray_ok),
                patch.object(api._launcher, "launch_automation", side_effect=_fake_launch_auto),
                patch.object(
                    api._launcher,
                    "query_cdp_version",
                    side_effect=lambda cdp_port, timeout=5.0: {
                        "ws_endpoint": f"ws://127.0.0.1:{cdp_port}/devtools/browser/mock",
                        "browser_version": "Chrome/148.0.7778.215",
                    },
                ),
            ):
                r_open = client.post(
                    f"{base_url}/api/v1/profiles/batch/open",
                    json={"profile_ids": [p1_id, p2["code"]], "interval_ms": 0},
                    headers=auth_headers,
                )
            assert r_open.status_code == 200, r_open.text
            open_data = r_open.json()["data"]
            assert open_data["succeeded"] == 2
            assert open_data["results"][0]["data"]["cdp_port"] == 55000 + p1_id
            assert open_data["results"][1]["data"]["cdp_port"] == 55000 + p2_id

            # 9. POST /api/v1/profiles/batch/close
            with patch.object(
                api._launcher,
                "stop",
                side_effect=lambda pid: {"stopped": True, "profile_id": int(pid)},
            ):
                r_close = client.post(
                    f"{base_url}/api/v1/profiles/batch/close",
                    json={"profile_ids": [p1_id, p2["code"]]},
                    headers=auth_headers,
                )
            assert r_close.status_code == 200, r_close.text
            assert r_close.json()["data"]["succeeded"] == 2

            # 10. POST /api/v1/profiles/batch/delete
            r_del = client.post(
                f"{base_url}/api/v1/profiles/batch/delete",
                json={"profile_ids": [p1_id, p2["code"]], "delete_data_dir": True},
                headers=auth_headers,
            )
            assert r_del.status_code == 200, r_del.text
            assert r_del.json()["data"]["succeeded"] == 2
            assert api._db.get_profile(p1_id) is None
            assert api._db.get_profile(p2_id) is None
            assert not (vault / "profiles" / p1["code"]).exists()
            assert not (vault / "profiles" / p2["code"]).exists()
    finally:
        api.safe_shutdown_all()
