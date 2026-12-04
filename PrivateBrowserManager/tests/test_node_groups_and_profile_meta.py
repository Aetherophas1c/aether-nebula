"""Automated tests for Proxy Node Groups and inline Profile Name/Notes metadata APIs."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

from PrivateBrowserManager.api import ManagerAPI
from PrivateBrowserManager.db import VaultDB


SAMPLE_NODES_TEXT = "\n".join(
    [
        "vless://11111111-2222-3333-4444-555555555551@203.0.113.11:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=testPublicKey1234567890123456789012345678901&sid=1a2b&type=tcp#US-East-01",
        "vless://11111111-2222-3333-4444-555555555552@203.0.113.12:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=testPublicKey1234567890123456789012345678901&sid=1a2c&type=tcp#JP-Tokyo-02",
        "socks5://user1:pass1@198.51.100.20:1080#UK-Home-03",
    ]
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
                "port_start": 26001,
                "port_end": 26999,
            }
        ),
        encoding="utf-8",
    )
    api = ManagerAPI(config_path=cfg, base_dir=base_dir, auto_start_xray=False)
    return api, vault_root


def test_node_groups_crud_filtering_batch_and_delete_preserves_nodes(tmp_path: Path) -> None:
    api, _ = _make_api(tmp_path)
    try:
        # 1. Create node groups
        g_us = api.create_node_group("美国住宅", "#C96442")
        assert g_us["ok"] is True
        g_jp = api.create_node_group("日本机房", "#007AFF")
        assert g_jp["ok"] is True

        # Duplicate group name rejected cleanly
        dup = api.create_node_group("美国住宅", "#1F8A5B")
        assert dup["ok"] is False

        # 2. Import nodes directly into a node group
        imp = api.import_nodes_batch(
            SAMPLE_NODES_TEXT,
            auto_create_profiles=False,
            node_group_id=g_us["data"]["id"],
        )
        assert imp["ok"] is True
        assert imp["data"]["imported_count"] == 3
        node_ids = [int(n["id"]) for n in imp["data"]["nodes"]]
        assert all(n["group_id"] == g_us["data"]["id"] for n in imp["data"]["nodes"])
        assert all(n["group_name"] == "美国住宅" for n in imp["data"]["nodes"])

        # 3. Manual node creation with node_group_id
        manual = api.create_manual_node(
            {
                "protocol": "socks5",
                "name": "SG-Manual",
                "host": "198.51.100.30",
                "port": 1088,
                "node_group_id": g_jp["data"]["id"],
            }
        )
        assert manual["ok"] is True
        assert manual["data"]["node"]["group_id"] == g_jp["data"]["id"]
        assert manual["data"]["node"]["group_name"] == "日本机房"

        # 4. Batch move one node to JP group and one node to ungrouped
        mv1 = api.batch_update_nodes_group([node_ids[1]], g_jp["data"]["id"])
        assert mv1["ok"] is True and mv1["data"]["updated"] == 1
        mv2 = api.batch_update_nodes_group([node_ids[2]], None)
        assert mv2["ok"] is True and mv2["data"]["updated"] == 1

        # 5. Verify group counts & list_nodes(group_id=...) filtering
        groups = api.list_node_groups()["data"]
        counts = {g["name"]: g["node_count"] for g in groups}
        assert counts["美国住宅"] == 1
        assert counts["日本机房"] == 2

        us_nodes = api.list_nodes(group_id=g_us["data"]["id"])["data"]
        assert len(us_nodes) == 1 and us_nodes[0]["id"] == node_ids[0]

        jp_nodes = api.list_nodes(group_id=g_jp["data"]["id"])["data"]
        assert len(jp_nodes) == 2

        ungrouped = api.list_nodes(group_id=-1)["data"]
        assert len(ungrouped) == 1 and ungrouped[0]["id"] == node_ids[2]

        # Search by node group name works too
        search_hit = api.list_nodes(search="日本机房")["data"]
        assert len(search_hit) == 2

        # 6. Rename node group & verify propagation
        ren = api.update_node_group(g_us["data"]["id"], "美国静态ISP", "#1F8A5B")
        assert ren["ok"] is True and ren["data"]["name"] == "美国静态ISP"
        assert api.list_nodes(group_id=g_us["data"]["id"])["data"][0]["group_name"] == "美国静态ISP"

        # 7. Delete node group detaches nodes cleanly (never deletes nodes)
        del_res = api.delete_node_group(g_us["data"]["id"])
        assert del_res["ok"] is True
        all_nodes = api.list_nodes()["data"]
        assert len(all_nodes) == 4
        n0 = next(n for n in all_nodes if n["id"] == node_ids[0])
        assert n0["group_id"] is None and n0["group_name"] is None
    finally:
        api.safe_shutdown_all()


def test_subscription_sync_preserves_existing_node_group_id(tmp_path: Path) -> None:
    db = VaultDB(tmp_path / "vault.db")
    try:
        ng = db.create_node_group("主力池", "#C96442")
        sub = db.create_subscription({"name": "Sub-A", "url": "https://example.invalid/sub"})
        first_sync = db.sync_subscription_nodes(
            sub["id"],
            [
                {
                    "name": "HK-01",
                    "raw_uri": "socks5://198.51.100.1:1080#HK-01",
                    "protocol": "socks5",
                    "host": "198.51.100.1",
                    "port": 1080,
                }
            ],
        )
        node_id = first_sync["added_nodes"][0]["id"]
        db.update_node(node_id, {"group_id": ng["id"]})

        # Second incremental sync updates node in-place without wiping group_id
        db.sync_subscription_nodes(
            sub["id"],
            [
                {
                    "name": "HK-01-Updated",
                    "raw_uri": "socks5://198.51.100.1:1080#HK-01-Updated",
                    "protocol": "socks5",
                    "host": "198.51.100.1",
                    "port": 1080,
                }
            ],
        )
        after = db.get_node(node_id)
        assert after is not None
        assert after["name"] == "HK-01-Updated"
        assert after["group_id"] == ng["id"]
        assert after["group_name"] == "主力池"
    finally:
        db.close()


def test_quick_update_profile_meta_and_probe_preserves_name_notes(tmp_path: Path) -> None:
    api, _ = _make_api(tmp_path)
    try:
        imp = api.import_nodes_batch(SAMPLE_NODES_TEXT.splitlines()[0], auto_create_profiles=True)
        assert imp["ok"] is True
        pid = int(imp["data"]["profiles"][0]["id"])

        # Inline quick update must NOT trigger _sync_xray
        with patch.object(api, "_sync_xray") as mock_sync:
            upd = api.quick_update_profile_meta(
                pid,
                {"name": "北美主号-Alpha", "notes": "Plus 付费 · 勿切换地区"},
            )
            assert upd["ok"] is True
            assert upd["data"]["name"] == "北美主号-Alpha"
            assert upd["data"]["notes"] == "Plus 付费 · 勿切换地区"
            mock_sync.assert_not_called()

        # Blank name rejected
        bad = api.quick_update_profile_meta(pid, {"name": "   "})
        assert bad["ok"] is False

        # Probing exit IP with sync_timezone=True must NEVER overwrite name or notes
        fake_resp = MagicMock()
        fake_resp.raise_for_status.return_value = None
        fake_resp.json.return_value = {
            "clientIp": "198.51.100.77",
            "country": "US",
            "region": "California",
            "city": "Los Angeles",
            "timezone": "America/Los_Angeles",
        }
        fake_client = MagicMock()
        fake_client.__enter__.return_value = fake_client
        fake_client.__exit__.return_value = False
        fake_client.get.return_value = fake_resp

        with patch("PrivateBrowserManager.api.httpx.Client", return_value=fake_client):
            probe = api.probe_profile(pid, sync_timezone=True)
            assert probe["ok"] is True

        refreshed = api.get_profile(pid)["data"]
        assert refreshed["name"] == "北美主号-Alpha"
        assert refreshed["notes"] == "Plus 付费 · 勿切换地区"
        assert refreshed["timezone"] == "America/Los_Angeles"
    finally:
        api.safe_shutdown_all()
