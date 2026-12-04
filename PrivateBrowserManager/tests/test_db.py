"""Automated tests for PrivateBrowserManager.db (VaultDB)."""

from __future__ import annotations

from pathlib import Path
import sqlite3
import time

import pytest

from PrivateBrowserManager.db import VaultDB


def _sample_node_data(idx: int = 1) -> dict:
    return {
        "name": f"US-Node-{idx:02d}",
        "raw_uri": f"vless://11111111-2222-3333-4444-{idx:012d}@node{idx}.example.com:443?security=reality#US-Node-{idx:02d}",
        "protocol": "vless",
        "host": f"node{idx}.example.com",
        "port": 443,
        "uuid": f"11111111-2222-3333-4444-{idx:012d}",
        "flow": "xtls-rprx-vision",
        "sni": "www.microsoft.com",
        "public_key": f"PUBKEY_{idx}",
        "short_id": f"{idx:08x}",
        "spider_x": "/",
        "fingerprint": "chrome",
        "network": "tcp",
        "security": "reality",
    }


def test_schema_pragmas_and_vault_subdirs(tmp_path: Path) -> None:
    vault_root = tmp_path / "vault"
    db_path = vault_root / "vault.db"

    with VaultDB(db_path) as db:
        for subdir in ("profiles", "logs", "backups"):
            assert (vault_root / subdir).is_dir()

        journal_mode = db._conn.execute("PRAGMA journal_mode;").fetchone()[0]
        foreign_keys = db._conn.execute("PRAGMA foreign_keys;").fetchone()[0]
        assert str(journal_mode).lower() == "wal"
        assert int(foreign_keys) == 1

        tables = {
            row[0]
            for row in db._conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert {"groups", "nodes", "profiles"}.issubset(tables)

        indexes = {
            row[0]
            for row in db._conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index'"
            ).fetchall()
        }
        assert "idx_profiles_group_id" in indexes
        assert "idx_profiles_node_id" in indexes


def test_group_node_profile_crud_and_cascade_nulling(tmp_path: Path) -> None:
    with VaultDB(tmp_path / "vault.db") as db:
        # Groups CRUD
        g1 = db.create_group("US Ecom", "#10b981")
        g2 = db.create_group("JP Social", "#f59e0b")
        assert g1["name"] == "US Ecom"
        assert g1["color"] == "#10b981"

        g1_updated = db.update_group(g1["id"], "US Main", "#3b82f6")
        assert g1_updated["name"] == "US Main"
        assert g1_updated["color"] == "#3b82f6"
        assert len(db.list_groups()) == 2

        # Nodes CRUD
        n1 = db.create_node(_sample_node_data(1))
        n2_list = db.bulk_create_nodes([_sample_node_data(2), _sample_node_data(3)])
        assert len(n2_list) == 2
        assert len(db.list_nodes()) == 3
        assert len(db.list_nodes(search="node2.example.com")) == 1

        n1_probed = db.update_node_probe(
            n1["id"],
            ip="203.0.113.45",
            country="United States",
            city="Los Angeles",
            timezone="America/Los_Angeles",
            latency_ms=112,
        )
        assert n1_probed["last_ip"] == "203.0.113.45"
        assert n1_probed["last_latency_ms"] == 112

        # Profile CRUD
        p1 = db.create_profile(
            {
                "name": "Account Alpha",
                "group_id": g1["id"],
                "node_id": n1["id"],
                "local_port": 20001,
                "refresh_rate": 120,
            }
        )
        assert p1["code"] == "ACC-001"
        assert p1["group_name"] == "US Main"
        assert p1["group_color"] == "#3b82f6"
        assert p1["node_name"] == "US-Node-01"
        assert p1["node_last_ip"] == "203.0.113.45"
        assert p1["node_latency_ms"] == 112
        assert p1["refresh_rate"] == 120
        assert p1["fingerprint_seed"] > 0

        # Bound profile query
        bound = db.list_all_bound_profiles()
        assert len(bound) == 1
        assert bound[0]["code"] == "ACC-001"
        assert bound[0]["local_port"] == 20001
        assert bound[0]["uuid"] == n1["uuid"]

        # Touch opened & update profile
        db.touch_profile_opened(p1["id"])
        p1_after_touch = db.get_profile(p1["id"])
        assert p1_after_touch is not None
        assert p1_after_touch["last_opened_at"] is not None

        p1_updated = db.update_profile(p1["id"], {"name": "Account Alpha Updated", "cpu_cores": 12})
        assert p1_updated["name"] == "Account Alpha Updated"
        assert p1_updated["cpu_cores"] == 12

        # Cascade nulling on group delete
        assert db.delete_group(g1["id"]) is True
        p1_after_gdel = db.get_profile(p1["id"])
        assert p1_after_gdel is not None
        assert p1_after_gdel["group_id"] is None
        assert p1_after_gdel["group_name"] is None

        # Cascade nulling on node delete
        assert db.delete_node(n1["id"]) is True
        p1_after_ndel = db.get_profile(p1["id"])
        assert p1_after_ndel is not None
        assert p1_after_ndel["node_id"] is None
        assert p1_after_ndel["node_name"] is None
        assert db.list_all_bound_profiles() == []

        # Delete profile
        assert db.delete_profile(p1["id"]) is True
        assert db.get_profile(p1["id"]) is None
        assert db.delete_profile(p1["id"]) is False


def test_unique_code_and_seed_generation(tmp_path: Path) -> None:
    with VaultDB(tmp_path / "vault.db") as db:
        assert db.generate_next_code() == "ACC-001"

        seeds: set[int] = set()
        codes: list[str] = []
        for idx in range(1, 16):
            seed = db.generate_unique_seed()
            assert seed > 0
            assert seed not in seeds
            seeds.add(seed)

            p = db.create_profile(
                {
                    "name": f"Profile {idx}",
                    "local_port": 20000 + idx,
                    "fingerprint_seed": seed,
                }
            )
            codes.append(p["code"])

        assert codes[0] == "ACC-001"
        assert codes[-1] == "ACC-015"
        assert len(set(codes)) == 15
        assert db.generate_next_code() == "ACC-016"
        assert db.get_used_ports() == set(range(20001, 20016))


def test_1050_profiles_bulk_pagination_and_performance(tmp_path: Path) -> None:
    with VaultDB(tmp_path / "vault.db") as db:
        g_a = db.create_group("Group A", "#3b82f6")
        g_b = db.create_group("Group B", "#10b981")
        node = db.create_node(_sample_node_data(1))

        # Bulk insert 1,050 profiles directly inside one transaction for setup speed,
        # exercising VaultDB's real schema and constraints.
        rows = [
            (
                f"ACC-{i:04d}",
                f"Account {i:04d}",
                g_a["id"] if i % 2 == 0 else g_b["id"],
                node["id"],
                20000 + i,
                1_000_000 + i,
                "windows",
                8,
                8,
                "America/Los_Angeles",
                "en-US",
                "1366,768",
                f"batch-note-{i}",
            )
            for i in range(1, 1051)
        ]
        with db._conn:
            db._conn.executemany(
                """
                INSERT INTO profiles (
                    code, name, group_id, node_id, local_port, fingerprint_seed,
                    platform, cpu_cores, memory_gb, timezone, lang, window_size, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )

        t0 = time.perf_counter()
        page_1 = db.list_profiles(page=1, page_size=50)
        page_21 = db.list_profiles(page=21, page_size=50)
        page_22 = db.list_profiles(page=22, page_size=50)
        group_a_page = db.list_profiles(group_id=g_a["id"], page=1, page_size=50)
        search_res = db.list_profiles(search="ACC-0999", page=1, page_size=50)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        assert page_1["total"] == 1050
        assert len(page_1["items"]) == 50
        assert page_1["items"][0]["code"] == "ACC-0001"
        assert page_1["items"][-1]["code"] == "ACC-0050"

        assert page_21["total"] == 1050
        assert len(page_21["items"]) == 50
        assert page_21["items"][0]["code"] == "ACC-1001"
        assert page_21["items"][-1]["code"] == "ACC-1050"

        assert page_22["total"] == 1050
        assert page_22["items"] == []

        assert group_a_page["total"] == 525
        assert len(group_a_page["items"]) == 50
        assert all(item["group_id"] == g_a["id"] for item in group_a_page["items"])

        assert search_res["total"] == 1
        assert search_res["items"][0]["code"] == "ACC-0999"

        # 5 paginated queries across 1,050 rows should complete well under 1 second
        assert elapsed_ms < 1000.0


def test_online_sqlite_backup_to(tmp_path: Path) -> None:
    vault_root = tmp_path / "vault"
    with VaultDB(vault_root / "vault.db") as db:
        g = db.create_group("Backup Group", "#8b5cf6")
        n = db.create_node(_sample_node_data(7))
        db.create_profile(
            {
                "name": "Backup Profile",
                "group_id": g["id"],
                "node_id": n["id"],
                "local_port": 20007,
            }
        )

        backup_dest = vault_root / "backups" / "snapshot.db"
        saved_path = db.backup_to(backup_dest)
        assert Path(saved_path).is_file()

    # Verify snapshot is an independent, consistent SQLite DB containing all rows
    conn = sqlite3.connect(saved_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM groups").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] == 1
        row = conn.execute("SELECT code, name, local_port FROM profiles").fetchone()
        assert row == ("ACC-001", "Backup Profile", 20007)
    finally:
        conn.close()


def test_disable_canvas_audio_noise_default_and_legacy_migration(tmp_path: Path) -> None:
    # 1. Fresh DB defaults disable_canvas_audio_noise to 0 (Patch 026 smart anti-tamper mode)
    with VaultDB(tmp_path / "fresh.db") as db:
        p_default = db.create_profile({"name": "Default Smart 026 Flag", "local_port": 20050})
        assert p_default["disable_canvas_audio_noise"] == 0

        p_disabled = db.create_profile(
            {
                "name": "Explicit Compat Disable Spoof",
                "local_port": 20051,
                "disable_canvas_audio_noise": 1,
            }
        )
        assert p_disabled["disable_canvas_audio_noise"] == 1

    # 2. Legacy DB without disable_canvas_audio_noise or relay_node_id migrates additively
    legacy_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(legacy_path))
    try:
        conn.executescript(
            """
            CREATE TABLE groups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                color TEXT DEFAULT '#3b82f6',
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE nodes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                raw_uri TEXT NOT NULL,
                protocol TEXT DEFAULT 'vless',
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                uuid TEXT NOT NULL,
                flow TEXT DEFAULT 'xtls-rprx-vision',
                sni TEXT,
                public_key TEXT,
                short_id TEXT,
                spider_x TEXT DEFAULT '/',
                fingerprint TEXT DEFAULT 'chrome',
                chain_socks_json TEXT,
                last_ip TEXT,
                last_country TEXT,
                last_city TEXT,
                last_timezone TEXT,
                last_latency_ms INTEGER,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE profiles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                code TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                group_id INTEGER,
                node_id INTEGER,
                local_port INTEGER UNIQUE,
                fingerprint_seed INTEGER NOT NULL UNIQUE,
                platform TEXT DEFAULT 'windows',
                cpu_cores INTEGER DEFAULT 8,
                memory_gb INTEGER DEFAULT 8,
                timezone TEXT DEFAULT 'America/Los_Angeles',
                lang TEXT DEFAULT 'en-US',
                window_size TEXT DEFAULT '1366,768',
                notes TEXT DEFAULT '',
                last_opened_at DATETIME,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            );
            INSERT INTO nodes (name, raw_uri, host, port, uuid)
            VALUES ('Legacy-Node', 'vless://11111111-2222-3333-4444-555555555555@a.com:443', 'a.com', 443, '11111111-2222-3333-4444-555555555555');
            INSERT INTO profiles (code, name, node_id, local_port, fingerprint_seed)
            VALUES ('ACC-001', 'Legacy Profile', 1, 20001, 123456);
            """
        )
        conn.commit()
    finally:
        conn.close()

    with VaultDB(legacy_path) as migrated:
        prof = migrated.get_profile(1)
        assert prof is not None
        assert prof["disable_canvas_audio_noise"] == 0
        assert prof["browser_brand"] == "chrome"
        assert prof["brand_version"] == ""
        node = migrated.get_node(1)
        assert node is not None
        assert node["relay_node_id"] is None


def test_browser_brand_and_expanded_hardware_persistence(tmp_path: Path) -> None:
    with VaultDB(tmp_path / "brands.db") as db:
        p_chrome = db.create_profile({"name": "Default Chrome", "local_port": 20101})
        assert p_chrome["browser_brand"] == "chrome"
        assert p_chrome["brand_version"] == ""

        p_edge = db.create_profile(
            {
                "name": "Edge Workstation",
                "local_port": 20102,
                "browser_brand": "EDGE",
                "cpu_cores": 96,
                "memory_gb": 192,
            }
        )
        assert p_edge["browser_brand"] == "edge"
        assert p_edge["brand_version"] == ""
        assert p_edge["cpu_cores"] == 96
        assert p_edge["memory_gb"] == 192

        p_opera = db.create_profile(
            {
                "name": "Opera Custom",
                "local_port": 20103,
                "browser_brand": "opera",
                "brand_version": "118.0.0.0",
                "cpu_cores": 1,
                "memory_gb": 4,
            }
        )
        assert p_opera["browser_brand"] == "opera"
        assert p_opera["brand_version"] == "118.0.0.0"
        assert p_opera["cpu_cores"] == 1
        assert p_opera["memory_gb"] == 4

        p_vivaldi = db.update_profile(
            p_opera["id"],
            {"browser_brand": "vivaldi", "brand_version": "7.3.3635.9", "cpu_cores": 48, "memory_gb": 64},
        )
        assert p_vivaldi["browser_brand"] == "vivaldi"
        assert p_vivaldi["brand_version"] == "7.3.3635.9"
        assert p_vivaldi["cpu_cores"] == 48
        assert p_vivaldi["memory_gb"] == 64

        with pytest.raises(ValueError, match="browser_brand"):
            db.create_profile({"name": "Bad Brand", "local_port": 20104, "browser_brand": "firefox"})


def test_relay_node_id_chaining_cycle_rejection_and_delete_cleanup(tmp_path: Path) -> None:
    with VaultDB(tmp_path / "vault.db") as db:
        n1 = db.create_node(_sample_node_data(1))
        n2 = db.create_node(_sample_node_data(2))
        n3 = db.create_node(_sample_node_data(3))

        # Valid 1-hop relay: n2 relays via n1
        n2_relayed = db.update_node(n2["id"], {"relay_node_id": n1["id"]})
        assert n2_relayed["relay_node_id"] == n1["id"]
        assert n2_relayed["relay_node_name"] == n1["name"]

        # list_nodes exposes relay_node_name
        nodes_by_id = {n["id"]: n for n in db.list_nodes()}
        assert nodes_by_id[n2["id"]]["relay_node_name"] == n1["name"]
        assert nodes_by_id[n1["id"]]["relay_node_name"] is None

        # Self-reference rejected
        with pytest.raises(ValueError, match="自身"):
            db.update_node(n1["id"], {"relay_node_id": n1["id"]})

        # 2-hop cycle rejected (n2 -> n1, attempting n1 -> n2)
        with pytest.raises(ValueError, match="循环"):
            db.update_node(n1["id"], {"relay_node_id": n2["id"]})

        # 3-hop cycle rejected (n3 -> n2 -> n1, attempting n1 -> n3)
        db.update_node(n3["id"], {"relay_node_id": n2["id"]})
        with pytest.raises(ValueError, match="循环"):
            db.update_node(n1["id"], {"relay_node_id": n3["id"]})

        # Deleting relay node clears dependent relay_node_id cleanly
        assert db.delete_node(n1["id"]) is True
        n2_after = db.get_node(n2["id"])
        assert n2_after is not None
        assert n2_after["relay_node_id"] is None
        assert n2_after["relay_node_name"] is None
