"""Automated tests for Nebula v1.1.0 VaultDB subscriptions, Dual-Engine Gateway, and ManagerAPI."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import sqlite3
import subprocess

import pytest
import yaml

from PrivateBrowserManager import api as api_module
from PrivateBrowserManager.api import ManagerAPI
from PrivateBrowserManager.db import VaultDB
from PrivateBrowserManager.proxy_parser import (
    MIHOMO_ONLY_PROTOCOLS,
    XRAY_PROTOCOLS,
    parse_proxy_uri,
)
from PrivateBrowserManager.xray_manager import (
    XrayManager,
    get_entry_engine,
    get_node_engine,
)

PKG_ROOT = Path(__file__).resolve().parents[1]
XRAY_EXE = PKG_ROOT / "bin" / "xray.exe"
MIHOMO_EXE = PKG_ROOT / "bin" / "mihomo.exe"

UUID_1 = "11111111-2222-4333-8444-555555555551"
UUID_2 = "22222222-3333-4444-8555-666666666662"
REALITY_PBK = base64.urlsafe_b64encode(bytes(range(1, 33))).decode("ascii").rstrip("=")
WG_PRIV_KEY = base64.b64encode(bytes(range(1, 33))).decode("ascii")
WG_PUB_KEY = base64.b64encode(bytes(range(33, 65))).decode("ascii")
SS2022_KEY_128 = base64.b64encode(bytes(range(16))).decode("ascii")


def _assert_ok(resp: dict) -> dict:
    assert resp["ok"] is True, f"Expected ok=True, got error={resp.get('error')!r}"
    assert resp["error"] is None
    return resp["data"]


def _make_api(tmp_path: Path, *, with_real_bins: bool = False) -> ManagerAPI:
    vault_dir = tmp_path / "vault"
    vault_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = tmp_path / "config.local.json"
    cfg_data = {
        "vault_root": str(vault_dir),
        "chrome_exe": str(tmp_path / "missing_chrome.exe"),
        "xray_exe": str(XRAY_EXE if with_real_bins else tmp_path / "missing_xray.exe"),
        "mihomo_exe": str(MIHOMO_EXE if with_real_bins else tmp_path / "missing_mihomo.exe"),
        "port_start": 24001,
        "port_end": 24999,
    }
    cfg_path.write_text(json.dumps(cfg_data), encoding="utf-8")
    return ManagerAPI(config_path=cfg_path, base_dir=tmp_path, auto_start_xray=False)


# ----------------------------------------------------------------------
# 1. VaultDB v1.1.0 Migration, Non-UUID Protocols & Subscription Sync
# ----------------------------------------------------------------------


def test_vaultdb_legacy_migration_adds_subscriptions_extra_json_and_subscription_id(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "legacy_vault" / "vault.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)

    # Create a v1.0.0 legacy database WITHOUT subscriptions, nodes.extra_json, nodes.subscription_id
    conn = sqlite3.connect(str(db_path))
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
            uuid TEXT DEFAULT '',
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
        INSERT INTO nodes (name, raw_uri, protocol, host, port, uuid, sni, public_key)
        VALUES ('Legacy-VLESS', 'vless://legacy', 'vless', 'legacy.example.com', 443,
                '11111111-2222-4333-8444-555555555551', 'www.microsoft.com', 'PBK');
        INSERT INTO profiles (code, name, node_id, local_port, fingerprint_seed)
        VALUES ('ACC-001', 'Legacy Profile', 1, 20001, 123456);
        """
    )
    conn.commit()
    conn.close()

    with VaultDB(db_path) as db:
        tables = {
            r[0]
            for r in db._conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert "subscriptions" in tables

        node_cols = {
            r["name"] for r in db._conn.execute("PRAGMA table_info(nodes)").fetchall()
        }
        assert {"extra_json", "subscription_id", "relay_node_id", "network", "security"}.issubset(
            node_cols
        )

        # Existing legacy data preserved intact
        legacy_node = db.get_node(1)
        assert legacy_node is not None
        assert legacy_node["name"] == "Legacy-VLESS"
        assert legacy_node["extra_json"] == "{}"
        assert legacy_node["subscription_id"] is None

        legacy_profile = db.get_profile(1)
        assert legacy_profile is not None
        assert legacy_profile["code"] == "ACC-001"
        assert legacy_profile["node_id"] == 1


def test_vaultdb_stores_non_uuid_protocols_cleanly_with_empty_uuid(tmp_path: Path) -> None:
    non_uuid_uris = [
        "socks5://u1:p1@198.51.100.10:1080#S5",
        "http://h1:hp1@198.51.100.11:8080#HTTP",
        "ss://YWVzLTI1Ni1nY206c3NwYXNz@ss.example.com:8388#SS",
        "trojan://trpass@tr.example.com:443#Trojan",
        "hy2://hy2pass@hy2.example.com:443?sni=hy2.example.com#HY2",
        f"wireguard://{WG_PRIV_KEY}@wg.example.com:51820?publickey={WG_PUB_KEY}#WG",
    ]
    parsed = [parse_proxy_uri(u) for u in non_uuid_uris]

    with VaultDB(tmp_path / "vault.db") as db:
        created = db.bulk_create_nodes([n.to_dict() for n in parsed])
        assert len(created) == 6
        for row in created:
            assert row["uuid"] == ""
            assert isinstance(json.loads(row["extra_json"]), dict)

        assert {r["protocol"] for r in created} == {
            "socks5",
            "http",
            "shadowsocks",
            "trojan",
            "hysteria2",
            "wireguard",
        }
        # Protocol filter works
        assert len(db.list_nodes(protocol="hysteria2")) == 1
        assert len(db.list_nodes(protocol="socks5")) == 1


def test_vaultdb_subscription_crud_sync_and_delete(tmp_path: Path) -> None:
    with VaultDB(tmp_path / "vault.db") as db:
        grp = db.create_group("Airport-1", "#10b981")

        sub = db.create_subscription(
            {
                "name": "Main Airport",
                "url": "https://sub.example.com/clash",
                "proxy_port": 20005,
                "auto_create_profiles": True,
                "default_group_id": grp["id"],
            }
        )
        assert sub["name"] == "Main Airport"
        assert sub["proxy_port"] == 20005
        assert sub["auto_create_profiles"] == 1
        assert sub["default_group_name"] == "Airport-1"
        assert sub["node_count"] == 0
        assert len(db.list_subscriptions()) == 1

        updated_sub = db.update_subscription(sub["id"], {"name": "Main Airport Updated"})
        assert updated_sub["name"] == "Main Airport Updated"

        # Initial sync: 3 nodes (A, B, C)
        node_a = parse_proxy_uri(f"vless://{UUID_1}@a.example.com:443?security=reality&pbk={REALITY_PBK}&sni=old.sni.com#Node-A")
        node_b = parse_proxy_uri("trojan://pwB@b.example.com:443#Node-B")
        node_c = parse_proxy_uri("socks5://u:p@198.51.100.3:1080#Node-C")

        sync1 = db.sync_subscription_nodes(
            sub["id"],
            [node_a, node_b, node_c],
            userinfo={
                "upload_bytes": 100,
                "download_bytes": 200,
                "total_bytes": 1000,
                "expire_timestamp": 1800000000,
            },
        )
        assert sync1["added"] == 3
        assert sync1["updated"] == 0
        assert sync1["removed"] == 0
        assert sync1["subscription"]["node_count"] == 3
        assert sync1["subscription"]["upload_bytes"] == 100
        assert sync1["subscription"]["total_bytes"] == 1000

        by_name = {n["name"]: n for n in db.list_nodes(subscription_id=sub["id"])}
        id_a = by_name["Node-A"]["id"]
        id_b = by_name["Node-B"]["id"]
        id_c = by_name["Node-C"]["id"]

        # Bind Profile P1 -> Node A (updated on refresh) and Profile P2 -> Node B (stale but bound!)
        p1 = db.create_profile({"code": "ACC-001", "name": "P1", "node_id": id_a, "local_port": 21001})
        p2 = db.create_profile({"code": "ACC-002", "name": "P2", "node_id": id_b, "local_port": 21002})

        # Refresh sync: Node A updated in place, Node B & C missing from remote, Node D added
        node_a_new = parse_proxy_uri(f"vless://{UUID_2}@a.example.com:443?security=reality&pbk={REALITY_PBK}&sni=new.sni.com#Node-A")
        node_d = parse_proxy_uri("hy2://pwD@d.example.com:443?sni=d.example.com#Node-D")

        sync2 = db.sync_subscription_nodes(sub["id"], [node_a_new, node_d])
        assert sync2["added"] == 1
        assert sync2["updated"] == 1
        assert sync2["removed"] == 1  # Only unbound stale Node-C removed!

        # Node A kept its exact ID and updated its SNI & UUID in place
        refreshed_a = db.get_node(id_a)
        assert refreshed_a is not None
        assert refreshed_a["sni"] == "new.sni.com"
        assert refreshed_a["uuid"] == UUID_2
        assert db.get_profile(p1["id"])["node_id"] == id_a

        # Bound stale Node B MUST be preserved along with its profile binding
        assert db.get_node(id_b) is not None
        assert db.get_profile(p2["id"])["node_id"] == id_b

        # Unbound stale Node C MUST be removed
        assert db.get_node(id_c) is None

        # Error recording path
        err_res = db.sync_subscription_nodes(sub["id"], [], error="HTTP 502 Bad Gateway")
        assert err_res["subscription"]["last_error"] == "HTTP 502 Bad Gateway"

        # delete_subscription(delete_nodes=False): keeps nodes but detaches subscription_id
        sub2 = db.create_subscription({"name": "Sub Keep", "url": "https://keep.example.com/sub"})
        db.sync_subscription_nodes(sub2["id"], [parse_proxy_uri("http://198.51.100.99:8080#Keep-Node")])
        keep_node_id = db.list_nodes(subscription_id=sub2["id"])[0]["id"]
        assert db.delete_subscription(sub2["id"], delete_nodes=False) is True
        assert db.get_subscription(sub2["id"]) is None
        kept = db.get_node(keep_node_id)
        assert kept is not None
        assert kept["subscription_id"] is None

        # delete_subscription(delete_nodes=True): deletes nodes & nulls bound profile.node_id
        assert db.delete_subscription(sub["id"], delete_nodes=True) is True
        assert db.get_subscription(sub["id"]) is None
        assert db.get_node(id_a) is None
        assert db.get_node(id_b) is None
        assert db.get_profile(p1["id"])["node_id"] is None
        assert db.get_profile(p2["id"])["node_id"] is None


# ----------------------------------------------------------------------
# 2. XrayManager Dual-Engine Routing & Real Binary Config Validation
# ----------------------------------------------------------------------


def test_dual_engine_routing_rules() -> None:
    for proto in XRAY_PROTOCOLS:
        assert get_node_engine({"protocol": proto, "extra_json": "{}"}) == "xray"

    # Shadowsocks with plugin routes to Mihomo
    assert (
        get_node_engine(
            {
                "protocol": "shadowsocks",
                "extra_json": json.dumps({"method": "aes-256-gcm", "plugin": "obfs"}),
            }
        )
        == "mihomo"
    )

    for proto in MIHOMO_ONLY_PROTOCOLS:
        assert get_node_engine({"protocol": proto, "extra_json": "{}"}) == "mihomo"

    # Cross-protocol relay routing
    xray_relay = {"protocol": "vless", "extra_json": "{}"}
    mihomo_relay = {"protocol": "tuic", "extra_json": "{}"}

    assert get_entry_engine({"protocol": "trojan", "relay_node": xray_relay}) == "xray"
    assert get_entry_engine({"protocol": "trojan", "relay_node": mihomo_relay}) == "mihomo"
    assert get_entry_engine({"protocol": "anytls", "relay_node": xray_relay}) == "mihomo"
    assert get_entry_engine({"protocol": "ssh", "relay_node": mihomo_relay}) == "mihomo"


@pytest.mark.skipif(not XRAY_EXE.is_file(), reason="bin/xray.exe not present")
def test_real_xray_binary_validates_all_8_xray_protocols_and_2hop_3hop_chains(
    tmp_path: Path,
) -> None:
    mgr = XrayManager(XRAY_EXE, tmp_path / "vault", mihomo_exe=MIHOMO_EXE)

    relay_vless = {
        "protocol": "vless",
        "host": "relay-hk.example.com",
        "port": 443,
        "uuid": UUID_1,
        "flow": "xtls-rprx-vision",
        "sni": "www.microsoft.com",
        "public_key": REALITY_PBK,
        "short_id": "1a2b3c4d",
        "spider_x": "/",
        "fingerprint": "chrome",
        "network": "tcp",
        "security": "reality",
        "extra_json": "{}",
    }

    entries = [
        # 1. VLESS Reality
        {
            "code": "ACC-001",
            "local_port": 25001,
            **relay_vless,
        },
        # 2. VMess WS+TLS
        {
            "code": "ACC-002",
            "local_port": 25002,
            "protocol": "vmess",
            "host": "vmess.example.com",
            "port": 443,
            "uuid": UUID_2,
            "sni": "vmess.example.com",
            "fingerprint": "chrome",
            "network": "ws",
            "security": "tls",
            "extra_json": json.dumps(
                {"cipher": "auto", "ws_path": "/vm", "ws_host": "vmess.example.com"}
            ),
        },
        # 3. Trojan gRPC+TLS
        {
            "code": "ACC-003",
            "local_port": 25003,
            "protocol": "trojan",
            "host": "trojan.example.com",
            "port": 443,
            "sni": "trojan.example.com",
            "fingerprint": "chrome",
            "network": "grpc",
            "security": "tls",
            "extra_json": json.dumps({"password": "tr-secret", "grpc_service_name": "trSvc"}),
        },
        # 4. Shadowsocks (SS-2022)
        {
            "code": "ACC-004",
            "local_port": 25004,
            "protocol": "shadowsocks",
            "host": "ss.example.com",
            "port": 8388,
            "extra_json": json.dumps(
                {"method": "2022-blake3-aes-128-gcm", "password": SS2022_KEY_128}
            ),
        },
        # 5. Hysteria2 with salamander + udphop
        {
            "code": "ACC-005",
            "local_port": 25005,
            "protocol": "hysteria2",
            "host": "hy2.example.com",
            "port": 443,
            "sni": "hy2.example.com",
            "network": "hysteria",
            "security": "tls",
            "extra_json": json.dumps(
                {
                    "password": "hy2-password",
                    "obfs": "salamander",
                    "obfs_password": "sal-password",
                    "port_hopping": "30000-30100",
                    "hop_interval": 30,
                    "up_mbps": 50,
                    "down_mbps": 200,
                }
            ),
        },
        # 6. WireGuard
        {
            "code": "ACC-006",
            "local_port": 25006,
            "protocol": "wireguard",
            "host": "wg.example.com",
            "port": 51820,
            "public_key": WG_PUB_KEY,
            "network": "udp",
            "security": "none",
            "extra_json": json.dumps(
                {
                    "private_key": WG_PRIV_KEY,
                    "public_key": WG_PUB_KEY,
                    "address": ["10.0.0.2/32"],
                    "mtu": 1420,
                    "reserved": [1, 2, 3],
                }
            ),
        },
        # 7. Direct SOCKS5
        {
            "code": "ACC-007",
            "local_port": 25007,
            "protocol": "socks5",
            "host": "198.51.100.7",
            "port": 1080,
            "extra_json": json.dumps({"username": "s5u", "password": "s5p"}),
        },
        # 8. Direct HTTPS proxy
        {
            "code": "ACC-008",
            "local_port": 25008,
            "protocol": "http",
            "host": "http.example.com",
            "port": 8443,
            "sni": "http.example.com",
            "security": "tls",
            "extra_json": json.dumps({"username": "hu", "password": "hp", "tls": True}),
        },
        # 9. 2-hop cross-protocol relay: VLESS relay -> Trojan landing
        {
            "code": "ACC-009",
            "local_port": 25009,
            "protocol": "trojan",
            "host": "us-trojan.example.com",
            "port": 443,
            "sni": "us-trojan.example.com",
            "network": "tcp",
            "security": "tls",
            "extra_json": json.dumps({"password": "hop2-password"}),
            "relay_node": relay_vless,
        },
        # 10. 3-hop cross-protocol chain: VLESS relay -> Shadowsocks landing -> residential SOCKS5
        {
            "code": "ACC-010",
            "local_port": 25010,
            "protocol": "shadowsocks",
            "host": "jp-ss.example.com",
            "port": 8388,
            "extra_json": json.dumps({"method": "aes-256-gcm", "password": "hop3-ss-password"}),
            "relay_node": relay_vless,
            "chain_socks_json": json.dumps(
                {
                    "address": "203.0.113.88",
                    "port": 10800,
                    "user": "res_user",
                    "pass": "res_pass",
                }
            ),
        },
    ]

    cfg = mgr.build_config(entries)
    assert cfg["outbounds"][0] == {"tag": "block", "protocol": "blackhole"}
    assert cfg["routing"]["domainStrategy"] == "AsIs"
    assert len(cfg["inbounds"]) == 10
    assert len(cfg["routing"]["rules"]) == 10

    # Verify 3-hop dialerProxy chain wiring
    by_tag = {ob["tag"]: ob for ob in cfg["outbounds"]}
    assert by_tag["out-ACC-010-node"]["streamSettings"]["sockopt"]["dialerProxy"] == "out-ACC-010-relay"
    assert by_tag["out-ACC-010-res"]["streamSettings"]["sockopt"]["dialerProxy"] == "out-ACC-010-node"

    cfg_path = mgr.write_config(cfg)
    proc = subprocess.run(
        [str(XRAY_EXE), "run", "-test", "-c", str(cfg_path)],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proc.returncode == 0, (
        f"xray.exe run -test failed (rc={proc.returncode}):\n"
        f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )


@pytest.mark.skipif(not MIHOMO_EXE.is_file(), reason="bin/mihomo.exe not present")
def test_real_mihomo_binary_validates_all_mihomo_protocols_and_cross_chaining(
    tmp_path: Path,
) -> None:
    mgr = XrayManager(XRAY_EXE, tmp_path / "vault", mihomo_exe=MIHOMO_EXE)

    relay_vless = {
        "protocol": "vless",
        "host": "relay-hk.example.com",
        "port": 443,
        "uuid": UUID_1,
        "flow": "xtls-rprx-vision",
        "sni": "www.microsoft.com",
        "public_key": REALITY_PBK,
        "short_id": "1a2b3c4d",
        "fingerprint": "chrome",
        "network": "tcp",
        "security": "reality",
        "extra_json": "{}",
    }
    relay_tuic = {
        "protocol": "tuic",
        "host": "relay-tuic.example.com",
        "port": 443,
        "uuid": UUID_1,
        "sni": "relay-tuic.example.com",
        "extra_json": json.dumps(
            {
                "password": "tuic-relay-pw",
                "congestion_control": "bbr",
                "udp_relay_mode": "native",
            }
        ),
    }

    entries = [
        # 1. TUIC
        {
            "code": "MH-001",
            "local_port": 26001,
            "protocol": "tuic",
            "host": "tuic.example.com",
            "port": 443,
            "uuid": UUID_1,
            "sni": "tuic.example.com",
            "extra_json": json.dumps(
                {"password": "tpw", "congestion_control": "bbr", "udp_relay_mode": "native"}
            ),
        },
        # 2. AnyTLS
        {
            "code": "MH-002",
            "local_port": 26002,
            "protocol": "anytls",
            "host": "anytls.example.com",
            "port": 443,
            "sni": "anytls.example.com",
            "fingerprint": "chrome",
            "extra_json": json.dumps({"password": "anytls-password"}),
        },
        # 3. Hysteria v1
        {
            "code": "MH-003",
            "local_port": 26003,
            "protocol": "hysteria",
            "host": "hy1.example.com",
            "port": 443,
            "sni": "hy1.example.com",
            "extra_json": json.dumps(
                {"auth_str": "hy1auth", "up_mbps": 50, "down_mbps": 200, "protocol": "udp"}
            ),
        },
        # 4. SSR
        {
            "code": "MH-004",
            "local_port": 26004,
            "protocol": "ssr",
            "host": "ssr.example.com",
            "port": 8388,
            "extra_json": json.dumps(
                {
                    "method": "aes-256-cfb",
                    "password": "ssr-password",
                    "ssr_protocol": "origin",
                    "obfs": "plain",
                }
            ),
        },
        # 5. Snell
        {
            "code": "MH-005",
            "local_port": 26005,
            "protocol": "snell",
            "host": "snell.example.com",
            "port": 443,
            "extra_json": json.dumps(
                {"psk": "snell-psk-secret", "version": 4, "obfs_mode": "tls", "obfs_host": "bing.com"}
            ),
        },
        # 6. SSH
        {
            "code": "MH-006",
            "local_port": 26006,
            "protocol": "ssh",
            "host": "ssh.example.com",
            "port": 22,
            "extra_json": json.dumps({"username": "ops", "password": "ssh-password"}),
        },
        # 7. Cross-protocol 2-hop: VLESS relay -> TUIC landing (routed to Mihomo)
        {
            "code": "MH-007",
            "local_port": 26007,
            "protocol": "tuic",
            "host": "us-tuic.example.com",
            "port": 443,
            "uuid": UUID_2,
            "sni": "us-tuic.example.com",
            "extra_json": json.dumps({"password": "us-tuic-pw"}),
            "relay_node": relay_vless,
        },
        # 8. Cross-protocol 3-hop: TUIC relay -> Trojan landing -> Residential SOCKS5
        {
            "code": "MH-008",
            "local_port": 26008,
            "protocol": "trojan",
            "host": "us-tr.example.com",
            "port": 443,
            "sni": "us-tr.example.com",
            "extra_json": json.dumps({"password": "tr-pw"}),
            "relay_node": relay_tuic,
            "chain_socks_json": json.dumps(
                {"address": "203.0.113.55", "port": 1080, "user": "ru", "pass": "rp"}
            ),
        },
    ]

    cfg = mgr.build_mihomo_config(entries)
    assert cfg["rules"] == ["MATCH,REJECT"]
    assert cfg["allow-lan"] is False
    assert len(cfg["listeners"]) == 8
    for listener in cfg["listeners"]:
        assert listener["listen"] == "127.0.0.1"
        assert listener["type"] == "socks"
        assert listener["udp"] is True

    by_name = {p["name"]: p for p in cfg["proxies"]}
    assert by_name["out-MH-007"]["dialer-proxy"] == "out-MH-007-relay"
    assert by_name["out-MH-008-node"]["dialer-proxy"] == "out-MH-008-relay"
    assert by_name["out-MH-008-res"]["dialer-proxy"] == "out-MH-008-node"

    cfg_path = mgr.write_mihomo_config(cfg)
    assert yaml.safe_load(cfg_path.read_text(encoding="utf-8"))["rules"] == ["MATCH,REJECT"]

    proc = subprocess.run(
        [str(MIHOMO_EXE), "-t", "-d", str(mgr.vault_root), "-f", str(cfg_path)],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proc.returncode == 0, (
        f"mihomo.exe -t failed (rc={proc.returncode}):\n"
        f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )


# ----------------------------------------------------------------------
# 3. ManagerAPI v1.1.0 Endpoints
# ----------------------------------------------------------------------


def test_manager_api_system_status_and_supported_protocols(tmp_path: Path) -> None:
    api = _make_api(tmp_path, with_real_bins=True)
    try:
        status = _assert_ok(api.get_system_status())
        assert status["app_version"] == "1.5.0"
        assert status["vault_mounted"] is True
        assert status["mihomo_exists"] is MIHOMO_EXE.is_file()
        assert status["subscription_count"] == 0
        assert status["protocol_counts"] == {}

        protos = _assert_ok(api.get_supported_protocols())
        assert len(protos) == 14
        codes = {p["code"] for p in protos}
        assert codes == (XRAY_PROTOCOLS | MIHOMO_ONLY_PROTOCOLS)
        for p in protos:
            expected_avail = XRAY_EXE.is_file() if p["engine"] == "xray" else MIHOMO_EXE.is_file()
            assert p["available"] is expected_avail
    finally:
        api._teardown_vault_services(stop_browsers=False)


def test_manager_api_batch_import_mixed_protocols_clash_yaml_and_manual_nodes(
    tmp_path: Path,
) -> None:
    api = _make_api(tmp_path, with_real_bins=False)
    try:
        grp = _assert_ok(api.create_group("BatchGroup", "#6366f1"))

        # Mixed-protocol URI list + auto_create_profiles=True
        mixed_text = "\n".join(
            [
                f"vless://{UUID_1}@vl.example.com:443?security=reality&pbk={REALITY_PBK}&sni=a.com#Mixed-VLESS",
                "trojan://tpw@tr.example.com:443#Mixed-Trojan",
                "hy2://hpw@hy2.example.com:443?sni=hy2.example.com#Mixed-HY2",
                f"tuic://{UUID_2}:tpw@tuic.example.com:443?sni=tuic.example.com#Mixed-TUIC",
            ]
        )
        imp1 = _assert_ok(
            api.import_nodes_batch(mixed_text, auto_create_profiles=True, group_id=grp["id"])
        )
        assert imp1["imported_count"] == 4
        assert imp1["profiles_created"] == 4
        assert all(p["disable_canvas_audio_noise"] == 0 for p in imp1["profiles"])
        assert imp1["detected_format"] == "uri_list"
        assert imp1["protocol_breakdown"] == {
            "vless": 1,
            "trojan": 1,
            "hysteria2": 1,
            "tuic": 1,
        }

        # Clash YAML batch import + auto_create_profiles=True
        clash_yaml = """
proxies:
  - name: "YAML-Snell"
    type: snell
    server: snell.example.com
    port: 443
    psk: psk123
    version: 4
  - name: "YAML-SS"
    type: ss
    server: ss.example.com
    port: 8388
    cipher: aes-256-gcm
    password: sspw
"""
        imp2 = _assert_ok(api.import_nodes_batch(clash_yaml, auto_create_profiles=True))
        assert imp2["imported_count"] == 2
        assert imp2["profiles_created"] == 2
        assert imp2["detected_format"] == "clash_yaml"
        assert imp2["protocol_breakdown"] == {"snell": 1, "shadowsocks": 1}

        # Manual creation for socks5 and http (with tls=True) with auto_create_profile=True
        m_s5 = _assert_ok(
            api.create_manual_node(
                {
                    "protocol": "socks5",
                    "name": "Manual-Res-S5",
                    "host": "198.51.100.40",
                    "port": 1080,
                    "username": "u1",
                    "password": "p1",
                    "auto_create_profile": True,
                    "group_id": grp["id"],
                }
            )
        )
        assert m_s5["node"]["protocol"] == "socks5"
        assert m_s5["node"]["engine"] == "xray"
        assert m_s5["profile"] is not None
        assert m_s5["profile"]["node_id"] == m_s5["node"]["id"]
        assert m_s5["profile"]["disable_canvas_audio_noise"] == 0

        m_http = _assert_ok(
            api.create_manual_node(
                {
                    "protocol": "http",
                    "name": "Manual-Res-HTTPS",
                    "host": "https-proxy.example.com",
                    "port": 8443,
                    "username": "hu",
                    "password": "hp",
                    "tls": True,
                    "auto_create_profile": True,
                }
            )
        )
        assert m_http["node"]["protocol"] == "http"
        assert m_http["node"]["security"] == "tls"
        assert m_http["profile"] is not None

        # Verify protocol_counts updated in system status
        status = _assert_ok(api.get_system_status())
        assert status["protocol_counts"] == {
            "vless": 1,
            "trojan": 1,
            "hysteria2": 1,
            "tuic": 1,
            "snell": 1,
            "shadowsocks": 1,
            "socks5": 1,
            "http": 1,
        }
    finally:
        api._teardown_vault_services(stop_browsers=False)


def test_manager_api_subscriptions_add_refresh_refresh_all_and_delete(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    api = _make_api(tmp_path, with_real_bins=False)
    try:
        call_counts: dict[str, int] = {}

        def fake_fetch_subscription(url: str, proxy_port: int | None = None, timeout: float = 20.0) -> dict:
            call_counts[url] = call_counts.get(url, 0) + 1
            if "airport-a" in url:
                if call_counts[url] == 1:
                    nodes = [
                        parse_proxy_uri("trojan://p1@a1.example.com:443#SubA-1"),
                        parse_proxy_uri("hy2://p2@a2.example.com:443?sni=a2.example.com#SubA-2"),
                    ]
                else:
                    nodes = [
                        parse_proxy_uri("trojan://p1-new@a1.example.com:443#SubA-1"),
                        parse_proxy_uri("anytls://p3@a3.example.com:443?sni=a3.example.com#SubA-3"),
                    ]
                return {
                    "nodes": nodes,
                    "errors": [],
                    "format": "uri_list",
                    "userinfo": {
                        "upload_bytes": 100,
                        "download_bytes": 200,
                        "total_bytes": 1000,
                        "expire_timestamp": 1800000000,
                    },
                    "content_length": 128,
                }
            return {
                "nodes": [parse_proxy_uri("socks5://u:p@198.51.100.77:1080#SubB-S5")],
                "errors": [],
                "format": "uri_list",
                "userinfo": {
                    "upload_bytes": None,
                    "download_bytes": None,
                    "total_bytes": None,
                    "expire_timestamp": None,
                },
                "content_length": 64,
            }

        monkeypatch.setattr(api_module, "fetch_subscription", fake_fetch_subscription)

        # 1. add_subscription (fetch_now=True, auto_create_profiles=True)
        add_a = _assert_ok(
            api.add_subscription(
                {
                    "name": "Airport A",
                    "url": "https://airport-a.example.com/sub",
                    "auto_create_profiles": True,
                    "fetch_now": True,
                }
            )
        )
        assert add_a["fetched"] is True
        assert add_a["added"] == 2
        assert add_a["profiles_created"] == 2
        sub_a_id = add_a["subscription"]["id"]
        assert add_a["subscription"]["total_bytes"] == 1000

        # 2. add_subscription (fetch_now=False) then refresh_all_subscriptions
        add_b = _assert_ok(
            api.add_subscription(
                {
                    "name": "Airport B",
                    "url": "https://airport-b.example.com/sub",
                    "fetch_now": False,
                }
            )
        )
        assert add_b["fetched"] is False
        sub_b_id = add_b["subscription"]["id"]

        status = _assert_ok(api.get_system_status())
        assert status["subscription_count"] == 2

        # 3. refresh_subscription on Airport A (incremental sync: 1 updated, 1 added, bound stale preserved)
        ref_a = _assert_ok(api.refresh_subscription(sub_a_id))
        assert ref_a["updated"] == 1
        assert ref_a["added"] == 1
        # Both initial Airport A nodes were auto-bound to profiles, so stale SubA-2 is preserved!
        assert ref_a["removed"] == 0
        assert ref_a["profiles_created"] == 1

        # 4. refresh_all_subscriptions refreshes both A and B
        ref_all = _assert_ok(api.refresh_all_subscriptions())
        assert ref_all["total"] == 2
        assert ref_all["succeeded"] == 2
        assert ref_all["failed"] == 0

        # 5. delete_subscription with delete_nodes=True and False
        del_b = _assert_ok(api.delete_subscription(sub_b_id, delete_nodes=True))
        assert del_b["deleted"] is True
        assert del_b["delete_nodes"] is True
        assert len(_assert_ok(api.list_nodes(subscription_id=sub_b_id))) == 0

        del_a = _assert_ok(api.delete_subscription(sub_a_id, delete_nodes=False))
        assert del_a["deleted"] is True
        assert del_a["delete_nodes"] is False
        # Nodes from Airport A are retained as detached manual nodes
        remaining_nodes = _assert_ok(api.list_nodes())
        assert len(remaining_nodes) == 3
        assert all(n["subscription_id"] is None for n in remaining_nodes)
    finally:
        api._teardown_vault_services(stop_browsers=False)
