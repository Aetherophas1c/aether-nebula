"""Automated tests for PrivateBrowserManager.xray_manager."""

from __future__ import annotations

import json
from pathlib import Path
import socket

import pytest

from PrivateBrowserManager.xray_manager import (
    XrayManager,
    allocate_port,
    is_port_available,
)


def _sample_bound_entry(
    code: str = "ACC-001",
    local_port: int = 20001,
    chain_socks_json: str | dict | None = None,
) -> dict:
    return {
        "id": 1,
        "profile_id": 1,
        "code": code,
        "name": f"Profile {code}",
        "local_port": local_port,
        "host": "edge1.example.com",
        "port": 443,
        "uuid": "11111111-2222-3333-4444-555555555555",
        "flow": "xtls-rprx-vision",
        "sni": "www.microsoft.com",
        "public_key": "REALITY_PBK_001",
        "short_id": "1a2b3c4d",
        "spider_x": "/",
        "fingerprint": "chrome",
        "network": "tcp",
        "security": "reality",
        "chain_socks_json": chain_socks_json,
    }


def test_empty_config_enforces_blackhole_first_and_no_split_routing(tmp_path: Path) -> None:
    mgr = XrayManager(tmp_path / "xray.exe", tmp_path / "vault")
    cfg = mgr.build_config([])

    assert cfg["outbounds"][0] == {"tag": "block", "protocol": "blackhole"}
    assert len(cfg["outbounds"]) == 1
    assert cfg["inbounds"] == []
    assert cfg["routing"]["domainStrategy"] == "AsIs"
    assert cfg["routing"]["rules"] == []
    assert "fakedns" not in json.dumps(cfg).lower()
    assert "fakeip" not in json.dumps(cfg).lower()
    assert cfg["log"]["access"].endswith("/logs/xray_access.log")


def test_populated_config_security_invariants_and_loopback_socks5(tmp_path: Path) -> None:
    mgr = XrayManager(tmp_path / "xray.exe", tmp_path / "vault")
    entries = [
        _sample_bound_entry("ACC-001", 20001),
        _sample_bound_entry("ACC-002", 20002),
    ]
    cfg = mgr.build_config(entries)

    # Mandatory invariant: outbounds[0] is ALWAYS blackhole
    assert cfg["outbounds"][0] == {"tag": "block", "protocol": "blackhole"}
    assert len(cfg["outbounds"]) == 3

    # Zero split-routing, zero fake-ip, strict AsIs strategy
    serialized_lower = json.dumps(cfg).lower()
    for forbidden in ("geosite", "geoip", '"freedom"', '"direct"', "fakedns", "fakeip"):
        assert forbidden not in serialized_lower

    assert cfg["routing"]["domainStrategy"] == "AsIs"
    assert len(cfg["routing"]["rules"]) == 2

    # Loopback SOCKS5 inbound with noauth + udp=True and exact 1-to-1 routing
    assert len(cfg["inbounds"]) == 2
    for idx, (code, port) in enumerate([("ACC-001", 20001), ("ACC-002", 20002)]):
        inb = cfg["inbounds"][idx]
        assert inb["tag"] == f"in-{code}"
        assert inb["listen"] == "127.0.0.1"
        assert inb["port"] == port
        assert inb["protocol"] == "socks"
        assert inb["settings"] == {"auth": "noauth", "udp": True}

        rule = cfg["routing"]["rules"][idx]
        assert rule == {
            "type": "field",
            "inboundTag": [f"in-{code}"],
            "outboundTag": f"out-{code}",
        }
        assert set(rule.keys()) == {"type", "inboundTag", "outboundTag"}


def test_chain_socks_dialer_proxy_flat_user_pass_shape(tmp_path: Path) -> None:
    mgr = XrayManager(tmp_path / "xray.exe", tmp_path / "vault")
    chain_cfg = json.dumps(
        {
            "address": "203.0.113.77",
            "port": 1080,
            "user": "res_user",
            "pass": "res_pass",
        }
    )
    cfg = mgr.build_config([_sample_bound_entry("ACC-010", 20010, chain_socks_json=chain_cfg)])

    assert cfg["outbounds"][0] == {"tag": "block", "protocol": "blackhole"}
    by_tag = {ob["tag"]: ob for ob in cfg["outbounds"]}
    assert "out-ACC-010-vless" in by_tag
    assert "out-ACC-010-res" in by_tag

    res_ob = by_tag["out-ACC-010-res"]
    assert res_ob["protocol"] == "socks"
    assert res_ob["streamSettings"]["sockopt"]["dialerProxy"] == "out-ACC-010-vless"
    server = res_ob["settings"]["servers"][0]
    assert server["address"] == "203.0.113.77"
    assert server["port"] == 1080
    assert server["users"] == [{"user": "res_user", "pass": "res_pass"}]

    assert cfg["routing"]["rules"] == [
        {
            "type": "field",
            "inboundTag": ["in-ACC-010"],
            "outboundTag": "out-ACC-010-res",
        }
    ]


def test_chain_socks_dialer_proxy_xray_users_array_shape(tmp_path: Path) -> None:
    """Validate Xray native SOCKS server shape with nested ``users: [{user, pass}]``."""
    mgr = XrayManager(tmp_path / "xray.exe", tmp_path / "vault")
    chain_cfg = json.dumps(
        {
            "address": "198.51.100.88",
            "port": 1081,
            "users": [{"user": "array_user", "pass": "array_pass"}],
        }
    )
    cfg = mgr.build_config([_sample_bound_entry("ACC-011", 20011, chain_socks_json=chain_cfg)])

    by_tag = {ob["tag"]: ob for ob in cfg["outbounds"]}
    assert "out-ACC-011-vless" in by_tag
    assert "out-ACC-011-res" in by_tag

    res_ob = by_tag["out-ACC-011-res"]
    assert res_ob["streamSettings"]["sockopt"]["dialerProxy"] == "out-ACC-011-vless"
    server = res_ob["settings"]["servers"][0]
    assert server["address"] == "198.51.100.88"
    assert server["port"] == 1081
    assert server.get("users") == [{"user": "array_user", "pass": "array_pass"}]


def _sample_relay_node() -> dict:
    return {
        "host": "relay-cn2.example.com",
        "port": 443,
        "uuid": "22222222-3333-4444-5555-666666666666",
        "flow": "xtls-rprx-vision",
        "sni": "www.apple.com",
        "public_key": "RELAY_PBK_999",
        "short_id": "deadbeef",
        "spider_x": "/",
        "fingerprint": "chrome",
        "network": "tcp",
        "security": "reality",
    }


def test_dual_vless_relay_chaining_dialer_proxy(tmp_path: Path) -> None:
    """VLESS Relay -> VLESS Landing chaining via streamSettings.sockopt.dialerProxy."""
    mgr = XrayManager(tmp_path / "xray.exe", tmp_path / "vault")
    entry = _sample_bound_entry("ACC-020", 20020)
    entry["relay_node"] = _sample_relay_node()

    cfg = mgr.build_config([entry])

    # Invariant: outbounds[0] is ALWAYS blackhole
    assert cfg["outbounds"][0] == {"tag": "block", "protocol": "blackhole"}

    by_tag = {ob["tag"]: ob for ob in cfg["outbounds"]}
    assert "out-ACC-020-relay" in by_tag
    assert "out-ACC-020" in by_tag

    relay_ob = by_tag["out-ACC-020-relay"]
    landing_ob = by_tag["out-ACC-020"]

    assert relay_ob["protocol"] == "vless"
    assert relay_ob["settings"]["vnext"][0]["address"] == "relay-cn2.example.com"
    assert relay_ob["streamSettings"]["sockopt"] == {
        "tcpNoDelay": True,
        "tcpKeepAliveInterval": 30,
    }

    assert landing_ob["protocol"] == "vless"
    assert landing_ob["settings"]["vnext"][0]["address"] == "edge1.example.com"
    assert landing_ob["streamSettings"]["sockopt"] == {
        "dialerProxy": "out-ACC-020-relay",
        "tcpNoDelay": True,
        "tcpKeepAliveInterval": 30,
    }

    assert cfg["routing"]["rules"] == [
        {
            "type": "field",
            "inboundTag": ["in-ACC-020"],
            "outboundTag": "out-ACC-020",
        }
    ]


def test_three_hop_vless_relay_to_landing_to_residential_socks5(tmp_path: Path) -> None:
    """3-hop chain: out-{code}-relay -> out-{code}-vless -> out-{code}-res."""
    mgr = XrayManager(tmp_path / "xray.exe", tmp_path / "vault")
    chain_cfg = json.dumps(
        {
            "address": "203.0.113.99",
            "port": 1080,
            "users": [{"user": "res_u", "pass": "res_p"}],
        }
    )
    entry = _sample_bound_entry("ACC-030", 20030, chain_socks_json=chain_cfg)
    entry["relay_node"] = _sample_relay_node()

    cfg = mgr.build_config([entry])

    assert cfg["outbounds"][0] == {"tag": "block", "protocol": "blackhole"}
    by_tag = {ob["tag"]: ob for ob in cfg["outbounds"]}
    assert {"block", "out-ACC-030-relay", "out-ACC-030-vless", "out-ACC-030-res"} == set(
        by_tag.keys()
    )

    relay_ob = by_tag["out-ACC-030-relay"]
    vless_ob = by_tag["out-ACC-030-vless"]
    res_ob = by_tag["out-ACC-030-res"]

    assert relay_ob["streamSettings"]["sockopt"] == {
        "tcpNoDelay": True,
        "tcpKeepAliveInterval": 30,
    }
    assert vless_ob["streamSettings"]["sockopt"] == {
        "dialerProxy": "out-ACC-030-relay",
        "tcpNoDelay": True,
        "tcpKeepAliveInterval": 30,
    }
    assert res_ob["streamSettings"]["sockopt"] == {
        "dialerProxy": "out-ACC-030-vless",
        "tcpNoDelay": True,
        "tcpKeepAliveInterval": 30,
    }
    assert res_ob["settings"]["servers"] == [
        {
            "address": "203.0.113.99",
            "port": 1080,
            "users": [{"user": "res_u", "pass": "res_p"}],
        }
    ]
    assert cfg["routing"]["rules"] == [
        {
            "type": "field",
            "inboundTag": ["in-ACC-030"],
            "outboundTag": "out-ACC-030-res",
        }
    ]


def test_is_port_available_and_allocate_port_skip_real_bound_socket() -> None:
    # Bind a real ephemeral loopback TCP socket so the port is guaranteed occupied
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen(1)
        busy_port = occupied.getsockname()[1]

        assert is_port_available(busy_port, "127.0.0.1") is False

        # Ask allocate_port to scan starting right at busy_port
        end_port = min(65535, busy_port + 50)
        allocated = allocate_port(used_ports=set(), start=busy_port, end=end_port)
        assert allocated != busy_port
        assert busy_port < allocated <= end_port
        assert is_port_available(allocated, "127.0.0.1") is True

        # Also verify used_ports set is respected
        allocated_next = allocate_port(used_ports={allocated}, start=busy_port, end=end_port)
        assert allocated_next not in {busy_port, allocated}


def test_is_port_available_rejects_out_of_range_ports() -> None:
    assert is_port_available(0) is False
    assert is_port_available(-1) is False
    assert is_port_available(65536) is False


def test_write_config_and_read_access_logs_filtering(tmp_path: Path) -> None:
    vault_root = tmp_path / "vault"
    mgr = XrayManager(tmp_path / "xray.exe", vault_root)

    cfg = mgr.build_config([_sample_bound_entry("ACC-001", 20001)])
    written = mgr.write_config(cfg)
    assert written.is_file()
    assert json.loads(written.read_text(encoding="utf-8"))["outbounds"][0] == {
        "tag": "block",
        "protocol": "blackhole",
    }

    log_lines = [
        "2026/11/20 10:00:01 from 127.0.0.1:50123 accepted tcp:who.1ms.dog:443 [in-ACC-001 -> out-ACC-001]",
        "2026/11/20 10:00:02 from 127.0.0.1:50124 accepted tcp:browserleaks.com:443 [in-ACC-002 -> out-ACC-002]",
        "2026/11/20 10:00:03 from 127.0.0.1:50125 rejected tcp:telemetry.example.com:443 [in-ACC-001 -> block]",
    ]
    mgr.access_log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")

    all_logs = mgr.read_access_logs()
    assert len(all_logs) == 3

    acc1_logs = mgr.read_access_logs(profile_code="ACC-001")
    assert len(acc1_logs) == 2
    assert all(item["inbound_tag"] == "in-ACC-001" for item in acc1_logs)

    acc1_rejected = mgr.read_access_logs(profile_code="in-ACC-001", keyword="telemetry")
    assert len(acc1_rejected) == 1
    assert acc1_rejected[0]["status"] == "rejected"
    assert acc1_rejected[0]["outbound_tag"] == "block"

    acc2_logs = mgr.read_access_logs(profile_code="ACC-002", keyword="browserleaks")
    assert len(acc2_logs) == 1
    assert acc2_logs[0]["target"] == "tcp:browserleaks.com:443"


def test_chain_socks_full_xray_outbound_json_and_empty_password(tmp_path: Path) -> None:
    mgr = XrayManager(tmp_path / "xray.exe", tmp_path)
    full_xray_socks = json.dumps(
        {
            "protocol": "socks",
            "settings": {
                "servers": [
                    {
                        "address": "198.51.100.94",
                        "port": 7171,
                        "users": [{"user": "TOKEN_ONLY_USER", "pass": ""}],
                    }
                ]
            },
        }
    )
    entry = _sample_bound_entry("ACC-005", 20005, chain_socks_json=full_xray_socks)
    cfg = mgr.build_config([entry])

    tags = [ob["tag"] for ob in cfg["outbounds"]]
    assert "out-ACC-005-vless" in tags
    assert "out-ACC-005-res" in tags
    res_ob = next(ob for ob in cfg["outbounds"] if ob["tag"] == "out-ACC-005-res")
    assert res_ob["protocol"] == "socks"
    assert res_ob["settings"]["servers"] == [
        {
            "address": "198.51.100.94",
            "port": 7171,
            "users": [{"user": "TOKEN_ONLY_USER", "pass": ""}],
        }
    ]
    assert res_ob["streamSettings"]["sockopt"]["dialerProxy"] == "out-ACC-005-vless"
    assert cfg["routing"]["rules"] == [
        {"type": "field", "inboundTag": ["in-ACC-005"], "outboundTag": "out-ACC-005-res"}
    ]

