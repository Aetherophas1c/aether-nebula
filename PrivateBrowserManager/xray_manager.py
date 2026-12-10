"""Dual-engine proxy gateway configuration, port allocation, and lifecycle manager.

Primary engine: ``xray.exe`` (Xray-core)
Companion engine: ``mihomo.exe`` (Clash Meta / Mihomo) — launched strictly on
demand ONLY when at least one bound profile requires a Mihomo-only protocol.

Security invariants enforced unconditionally:
- Xray ``outbounds[0]`` is ALWAYS ``{"tag": "block", "protocol": "blackhole"}``.
- Xray ``routing.domainStrategy`` is ALWAYS ``"AsIs"`` with strict 1-to-1
  ``inboundTag`` -> ``outboundTag`` binding (no split-routing, no fake-ip).
- Every Xray SOCKS5 inbound binds exclusively to ``127.0.0.1`` with
  ``"auth": "noauth"`` and ``"udp": true``.
- Every Mihomo companion listener binds exclusively to ``127.0.0.1`` with
  ``type: socks``, ``udp: true``, strict 1-to-1 ``proxy:`` binding, and
  ``rules: ["MATCH,REJECT"]``.
- Local port allocation verifies availability via ``socket.bind(('127.0.0.1', port))``
  to avoid occupied ports and Windows Hyper-V/WSL excluded port ranges.
"""

from __future__ import annotations

from collections import deque
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import threading
import time
from typing import Any

import yaml


_CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

XRAY_PROTOCOLS: frozenset[str] = frozenset(
    {
        "vless",
        "vmess",
        "trojan",
        "shadowsocks",
        "hysteria2",
        "wireguard",
        "socks5",
        "http",
    }
)

MIHOMO_ONLY_PROTOCOLS: frozenset[str] = frozenset(
    {
        "tuic",
        "anytls",
        "hysteria",
        "ssr",
        "snell",
        "ssh",
    }
)

_ACCESS_LOG_RE = re.compile(
    r"^(?P<timestamp>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+"
    r"(?:from\s+)?(?P<source>\S+)\s+"
    r"(?P<status>accepted|rejected)\s+"
    r"(?P<target>\S+)"
    r"(?:\s+\[(?P<inbound>[^\s\]]+)\s*(?:->|>>)\s*(?P<outbound>[^\s\]]+)\])?"
)


def is_port_available(port: int, host: str = "127.0.0.1") -> bool:
    """Verify that ``port`` can be bound on both TCP and UDP at ``host``.

    Intentionally avoids ``SO_REUSEADDR`` so Windows does not allow overlapping
    binds and properly rejects Hyper-V/WSL reserved port ranges.
    """
    if not isinstance(port, int) or not (1 <= port <= 65535):
        return False

    for sock_type in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        try:
            with socket.socket(socket.AF_INET, sock_type) as sock:
                sock.bind((host, port))
        except OSError:
            return False
    return True


def allocate_port(
    used_ports: set[int],
    start: int = 20001,
    end: int = 29999,
) -> int:
    """Allocate the lowest free loopback port in ``[start, end]``.

    Skips ports already present in ``used_ports`` as well as ports rejected by
    :func:`is_port_available`.
    """
    if start < 1 or end > 65535 or start > end:
        raise ValueError(f"无效的端口范围: {start}-{end}")

    for port in range(start, end + 1):
        if port in used_ports:
            continue
        if is_port_available(port, "127.0.0.1"):
            return port

    raise RuntimeError(f"端口池 {start}-{end} 内没有可用的本地端口")


def _normalize_pin_sha256(raw: Any) -> str:
    """Normalize a SHA-256 certificate fingerprint to 64 lowercase hex chars for Xray."""
    if not raw:
        return ""
    s = str(raw).strip()
    if s.lower().startswith("sha256:"):
        s = s[7:]
    cleaned = s.replace(":", "").replace(" ", "").lower()
    if len(cleaned) == 64 and all(c in "0123456789abcdef" for c in cleaned):
        return cleaned
    return ""


def _parse_extra(node_dict: dict[str, Any]) -> dict[str, Any]:
    """Safely parse optional ``extra_json`` on a node dict into a dictionary."""
    raw = node_dict.get("extra_json")
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str):
        stripped = raw.strip()
        if stripped:
            try:
                loaded = json.loads(stripped)
                if isinstance(loaded, dict):
                    return loaded
            except json.JSONDecodeError:
                pass
    return {}


def get_node_engine(node_dict: dict[str, Any]) -> str:
    """Determine which gateway engine handles ``node_dict`` (``'xray'`` or ``'mihomo'``)."""
    protocol = str(node_dict.get("protocol") or "vless").strip().lower()
    if protocol in MIHOMO_ONLY_PROTOCOLS:
        return "mihomo"
    if protocol == "shadowsocks":
        extra = _parse_extra(node_dict)
        if str(extra.get("plugin") or "").strip():
            return "mihomo"
    return "xray"


def get_entry_engine(entry: dict[str, Any]) -> str:
    """Determine which gateway engine handles a bound profile entry (including its relay)."""
    if get_node_engine(entry) == "mihomo":
        return "mihomo"
    relay_node = entry.get("relay_node")
    if isinstance(relay_node, dict) and get_node_engine(relay_node) == "mihomo":
        return "mihomo"
    return "xray"


def _parse_chain_socks(raw: Any) -> dict[str, Any] | None:
    """Parse optional ``chain_socks_json`` into normalized SOCKS5 server info.

    Supports all common SOCKS5 chain shapes:
    1. Flat credentials: ``{"address": ..., "port": ..., "user": ..., "pass": ...}``
    2. Xray server object: ``{"address": ..., "port": ..., "users": [{"user": ..., "pass": ...}]}``
    3. Xray settings object: ``{"servers": [{"address": ..., "port": ..., "users": [...]}]}``
    4. Full Xray outbound JSON: ``{"protocol": "socks", "settings": {"servers": [...]}}``
    """
    if not raw:
        return None
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return None
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            return None
    elif isinstance(raw, dict):
        data = raw
    else:
        return None

    if not isinstance(data, dict):
        return None

    # Unwrap full Xray outbound JSON: {"protocol": "socks", "settings": {"servers": [...]}}
    if isinstance(data.get("settings"), dict):
        proto = str(data.get("protocol") or "socks").strip().lower()
        if proto not in ("socks", "socks5", ""):
            return None
        data = data["settings"]

    # Unwrap {"servers": [{...}]}
    servers = data.get("servers")
    if isinstance(servers, list):
        if not servers or not isinstance(servers[0], dict):
            return None
        data = servers[0]

    address = str(data.get("address") or data.get("host") or data.get("server") or "").strip()
    raw_port = data.get("port")
    if not address or raw_port is None:
        return None
    try:
        port = int(raw_port)
    except (TypeError, ValueError):
        return None
    if not (1 <= port <= 65535):
        return None

    users: list[dict[str, str]] = []
    raw_users = data.get("users")
    if isinstance(raw_users, list):
        for item in raw_users:
            if not isinstance(item, dict):
                continue
            item_user = str(item.get("user") or item.get("username") or "").strip()
            if not item_user:
                continue
            raw_pass = item.get("pass")
            if raw_pass is None:
                raw_pass = item.get("password")
            item_pass = "" if raw_pass is None else str(raw_pass)
            users.append({"user": item_user, "pass": item_pass})

    if not users:
        top_user = str(data.get("user") or data.get("username") or "").strip()
        if top_user:
            raw_top_pass = data.get("pass")
            if raw_top_pass is None:
                raw_top_pass = data.get("password")
            top_pass = "" if raw_top_pass is None else str(raw_top_pass)
            users.append({"user": top_user, "pass": top_pass})

    return {
        "address": address,
        "port": port,
        "users": users,
    }


def _is_valid_node_dict(node_dict: dict[str, Any]) -> bool:
    """Validate that a node dict has the minimum required fields for its protocol."""
    host = str(node_dict.get("host") or "").strip()
    port = node_dict.get("port")
    if not host or port is None:
        return False
    try:
        port_int = int(port)
    except (TypeError, ValueError):
        return False
    if not (1 <= port_int <= 65535):
        return False

    protocol = str(node_dict.get("protocol") or "vless").strip().lower()
    if protocol in ("vless", "vmess", "tuic"):
        if not str(node_dict.get("uuid") or "").strip():
            return False
    return True


# ----------------------------------------------------------------------
# Xray outbound builders
# ----------------------------------------------------------------------

DEFAULT_XRAY_TCP_KEEPALIVE_INTERVAL: int = 30
_XRAY_UDP_ONLY_NETWORKS: frozenset[str] = frozenset({"kcp", "udp", "quic", "hysteria"})


def _apply_tcp_sockopt(
    stream_settings: dict[str, Any],
    *,
    dialer_proxy: str | None = None,
    tcp_nodelay: bool = True,
    tcp_keepalive_interval: int = DEFAULT_XRAY_TCP_KEEPALIVE_INTERVAL,
) -> dict[str, Any]:
    """Attach TCP long-connection ``sockopt`` settings without clobbering existing keys."""
    existing = stream_settings.get("sockopt")
    sockopt: dict[str, Any] = dict(existing) if isinstance(existing, dict) else {}
    if dialer_proxy:
        sockopt["dialerProxy"] = dialer_proxy
    if tcp_nodelay:
        sockopt.setdefault("tcpNoDelay", True)
    if tcp_keepalive_interval > 0:
        sockopt.setdefault("tcpKeepAliveInterval", int(tcp_keepalive_interval))
    if sockopt:
        stream_settings["sockopt"] = sockopt
    return stream_settings


def _build_xray_stream_settings(
    node_dict: dict[str, Any],
    extra: dict[str, Any],
    *,
    default_network: str = "tcp",
    default_security: str = "none",
    dialer_proxy: str | None = None,
) -> dict[str, Any]:
    """Build Xray ``streamSettings`` for VLESS / VMess / Trojan transports + TLS/Reality."""
    network = (str(node_dict.get("network") or default_network).strip() or default_network).lower()
    if network == "splithttp":
        network = "xhttp"
    if network in ("h2", "http"):
        # Xray 25+ uses xhttp or raw/tcp; keep xhttp for modern compatibility
        network = "xhttp"

    security = (str(node_dict.get("security") or default_security).strip() or default_security).lower()
    if security not in ("reality", "tls", "none"):
        security = default_security

    stream_settings: dict[str, Any] = {
        "network": network,
        "security": security,
    }

    if network == "ws":
        ws_settings: dict[str, Any] = {
            "path": str(extra.get("ws_path") or "/"),
        }
        ws_host = str(extra.get("ws_host") or "").strip()
        if ws_host:
            ws_settings["host"] = ws_host
        stream_settings["wsSettings"] = ws_settings
    elif network == "grpc":
        grpc_settings: dict[str, Any] = {
            "serviceName": str(extra.get("grpc_service_name") or ""),
        }
        if str(extra.get("grpc_mode") or "").lower() == "multi":
            grpc_settings["multiMode"] = True
        if extra.get("grpc_authority"):
            grpc_settings["authority"] = str(extra["grpc_authority"])
        stream_settings["grpcSettings"] = grpc_settings
    elif network == "xhttp":
        xhttp_settings: dict[str, Any] = {
            "path": str(extra.get("xhttp_path") or extra.get("http_path") or "/"),
        }
        xh_host = str(extra.get("xhttp_host") or extra.get("http_host") or "").strip()
        if xh_host:
            xhttp_settings["host"] = xh_host
        xh_mode = str(extra.get("xhttp_mode") or "").strip()
        if xh_mode:
            xhttp_settings["mode"] = xh_mode
        stream_settings["xhttpSettings"] = xhttp_settings
    elif network == "httpupgrade":
        hu_settings: dict[str, Any] = {
            "path": str(extra.get("httpupgrade_path") or "/"),
        }
        hu_host = str(extra.get("httpupgrade_host") or "").strip()
        if hu_host:
            hu_settings["host"] = hu_host
        stream_settings["httpupgradeSettings"] = hu_settings
    elif network == "kcp":
        kcp_settings: dict[str, Any] = {
            "header": {"type": str(extra.get("kcp_header_type") or "none")},
        }
        if extra.get("kcp_seed"):
            kcp_settings["seed"] = str(extra["kcp_seed"])
        stream_settings["kcpSettings"] = kcp_settings
    elif network == "tcp" and str(extra.get("header_type") or "").lower() == "http":
        req_headers: dict[str, Any] = {}
        if extra.get("http_host"):
            req_headers["Host"] = [str(extra["http_host"])]
        tcp_header: dict[str, Any] = {
            "type": "http",
            "request": {
                "path": [str(extra.get("http_path") or "/")],
            },
        }
        if req_headers:
            tcp_header["request"]["headers"] = req_headers
        stream_settings["tcpSettings"] = {"header": tcp_header}

    if security == "reality":
        stream_settings["realitySettings"] = {
            "show": False,
            "fingerprint": str(node_dict.get("fingerprint") or "chrome"),
            "serverName": str(node_dict.get("sni") or ""),
            "publicKey": str(node_dict.get("public_key") or ""),
            "shortId": str(node_dict.get("short_id") or ""),
            "spiderX": str(node_dict.get("spider_x") or "/"),
        }
    elif security == "tls":
        tls_settings: dict[str, Any] = {
            "serverName": str(node_dict.get("sni") or ""),
            "fingerprint": str(node_dict.get("fingerprint") or "chrome"),
        }
        alpn = extra.get("alpn")
        if isinstance(alpn, list) and alpn:
            tls_settings["alpn"] = [str(a) for a in alpn if str(a).strip()]
        pin = _normalize_pin_sha256(extra.get("pin_sha256"))
        if pin:
            tls_settings["pinnedPeerCertSha256"] = pin
        stream_settings["tlsSettings"] = tls_settings

    if network in _XRAY_UDP_ONLY_NETWORKS:
        if dialer_proxy:
            existing = stream_settings.get("sockopt")
            sockopt = dict(existing) if isinstance(existing, dict) else {}
            sockopt["dialerProxy"] = dialer_proxy
            stream_settings["sockopt"] = sockopt
    else:
        _apply_tcp_sockopt(stream_settings, dialer_proxy=dialer_proxy)

    return stream_settings


def _build_vless_outbound(
    tag: str,
    node_dict: dict[str, Any],
    dialer_proxy: str | None = None,
) -> dict[str, Any]:
    """Build a VLESS outbound object with optional ``streamSettings.sockopt.dialerProxy``."""
    host = str(node_dict.get("host") or "").strip()
    node_port = int(node_dict["port"])
    user_uuid = str(node_dict.get("uuid") or "").strip()
    extra = _parse_extra(node_dict)
    network = (str(node_dict.get("network") or "tcp").strip() or "tcp").lower()
    security = (str(node_dict.get("security") or "reality").strip() or "reality").lower()
    flow = str(node_dict.get("flow") or "").strip()

    user_obj: dict[str, Any] = {
        "id": user_uuid,
        "encryption": str(extra.get("encryption") or "none"),
    }
    if flow and network == "tcp" and security in ("reality", "tls"):
        user_obj["flow"] = flow

    stream_settings = _build_xray_stream_settings(
        node_dict,
        extra,
        default_network="tcp",
        default_security="reality",
        dialer_proxy=dialer_proxy,
    )

    return {
        "tag": tag,
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": host,
                    "port": node_port,
                    "users": [user_obj],
                }
            ]
        },
        "streamSettings": stream_settings,
    }


def _build_vmess_outbound(
    tag: str,
    node_dict: dict[str, Any],
    dialer_proxy: str | None = None,
) -> dict[str, Any]:
    """Build an Xray VMess outbound object."""
    host = str(node_dict.get("host") or "").strip()
    node_port = int(node_dict["port"])
    user_uuid = str(node_dict.get("uuid") or "").strip()
    extra = _parse_extra(node_dict)

    user_obj: dict[str, Any] = {
        "id": user_uuid,
        "security": str(extra.get("cipher") or "auto"),
    }
    alter_id = extra.get("alter_id")
    if isinstance(alter_id, int) and alter_id > 0:
        user_obj["alterId"] = alter_id

    stream_settings = _build_xray_stream_settings(
        node_dict,
        extra,
        default_network="tcp",
        default_security="none",
        dialer_proxy=dialer_proxy,
    )

    return {
        "tag": tag,
        "protocol": "vmess",
        "settings": {
            "vnext": [
                {
                    "address": host,
                    "port": node_port,
                    "users": [user_obj],
                }
            ]
        },
        "streamSettings": stream_settings,
    }


def _build_trojan_outbound(
    tag: str,
    node_dict: dict[str, Any],
    dialer_proxy: str | None = None,
) -> dict[str, Any]:
    """Build an Xray Trojan outbound object."""
    host = str(node_dict.get("host") or "").strip()
    node_port = int(node_dict["port"])
    extra = _parse_extra(node_dict)
    password = str(extra.get("password") or "")

    stream_settings = _build_xray_stream_settings(
        node_dict,
        extra,
        default_network="tcp",
        default_security="tls",
        dialer_proxy=dialer_proxy,
    )

    return {
        "tag": tag,
        "protocol": "trojan",
        "settings": {
            "servers": [
                {
                    "address": host,
                    "port": node_port,
                    "password": password,
                }
            ]
        },
        "streamSettings": stream_settings,
    }


def _build_shadowsocks_outbound(
    tag: str,
    node_dict: dict[str, Any],
    dialer_proxy: str | None = None,
) -> dict[str, Any]:
    """Build an Xray Shadowsocks (AEAD & SS-2022) outbound object."""
    host = str(node_dict.get("host") or "").strip()
    node_port = int(node_dict["port"])
    extra = _parse_extra(node_dict)

    outbound: dict[str, Any] = {
        "tag": tag,
        "protocol": "shadowsocks",
        "settings": {
            "servers": [
                {
                    "address": host,
                    "port": node_port,
                    "method": str(extra.get("method") or "aes-256-gcm"),
                    "password": str(extra.get("password") or ""),
                }
            ]
        },
    }
    stream_settings: dict[str, Any] = {}
    _apply_tcp_sockopt(stream_settings, dialer_proxy=dialer_proxy)
    outbound["streamSettings"] = stream_settings
    return outbound


def _build_hysteria2_outbound(
    tag: str,
    node_dict: dict[str, Any],
    dialer_proxy: str | None = None,
) -> dict[str, Any]:
    """Build an Xray 26.x native Hysteria2 outbound object."""
    host = str(node_dict.get("host") or "").strip()
    node_port = int(node_dict["port"])
    extra = _parse_extra(node_dict)
    password = str(extra.get("password") or "")
    sni = str(node_dict.get("sni") or host).strip()

    hy_settings: dict[str, Any] = {
        "version": 2,
        "auth": password,
    }
    if extra.get("port_hopping"):
        udphop: dict[str, Any] = {"port": str(extra["port_hopping"])}
        if extra.get("hop_interval"):
            udphop["interval"] = int(extra["hop_interval"])
        hy_settings["udphop"] = udphop
    if extra.get("up_mbps"):
        hy_settings["up"] = f"{int(extra['up_mbps'])} mbps"
    if extra.get("down_mbps"):
        hy_settings["down"] = f"{int(extra['down_mbps'])} mbps"

    tls_settings: dict[str, Any] = {
        "serverName": sni,
    }
    alpn = extra.get("alpn")
    if isinstance(alpn, list) and alpn:
        tls_settings["alpn"] = [str(a) for a in alpn if str(a).strip()]
    else:
        tls_settings["alpn"] = ["h3"]
    pin = _normalize_pin_sha256(extra.get("pin_sha256"))
    if pin:
        tls_settings["pinnedPeerCertSha256"] = pin

    stream_settings: dict[str, Any] = {
        "network": "hysteria",
        "hysteriaSettings": hy_settings,
        "security": "tls",
        "tlsSettings": tls_settings,
    }

    if str(extra.get("obfs") or "").lower() == "salamander" and extra.get("obfs_password"):
        stream_settings["finalmask"] = {
            "udp": [
                {
                    "type": "salamander",
                    "settings": {"password": str(extra["obfs_password"])},
                }
            ]
        }

    if dialer_proxy:
        stream_settings["sockopt"] = {"dialerProxy": dialer_proxy}

    return {
        "tag": tag,
        "protocol": "hysteria",
        "settings": {
            "version": 2,
            "address": host,
            "port": node_port,
        },
        "streamSettings": stream_settings,
    }


def _build_wireguard_outbound(
    tag: str,
    node_dict: dict[str, Any],
    dialer_proxy: str | None = None,
) -> dict[str, Any]:
    """Build an Xray WireGuard outbound object."""
    host = str(node_dict.get("host") or "").strip()
    node_port = int(node_dict["port"])
    extra = _parse_extra(node_dict)

    endpoint = f"[{host}]:{node_port}" if ":" in host else f"{host}:{node_port}"
    peer: dict[str, Any] = {
        "publicKey": str(extra.get("public_key") or node_dict.get("public_key") or ""),
        "endpoint": endpoint,
    }
    if extra.get("preshared_key"):
        peer["preSharedKey"] = str(extra["preshared_key"])

    addresses = extra.get("address")
    if not isinstance(addresses, list) or not addresses:
        addresses = ["10.0.0.2/32"]

    settings: dict[str, Any] = {
        "secretKey": str(extra.get("private_key") or ""),
        "address": [str(a) for a in addresses],
        "peers": [peer],
        "mtu": int(extra.get("mtu") or 1420),
    }
    reserved = extra.get("reserved")
    if isinstance(reserved, list) and reserved:
        settings["reserved"] = [int(x) for x in reserved]

    outbound: dict[str, Any] = {
        "tag": tag,
        "protocol": "wireguard",
        "settings": settings,
    }
    if dialer_proxy:
        outbound["streamSettings"] = {"sockopt": {"dialerProxy": dialer_proxy}}
    return outbound


def _build_socks_or_http_outbound(
    tag: str,
    node_dict: dict[str, Any],
    *,
    xray_protocol: str,
    dialer_proxy: str | None = None,
) -> dict[str, Any]:
    """Build an Xray ``socks`` or ``http`` outbound object."""
    host = str(node_dict.get("host") or "").strip()
    node_port = int(node_dict["port"])
    extra = _parse_extra(node_dict)

    server_obj: dict[str, Any] = {
        "address": host,
        "port": node_port,
    }
    username = str(extra.get("username") or "").strip()
    if username:
        server_obj["users"] = [
            {
                "user": username,
                "pass": str(extra.get("password") or ""),
            }
        ]

    outbound: dict[str, Any] = {
        "tag": tag,
        "protocol": xray_protocol,
        "settings": {"servers": [server_obj]},
    }

    tls_enabled = bool(extra.get("tls")) or str(node_dict.get("security") or "").lower() == "tls"
    stream_settings: dict[str, Any] = {}
    if tls_enabled:
        stream_settings["security"] = "tls"
        tls_settings: dict[str, Any] = {
            "serverName": str(node_dict.get("sni") or host),
        }
        pin = _normalize_pin_sha256(extra.get("pin_sha256"))
        if pin:
            tls_settings["pinnedPeerCertSha256"] = pin
        stream_settings["tlsSettings"] = tls_settings
    _apply_tcp_sockopt(stream_settings, dialer_proxy=dialer_proxy)
    if stream_settings:
        outbound["streamSettings"] = stream_settings

    return outbound


def _build_xray_outbound(
    tag: str,
    node_dict: dict[str, Any],
    dialer_proxy: str | None = None,
) -> dict[str, Any]:
    """Dispatch outbound construction for all Xray-native protocols."""
    protocol = str(node_dict.get("protocol") or "vless").strip().lower()
    if protocol == "vless":
        return _build_vless_outbound(tag, node_dict, dialer_proxy=dialer_proxy)
    if protocol == "vmess":
        return _build_vmess_outbound(tag, node_dict, dialer_proxy=dialer_proxy)
    if protocol == "trojan":
        return _build_trojan_outbound(tag, node_dict, dialer_proxy=dialer_proxy)
    if protocol == "shadowsocks":
        return _build_shadowsocks_outbound(tag, node_dict, dialer_proxy=dialer_proxy)
    if protocol == "hysteria2":
        return _build_hysteria2_outbound(tag, node_dict, dialer_proxy=dialer_proxy)
    if protocol == "wireguard":
        return _build_wireguard_outbound(tag, node_dict, dialer_proxy=dialer_proxy)
    if protocol == "socks5":
        return _build_socks_or_http_outbound(
            tag, node_dict, xray_protocol="socks", dialer_proxy=dialer_proxy
        )
    if protocol == "http":
        return _build_socks_or_http_outbound(
            tag, node_dict, xray_protocol="http", dialer_proxy=dialer_proxy
        )
    raise ValueError(f"Xray 不支持的协议: {protocol!r}")


# ----------------------------------------------------------------------
# Mihomo companion proxy builders (all 14 protocols for cross-chaining)
# ----------------------------------------------------------------------


def _apply_mihomo_transport(
    proxy: dict[str, Any],
    node_dict: dict[str, Any],
    extra: dict[str, Any],
) -> None:
    network = str(node_dict.get("network") or "tcp").strip().lower()
    if network in ("", "tcp", "udp", "hysteria"):
        return
    if network == "splithttp":
        network = "xhttp"
    proxy["network"] = network

    if network == "ws":
        ws_opts: dict[str, Any] = {"path": str(extra.get("ws_path") or "/")}
        if extra.get("ws_host"):
            ws_opts["headers"] = {"Host": str(extra["ws_host"])}
        proxy["ws-opts"] = ws_opts
    elif network == "grpc":
        proxy["grpc-opts"] = {
            "grpc-service-name": str(extra.get("grpc_service_name") or ""),
        }
    elif network in ("h2", "http"):
        h2_opts: dict[str, Any] = {"path": str(extra.get("http_path") or "/")}
        if extra.get("http_host"):
            h2_opts["host"] = [str(extra["http_host"])]
        proxy["h2-opts"] = h2_opts
    elif network == "httpupgrade":
        ws_opts = {"path": str(extra.get("httpupgrade_path") or "/")}
        if extra.get("httpupgrade_host"):
            ws_opts["headers"] = {"Host": str(extra["httpupgrade_host"])}
        proxy["ws-opts"] = ws_opts


def _build_mihomo_proxy(
    name: str,
    node_dict: dict[str, Any],
    dialer_proxy: str | None = None,
) -> dict[str, Any]:
    """Build a Clash Meta (Mihomo) proxy dict for any supported protocol."""
    protocol = str(node_dict.get("protocol") or "vless").strip().lower()
    host = str(node_dict.get("host") or "").strip()
    port = int(node_dict["port"])
    extra = _parse_extra(node_dict)
    sni = str(node_dict.get("sni") or "").strip()
    fingerprint = str(node_dict.get("fingerprint") or "chrome").strip()
    alpn = extra.get("alpn")
    allow_insecure = bool(extra.get("allow_insecure"))

    proxy: dict[str, Any] = {
        "name": name,
        "server": host,
        "port": port,
    }

    if protocol == "tuic":
        proxy["type"] = "tuic"
        proxy["uuid"] = str(node_dict.get("uuid") or "")
        proxy["password"] = str(extra.get("password") or "")
        proxy["congestion-controller"] = str(extra.get("congestion_control") or "bbr")
        proxy["udp-relay-mode"] = str(extra.get("udp_relay_mode") or "native")
        if sni:
            proxy["sni"] = sni
        if isinstance(alpn, list) and alpn:
            proxy["alpn"] = [str(a) for a in alpn]
        if allow_insecure:
            proxy["skip-cert-verify"] = True
        if extra.get("disable_sni"):
            proxy["disable-sni"] = True
        if extra.get("reduce_rtt"):
            proxy["reduce-rtt"] = True

    elif protocol == "anytls":
        proxy["type"] = "anytls"
        proxy["password"] = str(extra.get("password") or "")
        proxy["udp"] = True
        if sni:
            proxy["sni"] = sni
        if fingerprint:
            proxy["client-fingerprint"] = fingerprint
        if isinstance(alpn, list) and alpn:
            proxy["alpn"] = [str(a) for a in alpn]
        if allow_insecure:
            proxy["skip-cert-verify"] = True
        if extra.get("idle_session_check_interval") is not None:
            proxy["idle-session-check-interval"] = int(extra["idle_session_check_interval"])
        if extra.get("idle_session_timeout") is not None:
            proxy["idle-session-timeout"] = int(extra["idle_session_timeout"])
        if extra.get("min_idle_session") is not None:
            proxy["min-idle-session"] = int(extra["min_idle_session"])

    elif protocol == "hysteria":
        proxy["type"] = "hysteria"
        proxy["auth-str"] = str(extra.get("auth_str") or "")
        proxy["up"] = str(extra.get("up_mbps") or 50)
        proxy["down"] = str(extra.get("down_mbps") or 200)
        proxy["protocol"] = str(extra.get("protocol") or "udp")
        if extra.get("obfs"):
            proxy["obfs"] = str(extra["obfs"])
        if sni:
            proxy["sni"] = sni
        if isinstance(alpn, list) and alpn:
            proxy["alpn"] = [str(a) for a in alpn]
        if allow_insecure:
            proxy["skip-cert-verify"] = True

    elif protocol == "ssr":
        proxy["type"] = "ssr"
        proxy["cipher"] = str(extra.get("method") or "aes-256-cfb")
        proxy["password"] = str(extra.get("password") or "")
        proxy["protocol"] = str(extra.get("ssr_protocol") or "origin")
        if extra.get("ssr_protocol_param"):
            proxy["protocol-param"] = str(extra["ssr_protocol_param"])
        proxy["obfs"] = str(extra.get("obfs") or "plain")
        if extra.get("obfs_param"):
            proxy["obfs-param"] = str(extra["obfs_param"])
        proxy["udp"] = True

    elif protocol == "snell":
        proxy["type"] = "snell"
        proxy["psk"] = str(extra.get("psk") or "")
        proxy["version"] = int(extra.get("version") or 4)
        proxy["udp"] = True
        if extra.get("obfs_mode"):
            obfs_opts: dict[str, Any] = {"mode": str(extra["obfs_mode"])}
            if extra.get("obfs_host"):
                obfs_opts["host"] = str(extra["obfs_host"])
            proxy["obfs-opts"] = obfs_opts

    elif protocol == "ssh":
        proxy["type"] = "ssh"
        proxy["username"] = str(extra.get("username") or "")
        if extra.get("password"):
            proxy["password"] = str(extra["password"])
        if extra.get("private_key"):
            proxy["private-key"] = str(extra["private_key"])
        if extra.get("private_key_passphrase"):
            proxy["private-key-passphrase"] = str(extra["private_key_passphrase"])

    elif protocol == "vless":
        proxy["type"] = "vless"
        proxy["uuid"] = str(node_dict.get("uuid") or "")
        proxy["udp"] = True
        security = str(node_dict.get("security") or "reality").lower()
        if security in ("reality", "tls"):
            proxy["tls"] = True
        if sni:
            proxy["servername"] = sni
        if fingerprint:
            proxy["client-fingerprint"] = fingerprint
        if node_dict.get("flow"):
            proxy["flow"] = str(node_dict["flow"])
        if security == "reality":
            reality_opts: dict[str, Any] = {
                "public-key": str(node_dict.get("public_key") or ""),
            }
            if node_dict.get("short_id"):
                reality_opts["short-id"] = str(node_dict["short_id"])
            proxy["reality-opts"] = reality_opts
        if allow_insecure:
            proxy["skip-cert-verify"] = True
        _apply_mihomo_transport(proxy, node_dict, extra)

    elif protocol == "vmess":
        proxy["type"] = "vmess"
        proxy["uuid"] = str(node_dict.get("uuid") or "")
        proxy["alterId"] = int(extra.get("alter_id") or 0)
        proxy["cipher"] = str(extra.get("cipher") or "auto")
        proxy["udp"] = True
        if str(node_dict.get("security") or "none").lower() == "tls":
            proxy["tls"] = True
            if sni:
                proxy["servername"] = sni
            if allow_insecure:
                proxy["skip-cert-verify"] = True
        _apply_mihomo_transport(proxy, node_dict, extra)

    elif protocol == "trojan":
        proxy["type"] = "trojan"
        proxy["password"] = str(extra.get("password") or "")
        proxy["udp"] = True
        if sni:
            proxy["sni"] = sni
        if fingerprint:
            proxy["client-fingerprint"] = fingerprint
        if isinstance(alpn, list) and alpn:
            proxy["alpn"] = [str(a) for a in alpn]
        if allow_insecure:
            proxy["skip-cert-verify"] = True
        _apply_mihomo_transport(proxy, node_dict, extra)

    elif protocol == "shadowsocks":
        proxy["type"] = "ss"
        proxy["cipher"] = str(extra.get("method") or "aes-256-gcm")
        proxy["password"] = str(extra.get("password") or "")
        proxy["udp"] = True
        if extra.get("plugin"):
            proxy["plugin"] = str(extra["plugin"])
        if isinstance(extra.get("plugin_opts"), dict) and extra["plugin_opts"]:
            proxy["plugin-opts"] = dict(extra["plugin_opts"])

    elif protocol == "hysteria2":
        proxy["type"] = "hysteria2"
        proxy["password"] = str(extra.get("password") or "")
        if sni:
            proxy["sni"] = sni
        if extra.get("obfs"):
            proxy["obfs"] = str(extra["obfs"])
        if extra.get("obfs_password"):
            proxy["obfs-password"] = str(extra["obfs_password"])
        if extra.get("port_hopping"):
            proxy["ports"] = str(extra["port_hopping"])
        if extra.get("up_mbps"):
            proxy["up"] = f"{int(extra['up_mbps'])} Mbps"
        if extra.get("down_mbps"):
            proxy["down"] = f"{int(extra['down_mbps'])} Mbps"
        if isinstance(alpn, list) and alpn:
            proxy["alpn"] = [str(a) for a in alpn]
        if allow_insecure:
            proxy["skip-cert-verify"] = True

    elif protocol == "wireguard":
        proxy["type"] = "wireguard"
        proxy["private-key"] = str(extra.get("private_key") or "")
        proxy["public-key"] = str(extra.get("public_key") or node_dict.get("public_key") or "")
        proxy["udp"] = True
        addrs = extra.get("address") if isinstance(extra.get("address"), list) else ["10.0.0.2/32"]
        for addr in addrs:
            ip_only = str(addr).split("/", 1)[0]
            if ":" in ip_only:
                proxy["ipv6"] = ip_only
            elif "ip" not in proxy:
                proxy["ip"] = ip_only
        if "ip" not in proxy:
            proxy["ip"] = "10.0.0.2"
        if extra.get("preshared_key"):
            proxy["pre-shared-key"] = str(extra["preshared_key"])
        if extra.get("mtu"):
            proxy["mtu"] = int(extra["mtu"])
        if isinstance(extra.get("reserved"), list) and extra["reserved"]:
            proxy["reserved"] = [int(x) for x in extra["reserved"]]

    elif protocol == "socks5":
        proxy["type"] = "socks5"
        proxy["udp"] = True
        if extra.get("username"):
            proxy["username"] = str(extra["username"])
        if extra.get("password"):
            proxy["password"] = str(extra["password"])
        if extra.get("tls") or str(node_dict.get("security") or "").lower() == "tls":
            proxy["tls"] = True
        if allow_insecure:
            proxy["skip-cert-verify"] = True

    elif protocol == "http":
        proxy["type"] = "http"
        if extra.get("username"):
            proxy["username"] = str(extra["username"])
        if extra.get("password"):
            proxy["password"] = str(extra["password"])
        if extra.get("tls") or str(node_dict.get("security") or "").lower() == "tls":
            proxy["tls"] = True
            if sni:
                proxy["sni"] = sni
        if allow_insecure:
            proxy["skip-cert-verify"] = True

    else:
        raise ValueError(f"Mihomo 不支持的协议: {protocol!r}")

    if dialer_proxy:
        proxy["dialer-proxy"] = dialer_proxy

    return proxy


# ----------------------------------------------------------------------
# Dual-Engine Gateway Manager
# ----------------------------------------------------------------------


class XrayManager:
    """Builds anti-leak Xray + Mihomo configs and manages both gateway processes."""

    def __init__(
        self,
        xray_exe: str | Path,
        vault_root: str | Path,
        mihomo_exe: str | Path | None = None,
    ) -> None:
        self.xray_exe = Path(xray_exe)
        default_mihomo_name = "mihomo.exe" if os.name == "nt" else "mihomo"
        self.mihomo_exe = (
            Path(mihomo_exe)
            if mihomo_exe is not None
            else (self.xray_exe.parent / default_mihomo_name)
        )
        self.vault_root = Path(vault_root)
        self.config_path = self.vault_root / "xray_config.json"
        self.mihomo_config_path = self.vault_root / "mihomo_config.yaml"
        self.logs_dir = self.vault_root / "logs"
        self.access_log_path = self.logs_dir / "xray_access.log"
        self.error_log_path = self.logs_dir / "xray_error.log"
        self.stderr_log_path = self.logs_dir / "xray_stderr.log"
        self.mihomo_stderr_log_path = self.logs_dir / "mihomo_stderr.log"

        self._lock = threading.RLock()
        self._process: subprocess.Popen[bytes] | None = None
        self._stderr_file: Any = None
        self._inbound_count: int = 0
        self._last_error: str | None = None

        self._mihomo_process: subprocess.Popen[bytes] | None = None
        self._mihomo_stderr_file: Any = None
        self._mihomo_inbound_count: int = 0
        self._mihomo_last_error: str | None = None

    def build_config(self, bound_entries: list[dict[str, Any]]) -> dict[str, Any]:
        """Build a strict anti-leak Xray configuration dictionary.

        Only includes entries handled by the Xray engine (entries whose landing
        or relay node requires Mihomo are automatically routed to
        :meth:`build_mihomo_config`).

        Rules enforced:
        - ``outbounds[0]`` is ALWAYS ``{"tag": "block", "protocol": "blackhole"}``.
        - Each bound entry generates a loopback SOCKS5 inbound ``in-{code}`` with
          ``"auth": "noauth"`` and ``"udp": true``.
        - Supports direct, relay -> landing, landing -> residential SOCKS5,
          and full 3-hop chaining across ALL Xray-native protocols.
        - ``routing.domainStrategy`` is fixed to ``"AsIs"`` with exact 1-to-1
          ``inboundTag`` -> ``outboundTag`` rules and zero split-routing.
        """
        inbounds: list[dict[str, Any]] = []
        outbounds: list[dict[str, Any]] = [
            {"tag": "block", "protocol": "blackhole"}
        ]
        rules: list[dict[str, Any]] = []

        for entry in bound_entries:
            if get_entry_engine(entry) != "xray":
                continue

            code = str(entry.get("code") or "").strip()
            local_port = entry.get("local_port")
            is_direct = str(entry.get("protocol") or "").strip().lower() == "direct"
            if not code or local_port is None or (not is_direct and not _is_valid_node_dict(entry)):
                continue

            in_tag = f"in-{code}"
            inbounds.append(
                {
                    "tag": in_tag,
                    "listen": "127.0.0.1",
                    "port": int(local_port),
                    "protocol": "socks",
                    "settings": {
                        "auth": "noauth",
                        "udp": True,
                    },
                }
            )

            if is_direct:
                out_tag = f"out-{code}-direct"
                outbounds.append({"tag": out_tag, "protocol": "freedom", "settings": {}})
                rules.append(
                    {
                        "type": "field",
                        "inboundTag": [in_tag],
                        "outboundTag": out_tag,
                    }
                )
                continue

            landing_dialer: str | None = None
            relay_node = entry.get("relay_node")
            if isinstance(relay_node, dict) and _is_valid_node_dict(relay_node):
                relay_tag = f"out-{code}-relay"
                outbounds.append(
                    _build_xray_outbound(relay_tag, relay_node, dialer_proxy=None)
                )
                landing_dialer = relay_tag

            chain_socks = _parse_chain_socks(entry.get("chain_socks_json"))
            if chain_socks is not None:
                entry_proto = str(entry.get("protocol") or "vless").strip().lower()
                landing_tag = f"out-{code}-vless" if entry_proto == "vless" else f"out-{code}-node"
                res_tag = f"out-{code}-res"

                landing_outbound = _build_xray_outbound(
                    landing_tag,
                    entry,
                    dialer_proxy=landing_dialer,
                )

                server_obj: dict[str, Any] = {
                    "address": chain_socks["address"],
                    "port": chain_socks["port"],
                }
                if chain_socks["users"]:
                    server_obj["users"] = chain_socks["users"]

                res_stream_settings: dict[str, Any] = {}
                _apply_tcp_sockopt(res_stream_settings, dialer_proxy=landing_tag)
                res_outbound = {
                    "tag": res_tag,
                    "protocol": "socks",
                    "settings": {
                        "servers": [server_obj],
                    },
                    "streamSettings": res_stream_settings,
                }

                outbounds.append(landing_outbound)
                outbounds.append(res_outbound)
                target_out_tag = res_tag
            else:
                out_tag = f"out-{code}"
                landing_outbound = _build_xray_outbound(
                    out_tag,
                    entry,
                    dialer_proxy=landing_dialer,
                )
                outbounds.append(landing_outbound)
                target_out_tag = out_tag

            rules.append(
                {
                    "type": "field",
                    "inboundTag": [in_tag],
                    "outboundTag": target_out_tag,
                }
            )

        config: dict[str, Any] = {
            "log": {
                "loglevel": "warning",
                "access": self.access_log_path.as_posix(),
                "error": self.error_log_path.as_posix(),
            },
            "inbounds": inbounds,
            "outbounds": outbounds,
            "routing": {
                "domainStrategy": "AsIs",
                "rules": rules,
            },
        }

        # Enforce critical security invariants before returning
        assert config["outbounds"][0] == {"tag": "block", "protocol": "blackhole"}
        assert config["routing"]["domainStrategy"] == "AsIs"
        return config

    def build_mihomo_config(self, bound_entries: list[dict[str, Any]]) -> dict[str, Any]:
        """Build a strict anti-leak Mihomo companion YAML configuration dict.

        Security invariants enforced unconditionally:
        - Every listener binds exclusively to ``127.0.0.1`` with ``type: socks``,
          ``udp: true``, and strict 1-to-1 ``proxy:`` binding.
        - Global ``rules`` is unconditionally ``["MATCH,REJECT"]``.
        """
        listeners: list[dict[str, Any]] = []
        proxies: list[dict[str, Any]] = []

        for entry in bound_entries:
            if get_entry_engine(entry) != "mihomo":
                continue

            code = str(entry.get("code") or "").strip()
            local_port = entry.get("local_port")
            if not code or local_port is None or not _is_valid_node_dict(entry):
                continue

            landing_dialer: str | None = None
            relay_node = entry.get("relay_node")
            if isinstance(relay_node, dict) and _is_valid_node_dict(relay_node):
                relay_tag = f"out-{code}-relay"
                proxies.append(
                    _build_mihomo_proxy(relay_tag, relay_node, dialer_proxy=None)
                )
                landing_dialer = relay_tag

            chain_socks = _parse_chain_socks(entry.get("chain_socks_json"))
            if chain_socks is not None:
                landing_tag = f"out-{code}-node"
                res_tag = f"out-{code}-res"

                proxies.append(
                    _build_mihomo_proxy(landing_tag, entry, dialer_proxy=landing_dialer)
                )

                res_proxy: dict[str, Any] = {
                    "name": res_tag,
                    "type": "socks5",
                    "server": chain_socks["address"],
                    "port": chain_socks["port"],
                    "udp": True,
                    "dialer-proxy": landing_tag,
                }
                if chain_socks["users"]:
                    res_proxy["username"] = chain_socks["users"][0]["user"]
                    res_proxy["password"] = chain_socks["users"][0]["pass"]
                proxies.append(res_proxy)
                target_out_tag = res_tag
            else:
                out_tag = f"out-{code}"
                proxies.append(
                    _build_mihomo_proxy(out_tag, entry, dialer_proxy=landing_dialer)
                )
                target_out_tag = out_tag

            listeners.append(
                {
                    "name": f"in-{code}",
                    "type": "socks",
                    "port": int(local_port),
                    "listen": "127.0.0.1",
                    "udp": True,
                    "proxy": target_out_tag,
                }
            )

        config: dict[str, Any] = {
            "log-level": "warning",
            "mode": "rule",
            "allow-lan": False,
            "ipv6": True,
            "listeners": listeners,
            "proxies": proxies,
            "rules": ["MATCH,REJECT"],
        }

        # Enforce critical anti-leak invariants before returning
        assert config["rules"] == ["MATCH,REJECT"]
        for lst in config["listeners"]:
            assert lst["listen"] == "127.0.0.1"
            assert lst["type"] == "socks"
            assert lst["udp"] is True
        return config

    def write_config(self, config: dict[str, Any]) -> Path:
        """Atomically write ``config`` to ``{vault_root}/xray_config.json``."""
        self.vault_root.mkdir(parents=True, exist_ok=True)
        self.logs_dir.mkdir(parents=True, exist_ok=True)

        tmp_path = self.vault_root / f".xray_config.json.{os.getpid()}.tmp"
        serialized = json.dumps(config, ensure_ascii=False, indent=2)
        try:
            with open(tmp_path, "w", encoding="utf-8") as fh:
                fh.write(serialized)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, self.config_path)
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
        return self.config_path

    def write_mihomo_config(self, config: dict[str, Any]) -> Path:
        """Atomically write ``config`` to ``{vault_root}/mihomo_config.yaml``."""
        self.vault_root.mkdir(parents=True, exist_ok=True)
        self.logs_dir.mkdir(parents=True, exist_ok=True)

        tmp_path = self.vault_root / f".mihomo_config.yaml.{os.getpid()}.tmp"
        serialized = yaml.safe_dump(config, allow_unicode=True, sort_keys=False)
        try:
            with open(tmp_path, "w", encoding="utf-8") as fh:
                fh.write(serialized)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, self.mihomo_config_path)
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
        return self.mihomo_config_path

    def _is_process_running(self) -> bool:
        return self._process is not None and self._process.poll() is None

    def _is_mihomo_running(self) -> bool:
        return self._mihomo_process is not None and self._mihomo_process.poll() is None

    def _close_stderr_file(self) -> None:
        if self._stderr_file is not None:
            try:
                self._stderr_file.close()
            except OSError:
                pass
            self._stderr_file = None

    def _close_mihomo_stderr_file(self) -> None:
        if self._mihomo_stderr_file is not None:
            try:
                self._mihomo_stderr_file.close()
            except OSError:
                pass
            self._mihomo_stderr_file = None

    def _read_log_tail(self, path: Path, max_bytes: int = 2048) -> str:
        if not path.is_file():
            return ""
        try:
            raw = path.read_bytes()
            return raw[-max_bytes:].decode("utf-8", errors="replace").strip()
        except OSError:
            return ""

    def _read_stderr_tail(self, max_bytes: int = 2048) -> str:
        return self._read_log_tail(self.stderr_log_path, max_bytes=max_bytes)

    def _terminate_process(self, proc: subprocess.Popen[bytes] | None) -> None:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                    proc.wait(timeout=3.0)
                except OSError:
                    pass
            except OSError:
                pass
            time.sleep(0.08)

    @staticmethod
    def _ensure_executable(exe_path: Path) -> None:
        if os.name != "nt" and exe_path.is_file():
            if os.uname().sysname == "Darwin":
                try:
                    subprocess.run(
                        ["xattr", "-d", "com.apple.quarantine", str(exe_path)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=3.0,
                        check=False,
                    )
                except Exception:
                    pass
            if not os.access(exe_path, os.X_OK):
                os.chmod(exe_path, exe_path.stat().st_mode | 0o755)

    def _start_xray(self, xray_config: dict[str, Any]) -> None:
        self.write_config(xray_config)
        self._inbound_count = len(xray_config["inbounds"])

        if not self.xray_exe.is_file():
            self._last_error = f"未找到 Xray 可执行文件: {self.xray_exe}"
            return

        creationflags = _CREATE_NO_WINDOW if os.name == "nt" else 0
        try:
            self._ensure_executable(self.xray_exe)
            self._stderr_file = open(self.stderr_log_path, "wb")
            proc = subprocess.Popen(
                [str(self.xray_exe), "run", "-c", str(self.config_path)],
                cwd=str(self.xray_exe.parent),
                stdout=self._stderr_file,
                stderr=subprocess.STDOUT,
                creationflags=creationflags,
            )
        except OSError as exc:
            self._close_stderr_file()
            self._process = None
            self._last_error = f"启动 Xray 失败: {exc}"
            return

        time.sleep(0.2)
        exit_code = proc.poll()
        if exit_code is not None:
            self._close_stderr_file()
            self._process = None
            detail = self._read_stderr_tail()
            self._last_error = (
                f"Xray 进程立即退出 (code={exit_code})"
                + (f": {detail}" if detail else "")
            )
            return

        self._process = proc
        self._last_error = None

    def _start_mihomo(self, mihomo_config: dict[str, Any]) -> None:
        listeners_count = len(mihomo_config["listeners"])
        self._mihomo_inbound_count = listeners_count
        if listeners_count == 0:
            self._mihomo_last_error = None
            return

        self.write_mihomo_config(mihomo_config)

        if not self.mihomo_exe.is_file():
            self._mihomo_last_error = f"未找到 Mihomo 可执行文件: {self.mihomo_exe}"
            return

        creationflags = _CREATE_NO_WINDOW if os.name == "nt" else 0
        try:
            self._ensure_executable(self.mihomo_exe)
            self._mihomo_stderr_file = open(self.mihomo_stderr_log_path, "wb")
            proc = subprocess.Popen(
                [
                    str(self.mihomo_exe),
                    "-d",
                    str(self.vault_root),
                    "-f",
                    str(self.mihomo_config_path),
                ],
                cwd=str(self.mihomo_exe.parent),
                stdout=self._mihomo_stderr_file,
                stderr=subprocess.STDOUT,
                creationflags=creationflags,
            )
        except OSError as exc:
            self._close_mihomo_stderr_file()
            self._mihomo_process = None
            self._mihomo_last_error = f"启动 Mihomo 失败: {exc}"
            return

        time.sleep(0.2)
        exit_code = proc.poll()
        if exit_code is not None:
            self._close_mihomo_stderr_file()
            self._mihomo_process = None
            detail = self._read_log_tail(self.mihomo_stderr_log_path)
            self._mihomo_last_error = (
                f"Mihomo 进程立即退出 (code={exit_code})"
                + (f": {detail}" if detail else "")
            )
            return

        self._mihomo_process = proc
        self._mihomo_last_error = None

    def start(self, bound_entries: list[dict[str, Any]]) -> dict[str, Any]:
        """Generate configs, write atomically, and launch Xray (+ on-demand Mihomo)."""
        with self._lock:
            if self._is_process_running() or self._is_mihomo_running():
                self.stop()

            xray_config = self.build_config(bound_entries)
            mihomo_config = self.build_mihomo_config(bound_entries)

            self._start_xray(xray_config)
            self._start_mihomo(mihomo_config)
            return self.status()

    def reload(self, bound_entries: list[dict[str, Any]]) -> dict[str, Any]:
        """Regenerate gateway configs and restart Xray (+ on-demand Mihomo) cleanly."""
        with self._lock:
            self.stop()
            return self.start(bound_entries)

    def stop(self) -> None:
        """Stop both managed Xray and Mihomo subprocesses gracefully."""
        with self._lock:
            self._terminate_process(self._process)
            self._process = None
            self._close_stderr_file()

            self._terminate_process(self._mihomo_process)
            self._mihomo_process = None
            self._close_mihomo_stderr_file()

    def mihomo_status(self) -> dict[str, Any]:
        """Return current Mihomo companion runtime status snapshot."""
        with self._lock:
            running = self._is_mihomo_running()
            if not running and self._mihomo_process is not None:
                self._mihomo_process = None
                self._close_mihomo_stderr_file()
            return {
                "running": running,
                "pid": (
                    self._mihomo_process.pid
                    if running and self._mihomo_process is not None
                    else None
                ),
                "config_path": str(self.mihomo_config_path),
                "inbound_count": self._mihomo_inbound_count,
                "binary_exists": self.mihomo_exe.is_file(),
                "last_error": self._mihomo_last_error,
            }

    def status(self) -> dict[str, Any]:
        """Return current Xray + Mihomo gateway runtime status snapshot."""
        with self._lock:
            running = self._is_process_running()
            if not running and self._process is not None:
                self._process = None
                self._close_stderr_file()
            mihomo = self.mihomo_status()
            return {
                "running": running,
                "pid": self._process.pid if running and self._process is not None else None,
                "config_path": str(self.config_path),
                "inbound_count": self._inbound_count,
                "binary_exists": self.xray_exe.is_file(),
                "last_error": self._last_error,
                "mihomo": mihomo,
                "total_inbound_count": self._inbound_count + mihomo["inbound_count"],
            }

    def read_access_logs(
        self,
        *,
        profile_code: str = "",
        keyword: str = "",
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """Read and filter Xray access logs by ``profile_code`` and ``keyword``."""
        if not self.access_log_path.is_file():
            return []

        max_items = max(1, int(limit))
        code_filter = (profile_code or "").strip().lower()
        if code_filter.startswith("in-"):
            code_tag = code_filter
            code_plain = code_filter[3:]
        else:
            code_tag = f"in-{code_filter}" if code_filter else ""
            code_plain = code_filter

        kw_filter = (keyword or "").strip().lower()
        results: deque[dict[str, Any]] = deque(maxlen=max_items)

        try:
            with open(self.access_log_path, "r", encoding="utf-8", errors="replace") as fh:
                for raw_line in fh:
                    line = raw_line.strip()
                    if not line:
                        continue
                    line_lower = line.lower()

                    match = _ACCESS_LOG_RE.match(line)
                    if match:
                        inbound_tag = match.group("inbound") or ""
                        outbound_tag = match.group("outbound") or ""
                        entry = {
                            "timestamp": match.group("timestamp") or "",
                            "source": match.group("source") or "",
                            "status": match.group("status") or "",
                            "target": match.group("target") or "",
                            "inbound_tag": inbound_tag,
                            "outbound_tag": outbound_tag,
                            "raw": line,
                        }
                    else:
                        inbound_tag = ""
                        entry = {
                            "timestamp": "",
                            "source": "",
                            "status": "",
                            "target": "",
                            "inbound_tag": "",
                            "outbound_tag": "",
                            "raw": line,
                        }

                    if code_filter:
                        inbound_lower = inbound_tag.lower()
                        tag_matched = (
                            (code_tag in line_lower)
                            or (inbound_lower == code_tag)
                            or (code_plain.isdigit() and f":{code_plain}" in line_lower)
                        )
                        if not tag_matched:
                            continue

                    if kw_filter and kw_filter not in line_lower:
                        continue

                    results.append(entry)
        except OSError:
            return []

        return list(results)


__all__ = [
    "XRAY_PROTOCOLS",
    "MIHOMO_ONLY_PROTOCOLS",
    "get_node_engine",
    "get_entry_engine",
    "is_port_available",
    "allocate_port",
    "XrayManager",
]
