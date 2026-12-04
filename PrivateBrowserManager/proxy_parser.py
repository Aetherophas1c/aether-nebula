"""Universal multi-protocol proxy parser and subscription fetcher for Nebula v1.1.0.

Supports all V2Ray (v2rayN), Clash (Clash Verge / Mihomo), and legacy protocols:
- Xray-native (engine="xray"):
  vless, vmess, trojan, shadowsocks (SIP002 / Legacy / SS-2022),
  hysteria2, wireguard, socks5 (URI + legacy shorthands), http/https
- Mihomo companion (engine="mihomo"):
  tuic, anytls, hysteria (v1), ssr, snell, ssh

Also supports Clash YAML, SIP008 / sing-box / array JSON, raw Base64
subscription blobs, manual form node building, and HTTP(S) subscription fetching
(direct or via local loopback SOCKS5 proxy).
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
import ipaddress
import json
import re
from typing import Any
from urllib.parse import quote, unquote, urlencode, urlsplit
import uuid as uuid_lib

import httpx
import yaml


class ProxyParseError(ValueError):
    """Raised when a proxy URI, config block, or manual payload is invalid."""


@dataclass
class ParsedProxyNode:
    """Normalized multi-protocol proxy node ready for VaultDB persistence."""

    name: str
    raw_uri: str
    protocol: str
    host: str
    port: int
    uuid: str = ""
    flow: str = ""
    sni: str = ""
    public_key: str = ""
    short_id: str = ""
    spider_x: str = "/"
    fingerprint: str = "chrome"
    network: str = "tcp"
    security: str = "none"
    extra_json: str = "{}"

    def to_dict(self) -> dict[str, Any]:
        """Convert this node into a plain dictionary suitable for VaultDB."""
        return asdict(self)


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

SUPPORTED_PROTOCOLS: list[dict[str, Any]] = [
    {
        "code": "vless",
        "label": "VLESS",
        "schemes": ["vless://"],
        "clash_type": "vless",
        "engine": "xray",
        "category": "v2ray",
    },
    {
        "code": "vmess",
        "label": "VMess",
        "schemes": ["vmess://"],
        "clash_type": "vmess",
        "engine": "xray",
        "category": "v2ray",
    },
    {
        "code": "trojan",
        "label": "Trojan",
        "schemes": ["trojan://"],
        "clash_type": "trojan",
        "engine": "xray",
        "category": "v2ray",
    },
    {
        "code": "shadowsocks",
        "label": "Shadowsocks",
        "schemes": ["ss://"],
        "clash_type": "ss",
        "engine": "xray",
        "category": "v2ray",
    },
    {
        "code": "hysteria2",
        "label": "Hysteria2",
        "schemes": ["hy2://", "hysteria2://"],
        "clash_type": "hysteria2",
        "engine": "xray",
        "category": "clash",
    },
    {
        "code": "wireguard",
        "label": "WireGuard",
        "schemes": ["wireguard://", "wg://"],
        "clash_type": "wireguard",
        "engine": "xray",
        "category": "clash",
    },
    {
        "code": "socks5",
        "label": "SOCKS5",
        "schemes": ["socks5://", "socks://", "socks5h://"],
        "clash_type": "socks5",
        "engine": "xray",
        "category": "legacy",
    },
    {
        "code": "http",
        "label": "HTTP / HTTPS",
        "schemes": ["http://", "https://"],
        "clash_type": "http",
        "engine": "xray",
        "category": "legacy",
    },
    {
        "code": "tuic",
        "label": "TUIC",
        "schemes": ["tuic://"],
        "clash_type": "tuic",
        "engine": "mihomo",
        "category": "clash",
    },
    {
        "code": "anytls",
        "label": "AnyTLS",
        "schemes": ["anytls://"],
        "clash_type": "anytls",
        "engine": "mihomo",
        "category": "clash",
    },
    {
        "code": "hysteria",
        "label": "Hysteria v1",
        "schemes": ["hysteria://", "hy://"],
        "clash_type": "hysteria",
        "engine": "mihomo",
        "category": "clash",
    },
    {
        "code": "ssr",
        "label": "ShadowsocksR",
        "schemes": ["ssr://"],
        "clash_type": "ssr",
        "engine": "mihomo",
        "category": "v2ray",
    },
    {
        "code": "snell",
        "label": "Snell",
        "schemes": [],
        "clash_type": "snell",
        "engine": "mihomo",
        "category": "clash",
    },
    {
        "code": "ssh",
        "label": "SSH",
        "schemes": ["ssh://"],
        "clash_type": "ssh",
        "engine": "mihomo",
        "category": "legacy",
    },
]

_PROTOCOL_ALIASES: dict[str, str] = {
    "vless": "vless",
    "vmess": "vmess",
    "trojan": "trojan",
    "ss": "shadowsocks",
    "shadowsocks": "shadowsocks",
    "hy2": "hysteria2",
    "hysteria2": "hysteria2",
    "wg": "wireguard",
    "wireguard": "wireguard",
    "socks": "socks5",
    "socks5": "socks5",
    "socks5h": "socks5",
    "http": "http",
    "https": "http",
    "tuic": "tuic",
    "anytls": "anytls",
    "hy": "hysteria",
    "hysteria": "hysteria",
    "hysteria1": "hysteria",
    "ssr": "ssr",
    "shadowsocksr": "ssr",
    "snell": "snell",
    "ssh": "ssh",
}

_ILLEGAL_HOST_CHARS = re.compile(r"[\s/\\@#?]")
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/_=-]+$")
_HOST_LIKE_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_KNOWN_SCHEMES_RE = re.compile(
    r"^(vless|vmess|trojan|ss|ssr|hy2|hysteria2|hy|hysteria|tuic|anytls|"
    r"wireguard|wg|socks|socks5|socks5h|http|https|ssh)://",
    re.IGNORECASE,
)


# ----------------------------------------------------------------------
# Low-level validation and decoding helpers
# ----------------------------------------------------------------------


def _b64_decode(raw: str) -> bytes:
    """Decode standard or URL-safe Base64, auto-padding missing ``=``."""
    cleaned = re.sub(r"\s+", "", raw or "")
    if not cleaned:
        raise ProxyParseError("Base64 内容为空")
    cleaned = cleaned.replace("-", "+").replace("_", "/")
    pad_len = (-len(cleaned)) % 4
    if pad_len:
        cleaned += "=" * pad_len
    try:
        return base64.b64decode(cleaned, validate=False)
    except Exception as exc:
        raise ProxyParseError(f"Base64 解码失败: {exc}") from exc


def _b64_decode_str(raw: str) -> str:
    data = _b64_decode(raw)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProxyParseError(f"Base64 内容不是有效的 UTF-8 文本: {exc}") from exc


def _b64_encode_str(text: str, *, urlsafe: bool = False, strip_pad: bool = False) -> str:
    raw = text.encode("utf-8")
    enc = base64.urlsafe_b64encode(raw) if urlsafe else base64.b64encode(raw)
    out = enc.decode("ascii")
    return out.rstrip("=") if strip_pad else out


def _parse_query_params(query: str) -> dict[str, str]:
    """Parse URL query parameters using percent-decoding without mutating ``+``."""
    params: dict[str, str] = {}
    if not query:
        return params
    for part in query.split("&"):
        if not part:
            continue
        if "=" in part:
            raw_key, raw_val = part.split("=", 1)
            key = unquote(raw_key).strip()
            val = unquote(raw_val).strip()
        else:
            key = unquote(part).strip()
            val = ""
        if key and key not in params:
            params[key] = val
    return params


def _qget(params: dict[str, str], *keys: str, default: str = "") -> str:
    """Case-insensitive lookup across candidate query parameter names."""
    for key in keys:
        if key in params and params[key] != "":
            return params[key]
    lower_map = {k.lower(): v for k, v in params.items()}
    for key in keys:
        val = lower_map.get(key.lower())
        if val is not None and val != "":
            return val
    return default


def _qhas(params: dict[str, str], *keys: str) -> bool:
    lower_keys = {k.lower() for k in params}
    return any(k.lower() in lower_keys for k in keys)


def _parse_bool(val: Any, default: bool = False) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val != 0
    if isinstance(val, str):
        s = val.strip().lower()
        if not s:
            return default
        if s in ("1", "true", "yes", "on", "y"):
            return True
        if s in ("0", "false", "no", "off", "n"):
            return False
    return default


def _parse_int(val: Any, default: int | None = None) -> int | None:
    if val is None or val == "":
        return default
    if isinstance(val, bool):
        return default
    if isinstance(val, (int, float)):
        return int(val)
    if isinstance(val, str):
        m = re.search(r"-?\d+", val.strip())
        if m:
            try:
                return int(m.group(0))
            except ValueError:
                return default
    return default


def _parse_alpn(val: Any) -> list[str]:
    if not val:
        return []
    if isinstance(val, list):
        return [str(x).strip() for x in val if str(x).strip()]
    if isinstance(val, str):
        return [item.strip() for item in val.split(",") if item.strip()]
    return []


def _parse_reserved(val: Any) -> list[int]:
    if not val:
        return []
    if isinstance(val, list):
        out: list[int] = []
        for item in val:
            num = _parse_int(item)
            if num is not None and 0 <= num <= 255:
                out.append(num)
        return out
    if isinstance(val, str):
        stripped = val.strip()
        if not stripped:
            return []
        if "," in stripped:
            parts = [p.strip() for p in stripped.split(",") if p.strip()]
            out = []
            for p in parts:
                num = _parse_int(p)
                if num is not None and 0 <= num <= 255:
                    out.append(num)
            return out
        # Base64-encoded 3-byte reserved field
        try:
            raw = _b64_decode(stripped)
            if len(raw) in (3, 4):
                return list(raw[:3])
        except ProxyParseError:
            pass
    return []


def _validate_uuid(raw_uuid: str, *, protocol: str = "vless") -> str:
    candidate = (raw_uuid or "").strip()
    if not candidate:
        raise ProxyParseError(f"{protocol.upper()} 节点缺少 UUID")
    try:
        uuid_lib.UUID(candidate)
    except ValueError as exc:
        raise ProxyParseError(f"无效的 UUID: {candidate!r}") from exc
    return candidate


def _validate_host(host: str | None) -> str:
    if not host or not str(host).strip():
        raise ProxyParseError("节点缺少服务器地址 (host)")
    cleaned = str(host).strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1].strip()
    if not cleaned:
        raise ProxyParseError("节点缺少服务器地址 (host)")
    if _ILLEGAL_HOST_CHARS.search(cleaned):
        raise ProxyParseError(f"服务器地址包含非法字符: {cleaned!r}")
    if ":" in cleaned:
        try:
            ipaddress.IPv6Address(cleaned)
        except ValueError as exc:
            raise ProxyParseError(f"无效的 IPv6 地址: {cleaned!r}") from exc
    return cleaned


def _validate_port(raw_port: Any) -> int:
    if raw_port is None or raw_port == "" or isinstance(raw_port, bool):
        raise ProxyParseError(f"无效的端口号: {raw_port!r}")
    try:
        port = int(str(raw_port).strip())
    except (TypeError, ValueError) as exc:
        raise ProxyParseError(f"无效的端口号: {raw_port!r}") from exc
    if not (1 <= port <= 65535):
        raise ProxyParseError(f"端口号超出有效范围 (1-65535): {port!r}")
    return port


def _format_host_port(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _split_host_port(hostport: str) -> tuple[str, int]:
    """Split ``host:port`` or ``[ipv6]:port`` cleanly."""
    s = (hostport or "").strip()
    if not s:
        raise ProxyParseError("缺少 host:port")
    if s.startswith("["):
        idx = s.rfind("]:")
        if idx == -1:
            raise ProxyParseError(f"无效的 IPv6 host:port: {s!r}")
        host = _validate_host(s[1:idx])
        port = _validate_port(s[idx + 2 :])
        return host, port
    if ":" not in s:
        raise ProxyParseError(f"缺少端口号: {s!r}")
    raw_host, raw_port = s.rsplit(":", 1)
    host = _validate_host(raw_host)
    port = _validate_port(raw_port)
    return host, port


def _split_netloc_userinfo_hostport(netloc: str) -> tuple[str, str]:
    """Split ``userinfo@host:port`` using the LAST ``@`` (passwords may contain ``@``)."""
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        return userinfo, hostport
    return "", netloc


def _dumps_extra(extra: dict[str, Any]) -> str:
    cleaned: dict[str, Any] = {}
    for k, v in extra.items():
        if v is None:
            continue
        if v == "" or v == [] or v == {}:
            continue
        cleaned[k] = v
    return json.dumps(cleaned, ensure_ascii=False, separators=(",", ":"))


def _extract_transport_extra(network: str, params: dict[str, str]) -> dict[str, Any]:
    """Extract normalized transport fields from query parameters."""
    extra: dict[str, Any] = {}
    net = (network or "tcp").lower()
    path = _qget(params, "path")
    host = _qget(params, "host")
    service_name = _qget(params, "serviceName", "service_name", "grpcServiceName")
    mode = _qget(params, "mode")
    header_type = _qget(params, "headerType", "header_type")
    seed = _qget(params, "seed")
    authority = _qget(params, "authority")

    if net == "ws":
        if path:
            extra["ws_path"] = path
        if host:
            extra["ws_host"] = host
    elif net == "grpc":
        if service_name or path:
            extra["grpc_service_name"] = service_name or path.lstrip("/")
        if mode:
            extra["grpc_mode"] = mode
        if authority:
            extra["grpc_authority"] = authority
    elif net in ("xhttp", "splithttp"):
        if path:
            extra["xhttp_path"] = path
        if host:
            extra["xhttp_host"] = host
        if mode:
            extra["xhttp_mode"] = mode
    elif net == "httpupgrade":
        if path:
            extra["httpupgrade_path"] = path
        if host:
            extra["httpupgrade_host"] = host
    elif net in ("http", "h2"):
        if path:
            extra["http_path"] = path
        if host:
            extra["http_host"] = host
    elif net == "kcp":
        if header_type:
            extra["kcp_header_type"] = header_type
        if seed:
            extra["kcp_seed"] = seed
    else:
        if header_type and header_type != "none":
            extra["header_type"] = header_type
        if path:
            extra["http_path"] = path
        if host:
            extra["http_host"] = host
    return extra


def _parse_plugin_string(plugin_raw: str) -> tuple[str, dict[str, Any]]:
    """Parse SIP002 ``plugin=name;opt1=val1;opt2=val2``."""
    raw = (plugin_raw or "").strip()
    if not raw:
        return "", {}
    parts = raw.split(";")
    plugin_name = parts[0].strip()
    opts: dict[str, Any] = {}
    for item in parts[1:]:
        item = item.strip()
        if not item:
            continue
        if "=" in item:
            k, v = item.split("=", 1)
            opts[k.strip()] = v.strip()
        else:
            opts[item] = True
    return plugin_name, opts


# ----------------------------------------------------------------------
# Individual protocol URI parsers
# ----------------------------------------------------------------------


def _parse_vless_uri(raw_uri: str) -> ParsedProxyNode:
    try:
        parts = urlsplit(raw_uri)
    except ValueError as exc:
        raise ProxyParseError(f"VLESS URI 格式无法解析: {exc}") from exc

    if "@" not in parts.netloc:
        raise ProxyParseError("VLESS URI 缺少 '@' 分隔符或 UUID")

    raw_userinfo, raw_hostport = _split_netloc_userinfo_hostport(parts.netloc)
    user_uuid = _validate_uuid(unquote(raw_userinfo), protocol="vless")
    host, port = _split_host_port(raw_hostport)
    params = _parse_query_params(parts.query)

    security = (_qget(params, "security") or "reality").lower()
    network = (_qget(params, "type", "network") or "tcp").lower()
    if network == "splithttp":
        network = "xhttp"

    if _qhas(params, "flow"):
        flow = _qget(params, "flow")
    elif network == "tcp" and security in ("reality", "tls"):
        flow = "xtls-rprx-vision"
    else:
        flow = ""

    sni = _qget(params, "sni", "serverName", "peer")
    public_key = _qget(params, "pbk", "publicKey")
    short_id = _qget(params, "sid", "shortId")
    spider_x = _qget(params, "spx", "spiderX") or "/"
    fingerprint = _qget(params, "fp", "fingerprint") or "chrome"

    extra: dict[str, Any] = _extract_transport_extra(network, params)
    encryption = _qget(params, "encryption") or "none"
    if encryption != "none":
        extra["encryption"] = encryption
    alpn = _parse_alpn(_qget(params, "alpn"))
    if alpn:
        extra["alpn"] = alpn
    if _parse_bool(_qget(params, "allowInsecure", "insecure", "skip-cert-verify")):
        extra["allow_insecure"] = True

    decoded_fragment = unquote(parts.fragment).strip() if parts.fragment else ""
    name = decoded_fragment or _format_host_port(host, port)

    return ParsedProxyNode(
        name=name,
        raw_uri=raw_uri,
        protocol="vless",
        host=host,
        port=port,
        uuid=user_uuid,
        flow=flow,
        sni=sni,
        public_key=public_key,
        short_id=short_id,
        spider_x=spider_x,
        fingerprint=fingerprint,
        network=network,
        security=security,
        extra_json=_dumps_extra(extra),
    )


def _parse_vmess_uri(raw_uri: str) -> ParsedProxyNode:
    body = raw_uri[len("vmess://") :]
    # Detect modern URI format (vmess://uuid@host:port?...) vs v2rayN Base64 JSON
    body_no_frag = body.split("#", 1)[0]
    if "@" in body_no_frag:
        try:
            parts = urlsplit(raw_uri)
        except ValueError as exc:
            raise ProxyParseError(f"VMess URI 格式无法解析: {exc}") from exc
        raw_userinfo, raw_hostport = _split_netloc_userinfo_hostport(parts.netloc)
        userinfo = unquote(raw_userinfo)
        cipher = "auto"
        if ":" in userinfo:
            left, right = userinfo.split(":", 1)
            # Some URIs encode cipher:uuid@host:port or uuid:alterId@host:port
            try:
                user_uuid = _validate_uuid(right, protocol="vmess")
                cipher = left.strip() or "auto"
            except ProxyParseError:
                user_uuid = _validate_uuid(left, protocol="vmess")
        else:
            user_uuid = _validate_uuid(userinfo, protocol="vmess")

        host, port = _split_host_port(raw_hostport)
        params = _parse_query_params(parts.query)
        network = (_qget(params, "type", "network", "net") or "tcp").lower()
        security = (_qget(params, "security", "tls") or "none").lower()
        if security in ("1", "true"):
            security = "tls"
        if security not in ("tls", "none"):
            security = "none"
        sni = _qget(params, "sni", "serverName", "peer")
        fingerprint = _qget(params, "fp", "fingerprint") or "chrome"
        cipher = _qget(params, "encryption", "scy", "cipher") or cipher
        alter_id = _parse_int(_qget(params, "aid", "alterId"), 0) or 0

        extra: dict[str, Any] = _extract_transport_extra(network, params)
        extra["cipher"] = cipher
        if alter_id > 0:
            extra["alter_id"] = alter_id
        alpn = _parse_alpn(_qget(params, "alpn"))
        if alpn:
            extra["alpn"] = alpn
        if _parse_bool(_qget(params, "allowInsecure", "insecure", "skip-cert-verify")):
            extra["allow_insecure"] = True

        decoded_fragment = unquote(parts.fragment).strip() if parts.fragment else ""
        name = decoded_fragment or _format_host_port(host, port)
        return ParsedProxyNode(
            name=name,
            raw_uri=raw_uri,
            protocol="vmess",
            host=host,
            port=port,
            uuid=user_uuid,
            sni=sni,
            fingerprint=fingerprint,
            network=network,
            security=security,
            extra_json=_dumps_extra(extra),
        )

    # Standard v2rayN Base64 JSON format
    decoded_text = _b64_decode_str(body_no_frag)
    try:
        obj = json.loads(decoded_text)
    except json.JSONDecodeError as exc:
        raise ProxyParseError(f"VMess Base64 JSON 解析失败: {exc}") from exc
    if not isinstance(obj, dict):
        raise ProxyParseError("VMess JSON 内容必须为对象")

    host = _validate_host(str(obj.get("add") or obj.get("host_ip") or ""))
    port = _validate_port(obj.get("port"))
    user_uuid = _validate_uuid(str(obj.get("id") or ""), protocol="vmess")
    name = str(obj.get("ps") or "").strip() or _format_host_port(host, port)
    alter_id = _parse_int(obj.get("aid"), 0) or 0
    cipher = str(obj.get("scy") or obj.get("security") or "auto").strip() or "auto"
    network = str(obj.get("net") or "tcp").strip().lower() or "tcp"
    header_type = str(obj.get("type") or "").strip()
    tls_flag = str(obj.get("tls") or "").strip().lower()
    security = "tls" if tls_flag in ("tls", "1", "true", "xtls") else "none"
    sni = str(obj.get("sni") or "").strip()
    ws_host = str(obj.get("host") or "").strip()
    if security == "tls" and not sni and ws_host:
        sni = ws_host.split(",")[0].strip()
    path = str(obj.get("path") or "").strip()
    fingerprint = str(obj.get("fp") or "chrome").strip() or "chrome"
    alpn = _parse_alpn(obj.get("alpn"))
    allow_insecure = _parse_bool(obj.get("allowInsecure") or obj.get("skip-cert-verify"))

    extra = {}
    extra["cipher"] = cipher
    if alter_id > 0:
        extra["alter_id"] = alter_id
    if network == "ws":
        if path:
            extra["ws_path"] = path
        if ws_host:
            extra["ws_host"] = ws_host
    elif network == "grpc":
        if path:
            extra["grpc_service_name"] = path.lstrip("/")
        if header_type and header_type != "none":
            extra["grpc_mode"] = header_type
    elif network in ("h2", "http"):
        if path:
            extra["http_path"] = path
        if ws_host:
            extra["http_host"] = ws_host
    elif network == "httpupgrade":
        if path:
            extra["httpupgrade_path"] = path
        if ws_host:
            extra["httpupgrade_host"] = ws_host
    elif network in ("xhttp", "splithttp"):
        network = "xhttp"
        if path:
            extra["xhttp_path"] = path
        if ws_host:
            extra["xhttp_host"] = ws_host
    elif network == "kcp":
        if header_type and header_type != "none":
            extra["kcp_header_type"] = header_type
        if path:
            extra["kcp_seed"] = path
    else:
        if header_type and header_type != "none":
            extra["header_type"] = header_type
        if path:
            extra["http_path"] = path
        if ws_host:
            extra["http_host"] = ws_host

    if alpn:
        extra["alpn"] = alpn
    if allow_insecure:
        extra["allow_insecure"] = True

    return ParsedProxyNode(
        name=name,
        raw_uri=raw_uri,
        protocol="vmess",
        host=host,
        port=port,
        uuid=user_uuid,
        sni=sni,
        fingerprint=fingerprint,
        network=network,
        security=security,
        extra_json=_dumps_extra(extra),
    )


def _parse_trojan_uri(raw_uri: str) -> ParsedProxyNode:
    try:
        parts = urlsplit(raw_uri)
    except ValueError as exc:
        raise ProxyParseError(f"Trojan URI 格式无法解析: {exc}") from exc

    if "@" not in parts.netloc:
        raise ProxyParseError("Trojan URI 缺少密码或 '@' 分隔符")

    raw_userinfo, raw_hostport = _split_netloc_userinfo_hostport(parts.netloc)
    password = unquote(raw_userinfo)
    if not password:
        raise ProxyParseError("Trojan URI 缺少密码")

    host, port = _split_host_port(raw_hostport)
    params = _parse_query_params(parts.query)

    network = (_qget(params, "type", "network") or "tcp").lower()
    if network == "splithttp":
        network = "xhttp"
    security = (_qget(params, "security") or "tls").lower()
    sni = _qget(params, "sni", "peer", "serverName") or host
    public_key = _qget(params, "pbk", "publicKey")
    short_id = _qget(params, "sid", "shortId")
    spider_x = _qget(params, "spx", "spiderX") or "/"
    fingerprint = _qget(params, "fp", "fingerprint") or "chrome"

    extra: dict[str, Any] = _extract_transport_extra(network, params)
    extra["password"] = password
    alpn = _parse_alpn(_qget(params, "alpn"))
    if alpn:
        extra["alpn"] = alpn
    if _parse_bool(_qget(params, "allowInsecure", "insecure", "skip-cert-verify")):
        extra["allow_insecure"] = True

    decoded_fragment = unquote(parts.fragment).strip() if parts.fragment else ""
    name = decoded_fragment or _format_host_port(host, port)

    return ParsedProxyNode(
        name=name,
        raw_uri=raw_uri,
        protocol="trojan",
        host=host,
        port=port,
        sni=sni,
        public_key=public_key,
        short_id=short_id,
        spider_x=spider_x,
        fingerprint=fingerprint,
        network=network,
        security=security,
        extra_json=_dumps_extra(extra),
    )


def _parse_shadowsocks_uri(raw_uri: str) -> ParsedProxyNode:
    body = raw_uri[len("ss://") :]
    fragment = ""
    if "#" in body:
        body, raw_frag = body.split("#", 1)
        fragment = unquote(raw_frag).strip()

    query_str = ""
    if "?" in body:
        body, query_str = body.split("?", 1)
    body = body.rstrip("/")

    params = _parse_query_params(query_str)

    if "@" in body:
        # SIP002 or plain method:password@host:port
        raw_userinfo, raw_hostport = _split_netloc_userinfo_hostport(body)
        host, port = _split_host_port(raw_hostport)
        userinfo_unquoted = unquote(raw_userinfo)
        if ":" in userinfo_unquoted:
            method, password = userinfo_unquoted.split(":", 1)
        else:
            decoded_ui = _b64_decode_str(raw_userinfo)
            if ":" not in decoded_ui:
                raise ProxyParseError("Shadowsocks userinfo 缺少 method:password 分隔符")
            method, password = decoded_ui.split(":", 1)
    else:
        # Legacy full-Base64: ss://base64(method:password@host:port)
        decoded_full = _b64_decode_str(body)
        if "?" in decoded_full and not query_str:
            decoded_full, extra_q = decoded_full.split("?", 1)
            params = _parse_query_params(extra_q)
        decoded_full = decoded_full.rstrip("/")
        if "@" not in decoded_full:
            raise ProxyParseError("Shadowsocks Legacy URI 解码后缺少 '@'")
        cred_part, raw_hostport = _split_netloc_userinfo_hostport(decoded_full)
        if ":" not in cred_part:
            raise ProxyParseError("Shadowsocks Legacy URI 缺少 method:password")
        method, password = cred_part.split(":", 1)
        host, port = _split_host_port(raw_hostport)

    method = method.strip()
    if not method:
        raise ProxyParseError("Shadowsocks 缺少加密方式 (method)")

    extra: dict[str, Any] = {
        "method": method,
        "password": password,
    }
    plugin_raw = _qget(params, "plugin")
    if plugin_raw:
        plugin_name, plugin_opts = _parse_plugin_string(plugin_raw)
        if plugin_name:
            extra["plugin"] = plugin_name
        if plugin_opts:
            extra["plugin_opts"] = plugin_opts
    if _parse_bool(_qget(params, "uot")):
        extra["uot"] = True

    name = fragment or _format_host_port(host, port)
    return ParsedProxyNode(
        name=name,
        raw_uri=raw_uri,
        protocol="shadowsocks",
        host=host,
        port=port,
        network="tcp",
        security="none",
        extra_json=_dumps_extra(extra),
    )


def _parse_hysteria2_uri(raw_uri: str) -> ParsedProxyNode:
    try:
        parts = urlsplit(raw_uri)
    except ValueError as exc:
        raise ProxyParseError(f"Hysteria2 URI 格式无法解析: {exc}") from exc

    raw_userinfo, raw_hostport = _split_netloc_userinfo_hostport(parts.netloc)
    password = unquote(raw_userinfo)
    host, port = _split_host_port(raw_hostport)
    params = _parse_query_params(parts.query)

    sni = _qget(params, "sni", "peer")
    extra: dict[str, Any] = {"password": password}
    obfs = _qget(params, "obfs")
    obfs_pw = _qget(params, "obfs-password", "obfs_password")
    if obfs and obfs.lower() != "none":
        extra["obfs"] = obfs.lower()
        if obfs_pw:
            extra["obfs_password"] = obfs_pw
    mport = _qget(params, "mport", "ports")
    if mport:
        extra["port_hopping"] = mport
    hop_interval = _parse_int(_qget(params, "hop-interval", "hop_interval"))
    if hop_interval:
        extra["hop_interval"] = hop_interval
    up_mbps = _parse_int(_qget(params, "upmbps", "up"))
    if up_mbps:
        extra["up_mbps"] = up_mbps
    down_mbps = _parse_int(_qget(params, "downmbps", "down"))
    if down_mbps:
        extra["down_mbps"] = down_mbps
    alpn = _parse_alpn(_qget(params, "alpn"))
    if alpn:
        extra["alpn"] = alpn
    if _parse_bool(_qget(params, "insecure", "allowInsecure", "skip-cert-verify")):
        extra["allow_insecure"] = True
    pin = _qget(params, "pinSHA256", "pin_sha256")
    if pin:
        extra["pin_sha256"] = pin

    decoded_fragment = unquote(parts.fragment).strip() if parts.fragment else ""
    name = decoded_fragment or _format_host_port(host, port)

    return ParsedProxyNode(
        name=name,
        raw_uri=raw_uri,
        protocol="hysteria2",
        host=host,
        port=port,
        sni=sni,
        network="hysteria",
        security="tls",
        extra_json=_dumps_extra(extra),
    )


def _parse_wireguard_uri(raw_uri: str) -> ParsedProxyNode:
    try:
        parts = urlsplit(raw_uri)
    except ValueError as exc:
        raise ProxyParseError(f"WireGuard URI 格式无法解析: {exc}") from exc

    raw_userinfo, raw_hostport = _split_netloc_userinfo_hostport(parts.netloc)
    private_key = unquote(raw_userinfo).strip()
    if not private_key:
        raise ProxyParseError("WireGuard URI 缺少 privateKey")

    host, port = _split_host_port(raw_hostport)
    params = _parse_query_params(parts.query)

    public_key = _qget(params, "publickey", "publicKey", "pbk", "public-key")
    if not public_key:
        raise ProxyParseError("WireGuard URI 缺少 publickey")

    preshared_key = _qget(params, "presharedkey", "preSharedKey", "psk", "pre-shared-key")
    raw_addr = _qget(params, "address", "ip")
    addresses = [a.strip() for a in raw_addr.split(",") if a.strip()] if raw_addr else ["10.0.0.2/32"]
    mtu = _parse_int(_qget(params, "mtu"), 1420) or 1420
    reserved = _parse_reserved(_qget(params, "reserved"))

    extra: dict[str, Any] = {
        "private_key": private_key,
        "public_key": public_key,
        "address": addresses,
        "mtu": mtu,
    }
    if preshared_key:
        extra["preshared_key"] = preshared_key
    if reserved:
        extra["reserved"] = reserved

    decoded_fragment = unquote(parts.fragment).strip() if parts.fragment else ""
    name = decoded_fragment or _format_host_port(host, port)

    return ParsedProxyNode(
        name=name,
        raw_uri=raw_uri,
        protocol="wireguard",
        host=host,
        port=port,
        public_key=public_key,
        network="udp",
        security="none",
        extra_json=_dumps_extra(extra),
    )


def _parse_socks5_uri(raw_uri: str) -> ParsedProxyNode:
    try:
        parts = urlsplit(raw_uri)
    except ValueError as exc:
        raise ProxyParseError(f"SOCKS5 URI 格式无法解析: {exc}") from exc

    netloc = parts.netloc
    params = _parse_query_params(parts.query)
    username = ""
    password = ""

    if "@" in netloc:
        raw_userinfo, raw_hostport = _split_netloc_userinfo_hostport(netloc)
        host, port = _split_host_port(raw_hostport)
        userinfo_unquoted = unquote(raw_userinfo)
        if ":" in userinfo_unquoted:
            username, password = userinfo_unquoted.split(":", 1)
        elif raw_userinfo:
            # v2rayN often Base64-encodes user:pass in socks://base64(user:pass)@host:port
            decoded_ok = False
            try:
                decoded = _b64_decode_str(raw_userinfo)
                if ":" in decoded and all(32 <= ord(c) <= 126 for c in decoded):
                    username, password = decoded.split(":", 1)
                    decoded_ok = True
            except ProxyParseError:
                pass
            if not decoded_ok:
                username = userinfo_unquoted
    else:
        # Either no-auth socks5://host:port or full-base64 socks://base64(user:pass@host:port)
        if ":" in netloc:
            host, port = _split_host_port(netloc)
        else:
            decoded = _b64_decode_str(netloc)
            if "@" in decoded:
                cred, raw_hostport = _split_netloc_userinfo_hostport(decoded)
                if ":" in cred:
                    username, password = cred.split(":", 1)
                else:
                    username = cred
                host, port = _split_host_port(raw_hostport)
            else:
                host, port = _split_host_port(decoded)

    tls_enabled = _parse_bool(_qget(params, "tls")) or _qget(params, "security").lower() == "tls"
    allow_insecure = _parse_bool(_qget(params, "insecure", "allowInsecure", "skip-cert-verify"))
    sni = _qget(params, "sni", "serverName")

    extra: dict[str, Any] = {}
    if username:
        extra["username"] = username
    if password:
        extra["password"] = password
    if tls_enabled:
        extra["tls"] = True
    if allow_insecure:
        extra["allow_insecure"] = True

    decoded_fragment = unquote(parts.fragment).strip() if parts.fragment else ""
    name = decoded_fragment or _format_host_port(host, port)

    return ParsedProxyNode(
        name=name,
        raw_uri=raw_uri,
        protocol="socks5",
        host=host,
        port=port,
        sni=sni,
        network="tcp",
        security="tls" if tls_enabled else "none",
        extra_json=_dumps_extra(extra),
    )


def _parse_http_uri(raw_uri: str) -> ParsedProxyNode:
    try:
        parts = urlsplit(raw_uri)
    except ValueError as exc:
        raise ProxyParseError(f"HTTP(S) URI 格式无法解析: {exc}") from exc

    scheme = parts.scheme.lower()
    raw_userinfo, raw_hostport = _split_netloc_userinfo_hostport(parts.netloc)
    username = ""
    password = ""
    if raw_userinfo:
        ui = unquote(raw_userinfo)
        if ":" in ui:
            username, password = ui.split(":", 1)
        else:
            username = ui

    # Extract host & port; allow default 80/443 only when there's no non-root path
    has_explicit_port = False
    if raw_hostport.startswith("["):
        has_explicit_port = "]:" in raw_hostport
    else:
        has_explicit_port = ":" in raw_hostport

    if has_explicit_port:
        host, port = _split_host_port(raw_hostport)
    else:
        if parts.path and parts.path not in ("", "/"):
            raise ProxyParseError("HTTP(S) 代理 URI 缺少端口号")
        host = _validate_host(raw_hostport)
        port = 443 if scheme == "https" else 80

    params = _parse_query_params(parts.query)
    tls_enabled = scheme == "https" or _parse_bool(_qget(params, "tls"))
    allow_insecure = _parse_bool(_qget(params, "insecure", "allowInsecure", "skip-cert-verify"))
    sni = _qget(params, "sni", "serverName") or (host if tls_enabled else "")

    extra: dict[str, Any] = {}
    if username:
        extra["username"] = username
    if password:
        extra["password"] = password
    if tls_enabled:
        extra["tls"] = True
    if allow_insecure:
        extra["allow_insecure"] = True

    decoded_fragment = unquote(parts.fragment).strip() if parts.fragment else ""
    name = decoded_fragment or _format_host_port(host, port)

    return ParsedProxyNode(
        name=name,
        raw_uri=raw_uri,
        protocol="http",
        host=host,
        port=port,
        sni=sni,
        network="tcp",
        security="tls" if tls_enabled else "none",
        extra_json=_dumps_extra(extra),
    )


def _parse_tuic_uri(raw_uri: str) -> ParsedProxyNode:
    try:
        parts = urlsplit(raw_uri)
    except ValueError as exc:
        raise ProxyParseError(f"TUIC URI 格式无法解析: {exc}") from exc

    if "@" not in parts.netloc:
        raise ProxyParseError("TUIC URI 缺少认证信息")

    raw_userinfo, raw_hostport = _split_netloc_userinfo_hostport(parts.netloc)
    ui = unquote(raw_userinfo)
    if ":" in ui:
        raw_uuid, password = ui.split(":", 1)
        user_uuid = _validate_uuid(raw_uuid, protocol="tuic")
    else:
        user_uuid = _validate_uuid(ui, protocol="tuic")
        password = ""

    host, port = _split_host_port(raw_hostport)
    params = _parse_query_params(parts.query)

    sni = _qget(params, "sni", "peer")
    extra: dict[str, Any] = {
        "password": password,
        "congestion_control": _qget(params, "congestion_control", "congestion-controller") or "bbr",
        "udp_relay_mode": _qget(params, "udp_relay_mode", "udp-relay-mode") or "native",
    }
    alpn = _parse_alpn(_qget(params, "alpn"))
    if alpn:
        extra["alpn"] = alpn
    if _parse_bool(_qget(params, "allow_insecure", "allowInsecure", "insecure", "skip-cert-verify")):
        extra["allow_insecure"] = True
    if _parse_bool(_qget(params, "disable_sni", "disable-sni")):
        extra["disable_sni"] = True
    if _parse_bool(_qget(params, "reduce_rtt", "reduce-rtt")):
        extra["reduce_rtt"] = True

    decoded_fragment = unquote(parts.fragment).strip() if parts.fragment else ""
    name = decoded_fragment or _format_host_port(host, port)

    return ParsedProxyNode(
        name=name,
        raw_uri=raw_uri,
        protocol="tuic",
        host=host,
        port=port,
        uuid=user_uuid,
        sni=sni,
        network="udp",
        security="tls",
        extra_json=_dumps_extra(extra),
    )


def _parse_anytls_uri(raw_uri: str) -> ParsedProxyNode:
    try:
        parts = urlsplit(raw_uri)
    except ValueError as exc:
        raise ProxyParseError(f"AnyTLS URI 格式无法解析: {exc}") from exc

    if "@" not in parts.netloc:
        raise ProxyParseError("AnyTLS URI 缺少密码")

    raw_userinfo, raw_hostport = _split_netloc_userinfo_hostport(parts.netloc)
    password = unquote(raw_userinfo)
    if not password:
        raise ProxyParseError("AnyTLS URI 缺少密码")

    host, port = _split_host_port(raw_hostport)
    params = _parse_query_params(parts.query)

    sni = _qget(params, "sni", "peer")
    fingerprint = _qget(params, "fp", "fingerprint", "client-fingerprint") or "chrome"
    extra: dict[str, Any] = {"password": password}
    alpn = _parse_alpn(_qget(params, "alpn"))
    if alpn:
        extra["alpn"] = alpn
    if _parse_bool(_qget(params, "insecure", "allowInsecure", "allow_insecure", "skip-cert-verify")):
        extra["allow_insecure"] = True
    for k_out, k_in in (
        ("idle_session_check_interval", "idle-session-check-interval"),
        ("idle_session_timeout", "idle-session-timeout"),
        ("min_idle_session", "min-idle-session"),
    ):
        val = _parse_int(_qget(params, k_in, k_out))
        if val is not None:
            extra[k_out] = val

    decoded_fragment = unquote(parts.fragment).strip() if parts.fragment else ""
    name = decoded_fragment or _format_host_port(host, port)

    return ParsedProxyNode(
        name=name,
        raw_uri=raw_uri,
        protocol="anytls",
        host=host,
        port=port,
        sni=sni,
        fingerprint=fingerprint,
        network="tcp",
        security="tls",
        extra_json=_dumps_extra(extra),
    )


def _parse_hysteria_v1_uri(raw_uri: str) -> ParsedProxyNode:
    try:
        parts = urlsplit(raw_uri)
    except ValueError as exc:
        raise ProxyParseError(f"Hysteria URI 格式无法解析: {exc}") from exc

    raw_userinfo, raw_hostport = _split_netloc_userinfo_hostport(parts.netloc)
    host, port = _split_host_port(raw_hostport)
    params = _parse_query_params(parts.query)

    auth_str = _qget(params, "auth", "auth_str", "auth-str") or unquote(raw_userinfo)
    sni = _qget(params, "peer", "sni")
    up_mbps = _parse_int(_qget(params, "upmbps", "up"), 50) or 50
    down_mbps = _parse_int(_qget(params, "downmbps", "down"), 200) or 200
    proto_mode = (_qget(params, "protocol") or "udp").lower()
    obfs = _qget(params, "obfsParam", "obfs_param", "obfs")
    if obfs.lower() == "xplus":
        obfs = _qget(params, "obfsParam", "obfs_param") or "xplus"

    extra: dict[str, Any] = {
        "auth_str": auth_str,
        "up_mbps": up_mbps,
        "down_mbps": down_mbps,
        "protocol": proto_mode,
    }
    if obfs:
        extra["obfs"] = obfs
    alpn = _parse_alpn(_qget(params, "alpn"))
    if alpn:
        extra["alpn"] = alpn
    if _parse_bool(_qget(params, "insecure", "allowInsecure", "skip-cert-verify")):
        extra["allow_insecure"] = True

    decoded_fragment = unquote(parts.fragment).strip() if parts.fragment else ""
    name = decoded_fragment or _format_host_port(host, port)

    return ParsedProxyNode(
        name=name,
        raw_uri=raw_uri,
        protocol="hysteria",
        host=host,
        port=port,
        sni=sni,
        network="udp",
        security="tls",
        extra_json=_dumps_extra(extra),
    )


def _parse_ssr_uri(raw_uri: str) -> ParsedProxyNode:
    body = raw_uri[len("ssr://") :].strip()
    decoded = _b64_decode_str(body)

    query_str = ""
    if "/?" in decoded:
        main_part, query_str = decoded.split("/?", 1)
    elif "?" in decoded:
        main_part, query_str = decoded.split("?", 1)
    else:
        main_part = decoded

    parts = main_part.rsplit(":", 5)
    if len(parts) != 6:
        raise ProxyParseError("SSR URI 字段数量不正确，应为 host:port:protocol:method:obfs:base64pass")

    raw_host, raw_port, ssr_protocol, method, obfs, b64_password = parts
    host = _validate_host(raw_host)
    port = _validate_port(raw_port)
    password = _b64_decode_str(b64_password) if b64_password else ""

    params = _parse_query_params(query_str)
    remarks = ""
    if params.get("remarks"):
        try:
            remarks = _b64_decode_str(params["remarks"]).strip()
        except ProxyParseError:
            remarks = params["remarks"].strip()
    obfs_param = ""
    if params.get("obfsparam"):
        try:
            obfs_param = _b64_decode_str(params["obfsparam"]).strip()
        except ProxyParseError:
            obfs_param = params["obfsparam"].strip()
    proto_param = ""
    if params.get("protoparam"):
        try:
            proto_param = _b64_decode_str(params["protoparam"]).strip()
        except ProxyParseError:
            proto_param = params["protoparam"].strip()

    extra: dict[str, Any] = {
        "method": method.strip(),
        "password": password,
        "ssr_protocol": ssr_protocol.strip(),
        "obfs": obfs.strip(),
    }
    if proto_param:
        extra["ssr_protocol_param"] = proto_param
    if obfs_param:
        extra["obfs_param"] = obfs_param

    name = remarks or _format_host_port(host, port)
    return ParsedProxyNode(
        name=name,
        raw_uri=raw_uri,
        protocol="ssr",
        host=host,
        port=port,
        network="tcp",
        security="none",
        extra_json=_dumps_extra(extra),
    )


def _parse_ssh_uri(raw_uri: str) -> ParsedProxyNode:
    try:
        parts = urlsplit(raw_uri)
    except ValueError as exc:
        raise ProxyParseError(f"SSH URI 格式无法解析: {exc}") from exc

    raw_userinfo, raw_hostport = _split_netloc_userinfo_hostport(parts.netloc)
    username = ""
    password = ""
    if raw_userinfo:
        ui = unquote(raw_userinfo)
        if ":" in ui:
            username, password = ui.split(":", 1)
        else:
            username = ui
    if not username:
        raise ProxyParseError("SSH URI 缺少用户名")

    if raw_hostport.startswith("["):
        has_port = "]:" in raw_hostport
    else:
        has_port = ":" in raw_hostport
    if has_port:
        host, port = _split_host_port(raw_hostport)
    else:
        host = _validate_host(raw_hostport)
        port = 22

    extra: dict[str, Any] = {"username": username}
    if password:
        extra["password"] = password

    decoded_fragment = unquote(parts.fragment).strip() if parts.fragment else ""
    name = decoded_fragment or _format_host_port(host, port)
    return ParsedProxyNode(
        name=name,
        raw_uri=raw_uri,
        protocol="ssh",
        host=host,
        port=port,
        network="tcp",
        security="none",
        extra_json=_dumps_extra(extra),
    )


def _parse_socks5_shorthand(raw_line: str) -> ParsedProxyNode:
    """Parse legacy SOCKS5 shorthands:
    - ``user:pass@ip:port`` (with optional ``#name``)
    - ``ip:port:user:pass`` (with optional ``#name``)
    - ``ip:port`` (only when host looks like an IPv4 address or FQDN)
    """
    body = raw_line
    fragment = ""
    if "#" in body:
        body, raw_frag = body.split("#", 1)
        fragment = unquote(raw_frag).strip()
    body = body.strip()

    username = ""
    password = ""

    if "@" in body:
        cred, raw_hostport = _split_netloc_userinfo_hostport(body)
        if ":" in cred:
            username, password = cred.split(":", 1)
        else:
            username = cred
        host, port = _split_host_port(raw_hostport)
    else:
        parts = body.split(":")
        if len(parts) == 4 and not body.startswith("["):
            host = _validate_host(parts[0])
            port = _validate_port(parts[1])
            username = parts[2]
            password = parts[3]
        elif len(parts) == 2 and not body.startswith("["):
            candidate_host = parts[0].strip()
            if not candidate_host or not _HOST_LIKE_RE.match(candidate_host) or ("." not in candidate_host and candidate_host.lower() != "localhost"):
                raise ProxyParseError(f"无法识别的代理格式: {raw_line!r}")
            host = _validate_host(candidate_host)
            port = _validate_port(parts[1])
        else:
            raise ProxyParseError(f"无法识别的代理格式: {raw_line!r}")

    extra: dict[str, Any] = {}
    if username:
        extra["username"] = username
    if password:
        extra["password"] = password

    auth_prefix = ""
    if username:
        auth_prefix = f"{quote(username, safe='')}:{quote(password, safe='')}@"
    name = fragment or _format_host_port(host, port)
    canonical_uri = f"socks5://{auth_prefix}{_format_host_port(host, port)}#{quote(name, safe='')}"

    return ParsedProxyNode(
        name=name,
        raw_uri=canonical_uri,
        protocol="socks5",
        host=host,
        port=port,
        network="tcp",
        security="none",
        extra_json=_dumps_extra(extra),
    )


def parse_proxy_uri(uri: str) -> ParsedProxyNode:
    """Parse and validate a single proxy URI or legacy SOCKS5 shorthand."""
    if not isinstance(uri, str):
        raise ProxyParseError("URI 必须为字符串")

    raw_uri = uri.strip().lstrip("\ufeff").strip()
    if not raw_uri:
        raise ProxyParseError("URI 不能为空")

    if "://" not in raw_uri:
        return _parse_socks5_shorthand(raw_uri)

    scheme = raw_uri.split("://", 1)[0].strip().lower()
    if scheme == "vless":
        return _parse_vless_uri(raw_uri)
    if scheme == "vmess":
        return _parse_vmess_uri(raw_uri)
    if scheme == "trojan":
        return _parse_trojan_uri(raw_uri)
    if scheme == "ss":
        return _parse_shadowsocks_uri(raw_uri)
    if scheme in ("hy2", "hysteria2"):
        return _parse_hysteria2_uri(raw_uri)
    if scheme in ("wireguard", "wg"):
        return _parse_wireguard_uri(raw_uri)
    if scheme in ("socks", "socks5", "socks5h"):
        return _parse_socks5_uri(raw_uri)
    if scheme in ("http", "https"):
        return _parse_http_uri(raw_uri)
    if scheme == "tuic":
        return _parse_tuic_uri(raw_uri)
    if scheme == "anytls":
        return _parse_anytls_uri(raw_uri)
    if scheme in ("hysteria", "hy"):
        return _parse_hysteria_v1_uri(raw_uri)
    if scheme == "ssr":
        return _parse_ssr_uri(raw_uri)
    if scheme == "ssh":
        return _parse_ssh_uri(raw_uri)

    raise ProxyParseError(f"不支持的协议: {scheme!r}")


# ----------------------------------------------------------------------
# Canonical URI synthesis (used for Clash YAML, JSON, and manual forms)
# ----------------------------------------------------------------------


def _build_canonical_uri(node: ParsedProxyNode, extra: dict[str, Any]) -> str:
    """Generate a clean, deterministic canonical URI for a structured node."""
    proto = node.protocol
    hp = _format_host_port(node.host, node.port)
    frag = f"#{quote(node.name, safe='')}" if node.name else ""

    if proto == "vless":
        q: dict[str, str] = {
            "encryption": str(extra.get("encryption") or "none"),
            "security": node.security,
            "type": node.network,
        }
        if node.flow:
            q["flow"] = node.flow
        if node.sni:
            q["sni"] = node.sni
        if node.fingerprint:
            q["fp"] = node.fingerprint
        if node.public_key:
            q["pbk"] = node.public_key
        if node.short_id:
            q["sid"] = node.short_id
        if node.spider_x and node.spider_x != "/":
            q["spx"] = node.spider_x
        if extra.get("ws_path"):
            q["path"] = str(extra["ws_path"])
        if extra.get("ws_host"):
            q["host"] = str(extra["ws_host"])
        if extra.get("grpc_service_name"):
            q["serviceName"] = str(extra["grpc_service_name"])
        if extra.get("xhttp_path"):
            q["path"] = str(extra["xhttp_path"])
        if extra.get("xhttp_host"):
            q["host"] = str(extra["xhttp_host"])
        if extra.get("xhttp_mode"):
            q["mode"] = str(extra["xhttp_mode"])
        if extra.get("httpupgrade_path"):
            q["path"] = str(extra["httpupgrade_path"])
        if extra.get("httpupgrade_host"):
            q["host"] = str(extra["httpupgrade_host"])
        if extra.get("alpn"):
            q["alpn"] = ",".join(extra["alpn"])
        if extra.get("allow_insecure"):
            q["allowInsecure"] = "1"
        return f"vless://{node.uuid}@{hp}?{urlencode(q)}{frag}"

    if proto == "vmess":
        vmess_obj: dict[str, Any] = {
            "v": "2",
            "ps": node.name,
            "add": node.host,
            "port": node.port,
            "id": node.uuid,
            "aid": int(extra.get("alter_id") or 0),
            "scy": str(extra.get("cipher") or "auto"),
            "net": node.network,
            "type": str(extra.get("header_type") or "none"),
            "host": str(extra.get("ws_host") or extra.get("http_host") or extra.get("httpupgrade_host") or ""),
            "path": str(extra.get("ws_path") or extra.get("grpc_service_name") or extra.get("http_path") or extra.get("httpupgrade_path") or ""),
            "tls": "tls" if node.security == "tls" else "",
            "sni": node.sni,
            "fp": node.fingerprint,
        }
        if extra.get("alpn"):
            vmess_obj["alpn"] = ",".join(extra["alpn"])
        return "vmess://" + _b64_encode_str(json.dumps(vmess_obj, ensure_ascii=False))

    if proto == "trojan":
        pw = quote(str(extra.get("password") or ""), safe="")
        q = {"security": node.security, "type": node.network}
        if node.sni:
            q["sni"] = node.sni
        if node.fingerprint:
            q["fp"] = node.fingerprint
        if extra.get("ws_path"):
            q["path"] = str(extra["ws_path"])
        if extra.get("ws_host"):
            q["host"] = str(extra["ws_host"])
        if extra.get("grpc_service_name"):
            q["serviceName"] = str(extra["grpc_service_name"])
        if extra.get("alpn"):
            q["alpn"] = ",".join(extra["alpn"])
        if extra.get("allow_insecure"):
            q["allowInsecure"] = "1"
        return f"trojan://{pw}@{hp}?{urlencode(q)}{frag}"

    if proto == "shadowsocks":
        method = str(extra.get("method") or "aes-256-gcm")
        password = str(extra.get("password") or "")
        userinfo = _b64_encode_str(f"{method}:{password}", urlsafe=True, strip_pad=True)
        q_part = ""
        if extra.get("plugin"):
            p_str = str(extra["plugin"])
            p_opts = extra.get("plugin_opts")
            if isinstance(p_opts, dict) and p_opts:
                opt_items = [
                    f"{k}={v}" if v is not True else str(k)
                    for k, v in p_opts.items()
                ]
                p_str += ";" + ";".join(opt_items)
            q_part = f"/?{urlencode({'plugin': p_str})}"
        return f"ss://{userinfo}@{hp}{q_part}{frag}"

    if proto == "hysteria2":
        pw = quote(str(extra.get("password") or ""), safe="")
        q = {}
        if node.sni:
            q["sni"] = node.sni
        if extra.get("allow_insecure"):
            q["insecure"] = "1"
        if extra.get("obfs"):
            q["obfs"] = str(extra["obfs"])
        if extra.get("obfs_password"):
            q["obfs-password"] = str(extra["obfs_password"])
        if extra.get("port_hopping"):
            q["mport"] = str(extra["port_hopping"])
        if extra.get("alpn"):
            q["alpn"] = ",".join(extra["alpn"])
        qs = f"?{urlencode(q)}" if q else ""
        return f"hy2://{pw}@{hp}{qs}{frag}"

    if proto == "wireguard":
        pk = quote(str(extra.get("private_key") or ""), safe="")
        q = {"publickey": str(extra.get("public_key") or node.public_key)}
        if extra.get("address"):
            q["address"] = ",".join(extra["address"])
        if extra.get("mtu"):
            q["mtu"] = str(extra["mtu"])
        if extra.get("reserved"):
            q["reserved"] = ",".join(str(x) for x in extra["reserved"])
        if extra.get("preshared_key"):
            q["presharedkey"] = str(extra["preshared_key"])
        return f"wireguard://{pk}@{hp}?{urlencode(q)}{frag}"

    if proto == "socks5":
        user = str(extra.get("username") or "")
        pw = str(extra.get("password") or "")
        auth = f"{quote(user, safe='')}:{quote(pw, safe='')}@" if user else ""
        q = {}
        if extra.get("tls"):
            q["tls"] = "1"
        if extra.get("allow_insecure"):
            q["insecure"] = "1"
        if node.sni:
            q["sni"] = node.sni
        qs = f"?{urlencode(q)}" if q else ""
        return f"socks5://{auth}{hp}{qs}{frag}"

    if proto == "http":
        scheme = "https" if (extra.get("tls") or node.security == "tls") else "http"
        user = str(extra.get("username") or "")
        pw = str(extra.get("password") or "")
        auth = f"{quote(user, safe='')}:{quote(pw, safe='')}@" if user else ""
        q = {}
        if extra.get("allow_insecure"):
            q["insecure"] = "1"
        if node.sni and node.sni != node.host:
            q["sni"] = node.sni
        qs = f"?{urlencode(q)}" if q else ""
        return f"{scheme}://{auth}{hp}{qs}{frag}"

    if proto == "tuic":
        pw = quote(str(extra.get("password") or ""), safe="")
        q = {
            "congestion_control": str(extra.get("congestion_control") or "bbr"),
            "udp_relay_mode": str(extra.get("udp_relay_mode") or "native"),
        }
        if node.sni:
            q["sni"] = node.sni
        if extra.get("alpn"):
            q["alpn"] = ",".join(extra["alpn"])
        if extra.get("allow_insecure"):
            q["allow_insecure"] = "1"
        if extra.get("disable_sni"):
            q["disable_sni"] = "1"
        return f"tuic://{node.uuid}:{pw}@{hp}?{urlencode(q)}{frag}"

    if proto == "anytls":
        pw = quote(str(extra.get("password") or ""), safe="")
        q = {}
        if node.sni:
            q["sni"] = node.sni
        if extra.get("alpn"):
            q["alpn"] = ",".join(extra["alpn"])
        if extra.get("allow_insecure"):
            q["insecure"] = "1"
        if node.fingerprint:
            q["fp"] = node.fingerprint
        qs = f"?{urlencode(q)}" if q else ""
        return f"anytls://{pw}@{hp}{qs}{frag}"

    if proto == "hysteria":
        q = {
            "upmbps": str(extra.get("up_mbps") or 50),
            "downmbps": str(extra.get("down_mbps") or 200),
            "protocol": str(extra.get("protocol") or "udp"),
        }
        if extra.get("auth_str"):
            q["auth"] = str(extra["auth_str"])
        if node.sni:
            q["peer"] = node.sni
        if extra.get("obfs"):
            q["obfs"] = str(extra["obfs"])
        if extra.get("allow_insecure"):
            q["insecure"] = "1"
        return f"hysteria://{hp}?{urlencode(q)}{frag}"

    if proto == "ssr":
        pw_b64 = _b64_encode_str(str(extra.get("password") or ""), urlsafe=True, strip_pad=True)
        base = (
            f"{node.host}:{node.port}:{extra.get('ssr_protocol') or 'origin'}:"
            f"{extra.get('method') or 'aes-256-cfb'}:{extra.get('obfs') or 'plain'}:{pw_b64}"
        )
        q_items: list[str] = []
        if extra.get("obfs_param"):
            q_items.append("obfsparam=" + _b64_encode_str(str(extra["obfs_param"]), urlsafe=True, strip_pad=True))
        if extra.get("ssr_protocol_param"):
            q_items.append("protoparam=" + _b64_encode_str(str(extra["ssr_protocol_param"]), urlsafe=True, strip_pad=True))
        if node.name:
            q_items.append("remarks=" + _b64_encode_str(node.name, urlsafe=True, strip_pad=True))
        full = base + ("/?" + "&".join(q_items) if q_items else "")
        return "ssr://" + _b64_encode_str(full, urlsafe=True, strip_pad=True)

    if proto == "snell":
        psk = quote(str(extra.get("psk") or ""), safe="")
        q = {"version": str(extra.get("version") or 4)}
        if extra.get("obfs_mode"):
            q["obfs"] = str(extra["obfs_mode"])
        if extra.get("obfs_host"):
            q["obfs-host"] = str(extra["obfs_host"])
        return f"snell://{psk}@{hp}?{urlencode(q)}{frag}"

    if proto == "ssh":
        user = quote(str(extra.get("username") or ""), safe="")
        pw = str(extra.get("password") or "")
        auth = f"{user}:{quote(pw, safe='')}@" if pw else f"{user}@"
        return f"ssh://{auth}{hp}{frag}"

    return f"{proto}://{hp}{frag}"


# ----------------------------------------------------------------------
# Clash / Mihomo YAML parser
# ----------------------------------------------------------------------


def _parse_clash_proxy_dict(item: dict[str, Any]) -> ParsedProxyNode:
    """Convert a single Clash / Clash Meta (Mihomo) proxy mapping into ParsedProxyNode."""
    if not isinstance(item, dict):
        raise ProxyParseError("Clash 节点项必须为字典")

    raw_type = str(item.get("type") or "").strip().lower()
    protocol = _PROTOCOL_ALIASES.get(raw_type)
    if not protocol:
        raise ProxyParseError(f"不支持的 Clash 节点类型: {raw_type!r}")

    host = _validate_host(item.get("server"))
    port = _validate_port(item.get("port"))
    name = str(item.get("name") or "").strip() or _format_host_port(host, port)

    sni = str(item.get("servername") or item.get("sni") or "").strip()
    fingerprint = str(item.get("client-fingerprint") or item.get("fingerprint") or "chrome").strip() or "chrome"
    alpn = _parse_alpn(item.get("alpn"))
    allow_insecure = _parse_bool(item.get("skip-cert-verify") or item.get("allow-insecure"))

    network = str(item.get("network") or "tcp").strip().lower() or "tcp"
    if network == "splithttp":
        network = "xhttp"

    extra: dict[str, Any] = {}
    if alpn:
        extra["alpn"] = alpn
    if allow_insecure:
        extra["allow_insecure"] = True

    # Shared transport opts for vless/vmess/trojan
    ws_opts = item.get("ws-opts") if isinstance(item.get("ws-opts"), dict) else {}
    grpc_opts = item.get("grpc-opts") if isinstance(item.get("grpc-opts"), dict) else {}
    h2_opts = item.get("h2-opts") if isinstance(item.get("h2-opts"), dict) else {}
    http_opts = item.get("http-opts") if isinstance(item.get("http-opts"), dict) else {}
    xhttp_opts = item.get("xhttp-opts") if isinstance(item.get("xhttp-opts"), dict) else {}

    def _apply_clash_transport() -> None:
        if network == "ws":
            if ws_opts.get("path"):
                extra["ws_path"] = str(ws_opts["path"])
            headers = ws_opts.get("headers") if isinstance(ws_opts.get("headers"), dict) else {}
            ws_host = headers.get("Host") or headers.get("host")
            if ws_host:
                extra["ws_host"] = str(ws_host)
        elif network == "grpc":
            svc = grpc_opts.get("grpc-service-name") or grpc_opts.get("service-name")
            if svc:
                extra["grpc_service_name"] = str(svc)
        elif network in ("h2", "http"):
            path_val = h2_opts.get("path") or http_opts.get("path")
            if isinstance(path_val, list) and path_val:
                path_val = path_val[0]
            if path_val:
                extra["http_path"] = str(path_val)
            h_val = h2_opts.get("host")
            if isinstance(h_val, list) and h_val:
                h_val = h_val[0]
            if not h_val and isinstance(http_opts.get("headers"), dict):
                hdrs = http_opts["headers"]
                h_val = hdrs.get("Host") or hdrs.get("host")
                if isinstance(h_val, list) and h_val:
                    h_val = h_val[0]
            if h_val:
                extra["http_host"] = str(h_val)
        elif network == "xhttp":
            if xhttp_opts.get("path"):
                extra["xhttp_path"] = str(xhttp_opts["path"])
            if xhttp_opts.get("host"):
                extra["xhttp_host"] = str(xhttp_opts["host"])
            if xhttp_opts.get("mode"):
                extra["xhttp_mode"] = str(xhttp_opts["mode"])
        elif network == "httpupgrade":
            if ws_opts.get("path"):
                extra["httpupgrade_path"] = str(ws_opts["path"])
            headers = ws_opts.get("headers") if isinstance(ws_opts.get("headers"), dict) else {}
            ws_host = headers.get("Host") or headers.get("host")
            if ws_host:
                extra["httpupgrade_host"] = str(ws_host)

    user_uuid = ""
    flow = ""
    public_key = ""
    short_id = ""
    spider_x = "/"
    security = "none"

    if protocol == "vless":
        user_uuid = _validate_uuid(str(item.get("uuid") or ""), protocol="vless")
        flow = str(item.get("flow") or "").strip()
        reality_opts = item.get("reality-opts") if isinstance(item.get("reality-opts"), dict) else {}
        if reality_opts:
            security = "reality"
            public_key = str(reality_opts.get("public-key") or "").strip()
            short_id = str(reality_opts.get("short-id") or "").strip()
            spider_x = str(reality_opts.get("spider-x") or "/").strip() or "/"
        elif _parse_bool(item.get("tls")):
            security = "tls"
        else:
            security = "none"
        if item.get("encryption") and str(item["encryption"]) != "none":
            extra["encryption"] = str(item["encryption"])
        _apply_clash_transport()

    elif protocol == "vmess":
        user_uuid = _validate_uuid(str(item.get("uuid") or ""), protocol="vmess")
        security = "tls" if _parse_bool(item.get("tls")) else "none"
        extra["cipher"] = str(item.get("cipher") or "auto").strip() or "auto"
        aid = _parse_int(item.get("alterId"), 0) or 0
        if aid > 0:
            extra["alter_id"] = aid
        _apply_clash_transport()

    elif protocol == "trojan":
        password = str(item.get("password") or "")
        if not password:
            raise ProxyParseError("Trojan 节点缺少 password")
        extra["password"] = password
        reality_opts = item.get("reality-opts") if isinstance(item.get("reality-opts"), dict) else {}
        if reality_opts:
            security = "reality"
            public_key = str(reality_opts.get("public-key") or "").strip()
            short_id = str(reality_opts.get("short-id") or "").strip()
        else:
            security = "tls"
        if not sni:
            sni = host
        _apply_clash_transport()

    elif protocol == "shadowsocks":
        method = str(item.get("cipher") or item.get("method") or "").strip()
        password = str(item.get("password") or "")
        if not method:
            raise ProxyParseError("Shadowsocks 节点缺少 cipher")
        extra["method"] = method
        extra["password"] = password
        if item.get("plugin"):
            extra["plugin"] = str(item["plugin"]).strip()
        if isinstance(item.get("plugin-opts"), dict) and item["plugin-opts"]:
            extra["plugin_opts"] = dict(item["plugin-opts"])
        if _parse_bool(item.get("udp-over-tcp")):
            extra["uot"] = True

    elif protocol == "hysteria2":
        password = str(item.get("password") or "")
        extra["password"] = password
        network = "hysteria"
        security = "tls"
        if item.get("obfs") and str(item["obfs"]).lower() != "none":
            extra["obfs"] = str(item["obfs"]).lower()
            if item.get("obfs-password"):
                extra["obfs_password"] = str(item["obfs-password"])
        if item.get("ports"):
            extra["port_hopping"] = str(item["ports"])
        hop = _parse_int(item.get("hop-interval"))
        if hop:
            extra["hop_interval"] = hop
        up = _parse_int(item.get("up"))
        if up:
            extra["up_mbps"] = up
        down = _parse_int(item.get("down"))
        if down:
            extra["down_mbps"] = down
        if item.get("fingerprint"):
            extra["pin_sha256"] = str(item["fingerprint"])

    elif protocol == "wireguard":
        private_key = str(item.get("private-key") or "").strip()
        public_key = str(item.get("public-key") or "").strip()
        if not private_key or not public_key:
            raise ProxyParseError("WireGuard 节点缺少 private-key 或 public-key")
        network = "udp"
        security = "none"
        addresses: list[str] = []
        if item.get("ip"):
            ip4 = str(item["ip"]).strip()
            addresses.append(ip4 if "/" in ip4 else f"{ip4}/32")
        if item.get("ipv6"):
            ip6 = str(item["ipv6"]).strip()
            addresses.append(ip6 if "/" in ip6 else f"{ip6}/128")
        if not addresses:
            addresses = ["10.0.0.2/32"]
        extra["private_key"] = private_key
        extra["public_key"] = public_key
        extra["address"] = addresses
        extra["mtu"] = _parse_int(item.get("mtu"), 1420) or 1420
        if item.get("pre-shared-key") or item.get("preshared-key"):
            extra["preshared_key"] = str(item.get("pre-shared-key") or item.get("preshared-key"))
        reserved = _parse_reserved(item.get("reserved"))
        if reserved:
            extra["reserved"] = reserved

    elif protocol == "socks5":
        if item.get("username"):
            extra["username"] = str(item["username"])
        if item.get("password"):
            extra["password"] = str(item["password"])
        if _parse_bool(item.get("tls")):
            extra["tls"] = True
            security = "tls"

    elif protocol == "http":
        if item.get("username"):
            extra["username"] = str(item["username"])
        if item.get("password"):
            extra["password"] = str(item["password"])
        if _parse_bool(item.get("tls")):
            extra["tls"] = True
            security = "tls"
        if isinstance(item.get("headers"), dict) and item["headers"]:
            extra["headers"] = dict(item["headers"])

    elif protocol == "tuic":
        user_uuid = _validate_uuid(str(item.get("uuid") or ""), protocol="tuic")
        network = "udp"
        security = "tls"
        extra["password"] = str(item.get("password") or "")
        extra["congestion_control"] = str(item.get("congestion-controller") or "bbr").strip() or "bbr"
        extra["udp_relay_mode"] = str(item.get("udp-relay-mode") or "native").strip() or "native"
        if _parse_bool(item.get("disable-sni")):
            extra["disable_sni"] = True
        if _parse_bool(item.get("reduce-rtt")):
            extra["reduce_rtt"] = True

    elif protocol == "anytls":
        password = str(item.get("password") or "")
        if not password:
            raise ProxyParseError("AnyTLS 节点缺少 password")
        network = "tcp"
        security = "tls"
        extra["password"] = password
        for k_out, k_in in (
            ("idle_session_check_interval", "idle-session-check-interval"),
            ("idle_session_timeout", "idle-session-timeout"),
            ("min_idle_session", "min-idle-session"),
        ):
            v = _parse_int(item.get(k_in))
            if v is not None:
                extra[k_out] = v

    elif protocol == "hysteria":
        network = "udp"
        security = "tls"
        extra["auth_str"] = str(item.get("auth-str") or item.get("auth_str") or "")
        extra["up_mbps"] = _parse_int(item.get("up"), 50) or 50
        extra["down_mbps"] = _parse_int(item.get("down"), 200) or 200
        extra["protocol"] = str(item.get("protocol") or "udp").strip().lower() or "udp"
        if item.get("obfs"):
            extra["obfs"] = str(item["obfs"])

    elif protocol == "ssr":
        method = str(item.get("cipher") or item.get("method") or "").strip()
        if not method:
            raise ProxyParseError("SSR 节点缺少 cipher")
        extra["method"] = method
        extra["password"] = str(item.get("password") or "")
        extra["ssr_protocol"] = str(item.get("protocol") or "origin").strip()
        if item.get("protocol-param"):
            extra["ssr_protocol_param"] = str(item["protocol-param"])
        extra["obfs"] = str(item.get("obfs") or "plain").strip()
        if item.get("obfs-param"):
            extra["obfs_param"] = str(item["obfs-param"])

    elif protocol == "snell":
        psk = str(item.get("psk") or "").strip()
        if not psk:
            raise ProxyParseError("Snell 节点缺少 psk")
        extra["psk"] = psk
        extra["version"] = _parse_int(item.get("version"), 4) or 4
        obfs_opts = item.get("obfs-opts") if isinstance(item.get("obfs-opts"), dict) else {}
        if obfs_opts.get("mode"):
            extra["obfs_mode"] = str(obfs_opts["mode"])
        if obfs_opts.get("host"):
            extra["obfs_host"] = str(obfs_opts["host"])

    elif protocol == "ssh":
        username = str(item.get("username") or "").strip()
        if not username:
            raise ProxyParseError("SSH 节点缺少 username")
        extra["username"] = username
        if item.get("password"):
            extra["password"] = str(item["password"])
        if item.get("private-key"):
            extra["private_key"] = str(item["private-key"])
        if item.get("private-key-passphrase"):
            extra["private_key_passphrase"] = str(item["private-key-passphrase"])

    node = ParsedProxyNode(
        name=name,
        raw_uri="",
        protocol=protocol,
        host=host,
        port=port,
        uuid=user_uuid,
        flow=flow,
        sni=sni,
        public_key=public_key,
        short_id=short_id,
        spider_x=spider_x,
        fingerprint=fingerprint,
        network=network,
        security=security,
        extra_json=_dumps_extra(extra),
    )
    node.raw_uri = _build_canonical_uri(node, extra)
    return node


def parse_clash_yaml(yaml_text: str) -> tuple[list[ParsedProxyNode], list[dict[str, Any]]]:
    """Parse Clash / Clash Meta (Mihomo) YAML containing a ``proxies`` list."""
    nodes: list[ParsedProxyNode] = []
    errors: list[dict[str, Any]] = []

    if not yaml_text or not yaml_text.strip():
        return nodes, errors

    try:
        doc = yaml.safe_load(yaml_text.lstrip("\ufeff"))
    except yaml.YAMLError as exc:
        raise ProxyParseError(f"Clash YAML 解析失败: {exc}") from exc

    if isinstance(doc, dict) and isinstance(doc.get("proxies"), list):
        raw_proxies = doc["proxies"]
    elif isinstance(doc, list):
        raw_proxies = doc
    else:
        raise ProxyParseError("Clash YAML 缺少有效的 proxies 列表")

    for idx, item in enumerate(raw_proxies, start=1):
        try:
            nodes.append(_parse_clash_proxy_dict(item))
        except ProxyParseError as exc:
            label = item.get("name") if isinstance(item, dict) else str(item)[:80]
            errors.append(
                {
                    "line": idx,
                    "raw": str(label or f"proxy#{idx}"),
                    "error": str(exc),
                }
            )

    return nodes, errors


# ----------------------------------------------------------------------
# JSON parsers (SIP008, sing-box, Clash-style JSON array)
# ----------------------------------------------------------------------


def _parse_json_proxy_item(item: dict[str, Any]) -> ParsedProxyNode:
    """Parse a single JSON proxy object (SIP008, sing-box outbound, or Clash dict)."""
    if not isinstance(item, dict):
        raise ProxyParseError("JSON 节点项必须为对象")

    # SIP008 Shadowsocks server object: has server, server_port, method, password
    if "server" in item and "server_port" in item and "method" in item and "type" not in item:
        clash_equiv: dict[str, Any] = {
            "type": "ss",
            "name": item.get("remarks") or item.get("id") or "",
            "server": item["server"],
            "port": item["server_port"],
            "cipher": item["method"],
            "password": item.get("password") or "",
        }
        if item.get("plugin"):
            clash_equiv["plugin"] = item["plugin"]
            if item.get("plugin_opts"):
                _, opts = _parse_plugin_string(f"{item['plugin']};{item['plugin_opts']}")
                clash_equiv["plugin-opts"] = opts
        return _parse_clash_proxy_dict(clash_equiv)

    # sing-box outbound object: has type + server + server_port
    if "type" in item and "server" in item and "server_port" in item:
        sb_type = str(item["type"]).strip().lower()
        if sb_type in ("direct", "block", "dns", "selector", "urltest"):
            raise ProxyParseError(f"忽略非代理 outbound 类型: {sb_type}")
        clash_equiv = {
            "type": sb_type,
            "name": item.get("tag") or item.get("name") or "",
            "server": item["server"],
            "port": item["server_port"],
            "uuid": item.get("uuid") or "",
            "password": item.get("password") or "",
            "flow": item.get("flow") or "",
            "cipher": item.get("method") or item.get("security") or "",
            "username": item.get("username") or "",
            "alterId": item.get("alter_id") or 0,
        }
        tls_cfg = item.get("tls")
        if isinstance(tls_cfg, dict) and tls_cfg.get("enabled"):
            clash_equiv["tls"] = True
            clash_equiv["servername"] = tls_cfg.get("server_name") or ""
            clash_equiv["skip-cert-verify"] = bool(tls_cfg.get("insecure"))
            if tls_cfg.get("alpn"):
                clash_equiv["alpn"] = tls_cfg["alpn"]
            if isinstance(tls_cfg.get("utls"), dict) and tls_cfg["utls"].get("fingerprint"):
                clash_equiv["client-fingerprint"] = tls_cfg["utls"]["fingerprint"]
            if isinstance(tls_cfg.get("reality"), dict) and tls_cfg["reality"].get("enabled"):
                clash_equiv["reality-opts"] = {
                    "public-key": tls_cfg["reality"].get("public_key") or "",
                    "short-id": tls_cfg["reality"].get("short_id") or "",
                }
        transport = item.get("transport")
        if isinstance(transport, dict) and transport.get("type"):
            t_type = str(transport["type"]).lower()
            clash_equiv["network"] = t_type
            if t_type == "ws":
                clash_equiv["ws-opts"] = {
                    "path": transport.get("path") or "/",
                    "headers": transport.get("headers") or {},
                }
            elif t_type == "grpc":
                clash_equiv["grpc-opts"] = {
                    "grpc-service-name": transport.get("service_name") or "",
                }
            elif t_type in ("http", "h2"):
                clash_equiv["h2-opts"] = {
                    "path": transport.get("path") or "/",
                    "host": transport.get("host") or [],
                }
        if sb_type == "hysteria2":
            if isinstance(item.get("obfs"), dict) and item["obfs"].get("type"):
                clash_equiv["obfs"] = item["obfs"]["type"]
                clash_equiv["obfs-password"] = item["obfs"].get("password") or ""
            if item.get("up_mbps"):
                clash_equiv["up"] = item["up_mbps"]
            if item.get("down_mbps"):
                clash_equiv["down"] = item["down_mbps"]
        elif sb_type == "tuic":
            clash_equiv["congestion-controller"] = item.get("congestion_control") or "bbr"
            clash_equiv["udp-relay-mode"] = item.get("udp_relay_mode") or "native"
        elif sb_type == "wireguard":
            clash_equiv["private-key"] = item.get("private_key") or ""
            clash_equiv["public-key"] = item.get("peer_public_key") or ""
            clash_equiv["pre-shared-key"] = item.get("pre_shared_key") or ""
            local_addrs = item.get("local_address") or []
            if isinstance(local_addrs, list) and local_addrs:
                clash_equiv["ip"] = local_addrs[0]
            if item.get("mtu"):
                clash_equiv["mtu"] = item["mtu"]
            if item.get("reserved"):
                clash_equiv["reserved"] = item["reserved"]
        return _parse_clash_proxy_dict(clash_equiv)

    # Clash-style dict in JSON
    if "type" in item and "server" in item and "port" in item:
        return _parse_clash_proxy_dict(item)

    # Manual-form style dict
    if "protocol" in item and "host" in item and "port" in item:
        return build_manual_node(item)

    raise ProxyParseError("无法识别的 JSON 节点对象结构")


# ----------------------------------------------------------------------
# Auto-detecting batch content parser
# ----------------------------------------------------------------------


def _parse_uri_lines(text: str) -> tuple[list[ParsedProxyNode], list[dict[str, Any]]]:
    nodes: list[ParsedProxyNode] = []
    errors: list[dict[str, Any]] = []
    for line_no, line in enumerate(text.lstrip("\ufeff").splitlines(), start=1):
        stripped = line.strip().lstrip("\ufeff").strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            nodes.append(parse_proxy_uri(stripped))
        except ProxyParseError as exc:
            errors.append({"line": line_no, "raw": stripped, "error": str(exc)})
    return nodes, errors


def parse_proxy_content(text: str) -> tuple[list[ParsedProxyNode], list[dict[str, Any]], str]:
    """Auto-detect format and parse proxy content into normalized nodes.

    Detection order:
    1. Clash YAML (``proxies:`` mapping)
    2. JSON (SIP008 ``servers``, sing-box ``outbounds``, or JSON array)
    3. Raw Base64-encoded subscription blob
    4. Line-by-line URI or legacy proxy shorthand list

    Returns:
        ``(nodes, errors, detected_format)`` where ``detected_format`` is one of
        ``"clash_yaml"``, ``"json_list"``, ``"base64_uri_list"``, ``"uri_list"``,
        or ``"empty"``.
    """
    if not text or not isinstance(text, str):
        return [], [], "empty"

    cleaned = text.lstrip("\ufeff").strip()
    if not cleaned:
        return [], [], "empty"

    # 1. Clash YAML detection
    if "proxies:" in cleaned and not cleaned.startswith("{") and not cleaned.startswith("["):
        try:
            doc = yaml.safe_load(cleaned)
            if isinstance(doc, dict) and isinstance(doc.get("proxies"), list):
                nodes, errors = parse_clash_yaml(cleaned)
                return nodes, errors, "clash_yaml"
        except yaml.YAMLError:
            pass

    # 2. JSON detection (SIP008 / sing-box / array)
    if cleaned.startswith("{") or cleaned.startswith("["):
        try:
            parsed_json = json.loads(cleaned)
        except json.JSONDecodeError:
            parsed_json = None

        if parsed_json is not None:
            raw_items: list[Any] | None = None
            if isinstance(parsed_json, list):
                raw_items = parsed_json
            elif isinstance(parsed_json, dict):
                if isinstance(parsed_json.get("servers"), list):
                    raw_items = parsed_json["servers"]
                elif isinstance(parsed_json.get("outbounds"), list):
                    raw_items = [
                        ob
                        for ob in parsed_json["outbounds"]
                        if isinstance(ob, dict)
                        and str(ob.get("type") or "").lower()
                        not in ("direct", "block", "dns", "selector", "urltest")
                    ]
                elif isinstance(parsed_json.get("proxies"), list):
                    raw_items = parsed_json["proxies"]

            if raw_items is not None:
                nodes: list[ParsedProxyNode] = []
                errors: list[dict[str, Any]] = []
                for idx, item in enumerate(raw_items, start=1):
                    try:
                        nodes.append(_parse_json_proxy_item(item))
                    except ProxyParseError as exc:
                        errors.append(
                            {
                                "line": idx,
                                "raw": str(item)[:100],
                                "error": str(exc),
                            }
                        )
                return nodes, errors, "json_list"

    # 3. Raw Base64 subscription blob (when no :// present)
    if "://" not in cleaned:
        compact = re.sub(r"\s+", "", cleaned)
        if len(compact) >= 16 and _BASE64_RE.match(compact):
            try:
                decoded = _b64_decode_str(compact).lstrip("\ufeff").strip()
            except ProxyParseError:
                decoded = ""
            if decoded:
                if "proxies:" in decoded:
                    try:
                        doc = yaml.safe_load(decoded)
                        if isinstance(doc, dict) and isinstance(doc.get("proxies"), list):
                            nodes, errors = parse_clash_yaml(decoded)
                            return nodes, errors, "clash_yaml"
                    except yaml.YAMLError:
                        pass
                if "://" in decoded:
                    nodes, errors = _parse_uri_lines(decoded)
                    return nodes, errors, "base64_uri_list"

    # 4. Line-by-line URI / legacy proxy shorthand list
    nodes, errors = _parse_uri_lines(cleaned)
    return nodes, errors, "uri_list"


# ----------------------------------------------------------------------
# Manual form node builder
# ----------------------------------------------------------------------


def build_manual_node(payload: dict[str, Any]) -> ParsedProxyNode:
    """Build a validated :class:`ParsedProxyNode` from a manual creation form dict."""
    if not isinstance(payload, dict):
        raise ProxyParseError("节点表单数据必须为字典")

    raw_proto = str(payload.get("protocol") or "socks5").strip().lower()
    is_https_alias = raw_proto == "https"
    protocol = _PROTOCOL_ALIASES.get(raw_proto)
    if not protocol:
        raise ProxyParseError(f"不支持的协议类型: {raw_proto!r}")

    host = _validate_host(payload.get("host") or payload.get("server"))
    port = _validate_port(payload.get("port"))
    name = str(payload.get("name") or "").strip() or _format_host_port(host, port)

    base_extra: dict[str, Any] = {}
    if isinstance(payload.get("extra"), dict):
        base_extra.update(payload["extra"])
    elif isinstance(payload.get("extra_json"), str) and payload["extra_json"].strip():
        try:
            loaded = json.loads(payload["extra_json"])
            if isinstance(loaded, dict):
                base_extra.update(loaded)
        except json.JSONDecodeError:
            pass

    def _get(key: str, *aliases: str, default: Any = "") -> Any:
        for k in (key, *aliases):
            if k in payload and payload[k] not in (None, ""):
                return payload[k]
            if k in base_extra and base_extra[k] not in (None, ""):
                return base_extra[k]
        return default

    extra: dict[str, Any] = dict(base_extra)
    user_uuid = ""
    flow = str(_get("flow", default="") or "").strip()
    sni = str(_get("sni", "servername", default="") or "").strip()
    public_key = str(_get("public_key", "pbk", default="") or "").strip()
    short_id = str(_get("short_id", "sid", default="") or "").strip()
    spider_x = str(_get("spider_x", "spx", default="/") or "/").strip() or "/"
    fingerprint = str(_get("fingerprint", "fp", default="chrome") or "chrome").strip() or "chrome"
    network = str(_get("network", "type", default="tcp") or "tcp").strip().lower() or "tcp"
    security = str(_get("security", default="") or "").strip().lower()

    alpn = _parse_alpn(_get("alpn", default=None))
    if alpn:
        extra["alpn"] = alpn
    if _parse_bool(_get("allow_insecure", "insecure", "skip_cert_verify", default=False)):
        extra["allow_insecure"] = True

    if protocol == "vless":
        user_uuid = _validate_uuid(str(_get("uuid")), protocol="vless")
        if not security:
            security = "reality" if public_key else ("tls" if _parse_bool(_get("tls", default=False)) else "none")
        if network == "tcp" and security in ("reality", "tls") and not flow and "flow" not in payload:
            flow = "xtls-rprx-vision"
        if _get("encryption", default="none") != "none":
            extra["encryption"] = str(_get("encryption"))
        for k in ("ws_path", "ws_host", "grpc_service_name", "xhttp_path", "xhttp_host", "xhttp_mode", "httpupgrade_path", "httpupgrade_host"):
            v = _get(k)
            if v:
                extra[k] = str(v)

    elif protocol == "vmess":
        user_uuid = _validate_uuid(str(_get("uuid")), protocol="vmess")
        if not security:
            security = "tls" if _parse_bool(_get("tls", default=False)) else "none"
        extra["cipher"] = str(_get("cipher", "method", default="auto") or "auto")
        aid = _parse_int(_get("alter_id", "aid", default=0), 0) or 0
        if aid > 0:
            extra["alter_id"] = aid
        for k in ("ws_path", "ws_host", "grpc_service_name", "http_path", "http_host", "httpupgrade_path", "httpupgrade_host"):
            v = _get(k)
            if v:
                extra[k] = str(v)

    elif protocol == "trojan":
        password = str(_get("password"))
        if not password:
            raise ProxyParseError("Trojan 节点缺少密码")
        extra["password"] = password
        if not security:
            security = "tls"
        if not sni:
            sni = host
        for k in ("ws_path", "ws_host", "grpc_service_name"):
            v = _get(k)
            if v:
                extra[k] = str(v)

    elif protocol == "shadowsocks":
        method = str(_get("method", "cipher", default="aes-256-gcm") or "").strip()
        password = str(_get("password"))
        if not method:
            raise ProxyParseError("Shadowsocks 节点缺少加密方式 (method)")
        extra["method"] = method
        extra["password"] = password
        if _get("plugin"):
            extra["plugin"] = str(_get("plugin"))
        if _get("plugin_opts"):
            extra["plugin_opts"] = _get("plugin_opts")
        security = "none"

    elif protocol == "hysteria2":
        extra["password"] = str(_get("password"))
        network = "hysteria"
        security = "tls"
        for k in ("obfs", "obfs_password", "port_hopping", "pin_sha256"):
            v = _get(k)
            if v:
                extra[k] = str(v)
        for k in ("hop_interval", "up_mbps", "down_mbps"):
            v = _parse_int(_get(k, default=None))
            if v:
                extra[k] = v

    elif protocol == "wireguard":
        private_key = str(_get("private_key")).strip()
        public_key = str(_get("public_key", "pbk")).strip()
        if not private_key or not public_key:
            raise ProxyParseError("WireGuard 节点缺少 private_key 或 public_key")
        network = "udp"
        security = "none"
        raw_addr = _get("address", default="10.0.0.2/32")
        if isinstance(raw_addr, str):
            addresses = [a.strip() for a in raw_addr.split(",") if a.strip()] or ["10.0.0.2/32"]
        elif isinstance(raw_addr, list):
            addresses = [str(a).strip() for a in raw_addr if str(a).strip()] or ["10.0.0.2/32"]
        else:
            addresses = ["10.0.0.2/32"]
        extra["private_key"] = private_key
        extra["public_key"] = public_key
        extra["address"] = addresses
        extra["mtu"] = _parse_int(_get("mtu", default=1420), 1420) or 1420
        if _get("preshared_key"):
            extra["preshared_key"] = str(_get("preshared_key"))
        reserved = _parse_reserved(_get("reserved", default=None))
        if reserved:
            extra["reserved"] = reserved

    elif protocol == "socks5":
        user = str(_get("username", "user", default="") or "")
        pw = str(_get("password", "pass", default="") or "")
        if user:
            extra["username"] = user
        if pw:
            extra["password"] = pw
        tls_on = _parse_bool(_get("tls", default=False)) or security == "tls"
        if tls_on:
            extra["tls"] = True
            security = "tls"
        else:
            security = "none"

    elif protocol == "http":
        user = str(_get("username", "user", default="") or "")
        pw = str(_get("password", "pass", default="") or "")
        if user:
            extra["username"] = user
        if pw:
            extra["password"] = pw
        tls_on = is_https_alias or _parse_bool(_get("tls", default=False)) or security == "tls"
        if tls_on:
            extra["tls"] = True
            security = "tls"
            if not sni:
                sni = host
        else:
            security = "none"

    elif protocol == "tuic":
        user_uuid = _validate_uuid(str(_get("uuid")), protocol="tuic")
        network = "udp"
        security = "tls"
        extra["password"] = str(_get("password"))
        extra["congestion_control"] = str(_get("congestion_control", default="bbr") or "bbr")
        extra["udp_relay_mode"] = str(_get("udp_relay_mode", default="native") or "native")
        if _parse_bool(_get("disable_sni", default=False)):
            extra["disable_sni"] = True
        if _parse_bool(_get("reduce_rtt", default=False)):
            extra["reduce_rtt"] = True

    elif protocol == "anytls":
        password = str(_get("password"))
        if not password:
            raise ProxyParseError("AnyTLS 节点缺少密码")
        network = "tcp"
        security = "tls"
        extra["password"] = password

    elif protocol == "hysteria":
        network = "udp"
        security = "tls"
        extra["auth_str"] = str(_get("auth_str", "password", "auth", default="") or "")
        extra["up_mbps"] = _parse_int(_get("up_mbps", default=50), 50) or 50
        extra["down_mbps"] = _parse_int(_get("down_mbps", default=200), 200) or 200
        extra["protocol"] = str(_get("hysteria_protocol", "mode", default="udp") or "udp")
        if _get("obfs"):
            extra["obfs"] = str(_get("obfs"))

    elif protocol == "ssr":
        method = str(_get("method", "cipher", default="aes-256-cfb") or "").strip()
        extra["method"] = method
        extra["password"] = str(_get("password"))
        extra["ssr_protocol"] = str(_get("ssr_protocol", default="origin") or "origin")
        if _get("ssr_protocol_param"):
            extra["ssr_protocol_param"] = str(_get("ssr_protocol_param"))
        extra["obfs"] = str(_get("obfs", default="plain") or "plain")
        if _get("obfs_param"):
            extra["obfs_param"] = str(_get("obfs_param"))
        security = "none"

    elif protocol == "snell":
        psk = str(_get("psk", "password")).strip()
        if not psk:
            raise ProxyParseError("Snell 节点缺少 psk")
        extra["psk"] = psk
        extra["version"] = _parse_int(_get("version", default=4), 4) or 4
        if _get("obfs_mode"):
            extra["obfs_mode"] = str(_get("obfs_mode"))
        if _get("obfs_host"):
            extra["obfs_host"] = str(_get("obfs_host"))
        security = "none"

    elif protocol == "ssh":
        username = str(_get("username", "user")).strip()
        if not username:
            raise ProxyParseError("SSH 节点缺少用户名")
        extra["username"] = username
        if _get("password", "pass"):
            extra["password"] = str(_get("password", "pass"))
        if _get("private_key"):
            extra["private_key"] = str(_get("private_key"))
        if _get("private_key_passphrase"):
            extra["private_key_passphrase"] = str(_get("private_key_passphrase"))
        security = "none"

    node = ParsedProxyNode(
        name=name,
        raw_uri="",
        protocol=protocol,
        host=host,
        port=port,
        uuid=user_uuid,
        flow=flow,
        sni=sni,
        public_key=public_key,
        short_id=short_id,
        spider_x=spider_x,
        fingerprint=fingerprint,
        network=network,
        security=security or "none",
        extra_json=_dumps_extra(extra),
    )
    node.raw_uri = _build_canonical_uri(node, extra)
    return node


# ----------------------------------------------------------------------
# Subscription header parsing & HTTP fetcher
# ----------------------------------------------------------------------


def parse_subscription_userinfo(header_value: str | None) -> dict[str, int | None]:
    """Parse standard ``subscription-userinfo`` HTTP header.

    Example: ``upload=12345; download=67890; total=107374182400; expire=1760000000``
    """
    result: dict[str, int | None] = {
        "upload_bytes": None,
        "download_bytes": None,
        "total_bytes": None,
        "expire_timestamp": None,
    }
    if not header_value or not isinstance(header_value, str):
        return result

    key_map = {
        "upload": "upload_bytes",
        "download": "download_bytes",
        "total": "total_bytes",
        "expire": "expire_timestamp",
    }
    for segment in header_value.split(";"):
        segment = segment.strip()
        if "=" not in segment:
            continue
        raw_k, raw_v = segment.split("=", 1)
        target_key = key_map.get(raw_k.strip().lower())
        if not target_key:
            continue
        try:
            result[target_key] = int(float(raw_v.strip()))
        except ValueError:
            continue
    return result


def fetch_subscription(
    url: str,
    proxy_port: int | None = None,
    timeout: float = 20.0,
) -> dict[str, Any]:
    """Fetch a remote subscription URL (direct or via local SOCKS5 proxy) and parse nodes."""
    cleaned_url = (url or "").strip()
    if not cleaned_url:
        raise ProxyParseError("订阅链接不能为空")
    parsed_url = urlsplit(cleaned_url)
    if parsed_url.scheme.lower() not in ("http", "https") or not parsed_url.netloc:
        raise ProxyParseError(f"无效的订阅链接: {cleaned_url!r}")

    proxy_url: str | None = None
    if proxy_port is not None:
        port_int = _validate_port(proxy_port)
        proxy_url = f"socks5://127.0.0.1:{port_int}"

    headers = {
        "User-Agent": "clash-verge/v2.2.3",
        "Accept": "*/*",
    }

    try:
        with httpx.Client(
            proxy=proxy_url,
            follow_redirects=True,
            timeout=float(timeout),
            headers=headers,
        ) as client:
            resp = client.get(cleaned_url)
            resp.raise_for_status()
            body_text = resp.text
            content_length = len(resp.content)
            userinfo = parse_subscription_userinfo(resp.headers.get("subscription-userinfo"))
    except httpx.HTTPStatusError as exc:
        raise ProxyParseError(
            f"订阅服务器返回 HTTP {exc.response.status_code}"
        ) from exc
    except httpx.HTTPError as exc:
        raise ProxyParseError(f"拉取订阅失败: {exc}") from exc

    nodes, errors, detected_format = parse_proxy_content(body_text)
    return {
        "nodes": nodes,
        "errors": errors,
        "format": detected_format,
        "userinfo": userinfo,
        "content_length": content_length,
    }


__all__ = [
    "ProxyParseError",
    "ParsedProxyNode",
    "XRAY_PROTOCOLS",
    "MIHOMO_ONLY_PROTOCOLS",
    "SUPPORTED_PROTOCOLS",
    "parse_proxy_uri",
    "parse_clash_yaml",
    "parse_proxy_content",
    "build_manual_node",
    "parse_subscription_userinfo",
    "fetch_subscription",
]
