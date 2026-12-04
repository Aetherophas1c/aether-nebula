"""VLESS URI parser supporting single-link and batch multi-line imports.

Strictly validates scheme, UUID, host (including bracketed IPv6), and port,
while URL-decoding fragment names and query parameters such as ``spiderX``.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import ipaddress
import re
from typing import Any
from urllib.parse import unquote, urlsplit
import uuid as uuid_lib


try:
    from .proxy_parser import ProxyParseError, _parse_vless_uri
except ImportError:  # Support script/PyInstaller top-level imports
    from proxy_parser import ProxyParseError, _parse_vless_uri  # type: ignore[no-redef]


class VlessParseError(ProxyParseError):
    """Raised when a ``vless://`` URI is malformed or fails validation."""


@dataclass
class ParsedVlessNode:
    """Normalized representation of a parsed VLESS proxy node."""

    name: str
    raw_uri: str
    protocol: str          # "vless"
    host: str
    port: int
    uuid: str
    flow: str              # 默认 "xtls-rprx-vision"
    sni: str
    public_key: str
    short_id: str
    spider_x: str          # 默认 "/"
    fingerprint: str       # 默认 "chrome"
    network: str           # 默认 "tcp"
    security: str          # 默认 "reality"
    extra_json: str = "{}"

    def to_dict(self) -> dict[str, Any]:
        """Convert this node into a plain dictionary suitable for VaultDB."""
        return asdict(self)


_ILLEGAL_HOST_CHARS = re.compile(r"[\s/\\@#?]")


def _parse_query_params(query: str) -> dict[str, str]:
    """Parse URL query parameters using percent-decoding without mutating ``+``.

    Unlike :func:`urllib.parse.parse_qs`, this preserves literal ``+`` characters
    that may appear inside Base64 or path-like parameters while decoding ``%XX``
    sequences (such as ``%2F`` -> ``/`` in ``spx``).
    """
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


def _validate_uuid(raw_uuid: str) -> str:
    """Validate that ``raw_uuid`` is a syntactically valid UUID."""
    candidate = raw_uuid.strip()
    if not candidate:
        raise VlessParseError("VLESS URI 缺少 UUID")
    try:
        uuid_lib.UUID(candidate)
    except ValueError as exc:
        raise VlessParseError(f"无效的 UUID: {candidate!r}") from exc
    return candidate


def _validate_host(host: str | None) -> str:
    """Validate hostname or IPv4/IPv6 address."""
    if not host or not host.strip():
        raise VlessParseError("VLESS URI 缺少服务器地址 (host)")
    cleaned = host.strip()
    if _ILLEGAL_HOST_CHARS.search(cleaned):
        raise VlessParseError(f"服务器地址包含非法字符: {cleaned!r}")
    if ":" in cleaned:
        try:
            ipaddress.IPv6Address(cleaned)
        except ValueError as exc:
            raise VlessParseError(f"无效的 IPv6 地址: {cleaned!r}") from exc
    return cleaned


def parse_vless_uri(uri: str) -> ParsedVlessNode:
    """Parse and validate a single ``vless://`` URI.

    Supports standard Reality/TLS/TCP/gRPC/WS query parameters, URL-encoded
    fragments and ``spx``, and bracketed IPv6 hosts (e.g. ``[::1]:443``).

    Args:
        uri: Raw ``vless://...`` string.

    Returns:
        A populated :class:`ParsedVlessNode`.

    Raises:
        VlessParseError: If the URI is empty, uses another scheme, or contains
            an invalid UUID, host, or port.
    """
    if not isinstance(uri, str):
        raise VlessParseError("URI 必须为字符串")

    raw_uri = uri.strip().lstrip("\ufeff").strip()
    if not raw_uri:
        raise VlessParseError("URI 不能为空")

    try:
        parts = urlsplit(raw_uri)
    except ValueError as exc:
        raise VlessParseError(f"URI 格式无法解析: {exc}") from exc

    if parts.scheme.lower() != "vless":
        raise VlessParseError(f"不支持的协议: {parts.scheme!r}，仅支持 vless://")

    try:
        parsed = _parse_vless_uri(raw_uri)
    except ProxyParseError as exc:
        raise VlessParseError(str(exc)) from exc

    return ParsedVlessNode(
        name=parsed.name,
        raw_uri=parsed.raw_uri,
        protocol=parsed.protocol,
        host=parsed.host,
        port=parsed.port,
        uuid=parsed.uuid,
        flow=parsed.flow,
        sni=parsed.sni,
        public_key=parsed.public_key,
        short_id=parsed.short_id,
        spider_x=parsed.spider_x,
        fingerprint=parsed.fingerprint,
        network=parsed.network,
        security=parsed.security,
        extra_json=parsed.extra_json,
    )


def parse_vless_batch(text: str) -> tuple[list[ParsedVlessNode], list[dict[str, Any]]]:
    """Batch-parse multi-line text containing ``vless://`` URIs.

    Blank lines and lines starting with ``#`` are ignored.

    Args:
        text: Multi-line input string.

    Returns:
        A tuple ``(parsed_nodes, errors)`` where each item in ``errors`` has
        the shape ``{"line": int, "raw": str, "error": str}``.
    """
    parsed_nodes: list[ParsedVlessNode] = []
    errors: list[dict[str, Any]] = []

    if not text:
        return parsed_nodes, errors

    for line_no, line in enumerate(text.lstrip("\ufeff").splitlines(), start=1):
        stripped = line.strip().lstrip("\ufeff").strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            parsed_nodes.append(parse_vless_uri(stripped))
        except VlessParseError as exc:
            errors.append(
                {
                    "line": line_no,
                    "raw": stripped,
                    "error": str(exc),
                }
            )

    return parsed_nodes, errors


__all__ = [
    "ParsedVlessNode",
    "VlessParseError",
    "parse_vless_uri",
    "parse_vless_batch",
]
