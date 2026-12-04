"""Aether Nebula Mod Store core (v1.4.0).

Provides secure Mod Store catalog fetching with ETag caching and registry fallback,
strict SSRF/HTTPS URL validation, GitHub repo/release/direct-ZIP source resolution,
hardened ZIP archive inspection and extraction (Zip Slip, symlink, and zip-bomb
defenses), two-phase inspect-then-install staging with SHA-256 verification and
atomic directory swap, and clean user-Mod uninstallation.

Depends strictly on Python standard library + ``httpx``.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import struct
import tempfile
import threading
import time
from typing import Any, Callable, Iterable
from urllib.parse import quote, unquote, urljoin, urlsplit
import zipfile

import httpx

try:
    from .mod_manager import (
        ALLOWED_PERMISSIONS,
        MOD_SCHEMA_VERSION,
        ModError,
        _MOD_ID_RE,
        _detect_os_system_proxy,
        _validate_manifest,
    )
except ImportError:
    from mod_manager import (  # type: ignore[no-redef]
        ALLOWED_PERMISSIONS,
        MOD_SCHEMA_VERSION,
        ModError,
        _MOD_ID_RE,
        _detect_os_system_proxy,
        _validate_manifest,
    )


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

OFFICIAL_STORE_REPO = "Aetherophas1c/aether-nebula"
OFFICIAL_CATALOG_URL = (
    "https://raw.githubusercontent.com/Aetherophas1c/aether-nebula/main/mod-store/catalog.json"
)
OFFICIAL_REGISTRY_URL = (
    "https://raw.githubusercontent.com/Aetherophas1c/aether-nebula/main/registry/mods.json"
)
MAX_MOD_ARCHIVE_BYTES = 50 * 1024 * 1024  # 50 MiB

ALLOWED_PLATFORMS: frozenset[str] = frozenset({"windows", "macos", "linux"})
INSTALL_META_FILENAME = ".install_meta.json"
DEFAULT_HTTP_TIMEOUT = 20.0
DEFAULT_DOWNLOAD_TIMEOUT = 60.0
DEFAULT_STAGING_TTL_SECONDS = 1800.0
MAX_REDIRECTS = 5
MAX_ARCHIVE_ENTRIES = 2048
_STREAM_CHUNK_BYTES = 64 * 1024
USER_AGENT = "Aether-Nebula-ModStore/1.4.0"

_SEMVER_RE = re.compile(
    r"^\s*[vV]?(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?\s*$"
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_GITHUB_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
_INSPECT_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
_DRIVE_LETTER_RE = re.compile(r"^[A-Za-z]:")

_EXCLUDED_ARCHIVE_DIRS: frozenset[str] = frozenset(
    {"__pycache__", ".pytest_cache", ".git", ".venv", "node_modules", "__MACOSX"}
)
_EXCLUDED_ARCHIVE_FILES: frozenset[str] = frozenset({".DS_Store", "Thumbs.db"})
_EXCLUDED_ARCHIVE_SUFFIXES: tuple[str, ...] = (".pyc", ".pyo")

_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
    }
)
_BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
)

_S_IFMT = 0o170000
_S_IFLNK = 0o120000
_S_IFREG = 0o100000
_S_IFDIR = 0o040000

_DEFAULT_STAGING_DIR = Path(tempfile.gettempdir()) / "aether_nebula_mod_store_staging"


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class ModStoreError(RuntimeError):
    """Base error raised by Mod Store operations."""


class ModStoreSecurityError(ModStoreError):
    """Raised when a security boundary (SSRF, SHA-256, Zip Slip, symlink, zip bomb) is violated."""


# ---------------------------------------------------------------------------
# SemVer helpers
# ---------------------------------------------------------------------------


def parse_semver(version: str) -> tuple[int, int, int, str]:
    """Parse a semantic version string into ``(major, minor, patch, prerelease)``.

    Accepts optional leading ``v``/``V`` and ignores ``+build`` metadata per SemVer 2.0.0.
    Raises :class:`ValueError` if ``version`` is not a valid semantic version.
    """
    if not isinstance(version, str):
        raise ValueError(f"Invalid semantic version (expected str): {version!r}")
    match = _SEMVER_RE.match(version)
    if not match:
        raise ValueError(f"Invalid semantic version: {version!r}")
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3)) if match.group(3) is not None else 0
    prerelease = match.group(4) or ""
    return (major, minor, patch, prerelease)


def _compare_prerelease(pre_a: str, pre_b: str) -> int:
    if pre_a == pre_b:
        return 0
    if not pre_a:
        return 1  # Stable release > pre-release
    if not pre_b:
        return -1

    parts_a = pre_a.split(".")
    parts_b = pre_b.split(".")
    for seg_a, seg_b in zip(parts_a, parts_b):
        if seg_a == seg_b:
            continue
        is_num_a = seg_a.isdigit()
        is_num_b = seg_b.isdigit()
        if is_num_a and is_num_b:
            num_a, num_b = int(seg_a), int(seg_b)
            if num_a != num_b:
                return -1 if num_a < num_b else 1
        elif is_num_a:
            return -1  # Numeric identifiers have lower precedence than non-numeric
        elif is_num_b:
            return 1
        else:
            return -1 if seg_a < seg_b else 1

    if len(parts_a) != len(parts_b):
        return -1 if len(parts_a) < len(parts_b) else 1
    return 0


def compare_semver(a: str, b: str) -> int:
    """Compare two semantic versions, returning ``-1``, ``0``, or ``1``."""
    maj_a, min_a, pat_a, pre_a = parse_semver(a)
    maj_b, min_b, pat_b, pre_b = parse_semver(b)
    core_a = (maj_a, min_a, pat_a)
    core_b = (maj_b, min_b, pat_b)
    if core_a != core_b:
        return -1 if core_a < core_b else 1
    return _compare_prerelease(pre_a, pre_b)


# ---------------------------------------------------------------------------
# Strict SSRF & URL safety
# ---------------------------------------------------------------------------


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP address is loopback, private, link-local, multicast, or reserved."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        if _is_blocked_ip(ip_obj.ipv4_mapped):
            return True
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def _parse_literal_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard or alternate (shorthand/octal/hex/int) IP literals without DNS."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    # Catch non-canonical IPv4 forms like 127.1, 2130706433, 0x7f000001, 0177.0.0.1
    try:
        packed = socket.inet_aton(host)
        return ipaddress.IPv4Address(packed)
    except OSError:
        return None


def _extract_resolved_ip_strings(raw_entries: Iterable[Any]) -> list[str]:
    ips: list[str] = []
    for item in raw_entries:
        if isinstance(item, str):
            val = item.strip()
            if val:
                ips.append(val)
        elif isinstance(item, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
            ips.append(str(item))
        elif isinstance(item, (tuple, list)) and len(item) >= 5:
            # socket.getaddrinfo tuple: (family, type, proto, canonname, sockaddr)
            sockaddr = item[4]
            if isinstance(sockaddr, (tuple, list)) and sockaddr:
                ips.append(str(sockaddr[0]).split("%", 1)[0])
        else:
            raise ModStoreSecurityError(f"DNS 解析器返回了非法结果: {item!r}")
    return ips


def validate_https_url(
    url: str,
    *,
    allow_private: bool = False,
    allow_http_for_tests: bool = False,
    resolver: Callable[[str], Iterable[Any]] | None = None,
) -> str:
    """Validate that ``url`` is a safe HTTPS URL with no SSRF vectors.

    By default (production mode):
      - Strictly requires ``https://`` scheme (rejects ``http://``, ``file://``, ``ftp://``, etc.).
      - Rejects embedded credentials (``user:pass@host``), control chars, and IPv6 zone IDs.
      - Rejects ``localhost``, ``.local``/``.internal``, loopback, RFC1918 private,
        link-local/cloud-metadata, multicast, and reserved IP addresses for both literal
        IPs (including shorthand/octal/hex/decimal IPv4) and DNS-resolved IPs.

    ``allow_private`` and ``allow_http_for_tests`` exist solely for local mock HTTP test
    harnesses and default to ``False``.
    """
    if not isinstance(url, str):
        raise ModStoreSecurityError("URL 必须是字符串")
    cleaned = url.strip()
    if not cleaned:
        raise ModStoreSecurityError("URL 不能为空")
    if any(ch in cleaned for ch in ("\r", "\n", "\x00", "\t")):
        raise ModStoreSecurityError("URL 包含非法控制字符")

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    allowed_schemes = ("https", "http") if allow_http_for_tests else ("https",)
    if scheme not in allowed_schemes:
        raise ModStoreSecurityError(
            f"不允许的 URL 协议 {scheme!r}（仅允许 {'/'.join(allowed_schemes)}://）"
        )

    if parsed.username is not None or parsed.password is not None:
        raise ModStoreSecurityError("禁止在 URL 中内嵌认证凭据")

    # Trigger port validation explicitly
    try:
        port = parsed.port
    except ValueError as exc:
        raise ModStoreSecurityError(f"URL 端口无效: {exc}") from exc

    raw_host = parsed.hostname
    if not raw_host:
        raise ModStoreSecurityError("URL 缺少合法主机名")

    if "%" in raw_host:
        raise ModStoreSecurityError(f"禁止包含作用域标识符的主机地址: {raw_host!r}")

    host = raw_host.strip().lower().rstrip(".")
    if not host:
        raise ModStoreSecurityError("URL 主机名无效")

    if not allow_private:
        if host in _BLOCKED_HOSTNAMES or any(
            host.endswith(suffix) for suffix in _BLOCKED_HOST_SUFFIXES
        ):
            raise ModStoreSecurityError(f"禁止访问本地或内网主机: {host!r}")

        literal_ip = _parse_literal_ip(host)
        if literal_ip is not None:
            if _is_blocked_ip(literal_ip):
                raise ModStoreSecurityError(f"禁止访问私有/回环/保留 IP 地址: {literal_ip}")
        else:
            resolved_ips: list[str] = []
            if resolver is not None:
                try:
                    resolved_ips = _extract_resolved_ip_strings(resolver(host))
                except ModStoreSecurityError:
                    raise
                except Exception as exc:
                    raise ModStoreSecurityError(f"主机 DNS 安全校验失败 ({host}): {exc}") from exc
                if not resolved_ips:
                    raise ModStoreSecurityError(f"主机 DNS 解析结果为空: {host!r}")
            else:
                try:
                    addr_infos = socket.getaddrinfo(
                        host,
                        port or (443 if scheme == "https" else 80),
                        type=socket.SOCK_STREAM,
                    )
                    resolved_ips = _extract_resolved_ip_strings(addr_infos)
                except socket.gaierror:
                    # Offline/proxy-only environments may not resolve public hosts locally;
                    # literal IPs and forbidden local hostnames were already rejected above.
                    resolved_ips = []

            for ip_str in resolved_ips:
                try:
                    ip_obj = ipaddress.ip_address(ip_str)
                except ValueError as exc:
                    raise ModStoreSecurityError(
                        f"DNS 解析返回了无效 IP 地址 ({host} -> {ip_str!r})"
                    ) from exc
                if _is_blocked_ip(ip_obj):
                    raise ModStoreSecurityError(
                        f"主机 {host!r} 解析到受限内网/回环 IP ({ip_obj})，已拦截 (SSRF 防护)"
                    )

    return cleaned


def apply_mirror_prefix(
    url: str,
    mirror_prefix: str,
    *,
    allow_private: bool = False,
    allow_http_for_tests: bool = False,
    resolver: Callable[[str], Iterable[Any]] | None = None,
) -> str:
    """Prepend a validated HTTPS mirror prefix (e.g. ``https://ghproxy.net/``) to ``url``."""
    safe_url = validate_https_url(
        url,
        allow_private=allow_private,
        allow_http_for_tests=allow_http_for_tests,
        resolver=resolver,
    )
    prefix = str(mirror_prefix or "").strip()
    if not prefix:
        return safe_url

    safe_prefix = validate_https_url(
        prefix,
        allow_private=allow_private,
        allow_http_for_tests=allow_http_for_tests,
        resolver=resolver,
    )
    if safe_url.startswith(safe_prefix):
        return safe_url

    if safe_prefix.endswith(("/", "=")):
        combined = f"{safe_prefix}{safe_url}"
    else:
        combined = f"{safe_prefix}/{safe_url}"

    return validate_https_url(
        combined,
        allow_private=allow_private,
        allow_http_for_tests=allow_http_for_tests,
        resolver=resolver,
    )


# ---------------------------------------------------------------------------
# Internal safe HTTP client helpers (manual redirect validation + size caps)
# ---------------------------------------------------------------------------


def _normalize_proxy_url(proxy_url: str | None) -> str | None:
    if proxy_url is None:
        return None
    cleaned = str(proxy_url).strip()
    if not cleaned:
        return None
    if cleaned.lower() == "auto":
        return _detect_os_system_proxy()
    if cleaned.lower().startswith("socks://"):
        return "socks5://" + cleaned[8:]
    return cleaned


def _same_origin(url_a: str, url_b: str) -> bool:
    pa = urlsplit(url_a)
    pb = urlsplit(url_b)
    port_a = pa.port or (443 if pa.scheme.lower() == "https" else 80)
    port_b = pb.port or (443 if pb.scheme.lower() == "https" else 80)
    return (
        pa.scheme.lower() == pb.scheme.lower()
        and (pa.hostname or "").lower() == (pb.hostname or "").lower()
        and port_a == port_b
    )


def _safe_http_get(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    proxy_url: str | None = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    max_bytes: int | None = None,
    allow_unsafe_urls: bool = False,
    resolver: Callable[[str], Iterable[Any]] | None = None,
) -> tuple[int, dict[str, str], bytes, str]:
    """Perform a GET request validating initial URL and every redirect hop against SSRF.

    Strips ``Authorization`` on cross-origin redirects and enforces an optional
    streaming byte limit ``max_bytes``.
    """
    current_url = validate_https_url(
        url,
        allow_private=allow_unsafe_urls,
        allow_http_for_tests=allow_unsafe_urls,
        resolver=resolver,
    )
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)

    norm_proxy = _normalize_proxy_url(proxy_url)
    client_kwargs: dict[str, Any] = {
        "timeout": timeout,
        "follow_redirects": False,
        "trust_env": False,
    }
    if norm_proxy:
        client_kwargs["proxy"] = norm_proxy

    try:
        with httpx.Client(**client_kwargs) as client:
            for hop in range(MAX_REDIRECTS + 1):
                with client.stream("GET", current_url, headers=req_headers) as resp:
                    status = resp.status_code
                    if status in (301, 302, 303, 307, 308):
                        location = resp.headers.get("location")
                        if not location:
                            raise ModStoreError(f"HTTP {status} 重定向缺少 Location 响应头")
                        if hop >= MAX_REDIRECTS:
                            raise ModStoreError(f"HTTP 重定向次数过多（超过 {MAX_REDIRECTS} 次）")
                        next_url = urljoin(current_url, location.strip())
                        next_url = validate_https_url(
                            next_url,
                            allow_private=allow_unsafe_urls,
                            allow_http_for_tests=allow_unsafe_urls,
                            resolver=resolver,
                        )
                        if not _same_origin(current_url, next_url):
                            req_headers = {
                                k: v
                                for k, v in req_headers.items()
                                if k.lower() != "authorization"
                            }
                        current_url = next_url
                        continue

                    if max_bytes is not None:
                        content_len_hdr = resp.headers.get("content-length")
                        if content_len_hdr is not None:
                            try:
                                declared_len = int(content_len_hdr.strip())
                            except ValueError:
                                declared_len = -1
                            if declared_len > max_bytes:
                                raise ModStoreSecurityError(
                                    f"下载文件体积 ({declared_len} 字节) 超出安全上限 ({max_bytes} 字节)"
                                )

                    chunks: list[bytes] = []
                    total = 0
                    for chunk in resp.iter_bytes(chunk_size=_STREAM_CHUNK_BYTES):
                        if not chunk:
                            continue
                        total += len(chunk)
                        if max_bytes is not None and total > max_bytes:
                            raise ModStoreSecurityError(
                                f"下载内容体积超出安全上限 ({max_bytes} 字节)"
                            )
                        chunks.append(chunk)

                    resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                    return status, resp_headers, b"".join(chunks), current_url
    except ModStoreError:
        raise
    except httpx.TimeoutException as exc:
        raise ModStoreError(f"网络请求超时 ({current_url}): {exc}") from exc
    except httpx.HTTPError as exc:
        raise ModStoreError(f"网络请求失败 ({current_url}): {exc}") from exc

    raise ModStoreError("HTTP 请求未能完成")


# ---------------------------------------------------------------------------
# Official Catalog Fetcher & Installed Annotation
# ---------------------------------------------------------------------------


def _normalize_catalog_mod_item(raw: Any, *, source_kind: str) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    mod_id = str(raw.get("id") or "").strip()
    if not _MOD_ID_RE.match(mod_id):
        return None
    name = str(raw.get("name") or mod_id).strip()
    description = str(raw.get("description") or "").strip()
    tagline = str(raw.get("tagline") or "").strip()
    if not tagline and description:
        tagline = description[:140]

    raw_platforms = raw.get("platforms")
    if isinstance(raw_platforms, list) and raw_platforms:
        platforms = [str(p).strip().lower() for p in raw_platforms if str(p).strip()]
    else:
        platforms = ["windows", "macos", "linux"]

    raw_perms = raw.get("permissions")
    permissions = (
        [str(p).strip() for p in raw_perms if str(p).strip()]
        if isinstance(raw_perms, list)
        else []
    )
    raw_tags = raw.get("tags")
    tags = (
        [str(t).strip() for t in raw_tags if str(t).strip()]
        if isinstance(raw_tags, list)
        else []
    )
    raw_ui_slots = raw.get("ui_slots")
    ui_slots = (
        [str(s).strip() for s in raw_ui_slots if str(s).strip()]
        if isinstance(raw_ui_slots, list)
        else []
    )
    raw_screenshots = raw.get("screenshots")
    screenshots = (
        [str(s).strip() for s in raw_screenshots if isinstance(s, str) and s.strip()]
        if isinstance(raw_screenshots, list)
        else []
    )

    official = bool(raw.get("official", False))
    verified = bool(raw.get("verified", official))
    bundled = bool(raw.get("bundled", False))
    homepage = str(raw.get("homepage") or "").strip()
    source_url = str(raw.get("source_url") or homepage).strip()
    try:
        size_bytes = int(raw.get("size_bytes") or 0)
    except (TypeError, ValueError):
        size_bytes = 0

    return {
        "id": mod_id,
        "name": name,
        "tagline": tagline,
        "version": str(raw.get("version") or "0.0.0").strip(),
        "author": str(raw.get("author") or "").strip(),
        "license": str(raw.get("license") or "").strip(),
        "description": description,
        "category": str(raw.get("category") or ("official" if official and source_kind == "registry" else "uncategorized")).strip(),
        "tags": tags,
        "official": official,
        "verified": verified,
        "bundled": bundled,
        "platforms": platforms,
        "permissions": permissions,
        "ui_slots": ui_slots,
        "min_nebula_version": str(raw.get("min_nebula_version") or "").strip(),
        "download_url": str(raw.get("download_url") or "").strip(),
        "sha256": str(raw.get("sha256") or "").strip().lower(),
        "size_bytes": max(0, size_bytes),
        "homepage": homepage,
        "source_url": source_url,
        "screenshots": screenshots,
        "changelog": str(raw.get("changelog") or "").strip(),
    }


def _normalize_catalog_payload(raw: Any, *, source_kind: str) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ModStoreError(f"商店目录 JSON 格式无效（{source_kind} 必须是对象）")
    schema_version = raw.get("schema_version")
    if isinstance(schema_version, bool) or schema_version != MOD_SCHEMA_VERSION:
        raise ModStoreError(
            f"不支持的商店目录 schema_version={schema_version!r}（当前支持 {MOD_SCHEMA_VERSION}）"
        )
    raw_mods = raw.get("mods")
    if not isinstance(raw_mods, list):
        raise ModStoreError(f"商店目录缺少合法的 mods 数组 ({source_kind})")

    mods: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for item in raw_mods:
        norm = _normalize_catalog_mod_item(item, source_kind=source_kind)
        if norm is not None and norm["id"] not in seen_ids:
            seen_ids.add(norm["id"])
            mods.append(norm)

    featured_raw = raw.get("featured_ids")
    featured_ids = (
        [str(fid).strip() for fid in featured_raw if str(fid).strip()]
        if isinstance(featured_raw, list)
        else [m["id"] for m in mods if m.get("official")]
    )

    return {
        "schema_version": MOD_SCHEMA_VERSION,
        "store_name": str(raw.get("store_name") or "Aether Nebula Mod Store").strip(),
        "updated_at": str(raw.get("updated_at") or "").strip(),
        "min_client_version": str(raw.get("min_client_version") or "").strip(),
        "repository": str(raw.get("repository") or f"https://github.com/{OFFICIAL_STORE_REPO}").strip(),
        "featured_ids": featured_ids,
        "mods": mods,
    }


def _read_catalog_cache(cache_path: Path | None) -> dict[str, Any] | None:
    if cache_path is None or not cache_path.is_file():
        return None
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError, UnicodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("catalog"), dict):
        return None
    if not isinstance(data["catalog"].get("mods"), list):
        return None
    return data


def _write_catalog_cache(
    cache_path: Path | None,
    *,
    catalog: dict[str, Any],
    etag: str | None,
    source_url: str,
    source_kind: str,
) -> None:
    if cache_path is None:
        return
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "etag": etag or "",
            "fetched_at": datetime.now(timezone.utc).isoformat(),
            "source_url": source_url,
            "source_kind": source_kind,
            "catalog": catalog,
        }
        tmp_path = cache_path.with_name(f".{cache_path.name}.{secrets.token_hex(4)}.tmp")
        tmp_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(tmp_path, cache_path)
    except OSError:
        # Cache write failure should never break catalog retrieval
        pass


def fetch_store_catalog(
    *,
    catalog_url: str = OFFICIAL_CATALOG_URL,
    registry_url: str = OFFICIAL_REGISTRY_URL,
    cache_path: Path | str | None = None,
    mirror_prefix: str = "",
    proxy_url: str | None = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    force_refresh: bool = False,
    allow_unsafe_urls: bool = False,
    resolver: Callable[[str], Iterable[Any]] | None = None,
) -> dict[str, Any]:
    """Fetch the official Mod Store catalog with ETag caching and multi-tier fallback.

    Resolution order:
      1. ``catalog_url`` (with ``If-None-Match`` ETag when cached and not ``force_refresh``).
         HTTP 304 returns the cached catalog with ``from_cache=True, not_modified=True``.
      2. On error/timeout/invalid payload, automatically falls back to ``registry_url``,
         converting registry entries into standard catalog items.
      3. If both remote endpoints fail and a local cache exists, returns stale cache
         with ``from_cache=True, stale=True``.
    """
    cache_file = Path(cache_path).resolve() if cache_path is not None else None
    cached_record = _read_catalog_cache(cache_file)
    cached_etag = str(cached_record.get("etag") or "").strip() if cached_record else ""

    errors: list[str] = []

    # 1. Primary: official catalog.json
    try:
        target_catalog_url = apply_mirror_prefix(
            catalog_url,
            mirror_prefix,
            allow_private=allow_unsafe_urls,
            allow_http_for_tests=allow_unsafe_urls,
            resolver=resolver,
        )
        req_headers = {"Accept": "application/json"}
        if cached_etag and not force_refresh and cached_record is not None:
            if cached_record.get("source_kind", "catalog") == "catalog":
                req_headers["If-None-Match"] = cached_etag

        status, resp_headers, body, final_url = _safe_http_get(
            target_catalog_url,
            headers=req_headers,
            proxy_url=proxy_url,
            timeout=timeout,
            max_bytes=5 * 1024 * 1024,
            allow_unsafe_urls=allow_unsafe_urls,
            resolver=resolver,
        )
        if status == 304 and cached_record is not None:
            result = dict(cached_record["catalog"])
            result["mods"] = [dict(m) for m in result.get("mods", [])]
            result.update(
                {
                    "source": "catalog",
                    "source_url": final_url,
                    "from_cache": True,
                    "not_modified": True,
                    "stale": False,
                    "etag": resp_headers.get("etag") or cached_etag,
                }
            )
            return result

        if status != 200:
            raise ModStoreError(f"catalog.json 返回 HTTP {status}")

        try:
            raw_json = json.loads(body.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ModStoreError(f"catalog.json JSON 解析失败: {exc}") from exc

        normalized = _normalize_catalog_payload(raw_json, source_kind="catalog")
        etag = resp_headers.get("etag") or ""
        _write_catalog_cache(
            cache_file,
            catalog=normalized,
            etag=etag,
            source_url=final_url,
            source_kind="catalog",
        )
        result = dict(normalized)
        result["mods"] = [dict(m) for m in normalized["mods"]]
        result.update(
            {
                "source": "catalog",
                "source_url": final_url,
                "from_cache": False,
                "not_modified": False,
                "stale": False,
                "etag": etag,
            }
        )
        return result
    except ModStoreSecurityError:
        raise
    except Exception as exc:
        errors.append(f"catalog: {exc}")

    # 2. Fallback: registry/mods.json
    if str(registry_url or "").strip():
        try:
            target_registry_url = apply_mirror_prefix(
                registry_url,
                mirror_prefix,
                allow_private=allow_unsafe_urls,
                allow_http_for_tests=allow_unsafe_urls,
                resolver=resolver,
            )
            status, resp_headers, body, final_url = _safe_http_get(
                target_registry_url,
                headers={"Accept": "application/json"},
                proxy_url=proxy_url,
                timeout=timeout,
                max_bytes=5 * 1024 * 1024,
                allow_unsafe_urls=allow_unsafe_urls,
                resolver=resolver,
            )
            if status != 200:
                raise ModStoreError(f"registry/mods.json 返回 HTTP {status}")

            try:
                raw_json = json.loads(body.decode("utf-8-sig"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ModStoreError(f"registry/mods.json JSON 解析失败: {exc}") from exc

            normalized = _normalize_catalog_payload(raw_json, source_kind="registry")
            etag = resp_headers.get("etag") or ""
            _write_catalog_cache(
                cache_file,
                catalog=normalized,
                etag=etag,
                source_url=final_url,
                source_kind="registry",
            )
            result = dict(normalized)
            result["mods"] = [dict(m) for m in normalized["mods"]]
            result.update(
                {
                    "source": "registry",
                    "source_url": final_url,
                    "from_cache": False,
                    "not_modified": False,
                    "stale": False,
                    "etag": etag,
                    "fallback_reason": errors[0] if errors else "",
                }
            )
            return result
        except ModStoreSecurityError:
            raise
        except Exception as exc:
            errors.append(f"registry: {exc}")

    # 3. Offline fallback: stale local cache
    if cached_record is not None:
        result = dict(cached_record["catalog"])
        result["mods"] = [dict(m) for m in result.get("mods", [])]
        result.update(
            {
                "source": str(cached_record.get("source_kind") or "cache"),
                "source_url": str(cached_record.get("source_url") or ""),
                "from_cache": True,
                "not_modified": False,
                "stale": True,
                "etag": cached_etag,
                "warning": "无法连接远程 Mod 商店，已回退至本地缓存目录",
                "error": "; ".join(errors),
            }
        )
        return result

    raise ModStoreError(f"无法获取 Mod 商店目录（{'; '.join(errors)}）")


def _is_path_inside(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except (ValueError, OSError):
        return False


def _is_installed_mod_bundled(
    mod_id: str,
    installed_entry: dict[str, Any],
    catalog_item: dict[str, Any],
    user_mods_root: Path | None,
) -> bool:
    """Determine whether an installed Mod is bundled (read-only) vs user-installed."""
    mod_dir_raw = str(installed_entry.get("mod_dir") or "").strip()

    if user_mods_root is not None:
        if mod_dir_raw:
            return not _is_path_inside(Path(mod_dir_raw), user_mods_root)
        user_mod_path = user_mods_root / mod_id
        if (user_mod_path / "mod.json").is_file() or (
            user_mod_path / INSTALL_META_FILENAME
        ).is_file():
            return False
        return bool(installed_entry.get("bundled", catalog_item.get("bundled", False)))

    if "bundled" in installed_entry and installed_entry["bundled"] is not None:
        return bool(installed_entry["bundled"])

    if mod_dir_raw:
        meta_path = Path(mod_dir_raw) / INSTALL_META_FILENAME
        if meta_path.is_file():
            return False

    return bool(catalog_item.get("bundled", False))


def annotate_catalog_with_installed(
    catalog_mods: list[dict[str, Any]],
    installed_mods: list[dict[str, Any]],
    *,
    user_mods_dir: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Enrich catalog items with local installation and update status fields.

    Adds to each returned copy:
      - ``install_status``: ``"not_installed"`` | ``"installed"`` | ``"update_available"`` | ``"bundled"``
      - ``installed_version``: ``str | None``
      - ``can_update``: ``bool``
      - ``can_uninstall``: ``bool``
    """
    installed_by_id: dict[str, dict[str, Any]] = {}
    for entry in installed_mods or []:
        if not isinstance(entry, dict):
            continue
        mid = str(entry.get("id") or "").strip()
        if mid:
            installed_by_id[mid] = entry

    user_mods_root = Path(user_mods_dir).resolve() if user_mods_dir is not None else None
    annotated: list[dict[str, Any]] = []

    for item in catalog_mods or []:
        if not isinstance(item, dict):
            continue
        enriched = dict(item)
        mod_id = str(item.get("id") or "").strip()
        inst = installed_by_id.get(mod_id)

        if inst is None:
            enriched["install_status"] = "not_installed"
            enriched["installed_version"] = None
            enriched["can_update"] = False
            enriched["can_uninstall"] = False
            annotated.append(enriched)
            continue

        inst_ver = str(inst.get("version") or "0.0.0").strip()
        cat_ver = str(item.get("version") or "0.0.0").strip()
        is_bundled = _is_installed_mod_bundled(mod_id, inst, item, user_mods_root)

        has_update = False
        try:
            has_update = compare_semver(cat_ver, inst_ver) > 0
        except ValueError:
            has_update = False

        if has_update:
            status = "update_available"
        elif is_bundled:
            status = "bundled"
        else:
            status = "installed"

        enriched["install_status"] = status
        enriched["installed_version"] = inst_ver
        enriched["can_update"] = has_update
        enriched["can_uninstall"] = not is_bundled
        annotated.append(enriched)

    return annotated


# ---------------------------------------------------------------------------
# GitHub Source Resolver
# ---------------------------------------------------------------------------


def _infer_mod_id_hint_from_subpath(subpath: str) -> str | None:
    parts = [p for p in subpath.split("/") if p]
    if len(parts) >= 2 and parts[-2] == "mods" and _MOD_ID_RE.match(parts[-1]):
        return parts[-1]
    return None


def _validate_github_owner_repo(owner: str, repo: str) -> tuple[str, str]:
    clean_owner = owner.strip()
    clean_repo = repo.strip()
    if clean_repo.endswith(".git"):
        clean_repo = clean_repo[:-4]
    if (
        not clean_owner
        or not clean_repo
        or clean_owner in (".", "..")
        or clean_repo in (".", "..")
        or not _GITHUB_NAME_RE.match(clean_owner)
        or not _GITHUB_NAME_RE.match(clean_repo)
    ):
        raise ModStoreError(f"非法的 GitHub 仓库标识: {owner}/{repo}")
    return clean_owner, clean_repo


def parse_github_source(
    raw: str,
    *,
    allow_unsafe_urls: bool = False,
    resolver: Callable[[str], Iterable[Any]] | None = None,
) -> dict[str, Any]:
    """Parse a Mod source specifier (GitHub repo/release URL, ``owner/repo``, or ``.zip`` URL)."""
    if not isinstance(raw, str):
        raise ModStoreError("Mod 来源地址必须是字符串")
    cleaned = raw.strip()
    if not cleaned:
        raise ModStoreError("Mod 来源地址不能为空")

    # Shorthand: owner/repo (no scheme)
    if "://" not in cleaned:
        if cleaned.startswith("/") or cleaned.startswith("\\") or ":" in cleaned:
            raise ModStoreSecurityError(f"不允许的本地路径或协议格式: {cleaned!r}")
        parts = cleaned.strip("/").split("/")
        if len(parts) != 2:
            raise ModStoreError(
                f"无法识别的 Mod 来源 {cleaned!r}（支持 owner/repo、GitHub 链接或 HTTPS .zip 地址）"
            )
        owner, repo = _validate_github_owner_repo(parts[0], parts[1])
        is_official = f"{owner}/{repo}".lower() == OFFICIAL_STORE_REPO.lower()
        return {
            "kind": "github_repo",
            "owner": owner,
            "repo": repo,
            "ref": None,
            "tag": None,
            "subpath": "",
            "mod_id_hint": None,
            "source_url": f"https://github.com/{owner}/{repo}",
            "download_url": None,
            "is_official": is_official,
        }

    # URL input: strictly validate SSRF / HTTPS first
    safe_url = validate_https_url(
        cleaned,
        allow_private=allow_unsafe_urls,
        allow_http_for_tests=allow_unsafe_urls,
        resolver=resolver,
    )
    parsed = urlsplit(safe_url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    path_parts = [p for p in path.split("/") if p]

    # Direct .zip archive URL (including GitHub release asset direct download URLs)
    if path.lower().endswith(".zip"):
        owner: str | None = None
        repo: str | None = None
        is_official = False
        if host in ("github.com", "www.github.com", "raw.githubusercontent.com", "codeload.github.com"):
            if len(path_parts) >= 2:
                try:
                    owner, repo = _validate_github_owner_repo(path_parts[0], path_parts[1])
                    is_official = f"{owner}/{repo}".lower() == OFFICIAL_STORE_REPO.lower()
                except ModStoreError:
                    owner, repo = None, None
        return {
            "kind": "direct_zip",
            "owner": owner,
            "repo": repo,
            "ref": None,
            "tag": None,
            "subpath": "",
            "mod_id_hint": None,
            "source_url": safe_url,
            "download_url": safe_url,
            "is_official": is_official,
        }

    # GitHub repository / tree / release URL
    if host in ("github.com", "www.github.com"):
        if len(path_parts) < 2:
            raise ModStoreError(f"GitHub 链接缺少仓库路径: {safe_url}")
        owner, repo = _validate_github_owner_repo(path_parts[0], path_parts[1])
        rest = path_parts[2:]
        is_official = f"{owner}/{repo}".lower() == OFFICIAL_STORE_REPO.lower()

        if not rest:
            return {
                "kind": "github_repo",
                "owner": owner,
                "repo": repo,
                "ref": None,
                "tag": None,
                "subpath": "",
                "mod_id_hint": None,
                "source_url": f"https://github.com/{owner}/{repo}",
                "download_url": None,
                "is_official": is_official,
            }

        if rest[0] == "tree" and len(rest) >= 2:
            ref = unquote(rest[1])
            subpath = "/".join(unquote(seg) for seg in rest[2:])
            return {
                "kind": "github_repo",
                "owner": owner,
                "repo": repo,
                "ref": ref,
                "tag": None,
                "subpath": subpath,
                "mod_id_hint": _infer_mod_id_hint_from_subpath(subpath),
                "source_url": safe_url,
                "download_url": None,
                "is_official": is_official,
            }

        if rest == ["releases"] or rest == ["releases", "latest"]:
            return {
                "kind": "github_release",
                "owner": owner,
                "repo": repo,
                "ref": None,
                "tag": None,
                "subpath": "",
                "mod_id_hint": None,
                "source_url": f"https://github.com/{owner}/{repo}/releases",
                "download_url": None,
                "is_official": is_official,
            }

        if len(rest) >= 3 and rest[0] == "releases" and rest[1] == "tag":
            tag = "/".join(unquote(seg) for seg in rest[2:])
            return {
                "kind": "github_release",
                "owner": owner,
                "repo": repo,
                "ref": None,
                "tag": tag,
                "subpath": "",
                "mod_id_hint": None,
                "source_url": safe_url,
                "download_url": None,
                "is_official": is_official,
            }

        raise ModStoreError(f"不支持的 GitHub 链接路径格式: {safe_url}")

    raise ModStoreError(
        f"无法识别的 Mod 下载地址（仅支持 GitHub 仓库/Release 链接或 .zip 直链）: {safe_url}"
    )


def _select_release_zip_asset(
    assets: list[Any],
    *,
    mod_id_hint: str | None = None,
) -> dict[str, Any] | None:
    zip_assets: list[dict[str, Any]] = []
    for asset in assets or []:
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name") or "").strip()
        dl_url = str(asset.get("browser_download_url") or "").strip()
        if name.lower().endswith(".zip") and dl_url:
            zip_assets.append(asset)

    if not zip_assets:
        return None

    # Priority 1: explicit nebula-mod-<mod_id_hint>*.zip match
    if mod_id_hint:
        hint_lower = mod_id_hint.strip().lower()
        hint_matches = [
            a
            for a in zip_assets
            if str(a.get("name") or "").lower().startswith(f"nebula-mod-{hint_lower}-")
            or str(a.get("name") or "").lower() == f"nebula-mod-{hint_lower}.zip"
        ]
        if len(hint_matches) == 1:
            return hint_matches[0]
        if len(hint_matches) > 1:
            # Prefer exact/latest sorted lexicographically (highest version)
            return sorted(hint_matches, key=lambda a: str(a.get("name") or ""))[-1]

    # Priority 2: nebula-mod-*.zip assets
    nebula_assets = [
        a for a in zip_assets if str(a.get("name") or "").lower().startswith("nebula-mod-")
    ]
    if len(nebula_assets) == 1:
        return nebula_assets[0]
    if len(nebula_assets) > 1:
        names = ", ".join(str(a.get("name") or "") for a in nebula_assets)
        raise ModStoreError(
            f"该 Release 包含多个 nebula-mod 压缩包，请指定目标 Mod ID 或直接粘贴具体 .zip 链接（候选: {names}）"
        )

    # Priority 3: single .zip asset
    if len(zip_assets) == 1:
        return zip_assets[0]

    return None


def resolve_mod_download(
    source: str | dict[str, Any],
    *,
    github_token: str = "",
    mirror_prefix: str = "",
    proxy_url: str | None = None,
    api_base: str = "https://api.github.com",
    mod_id_hint: str | None = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    allow_unsafe_urls: bool = False,
    resolver: Callable[[str], Iterable[Any]] | None = None,
) -> dict[str, Any]:
    """Resolve a Mod source (direct ``.zip`` URL, GitHub repo, or release) to a download URL."""
    if isinstance(source, dict):
        parsed = dict(source)
    else:
        parsed = parse_github_source(
            source,
            allow_unsafe_urls=allow_unsafe_urls,
            resolver=resolver,
        )

    effective_hint = mod_id_hint or parsed.get("mod_id_hint")
    kind = parsed.get("kind")

    if kind == "direct_zip":
        raw_dl = str(parsed.get("download_url") or parsed.get("source_url") or "").strip()
        final_dl = apply_mirror_prefix(
            raw_dl,
            mirror_prefix,
            allow_private=allow_unsafe_urls,
            allow_http_for_tests=allow_unsafe_urls,
            resolver=resolver,
        )
        asset_name = Path(urlsplit(raw_dl).path).name or "mod.zip"
        return {
            "download_url": final_dl,
            "original_download_url": raw_dl,
            "source_url": str(parsed.get("source_url") or raw_dl),
            "is_official": bool(parsed.get("is_official", False)),
            "kind": "direct_zip",
            "owner": parsed.get("owner"),
            "repo": parsed.get("repo"),
            "tag": parsed.get("tag") or "",
            "ref": parsed.get("ref") or "",
            "mod_id_hint": effective_hint,
            "asset_name": asset_name,
            "changelog": "",
            "expected_sha256": "",
        }

    if kind not in ("github_repo", "github_release"):
        raise ModStoreError(f"不支持的 Mod 来源类型: {kind!r}")

    safe_api_base = validate_https_url(
        api_base,
        allow_private=allow_unsafe_urls,
        allow_http_for_tests=allow_unsafe_urls,
        resolver=resolver,
    ).rstrip("/")

    owner = str(parsed["owner"])
    repo = str(parsed["repo"])
    tag = parsed.get("tag")
    ref = parsed.get("ref")
    is_official = bool(parsed.get("is_official", False))
    source_url = str(parsed.get("source_url") or f"https://github.com/{owner}/{repo}")

    # Explicit branch URL (/tree/<branch>) goes straight to branch zipball
    if kind == "github_repo" and ref and not tag:
        raw_zipball = f"{safe_api_base}/repos/{owner}/{repo}/zipball/{quote(str(ref), safe='')}"
        final_dl = apply_mirror_prefix(
            raw_zipball,
            mirror_prefix,
            allow_private=allow_unsafe_urls,
            allow_http_for_tests=allow_unsafe_urls,
            resolver=resolver,
        )
        return {
            "download_url": final_dl,
            "original_download_url": raw_zipball,
            "source_url": source_url,
            "is_official": is_official,
            "kind": "github_zipball",
            "owner": owner,
            "repo": repo,
            "tag": "",
            "ref": str(ref),
            "mod_id_hint": effective_hint,
            "asset_name": f"{repo}-{ref}.zip",
            "changelog": "",
            "expected_sha256": "",
        }

    # Query GitHub Releases API (specific tag or latest)
    if tag:
        release_api_url = (
            f"{safe_api_base}/repos/{owner}/{repo}/releases/tags/{quote(str(tag), safe='')}"
        )
    else:
        release_api_url = f"{safe_api_base}/repos/{owner}/{repo}/releases/latest"

    api_headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    clean_token = str(github_token or "").strip()
    if clean_token:
        api_headers["Authorization"] = f"Bearer {clean_token}"

    status, _resp_headers, body, _final_url = _safe_http_get(
        release_api_url,
        headers=api_headers,
        proxy_url=proxy_url,
        timeout=timeout,
        max_bytes=5 * 1024 * 1024,
        allow_unsafe_urls=allow_unsafe_urls,
        resolver=resolver,
    )

    if status == 200:
        try:
            release_data = json.loads(body.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ModStoreError(f"GitHub Release API 返回了无效 JSON: {exc}") from exc

        if isinstance(release_data, dict):
            chosen_asset = _select_release_zip_asset(
                release_data.get("assets") or [],
                mod_id_hint=effective_hint,
            )
            if chosen_asset is not None:
                raw_asset_url = str(chosen_asset["browser_download_url"]).strip()
                final_dl = apply_mirror_prefix(
                    raw_asset_url,
                    mirror_prefix,
                    allow_private=allow_unsafe_urls,
                    allow_http_for_tests=allow_unsafe_urls,
                    resolver=resolver,
                )
                return {
                    "download_url": final_dl,
                    "original_download_url": raw_asset_url,
                    "source_url": str(release_data.get("html_url") or source_url),
                    "is_official": is_official,
                    "kind": "github_release_asset",
                    "owner": owner,
                    "repo": repo,
                    "tag": str(release_data.get("tag_name") or tag or ""),
                    "ref": "",
                    "mod_id_hint": effective_hint,
                    "asset_name": str(chosen_asset.get("name") or "mod.zip"),
                    "changelog": str(release_data.get("body") or "").strip(),
                    "expected_sha256": "",
                }

            # Release exists but has no matching .zip asset -> fallback to zipball
            release_tag = str(release_data.get("tag_name") or tag or "").strip()
            fallback_zipball = str(release_data.get("zipball_url") or "").strip()
            if not fallback_zipball:
                fallback_zipball = (
                    f"{safe_api_base}/repos/{owner}/{repo}/zipball/{quote(release_tag, safe='')}"
                    if release_tag
                    else f"{safe_api_base}/repos/{owner}/{repo}/zipball"
                )
            final_dl = apply_mirror_prefix(
                fallback_zipball,
                mirror_prefix,
                allow_private=allow_unsafe_urls,
                allow_http_for_tests=allow_unsafe_urls,
                resolver=resolver,
            )
            return {
                "download_url": final_dl,
                "original_download_url": fallback_zipball,
                "source_url": str(release_data.get("html_url") or source_url),
                "is_official": is_official,
                "kind": "github_zipball",
                "owner": owner,
                "repo": repo,
                "tag": release_tag,
                "ref": "",
                "mod_id_hint": effective_hint,
                "asset_name": f"{repo}-{release_tag or 'default'}.zip",
                "changelog": str(release_data.get("body") or "").strip(),
                "expected_sha256": "",
            }

    elif status == 404:
        # No releases published yet -> fall back to repo zipball (or tag zipball if tag given)
        raw_zipball = (
            f"{safe_api_base}/repos/{owner}/{repo}/zipball/{quote(str(tag), safe='')}"
            if tag
            else f"{safe_api_base}/repos/{owner}/{repo}/zipball"
        )
        final_dl = apply_mirror_prefix(
            raw_zipball,
            mirror_prefix,
            allow_private=allow_unsafe_urls,
            allow_http_for_tests=allow_unsafe_urls,
            resolver=resolver,
        )
        return {
            "download_url": final_dl,
            "original_download_url": raw_zipball,
            "source_url": source_url,
            "is_official": is_official,
            "kind": "github_zipball",
            "owner": owner,
            "repo": repo,
            "tag": str(tag or ""),
            "ref": "",
            "mod_id_hint": effective_hint,
            "asset_name": f"{repo}.zip",
            "changelog": "",
            "expected_sha256": "",
        }
    elif status in (401, 403):
        raise ModStoreError(
            f"GitHub API 访问受限 (HTTP {status})，请检查仓库权限或配置 GitHub Token 以提升速率限制"
        )
    else:
        raise ModStoreError(f"查询 GitHub Release 失败 (HTTP {status}): {release_api_url}")

    raise ModStoreError(f"无法解析 GitHub 下载源: {source_url}")


# ---------------------------------------------------------------------------
# Safe Archive Inspection & Extraction
# ---------------------------------------------------------------------------


def _normalize_and_validate_zip_path(raw_name: str) -> tuple[str, list[str], bool]:
    """Validate a ZIP member path against Zip Slip and return ``(posix_path, parts, is_dir)``."""
    if not raw_name or "\x00" in raw_name:
        raise ModStoreSecurityError(f"压缩包包含非法空路径或空字节: {raw_name!r}")
    if raw_name.startswith(("/", "\\")):
        raise ModStoreSecurityError(f"压缩包包含绝对路径 (Zip Slip): {raw_name!r}")
    if _DRIVE_LETTER_RE.match(raw_name) or ":" in raw_name:
        raise ModStoreSecurityError(f"压缩包包含盘符或冒号路径 (Zip Slip): {raw_name!r}")

    is_dir = raw_name.endswith(("/", "\\"))
    raw_segments = re.split(r"[/\\]", raw_name)
    parts: list[str] = []
    for seg in raw_segments:
        if seg == "" or seg == ".":
            continue
        if seg == "..":
            raise ModStoreSecurityError(f"压缩包包含路径穿越 '..' (Zip Slip): {raw_name!r}")
        parts.append(seg)

    if not parts and not is_dir:
        raise ModStoreSecurityError(f"压缩包包含非法路径: {raw_name!r}")

    return "/".join(parts), parts, is_dir


def _check_raw_zip_header_filenames(zf: zipfile.ZipFile) -> None:
    """Inspect raw Local File Header filenames to catch null bytes and CD/LFH mismatches.

    Python's stdlib :class:`zipfile.ZipInfo` silently truncates filenames at ``\\x00``;
    reading the raw LFH filename bytes defeats null-byte truncation and header-mismatch attacks.
    """
    fp = getattr(zf, "fp", None)
    if fp is None:
        return
    try:
        orig_pos = fp.tell()
    except OSError:
        return

    try:
        for info in zf.infolist():
            offset = getattr(info, "header_offset", None)
            if offset is None or offset < 0:
                continue
            fp.seek(offset)
            lfh = fp.read(30)
            if len(lfh) < 30 or lfh[:4] != b"PK\x03\x04":
                raise ModStoreSecurityError(
                    f"压缩包本地文件头损坏或签名无效: {info.filename!r}"
                )
            (fname_len,) = struct.unpack("<H", lfh[26:28])
            raw_fname = fp.read(fname_len)
            if len(raw_fname) != fname_len:
                raise ModStoreSecurityError(f"压缩包本地文件头文件名被截断: {info.filename!r}")
            if b"\x00" in raw_fname:
                raise ModStoreSecurityError(
                    f"压缩包包含空字节 (null byte) 文件名: {raw_fname!r}"
                )
            encoding = "utf-8" if (info.flag_bits & 0x800) else "cp437"
            try:
                decoded_lfh_name = raw_fname.decode(encoding)
            except UnicodeDecodeError as exc:
                raise ModStoreSecurityError(
                    f"压缩包本地文件头文件名解码失败: {raw_fname!r}"
                ) from exc
            if decoded_lfh_name != info.filename:
                raise ModStoreSecurityError(
                    f"压缩包中央目录与本地文件头文件名不一致（疑似空字节截断或头篡改）: "
                    f"{info.filename!r} != {decoded_lfh_name!r}"
                )
    finally:
        try:
            fp.seek(orig_pos)
        except OSError:
            pass


def _validate_zip_security(
    zf: zipfile.ZipFile,
    *,
    max_bytes: int = MAX_MOD_ARCHIVE_BYTES,
) -> tuple[list[tuple[zipfile.ZipInfo, str, list[str], bool]], int]:
    """Validate every entry in ``zf`` for Zip Slip, symlinks, special files, and size limits."""
    infos = zf.infolist()
    if len(infos) > MAX_ARCHIVE_ENTRIES:
        raise ModStoreSecurityError(
            f"压缩包内文件数量 ({len(infos)}) 超出上限 ({MAX_ARCHIVE_ENTRIES})"
        )

    _check_raw_zip_header_filenames(zf)

    validated: list[tuple[zipfile.ZipInfo, str, list[str], bool]] = []
    declared_total = 0

    for info in infos:
        unix_mode = (info.external_attr >> 16) & _S_IFMT
        if unix_mode == _S_IFLNK:
            raise ModStoreSecurityError(
                f"禁止压缩包包含符号链接 (symlink): {info.filename!r}"
            )
        if unix_mode not in (0, _S_IFREG, _S_IFDIR):
            raise ModStoreSecurityError(
                f"压缩包包含不受支持的特殊文件类型 (mode={oct(unix_mode)}): {info.filename!r}"
            )

        posix_path, parts, is_dir = _normalize_and_validate_zip_path(info.filename)
        if info.is_dir() or unix_mode == _S_IFDIR:
            is_dir = True

        if info.file_size < 0:
            raise ModStoreSecurityError(f"压缩包条目声明了非法文件大小: {info.filename!r}")
        declared_total += info.file_size
        if declared_total > max_bytes:
            raise ModStoreSecurityError(
                f"压缩包声明解压总大小 ({declared_total} 字节) 超出安全上限 ({max_bytes} 字节)"
            )

        validated.append((info, posix_path, parts, is_dir))

    return validated, declared_total


def _stream_read_zip_member(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    remaining_budget: int,
) -> bytes:
    """Read a ZIP member with strict streaming byte accounting against spoofed zip bombs."""
    chunks: list[bytes] = []
    read_bytes = 0
    with zf.open(info, "r") as fp:
        while True:
            chunk = fp.read(_STREAM_CHUNK_BYTES)
            if not chunk:
                break
            read_bytes += len(chunk)
            if read_bytes > remaining_budget:
                raise ModStoreSecurityError(
                    f"压缩包实际解压体积超出安全上限（检测到潜在 Zip Bomb: {info.filename!r}）"
                )
            chunks.append(chunk)
    return b"".join(chunks)


def _verify_actual_uncompressed_total(
    zf: zipfile.ZipFile,
    entries: list[tuple[zipfile.ZipInfo, str, list[str], bool]],
    *,
    max_bytes: int,
) -> int:
    """Stream-decompress every file entry to defeat spoofed central-directory file sizes."""
    total_actual = 0
    for info, _posix_path, _parts, is_dir in entries:
        if is_dir:
            continue
        with zf.open(info, "r") as fp:
            while True:
                chunk = fp.read(_STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                total_actual += len(chunk)
                if total_actual > max_bytes:
                    raise ModStoreSecurityError(
                        f"压缩包实际解压总大小超出安全上限 ({max_bytes} 字节，疑似 Zip Bomb)"
                    )
    return total_actual


def _is_ignored_manifest_prefix(prefix_parts: list[str]) -> bool:
    if any(seg in _EXCLUDED_ARCHIVE_DIRS or seg == "_template" for seg in prefix_parts):
        return True
    if prefix_parts and prefix_parts[-1].startswith((".", "_")):
        return True
    return False


def _is_supported_manifest_layout(prefix_parts: list[str]) -> bool:
    """Check whether ``prefix_parts`` matches supported Mod archive layouts (Cases A/B/C)."""
    depth = len(prefix_parts)
    if depth == 0:
        # Case B: mod.json at ZIP root
        return True
    if depth == 1:
        # Case A: <mod_id>/mod.json  OR  Case C1: <repo>-<sha>/mod.json
        return True
    if depth == 2 and prefix_parts[0] == "mods":
        # Direct mods/<mod_id>/mod.json
        return True
    if depth == 3 and prefix_parts[1] == "mods":
        # Case C2: <repo>-<sha>/mods/<mod_id>/mod.json
        return True
    if depth == 3 and prefix_parts[0] == "PrivateBrowserManager" and prefix_parts[1] == "mods":
        # Direct PrivateBrowserManager/mods/<mod_id>/mod.json
        return True
    if (
        depth == 4
        and prefix_parts[1] == "PrivateBrowserManager"
        and prefix_parts[2] == "mods"
    ):
        # Case C3: <repo>-<sha>/PrivateBrowserManager/mods/<mod_id>/mod.json
        return True
    return False


def _safe_rel_in_subtree(rel_path: str, *, field_name: str) -> str:
    cleaned = str(rel_path or "").strip()
    if not cleaned or "\x00" in cleaned or cleaned.startswith(("/", "\\")) or ":" in cleaned:
        raise ModStoreError(f"mod.json 中 {field_name} 路径不合法: {rel_path!r}")
    segs = [s for s in re.split(r"[/\\]", cleaned) if s not in ("", ".")]
    if not segs or any(s == ".." for s in segs):
        raise ModStoreError(f"mod.json 中 {field_name} 路径包含越界片段: {rel_path!r}")
    return "/".join(segs)


def _locate_and_validate_mod_in_zip(
    zf: zipfile.ZipFile,
    entries: list[tuple[zipfile.ZipInfo, str, list[str], bool]],
    *,
    mod_id_hint: str | None = None,
    explicit_prefix: str | None = None,
    max_bytes: int = MAX_MOD_ARCHIVE_BYTES,
) -> dict[str, Any]:
    """Find the target ``mod.json`` subtree inside ``zf`` and validate manifest + required files."""
    manifest_candidates: list[tuple[zipfile.ZipInfo, list[str], str]] = []
    for info, posix_path, parts, is_dir in entries:
        if is_dir or not parts or parts[-1] != "mod.json":
            continue
        prefix_parts = parts[:-1]
        if _is_ignored_manifest_prefix(prefix_parts):
            continue
        if explicit_prefix is not None:
            prefix_str = "/".join(prefix_parts)
            if prefix_str == explicit_prefix.strip("/"):
                manifest_candidates.append((info, prefix_parts, prefix_str))
        elif _is_supported_manifest_layout(prefix_parts):
            manifest_candidates.append((info, prefix_parts, "/".join(prefix_parts)))

    if not manifest_candidates:
        raise ModStoreError("压缩包中未找到有效的 mod.json 清单文件")

    # Pre-read each candidate's JSON so we can match mod_id_hint or report clean candidates
    parsed_candidates: list[dict[str, Any]] = []
    parse_errors: list[str] = []
    for info, prefix_parts, prefix_str in manifest_candidates:
        try:
            raw_bytes = _stream_read_zip_member(zf, info, remaining_budget=min(max_bytes, 2 * 1024 * 1024))
            raw_obj = json.loads(raw_bytes.decode("utf-8-sig"))
        except ModStoreSecurityError:
            raise
        except Exception as exc:
            parse_errors.append(f"{info.filename}: {exc}")
            continue
        if not isinstance(raw_obj, dict):
            parse_errors.append(f"{info.filename}: mod.json 必须是 JSON 对象")
            continue
        cand_id = str(raw_obj.get("id") or "").strip()
        parsed_candidates.append(
            {
                "info": info,
                "prefix_parts": prefix_parts,
                "prefix": prefix_str,
                "raw_manifest": raw_obj,
                "id": cand_id,
            }
        )

    if not parsed_candidates:
        detail = "; ".join(parse_errors) if parse_errors else "无法解析 mod.json"
        raise ModStoreError(f"mod.json 清单解析失败: {detail}")

    selected: dict[str, Any]
    clean_hint = str(mod_id_hint or "").strip()
    if clean_hint:
        matched = [
            c
            for c in parsed_candidates
            if c["id"] == clean_hint
            or (c["prefix_parts"] and c["prefix_parts"][-1] == clean_hint)
        ]
        if not matched:
            avail = ", ".join(c["id"] or (c["prefix"] or "<root>") for c in parsed_candidates)
            raise ModStoreError(
                f"压缩包中未找到指定 Mod '{clean_hint}'（可用候选: {avail}）"
            )
        if len(matched) > 1:
            avail = ", ".join(c["prefix"] or "<root>" for c in matched)
            raise ModStoreError(
                f"压缩包中存在多个匹配 '{clean_hint}' 的 Mod 清单（{avail}）"
            )
        selected = matched[0]
    else:
        if len(parsed_candidates) > 1:
            avail = ", ".join(
                sorted(c["id"] or (c["prefix"] or "<root>") for c in parsed_candidates)
            )
            raise ModStoreError(
                f"压缩包包含多个 Mod，请通过 mod_id_hint 指定安装目标（候选: {avail}）"
            )
        selected = parsed_candidates[0]

    raw_manifest = selected["raw_manifest"]
    prefix_parts = selected["prefix_parts"]
    prefix = selected["prefix"]

    # Reject bool schema_version (in Python isinstance(True, int) and True == 1)
    schema_ver = raw_manifest.get("schema_version")
    if isinstance(schema_ver, bool) or schema_ver != MOD_SCHEMA_VERSION:
        raise ModStoreError(
            f"不支持的 mod.json schema_version={schema_ver!r}（当前支持 {MOD_SCHEMA_VERSION}）"
        )

    mod_id = str(raw_manifest.get("id") or "").strip()
    if not _MOD_ID_RE.match(mod_id):
        raise ModStoreError(
            f"非法的 Mod ID {mod_id!r}（仅允许小写字母、数字、下划线和短横线，长度 1-32）"
        )

    # Reuse ModManager's strict manifest validator (aligns schema_version, id, name, permissions, ui)
    try:
        manifest, perms = _validate_manifest(raw_manifest, mod_id)
    except ModError as exc:
        raise ModStoreError(str(exc)) from exc

    # Version must be valid SemVer
    version = str(manifest.get("version") or "").strip()
    if not version:
        raise ModStoreError("mod.json 缺少 version 字段")
    try:
        parse_semver(version)
    except ValueError as exc:
        raise ModStoreError(f"mod.json 的 version 字段不是合法语义化版本号: {version!r}") from exc

    # Platforms validation
    raw_platforms = manifest.get("platforms")
    if raw_platforms is None:
        platforms = ["windows", "macos", "linux"]
    else:
        if not isinstance(raw_platforms, list) or not raw_platforms:
            raise ModStoreError("mod.json 的 platforms 必须是非空数组")
        platforms = []
        for plat in raw_platforms:
            plat_str = str(plat).strip().lower()
            if plat_str not in ALLOWED_PLATFORMS:
                raise ModStoreError(f"mod.json 包含不支持的平台声明: {plat!r}")
            if plat_str not in platforms:
                platforms.append(plat_str)

    # Collect relative file paths inside selected subtree
    subtree_files: dict[str, zipfile.ZipInfo] = {}
    for info, _posix_path, parts, is_dir in entries:
        if is_dir:
            continue
        if prefix_parts:
            if len(parts) <= len(prefix_parts) or parts[: len(prefix_parts)] != prefix_parts:
                continue
            rel_parts = parts[len(prefix_parts) :]
        else:
            rel_parts = parts
        if any(seg in _EXCLUDED_ARCHIVE_DIRS for seg in rel_parts):
            continue
        if rel_parts[-1] in _EXCLUDED_ARCHIVE_FILES or rel_parts[-1].endswith(
            _EXCLUDED_ARCHIVE_SUFFIXES
        ):
            continue
        subtree_files["/".join(rel_parts)] = info

    # Verify backend file exists in subtree
    backend_rel = _safe_rel_in_subtree(
        str(manifest.get("backend") or "backend.py"),
        field_name="backend",
    )
    if backend_rel not in subtree_files:
        raise ModStoreError(f"压缩包中未找到 mod.json 声明的后端入口文件: {backend_rel}")

    # Verify declared UI files (if any) exist in subtree
    ui = manifest.get("ui") or {}
    if isinstance(ui, dict):
        for ui_field in ("entry", "script", "style"):
            raw_ui_rel = str(ui.get(ui_field) or "").strip()
            if raw_ui_rel:
                norm_ui_rel = _safe_rel_in_subtree(raw_ui_rel, field_name=f"ui.{ui_field}")
                if norm_ui_rel not in subtree_files:
                    raise ModStoreError(
                        f"压缩包中未找到 mod.json 声明的前端文件 ui.{ui_field}: {raw_ui_rel}"
                    )

    return {
        "id": mod_id,
        "name": str(manifest.get("name") or mod_id).strip(),
        "version": version,
        "author": str(manifest.get("author") or "").strip(),
        "description": str(manifest.get("description") or "").strip(),
        "min_nebula_version": str(manifest.get("min_nebula_version") or "").strip(),
        "platforms": platforms,
        "permissions": sorted(perms),
        "backend": backend_rel,
        "manifest": manifest,
        "archive_prefix": prefix,
        "subtree_files": subtree_files,
    }


def inspect_mod_archive_bytes(
    archive_bytes: bytes,
    *,
    mod_id_hint: str | None = None,
    max_bytes: int = MAX_MOD_ARCHIVE_BYTES,
) -> dict[str, Any]:
    """Validate and inspect a Mod ZIP archive in memory without writing to disk."""
    if not isinstance(archive_bytes, (bytes, bytearray)):
        raise ModStoreError("压缩包内容必须是字节串")
    raw_bytes = bytes(archive_bytes)
    if not raw_bytes:
        raise ModStoreError("压缩包内容为空")
    if len(raw_bytes) > max_bytes:
        raise ModStoreSecurityError(
            f"压缩包大小 ({len(raw_bytes)} 字节) 超出安全上限 ({max_bytes} 字节)"
        )

    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()

    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
            entries, _declared = _validate_zip_security(zf, max_bytes=max_bytes)
            actual_uncompressed = _verify_actual_uncompressed_total(
                zf, entries, max_bytes=max_bytes
            )
            located = _locate_and_validate_mod_in_zip(
                zf,
                entries,
                mod_id_hint=mod_id_hint,
                max_bytes=max_bytes,
            )
    except ModStoreError:
        raise
    except zipfile.BadZipFile as exc:
        raise ModStoreError(f"无效的 ZIP 压缩包: {exc}") from exc
    except Exception as exc:
        raise ModStoreError(f"解析 Mod 压缩包失败: {exc}") from exc

    return {
        "id": located["id"],
        "name": located["name"],
        "version": located["version"],
        "author": located["author"],
        "description": located["description"],
        "min_nebula_version": located["min_nebula_version"],
        "platforms": located["platforms"],
        "permissions": located["permissions"],
        "backend": located["backend"],
        "manifest": located["manifest"],
        "archive_prefix": located["archive_prefix"],
        "file_count": len(located["subtree_files"]),
        "uncompressed_bytes": actual_uncompressed,
        "size_bytes": len(raw_bytes),
        "sha256": sha256_hex,
    }


def safe_extract_mod_zip(
    archive_source: bytes | Path | str,
    dest_dir: Path | str,
    *,
    archive_prefix: str | None = None,
    mod_id_hint: str | None = None,
    max_bytes: int = MAX_MOD_ARCHIVE_BYTES,
) -> dict[str, Any]:
    """Safely extract a validated Mod subtree from a ZIP file or bytes into ``dest_dir``."""
    dest_root = Path(dest_dir).resolve()
    dest_root.mkdir(parents=True, exist_ok=True)

    if isinstance(archive_source, (bytes, bytearray)):
        raw_bytes = bytes(archive_source)
        if len(raw_bytes) > max_bytes:
            raise ModStoreSecurityError(
                f"压缩包大小 ({len(raw_bytes)} 字节) 超出安全上限 ({max_bytes} 字节)"
            )
        sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
        zip_input: Any = io.BytesIO(raw_bytes)
    else:
        archive_path = Path(archive_source).resolve()
        if not archive_path.is_file():
            raise ModStoreError(f"找不到压缩包文件: {archive_path}")
        file_size = archive_path.stat().st_size
        if file_size > max_bytes:
            raise ModStoreSecurityError(
                f"压缩包大小 ({file_size} 字节) 超出安全上限 ({max_bytes} 字节)"
            )
        hasher = hashlib.sha256()
        with archive_path.open("rb") as fp:
            while True:
                blk = fp.read(_STREAM_CHUNK_BYTES)
                if not blk:
                    break
                hasher.update(blk)
        sha256_hex = hasher.hexdigest()
        zip_input = archive_path

    extracted_files: list[str] = []
    total_written = 0

    try:
        with zipfile.ZipFile(zip_input, "r") as zf:
            entries, _declared = _validate_zip_security(zf, max_bytes=max_bytes)
            located = _locate_and_validate_mod_in_zip(
                zf,
                entries,
                mod_id_hint=mod_id_hint,
                explicit_prefix=archive_prefix,
                max_bytes=max_bytes,
            )

            subtree_files: dict[str, zipfile.ZipInfo] = located["subtree_files"]
            for rel_posix, info in sorted(subtree_files.items()):
                rel_parts = rel_posix.split("/")
                target_path = (dest_root.joinpath(*rel_parts)).resolve()
                try:
                    target_path.relative_to(dest_root)
                except ValueError as exc:
                    raise ModStoreSecurityError(
                        f"解压目标路径越界 (Zip Slip): {rel_posix!r}"
                    ) from exc

                # Ensure no intermediate parent directory is a symlink
                cur = dest_root
                for parent_seg in rel_parts[:-1]:
                    cur = cur / parent_seg
                    if cur.is_symlink():
                        raise ModStoreSecurityError(f"拒绝写入符号链接目录: {cur}")
                    cur.mkdir(exist_ok=True)

                if target_path.is_symlink():
                    raise ModStoreSecurityError(f"拒绝覆盖符号链接文件: {target_path}")

                with zf.open(info, "r") as src_fp, target_path.open("wb") as dst_fp:
                    while True:
                        chunk = src_fp.read(_STREAM_CHUNK_BYTES)
                        if not chunk:
                            break
                        total_written += len(chunk)
                        if total_written > max_bytes:
                            raise ModStoreSecurityError(
                                f"实际解压总字节数超出安全上限 ({max_bytes} 字节，疑似 Zip Bomb)"
                            )
                        dst_fp.write(chunk)
                extracted_files.append(rel_posix)
    except ModStoreError:
        raise
    except zipfile.BadZipFile as exc:
        raise ModStoreError(f"无效的 ZIP 压缩包: {exc}") from exc
    except Exception as exc:
        raise ModStoreError(f"解压 Mod 压缩包失败: {exc}") from exc

    return {
        "id": located["id"],
        "name": located["name"],
        "version": located["version"],
        "author": located["author"],
        "description": located["description"],
        "min_nebula_version": located["min_nebula_version"],
        "platforms": located["platforms"],
        "permissions": located["permissions"],
        "backend": located["backend"],
        "archive_prefix": located["archive_prefix"],
        "dest_dir": dest_root.as_posix(),
        "extracted_files": extracted_files,
        "uncompressed_bytes": total_written,
        "sha256": sha256_hex,
    }


# ---------------------------------------------------------------------------
# Two-phase Inspect -> Confirmed Install & Uninstall
# ---------------------------------------------------------------------------


def _resolve_staging_dir(staging_dir: Path | str | None) -> Path:
    root = Path(staging_dir).resolve() if staging_dir is not None else _DEFAULT_STAGING_DIR.resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _validate_inspect_token(token: str) -> str:
    cleaned = str(token or "").strip()
    if not _INSPECT_TOKEN_RE.match(cleaned):
        raise ModStoreSecurityError(f"非法的 inspect_token 格式: {token!r}")
    return cleaned


def _cleanup_token_files(staging_root: Path, token: str) -> None:
    for suffix in (".zip", ".json"):
        path = staging_root / f"{token}{suffix}"
        try:
            if path.is_file() or path.is_symlink():
                path.unlink()
        except OSError:
            pass


def inspect_mod_source(
    source: str,
    *,
    staging_dir: Path | str | None = None,
    expected_sha256: str = "",
    is_official: bool | None = None,
    github_token: str = "",
    mirror_prefix: str = "",
    proxy_url: str | None = None,
    api_base: str = "https://api.github.com",
    mod_id_hint: str | None = None,
    changelog: str = "",
    timeout: float = DEFAULT_DOWNLOAD_TIMEOUT,
    max_bytes: int = MAX_MOD_ARCHIVE_BYTES,
    allow_unsafe_urls: bool = False,
    resolver: Callable[[str], Iterable[Any]] | None = None,
    clock: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """Download, verify, inspect, and stage a Mod archive for user confirmation."""
    resolved = resolve_mod_download(
        source,
        github_token=github_token,
        mirror_prefix=mirror_prefix,
        proxy_url=proxy_url,
        api_base=api_base,
        mod_id_hint=mod_id_hint,
        timeout=timeout,
        allow_unsafe_urls=allow_unsafe_urls,
        resolver=resolver,
    )

    download_url = resolved["download_url"]
    dl_headers: dict[str, str] = {"Accept": "application/octet-stream, application/zip, */*"}
    clean_token = str(github_token or "").strip()
    if clean_token and not str(mirror_prefix or "").strip():
        # Only attach GitHub auth header when talking directly to the configured API/GitHub host
        dl_host = (urlsplit(download_url).hostname or "").lower()
        api_host = (urlsplit(api_base).hostname or "").lower()
        if dl_host in ("api.github.com", "github.com", api_host):
            dl_headers["Authorization"] = f"Bearer {clean_token}"

    status, _resp_headers, archive_bytes, final_dl_url = _safe_http_get(
        download_url,
        headers=dl_headers,
        proxy_url=proxy_url,
        timeout=timeout,
        max_bytes=max_bytes,
        allow_unsafe_urls=allow_unsafe_urls,
        resolver=resolver,
    )
    if status != 200:
        raise ModStoreError(f"下载 Mod 压缩包失败 (HTTP {status}): {final_dl_url}")

    actual_sha256 = hashlib.sha256(archive_bytes).hexdigest()
    exp_sha = str(expected_sha256 or resolved.get("expected_sha256") or "").strip().lower()
    official_flag = bool(resolved.get("is_official")) if is_official is None else bool(is_official)

    sha256_verified = False
    if exp_sha:
        if not _SHA256_RE.match(exp_sha):
            raise ModStoreSecurityError(f"提供的期望 SHA-256 格式无效: {exp_sha!r}")
        if not hmac.compare_digest(actual_sha256, exp_sha):
            raise ModStoreSecurityError(
                f"Mod 压缩包 SHA-256 校验失败：期望 {exp_sha}，实际 {actual_sha256}"
            )
        sha256_verified = True

    effective_hint = mod_id_hint or resolved.get("mod_id_hint")
    inspected = inspect_mod_archive_bytes(
        archive_bytes,
        mod_id_hint=effective_hint,
        max_bytes=max_bytes,
    )

    warnings: list[str] = []
    if not official_flag:
        warnings.append("该 Mod 来自第三方或社区来源，安装前请确认代码与权限声明可信。")
    if not sha256_verified:
        warnings.append("未提供官方 SHA-256 摘要进行比对，已记录本次下载的本地校验值。")

    staging_root = _resolve_staging_dir(staging_dir)
    inspect_token = secrets.token_urlsafe(24)
    zip_path = staging_root / f"{inspect_token}.zip"
    meta_path = staging_root / f"{inspect_token}.json"

    preview: dict[str, Any] = {
        "inspect_token": inspect_token,
        "id": inspected["id"],
        "name": inspected["name"],
        "version": inspected["version"],
        "author": inspected["author"],
        "description": inspected["description"],
        "min_nebula_version": inspected["min_nebula_version"],
        "platforms": inspected["platforms"],
        "permissions": inspected["permissions"],
        "sha256": actual_sha256,
        "expected_sha256": exp_sha,
        "sha256_verified": sha256_verified,
        "is_official": official_flag,
        "source_url": resolved["source_url"],
        "download_url": resolved["download_url"],
        "size_bytes": inspected["size_bytes"],
        "warnings": warnings,
        "changelog": str(changelog or resolved.get("changelog") or "").strip(),
    }

    staging_record = {
        **preview,
        "archive_prefix": inspected["archive_prefix"],
        "created_at": float(clock()),
    }
    try:
        zip_path.write_bytes(archive_bytes)
        meta_path.write_text(
            json.dumps(staging_record, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    except OSError as exc:
        _cleanup_token_files(staging_root, inspect_token)
        raise ModStoreError(f"写入暂存区失败: {exc}") from exc

    return preview


def install_inspected_mod(
    inspect_token: str,
    target_mods_dir: Path | str,
    *,
    staging_dir: Path | str | None = None,
    ttl_seconds: float = DEFAULT_STAGING_TTL_SECONDS,
    max_bytes: int = MAX_MOD_ARCHIVE_BYTES,
    clock: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """Atomically extract and install a previously inspected Mod into ``target_mods_dir``."""
    token = _validate_inspect_token(inspect_token)
    staging_root = _resolve_staging_dir(staging_dir)
    zip_path = staging_root / f"{token}.zip"
    meta_path = staging_root / f"{token}.json"

    if not zip_path.is_file() or not meta_path.is_file():
        raise ModStoreError("安装预览令牌无效或已过期，请重新检查 Mod 来源")

    try:
        record = json.loads(meta_path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError, UnicodeError) as exc:
        _cleanup_token_files(staging_root, token)
        raise ModStoreError(f"暂存元数据损坏: {exc}") from exc

    if not isinstance(record, dict):
        _cleanup_token_files(staging_root, token)
        raise ModStoreError("暂存元数据格式无效")

    created_at = float(record.get("created_at") or 0.0)
    if ttl_seconds >= 0 and (float(clock()) - created_at) > ttl_seconds:
        _cleanup_token_files(staging_root, token)
        raise ModStoreError("安装预览令牌已过期，请重新检查 Mod 来源")

    # Re-verify staged ZIP integrity against recorded SHA-256 (TOCTOU protection)
    expected_staged_sha = str(record.get("sha256") or "").strip().lower()
    actual_staged_sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    if not expected_staged_sha or not hmac.compare_digest(actual_staged_sha, expected_staged_sha):
        _cleanup_token_files(staging_root, token)
        raise ModStoreSecurityError("暂存压缩包校验失败（文件在安装前被修改）")

    mod_id = str(record.get("id") or "").strip()
    if not _MOD_ID_RE.match(mod_id):
        _cleanup_token_files(staging_root, token)
        raise ModStoreSecurityError(f"暂存记录包含非法的 Mod ID: {mod_id!r}")

    target_root = Path(target_mods_dir).resolve()
    target_root.mkdir(parents=True, exist_ok=True)
    final_dir = (target_root / mod_id).resolve()
    if final_dir.parent != target_root:
        raise ModStoreSecurityError(f"安装目标目录越界: {final_dir}")
    if (target_root / mod_id).is_symlink():
        raise ModStoreSecurityError(f"拒绝覆盖符号链接目标: {target_root / mod_id}")

    temp_dir = target_root / f".staging_{mod_id}_{secrets.token_hex(6)}"
    backup_dir: Path | None = None
    had_previous = False
    installed_at = datetime.now(timezone.utc).isoformat()

    try:
        safe_extract_mod_zip(
            zip_path,
            temp_dir,
            archive_prefix=record.get("archive_prefix"),
            mod_id_hint=mod_id,
            max_bytes=max_bytes,
        )

        install_meta = {
            "id": mod_id,
            "version": str(record.get("version") or "0.0.0"),
            "source_url": str(record.get("source_url") or ""),
            "download_url": str(record.get("download_url") or ""),
            "sha256": expected_staged_sha,
            "sha256_verified": bool(record.get("sha256_verified", False)),
            "installed_at": installed_at,
            "is_official": bool(record.get("is_official", False)),
        }
        (temp_dir / INSTALL_META_FILENAME).write_text(
            json.dumps(install_meta, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

        if final_dir.exists():
            had_previous = True
            backup_dir = target_root / f".backup_{mod_id}_{secrets.token_hex(6)}"
            final_dir.rename(backup_dir)

        try:
            temp_dir.rename(final_dir)
        except Exception:
            if backup_dir is not None and backup_dir.exists() and not final_dir.exists():
                try:
                    backup_dir.rename(final_dir)
                except OSError:
                    pass
            raise

        if backup_dir is not None and backup_dir.exists():
            shutil.rmtree(backup_dir, ignore_errors=True)
    finally:
        if temp_dir.exists():
            shutil.rmtree(temp_dir, ignore_errors=True)

    _cleanup_token_files(staging_root, token)

    return {
        "id": mod_id,
        "name": str(record.get("name") or mod_id),
        "version": str(record.get("version") or "0.0.0"),
        "author": str(record.get("author") or ""),
        "mod_dir": final_dir.as_posix(),
        "source_url": str(record.get("source_url") or ""),
        "sha256": expected_staged_sha,
        "sha256_verified": bool(record.get("sha256_verified", False)),
        "is_official": bool(record.get("is_official", False)),
        "installed_at": installed_at,
        "updated": had_previous,
    }


def uninstall_user_mod(mod_id: str, target_mods_dir: Path | str) -> dict[str, Any]:
    """Delete ONLY a user-installed Mod directory inside ``target_mods_dir``."""
    cleaned_id = str(mod_id or "").strip()
    if not _MOD_ID_RE.match(cleaned_id):
        raise ModStoreSecurityError(
            f"非法的 Mod ID {mod_id!r}，拒绝卸载（仅允许 ^[a-z0-9][a-z0-9_-]{{0,31}}$）"
        )

    root = Path(target_mods_dir).resolve()
    candidate = root / cleaned_id
    if candidate.is_symlink():
        raise ModStoreSecurityError(f"拒绝删除指向外部的符号链接目录: {candidate}")

    resolved_candidate = candidate.resolve()
    if resolved_candidate.parent != root or resolved_candidate == root:
        raise ModStoreSecurityError(f"卸载路径越界，已拒绝: {resolved_candidate}")

    if not candidate.exists() or not candidate.is_dir():
        raise ModStoreError(
            f"未在用户 Mod 目录中找到可卸载的 Mod '{cleaned_id}'（内置 Mod 不可直接卸载）"
        )

    shutil.rmtree(candidate)
    return {
        "id": cleaned_id,
        "removed_dir": resolved_candidate.as_posix(),
        "uninstalled": True,
    }


# ---------------------------------------------------------------------------
# Stateful Service Facade for ManagerAPI
# ---------------------------------------------------------------------------


class ModStoreService:
    """Stateful Mod Store service managing catalog cache, staging tokens (with TTL), and installs."""

    def __init__(
        self,
        *,
        user_mods_dir: Path | str,
        cache_dir: Path | str | None = None,
        staging_dir: Path | str | None = None,
        catalog_url: str = OFFICIAL_CATALOG_URL,
        registry_url: str = OFFICIAL_REGISTRY_URL,
        api_base: str = "https://api.github.com",
        staging_ttl_seconds: float = DEFAULT_STAGING_TTL_SECONDS,
        max_archive_bytes: int = MAX_MOD_ARCHIVE_BYTES,
        allow_unsafe_urls: bool = False,
        resolver: Callable[[str], Iterable[Any]] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._user_mods_dir = Path(user_mods_dir).resolve()
        resolved_cache_dir = (
            Path(cache_dir).resolve()
            if cache_dir is not None
            else (self._user_mods_dir / ".store_cache").resolve()
        )
        self._cache_path = resolved_cache_dir / "catalog_cache.json"
        self._staging_dir = (
            Path(staging_dir).resolve()
            if staging_dir is not None
            else (resolved_cache_dir / "staging").resolve()
        )
        self._catalog_url = catalog_url
        self._registry_url = registry_url
        self._api_base = api_base
        self._staging_ttl_seconds = float(staging_ttl_seconds)
        self._max_archive_bytes = int(max_archive_bytes)
        self._allow_unsafe_urls = bool(allow_unsafe_urls)
        self._resolver = resolver
        self._clock = clock
        self._lock = threading.RLock()

    @property
    def user_mods_dir(self) -> Path:
        return self._user_mods_dir

    @property
    def cache_path(self) -> Path:
        return self._cache_path

    @property
    def staging_dir(self) -> Path:
        return self._staging_dir

    def cleanup_expired_staging(self, *, now: float | None = None) -> int:
        """Remove expired or orphaned inspect staging files from ``staging_dir``."""
        with self._lock:
            if not self._staging_dir.is_dir():
                return 0
            current_ts = float(self._clock() if now is None else now)
            removed = 0
            known_tokens: set[str] = set()

            for meta_file in list(self._staging_dir.glob("*.json")):
                token = meta_file.stem
                known_tokens.add(token)
                expired = False
                try:
                    data = json.loads(meta_file.read_text(encoding="utf-8-sig"))
                    created_at = float(data.get("created_at") or 0.0)
                    if (current_ts - created_at) > self._staging_ttl_seconds:
                        expired = True
                except Exception:
                    expired = True
                if expired:
                    _cleanup_token_files(self._staging_dir, token)
                    removed += 1

            # Clean orphaned .zip files without matching .json metadata
            for zip_file in list(self._staging_dir.glob("*.zip")):
                token = zip_file.stem
                if token not in known_tokens:
                    _cleanup_token_files(self._staging_dir, token)
                    removed += 1

            return removed

    def get_catalog(
        self,
        *,
        installed_mods: list[dict[str, Any]] | None = None,
        mirror_prefix: str = "",
        proxy_url: str | None = None,
        force_refresh: bool = False,
        timeout: float = DEFAULT_HTTP_TIMEOUT,
    ) -> dict[str, Any]:
        """Fetch catalog (with ETag cache & fallbacks) and optionally annotate installed status."""
        with self._lock:
            catalog = fetch_store_catalog(
                catalog_url=self._catalog_url,
                registry_url=self._registry_url,
                cache_path=self._cache_path,
                mirror_prefix=mirror_prefix,
                proxy_url=proxy_url,
                timeout=timeout,
                force_refresh=force_refresh,
                allow_unsafe_urls=self._allow_unsafe_urls,
                resolver=self._resolver,
            )
            if installed_mods is not None:
                catalog["mods"] = annotate_catalog_with_installed(
                    catalog.get("mods") or [],
                    installed_mods,
                    user_mods_dir=self._user_mods_dir,
                )
            return catalog

    def inspect_source(
        self,
        source: str,
        *,
        expected_sha256: str = "",
        is_official: bool | None = None,
        github_token: str = "",
        mirror_prefix: str = "",
        proxy_url: str | None = None,
        mod_id_hint: str | None = None,
        changelog: str = "",
        timeout: float = DEFAULT_DOWNLOAD_TIMEOUT,
    ) -> dict[str, Any]:
        """Inspect and stage a Mod source (URL, ``owner/repo``, or cached catalog Mod ID)."""
        with self._lock:
            self.cleanup_expired_staging()
            effective_source = str(source or "").strip()
            effective_sha = str(expected_sha256 or "").strip()
            effective_official = is_official
            effective_changelog = changelog
            effective_hint = mod_id_hint

            # Convenience: allow passing an official catalog mod_id directly if cached
            if (
                effective_source
                and "://" not in effective_source
                and "/" not in effective_source
                and _MOD_ID_RE.match(effective_source)
            ):
                cached = _read_catalog_cache(self._cache_path)
                if cached is not None:
                    for item in cached["catalog"].get("mods") or []:
                        if item.get("id") == effective_source and item.get("download_url"):
                            effective_source = str(item["download_url"])
                            if not effective_sha:
                                effective_sha = str(item.get("sha256") or "")
                            if effective_official is None:
                                effective_official = bool(item.get("official", False))
                            if not effective_changelog:
                                effective_changelog = str(item.get("changelog") or "")
                            if not effective_hint:
                                effective_hint = str(item["id"])
                            break

            return inspect_mod_source(
                effective_source,
                staging_dir=self._staging_dir,
                expected_sha256=effective_sha,
                is_official=effective_official,
                github_token=github_token,
                mirror_prefix=mirror_prefix,
                proxy_url=proxy_url,
                api_base=self._api_base,
                mod_id_hint=effective_hint,
                changelog=effective_changelog,
                timeout=timeout,
                max_bytes=self._max_archive_bytes,
                allow_unsafe_urls=self._allow_unsafe_urls,
                resolver=self._resolver,
                clock=self._clock,
            )

    def install_confirmed(
        self,
        inspect_token: str,
        *,
        target_mods_dir: Path | str | None = None,
    ) -> dict[str, Any]:
        """Install a staged Mod after explicit user confirmation."""
        with self._lock:
            self.cleanup_expired_staging()
            dest = self._user_mods_dir if target_mods_dir is None else Path(target_mods_dir).resolve()
            return install_inspected_mod(
                inspect_token,
                dest,
                staging_dir=self._staging_dir,
                ttl_seconds=self._staging_ttl_seconds,
                max_bytes=self._max_archive_bytes,
                clock=self._clock,
            )

    def uninstall_mod(
        self,
        mod_id: str,
        *,
        target_mods_dir: Path | str | None = None,
    ) -> dict[str, Any]:
        """Uninstall a user-installed Mod cleanly without touching Vault data."""
        with self._lock:
            dest = self._user_mods_dir if target_mods_dir is None else Path(target_mods_dir).resolve()
            return uninstall_user_mod(mod_id, dest)

    def list_installed_meta(self) -> dict[str, dict[str, Any]]:
        """Read ``.install_meta.json`` records for all user-installed Mods."""
        with self._lock:
            out: dict[str, dict[str, Any]] = {}
            if not self._user_mods_dir.is_dir():
                return out
            for child in sorted(self._user_mods_dir.iterdir(), key=lambda p: p.name.lower()):
                if not child.is_dir() or child.name.startswith((".", "_")):
                    continue
                meta_file = child / INSTALL_META_FILENAME
                if not meta_file.is_file():
                    continue
                try:
                    data = json.loads(meta_file.read_text(encoding="utf-8-sig"))
                    if isinstance(data, dict):
                        out[child.name] = data
                except (OSError, json.JSONDecodeError, UnicodeError):
                    continue
            return out


__all__ = [
    "ALLOWED_PLATFORMS",
    "DEFAULT_DOWNLOAD_TIMEOUT",
    "DEFAULT_HTTP_TIMEOUT",
    "DEFAULT_STAGING_TTL_SECONDS",
    "INSTALL_META_FILENAME",
    "MAX_MOD_ARCHIVE_BYTES",
    "ModStoreError",
    "ModStoreSecurityError",
    "ModStoreService",
    "OFFICIAL_CATALOG_URL",
    "OFFICIAL_REGISTRY_URL",
    "OFFICIAL_STORE_REPO",
    "annotate_catalog_with_installed",
    "apply_mirror_prefix",
    "compare_semver",
    "fetch_store_catalog",
    "inspect_mod_archive_bytes",
    "inspect_mod_source",
    "install_inspected_mod",
    "parse_github_source",
    "parse_semver",
    "resolve_mod_download",
    "safe_extract_mod_zip",
    "uninstall_user_mod",
    "validate_https_url",
]
