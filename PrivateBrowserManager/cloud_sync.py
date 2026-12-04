"""End-to-end encrypted cloud sync & vault backup engine for Aether Nebula v1.4.0.

Provides pure-stdlib + ``httpx`` storage clients and encrypted sync operations:
- WebDAV client (Basic Auth + automatic Digest Auth fallback, namespace-agnostic
  PROPFIND XML parsing, recursive MKCOL, HEAD/GET/PUT/DELETE).
- S3-compatible client (pure-stdlib AWS Signature Version 4 supporting both
  path-style and virtual-hosted-style addressing, ListObjectsV2 pagination,
  HEAD/GET/PUT/DELETE).
- Mandatory client-side E2E encryption using ``NEBENC01`` (PBKDF2-HMAC-SHA256 +
  SHA-256 CTR + encrypt-then-MAC HMAC-SHA256) from :mod:`profile_transfer` so
  remote cloud storage never receives plaintext profiles or vault backups.
- Three-way sync diff calculation across local profiles, remote metadata, and
  the sync ledger.
- Encrypted vault backup archiving (``vault.db`` + optional ``mods/*`` +
  ``manifest.json``), retention pruning, and Zip-Slip-hardened restore.
- Background daemon scheduler (:class:`CloudAutoBackupScheduler`) for periodic
  automated backups.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import secrets
import sys
import threading
import time
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlsplit
from urllib.request import getproxies
import xml.etree.ElementTree as ET
import zipfile

import httpx

try:
    from .profile_transfer import (
        ProfileTransferAuthError,
        ProfileTransferError,
        decrypt_payload_bytes,
        encrypt_payload_bytes,
        is_encrypted_bundle,
    )
except ImportError:  # pragma: no cover - fallback for direct script / PyInstaller execution
    from profile_transfer import (  # type: ignore[no-redef]
        ProfileTransferAuthError,
        ProfileTransferError,
        decrypt_payload_bytes,
        encrypt_payload_bytes,
        is_encrypted_bundle,
    )


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CLOUD_SYNC_SCHEMA_VERSION: int = 1
VAULT_BACKUP_SCHEMA_VERSION: int = 1
CLOUD_CONFIG_SETTING_KEY: str = "cloud_sync_config"
CLOUD_SYNC_LEDGER_SETTING_KEY: str = "cloud_sync_ledger"

VALID_PROVIDERS: tuple[str, ...] = ("webdav", "s3")
VALID_S3_ADDRESSING_STYLES: tuple[str, ...] = ("path", "virtual")
VALID_PROXY_MODES: tuple[str, ...] = ("direct", "system", "node", "custom")
SYNC_STATUSES: tuple[str, ...] = (
    "synced",
    "local_only",
    "remote_only",
    "local_newer",
    "remote_newer",
    "conflict",
)

SECRET_CONFIG_FIELDS: tuple[str, ...] = (
    "webdav_password",
    "s3_secret_access_key",
    "passphrase",
    "s3_session_token",
)

_CLEAR_SECRET_ALIASES: dict[str, tuple[str, ...]] = {
    "webdav_password": ("clear_webdav_password",),
    "s3_secret_access_key": ("clear_s3_secret_access_key", "clear_s3_secret_key"),
    "passphrase": ("clear_passphrase",),
    "s3_session_token": ("clear_s3_session_token",),
}

_UI_HELPER_KEYS: frozenset[str] = frozenset(
    {
        "has_webdav_password",
        "has_s3_secret_key",
        "has_passphrase",
        "has_s3_session_token",
        "clear_webdav_password",
        "clear_s3_secret_access_key",
        "clear_s3_secret_key",
        "clear_passphrase",
        "clear_s3_session_token",
    }
)

_DEFAULT_TIMEOUT: float = 30.0
_MAX_S3_LIST_PAGES: int = 1000
_MAX_BACKUP_EXTRACT_BYTES: int = 512 * 1024 * 1024  # 512 MiB zip-bomb guard
_BACKUP_FILENAME_RE = re.compile(r"^vault_backup_([A-Za-z0-9_-]+)\.nebula-bak$")
_VALID_TIMESTAMP_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
_VALID_PROXY_SCHEMES: frozenset[str] = frozenset({"http", "https", "socks", "socks5", "socks5h"})
_S3_AUTH_ERROR_CODES: frozenset[str] = frozenset(
    {
        "AccessDenied",
        "AccountProblem",
        "ExpiredToken",
        "InvalidAccessKeyId",
        "InvalidSecurity",
        "InvalidToken",
        "SignatureDoesNotMatch",
        "TokenRefreshRequired",
    }
)

_PROPFIND_REQUEST_BODY: bytes = (
    '<?xml version="1.0" encoding="utf-8" ?>'
    '<D:propfind xmlns:D="DAV:">'
    "<D:prop>"
    "<D:resourcetype/>"
    "<D:getcontentlength/>"
    "<D:getlastmodified/>"
    "<D:getetag/>"
    "<D:getcontenttype/>"
    "<D:displayname/>"
    "</D:prop>"
    "</D:propfind>"
).encode("utf-8")


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class CloudSyncError(RuntimeError):
    """Base error raised for cloud sync, storage transport, or backup failures."""


class CloudSyncAuthError(CloudSyncError):
    """Raised when cloud credentials, signatures, or E2E passphrases fail authentication."""


class CloudSyncConflictError(CloudSyncError):
    """Raised when a sync operation encounters an unresolved local/remote conflict."""


# ---------------------------------------------------------------------------
# Internal Utilities
# ---------------------------------------------------------------------------


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _current_os_name() -> str:
    if os.name == "nt":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def _coerce_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        norm = value.strip().lower()
        if norm in ("1", "true", "yes", "on"):
            return True
        if norm in ("0", "false", "no", "off", ""):
            return False
    return bool(value)


def _coerce_int(value: Any, default: int, *, minimum: int | None = None, maximum: int | None = None) -> int:
    if value is None or value == "":
        result = default
    else:
        try:
            result = int(value)
        except (TypeError, ValueError) as exc:
            raise CloudSyncError(f"整数配置项格式无效: {value!r}") from exc
    if minimum is not None:
        result = max(minimum, result)
    if maximum is not None:
        result = min(maximum, result)
    return result


def normalize_prefix(prefix: str | None, *, default: str = "aether-nebula") -> str:
    """Normalize a remote POSIX prefix without leading or trailing slashes."""
    if prefix is None:
        raw = default
    else:
        raw = str(prefix)
    cleaned = raw.strip().replace("\\", "/")
    if not cleaned or cleaned == "/":
        return ""
    segments: list[str] = []
    for seg in cleaned.split("/"):
        seg = seg.strip()
        if not seg or seg == ".":
            continue
        if seg == "..":
            raise CloudSyncError(f"非法云端路径前缀 (包含 '..'): {prefix!r}")
        if "\x00" in seg:
            raise CloudSyncError("非法云端路径前缀 (包含空字节)")
        segments.append(seg)
    return "/".join(segments)


def _normalize_rel_path(rel_path: str) -> str:
    """Normalize a relative remote POSIX path, rejecting traversal segments."""
    raw = str(rel_path or "").strip().replace("\\", "/")
    if not raw or raw == "/":
        return ""
    segments: list[str] = []
    for seg in raw.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            raise CloudSyncError(f"非法远程路径 (包含 '..'): {rel_path!r}")
        if "\x00" in seg:
            raise CloudSyncError("非法远程路径 (包含空字节)")
        segments.append(seg)
    return "/".join(segments)


def _join_remote_key(prefix: str, *parts: str) -> str:
    items: list[str] = []
    norm_prefix = normalize_prefix(prefix, default="")
    if norm_prefix:
        items.append(norm_prefix)
    for part in parts:
        norm_part = _normalize_rel_path(part)
        if norm_part:
            items.append(norm_part)
    return "/".join(items)


def _validate_profile_code(code: str) -> str:
    cleaned = str(code or "").strip()
    if not cleaned:
        raise CloudSyncError("环境编号 (code) 不能为空")
    if "/" in cleaned or "\\" in cleaned or ".." in cleaned or "\x00" in cleaned:
        raise CloudSyncError(f"非法的环境编号 (code): {code!r}")
    return cleaned


def _remote_profiles_prefix(prefix: str) -> str:
    return _join_remote_key(prefix, "profiles")


def _remote_backups_prefix(prefix: str) -> str:
    return _join_remote_key(prefix, "backups")


def _remote_profile_blob_key(prefix: str, code: str) -> str:
    return _join_remote_key(prefix, "profiles", f"{_validate_profile_code(code)}.nebula")


def _remote_profile_meta_key(prefix: str, code: str) -> str:
    return _join_remote_key(prefix, "profiles", f"{_validate_profile_code(code)}.meta.json")


def _remote_backup_key(prefix: str, filename: str) -> str:
    clean_name = str(filename or "").strip()
    if not clean_name or "/" in clean_name or "\\" in clean_name or ".." in clean_name or "\x00" in clean_name:
        raise CloudSyncError(f"非法的备份文件名: {filename!r}")
    return _join_remote_key(prefix, "backups", clean_name)


def _clean_etag(etag: str | None) -> str:
    if not etag:
        return ""
    text = str(etag).strip()
    if text.startswith("W/") or text.startswith("w/"):
        text = text[2:].strip()
    return text.strip('"').strip("'")


def _xml_local_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1].lower()
    if ":" in tag:
        return tag.rsplit(":", 1)[1].lower()
    return tag.lower()


def _parse_iso_timestamp(value: str | None) -> float | None:
    """Parse an ISO-8601 or SQLite UTC timestamp into POSIX seconds, or None."""
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    normalized = text
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    elif " " in normalized and "T" not in normalized:
        normalized = normalized.replace(" ", "T", 1)
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _validate_http_url(url: str, *, label: str) -> str:
    cleaned = str(url or "").strip().rstrip("/")
    if not cleaned:
        raise CloudSyncError(f"{label} 不能为空")
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise CloudSyncError(f"{label} 格式无效 (仅支持 http/https): {cleaned!r}")
    return cleaned


def _validate_proxy_url(proxy_url: str) -> str:
    cleaned = str(proxy_url or "").strip()
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in _VALID_PROXY_SCHEMES or not parsed.netloc:
        raise CloudSyncError(f"代理地址格式无效: {cleaned!r}")
    if scheme == "socks":
        # Normalize Linux/GNOME generic ``socks://`` scheme to ``socks5://`` for httpx
        cleaned = "socks5://" + cleaned[len("socks://") :]
    return cleaned


def _build_sanitized_env_proxy_mounts(*, verify_tls: bool) -> dict[str, httpx.BaseTransport | None]:
    """Normalize OS/environment proxy URLs (e.g. GNOME ``socks://`` -> ``socks5://``) into httpx mounts."""
    raw_proxies = getproxies()
    mounts: dict[str, httpx.BaseTransport | None] = {}

    for key, mount_prefix in (("http", "http://"), ("https", "https://"), ("all", "all://")):
        raw_url = str(raw_proxies.get(key) or "").strip()
        if not raw_url:
            continue
        if "://" not in raw_url:
            raw_url = f"http://{raw_url}"
        parsed = urlsplit(raw_url)
        scheme = parsed.scheme.lower()
        if scheme == "socks":
            raw_url = "socks5://" + raw_url[len("socks://") :]
            scheme = "socks5"
        if scheme not in ("http", "https", "socks5", "socks5h") or not parsed.netloc:
            continue
        mounts[mount_prefix] = httpx.HTTPTransport(proxy=raw_url, verify=bool(verify_tls))

    no_proxy_raw = str(raw_proxies.get("no") or os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or "")
    for host in no_proxy_raw.split(","):
        entry = host.strip()
        if not entry or "/" in entry:
            continue
        if entry == "*":
            return {}
        if entry.startswith("."):
            pattern = f"all://*{entry}"
        elif ":" in entry and not entry.startswith("["):
            # Bracket IPv6 literals such as ::1 for URL pattern syntax
            if entry.count(":") >= 2:
                pattern = f"all://[{entry}]"
            else:
                pattern = f"all://{entry}"
        else:
            pattern = f"all://{entry}"
        try:
            httpx.URL(pattern)
        except Exception:
            continue
        mounts[pattern] = None
    return mounts


def _build_httpx_client(
    *,
    verify_tls: bool = True,
    proxy: str | None = None,
    trust_env: bool = False,
    timeout: float = _DEFAULT_TIMEOUT,
    transport: httpx.BaseTransport | None = None,
) -> httpx.Client:
    kwargs: dict[str, Any] = {
        "verify": bool(verify_tls),
        "trust_env": bool(trust_env),
        "timeout": httpx.Timeout(float(timeout)),
        "follow_redirects": False,
    }
    if transport is not None:
        kwargs["transport"] = transport
    elif proxy:
        kwargs["proxy"] = proxy
    try:
        return httpx.Client(**kwargs)
    except ValueError as exc:
        if trust_env and proxy is None and transport is None and "unknown scheme for proxy url" in str(exc).lower():
            # Fallback for environments exporting e.g. ALL_PROXY=socks://... (common on Linux desktops)
            mounts = _build_sanitized_env_proxy_mounts(verify_tls=verify_tls)
            try:
                return httpx.Client(
                    verify=bool(verify_tls),
                    trust_env=False,
                    timeout=httpx.Timeout(float(timeout)),
                    follow_redirects=False,
                    mounts=mounts or None,
                )
            except Exception as fallback_exc:
                fmsg = str(fallback_exc)
                if "socksio" in fmsg.lower():
                    raise CloudSyncError(f"缺少 SOCKS 代理依赖 (请安装 httpx[socks] / socksio): {fmsg}") from fallback_exc
                raise CloudSyncError(f"初始化 HTTP 客户端失败: {fmsg}") from fallback_exc
        raise CloudSyncError(f"初始化 HTTP 客户端失败: {exc}") from exc
    except Exception as exc:
        msg = str(exc)
        if "socksio" in msg.lower():
            raise CloudSyncError(f"缺少 SOCKS 代理依赖 (请安装 httpx[socks] / socksio): {msg}") from exc
        raise CloudSyncError(f"初始化 HTTP 客户端失败: {msg}") from exc


# ---------------------------------------------------------------------------
# Configuration Model, Sanitization & Merging
# ---------------------------------------------------------------------------


@dataclass
class CloudSyncConfig:
    """Normalized configuration for WebDAV or S3-compatible E2E cloud sync."""

    enabled: bool = False
    provider: str = "webdav"
    prefix: str = "aether-nebula"
    passphrase: str = ""

    # WebDAV fields
    webdav_url: str = ""
    webdav_username: str = ""
    webdav_password: str = ""
    verify_tls: bool = True

    # S3 fields
    s3_endpoint: str = ""
    s3_region: str = "auto"
    s3_bucket: str = ""
    s3_access_key_id: str = ""
    s3_secret_access_key: str = ""
    s3_addressing_style: str = "path"
    s3_session_token: str = ""

    # Proxy fields
    proxy_mode: str = "direct"
    proxy_node_id: int | None = None
    proxy_url: str = ""

    # Automation fields
    auto_sync_on_close: bool = False
    auto_backup_enabled: bool = False
    auto_backup_interval_hours: int = 24
    backup_retain_count: int = 10

    def to_dict(self) -> dict[str, Any]:
        """Serialize configuration to a plain JSON-serializable dict."""
        return asdict(self)

    def to_sanitized_dict(self) -> dict[str, Any]:
        """Serialize configuration with secrets stripped and ``has_*`` flags added."""
        return sanitize_cloud_config_for_ui(self)

    @classmethod
    def from_dict(cls, data: CloudSyncConfig | Mapping[str, Any] | None) -> CloudSyncConfig:
        """Create a validated, normalized :class:`CloudSyncConfig` from a mapping or instance."""
        if data is None:
            return cls()
        if isinstance(data, cls):
            raw: Mapping[str, Any] = asdict(data)
        elif isinstance(data, Mapping):
            raw = data
        else:
            raise TypeError(f"CloudSyncConfig 需要 dict 或 CloudSyncConfig，收到 {type(data).__name__}")

        provider_raw = str(raw.get("provider") or "webdav").strip().lower()
        if provider_raw not in VALID_PROVIDERS:
            raise CloudSyncError(
                f"不支持的云同步存储类型: {provider_raw!r} (支持: {', '.join(VALID_PROVIDERS)})"
            )

        style_raw = str(raw.get("s3_addressing_style") or "path").strip().lower()
        if style_raw not in VALID_S3_ADDRESSING_STYLES:
            raise CloudSyncError(
                f"不支持的 S3 寻址模式: {style_raw!r} (支持: {', '.join(VALID_S3_ADDRESSING_STYLES)})"
            )

        proxy_mode_raw = str(raw.get("proxy_mode") or "direct").strip().lower()
        if proxy_mode_raw not in VALID_PROXY_MODES:
            raise CloudSyncError(
                f"不支持的代理模式: {proxy_mode_raw!r} (支持: {', '.join(VALID_PROXY_MODES)})"
            )

        prefix_val = raw["prefix"] if "prefix" in raw else "aether-nebula"
        norm_prefix = normalize_prefix(prefix_val, default="aether-nebula")

        node_id_raw = raw.get("proxy_node_id")
        if node_id_raw is None or node_id_raw == "":
            proxy_node_id: int | None = None
        else:
            proxy_node_id = _coerce_int(node_id_raw, 0, minimum=1)

        s3_region = str(raw.get("s3_region") or "").strip() or "auto"

        return cls(
            enabled=_coerce_bool(raw.get("enabled"), False),
            provider=provider_raw,
            prefix=norm_prefix,
            passphrase=str(raw.get("passphrase") or ""),
            webdav_url=str(raw.get("webdav_url") or "").strip().rstrip("/"),
            webdav_username=str(raw.get("webdav_username") or "").strip(),
            webdav_password=str(raw.get("webdav_password") or ""),
            verify_tls=_coerce_bool(raw.get("verify_tls"), True),
            s3_endpoint=str(raw.get("s3_endpoint") or "").strip().rstrip("/"),
            s3_region=s3_region,
            s3_bucket=str(raw.get("s3_bucket") or "").strip(),
            s3_access_key_id=str(raw.get("s3_access_key_id") or "").strip(),
            s3_secret_access_key=str(raw.get("s3_secret_access_key") or ""),
            s3_addressing_style=style_raw,
            s3_session_token=str(raw.get("s3_session_token") or ""),
            proxy_mode=proxy_mode_raw,
            proxy_node_id=proxy_node_id,
            proxy_url=str(raw.get("proxy_url") or "").strip(),
            auto_sync_on_close=_coerce_bool(raw.get("auto_sync_on_close"), False),
            auto_backup_enabled=_coerce_bool(raw.get("auto_backup_enabled"), False),
            auto_backup_interval_hours=_coerce_int(
                raw.get("auto_backup_interval_hours"),
                24,
                minimum=1,
                maximum=24 * 365,
            ),
            backup_retain_count=_coerce_int(
                raw.get("backup_retain_count"),
                10,
                minimum=1,
                maximum=1000,
            ),
        )


def normalize_cloud_config(cfg: CloudSyncConfig | Mapping[str, Any] | None) -> CloudSyncConfig:
    """Normalize a raw dict or :class:`CloudSyncConfig` into a validated dataclass instance."""
    return CloudSyncConfig.from_dict(cfg)


def sanitize_cloud_config_for_ui(cfg: CloudSyncConfig | Mapping[str, Any] | None) -> dict[str, Any]:
    """Return a UI-safe config dict with all plaintext secrets removed and ``has_*`` flags added."""
    normalized = normalize_cloud_config(cfg)
    data = normalized.to_dict()

    has_webdav_password = bool(normalized.webdav_password)
    has_s3_secret_key = bool(normalized.s3_secret_access_key)
    has_passphrase = bool(normalized.passphrase)
    has_s3_session_token = bool(normalized.s3_session_token)

    for secret_field in SECRET_CONFIG_FIELDS:
        data.pop(secret_field, None)

    data["has_webdav_password"] = has_webdav_password
    data["has_s3_secret_key"] = has_s3_secret_key
    data["has_passphrase"] = has_passphrase
    data["has_s3_session_token"] = has_s3_session_token
    return data


def merge_cloud_config_update(
    existing: CloudSyncConfig | Mapping[str, Any] | None,
    update: CloudSyncConfig | Mapping[str, Any] | None,
) -> CloudSyncConfig:
    """Merge partial UI/API config updates into ``existing`` without wiping unchanged secrets.

    For each secret field (``webdav_password``, ``s3_secret_access_key``,
    ``passphrase``, ``s3_session_token``), an empty/``None``/omitted value in
    ``update`` preserves the existing secret unless the corresponding
    ``clear_<field>=True`` flag is explicitly provided.
    """
    base_cfg = normalize_cloud_config(existing)
    merged = base_cfg.to_dict()

    if update is None:
        return base_cfg
    if isinstance(update, CloudSyncConfig):
        patch: Mapping[str, Any] = update.to_dict()
    elif isinstance(update, Mapping):
        patch = update
    else:
        raise TypeError(f"update 必须为 dict 或 CloudSyncConfig，收到 {type(update).__name__}")

    # 1. Merge non-secret fields
    for key, value in patch.items():
        if key in SECRET_CONFIG_FIELDS or key in _UI_HELPER_KEYS or key.startswith("clear_"):
            continue
        if key not in merged:
            continue
        if key == "proxy_node_id":
            merged[key] = None if (value is None or value == "") else value
        elif value is not None:
            merged[key] = value

    # 2. Merge secret fields with explicit clear_<field> semantics
    for secret_field in SECRET_CONFIG_FIELDS:
        clear_flags = _CLEAR_SECRET_ALIASES.get(secret_field, (f"clear_{secret_field}",))
        should_clear = any(_coerce_bool(patch.get(flag), False) for flag in clear_flags)
        if should_clear:
            merged[secret_field] = ""
            continue
        incoming = patch.get(secret_field)
        if isinstance(incoming, str) and incoming != "":
            merged[secret_field] = incoming
        # Otherwise preserve existing secret value already in ``merged``.

    return normalize_cloud_config(merged)


def _resolve_proxy_settings(
    cfg: CloudSyncConfig,
    *,
    resolved_proxy_url: str | None = None,
) -> tuple[str | None, bool]:
    """Resolve ``(proxy_url, trust_env)`` for ``httpx.Client`` according to config proxy_mode."""
    if resolved_proxy_url is not None and str(resolved_proxy_url).strip():
        return _validate_proxy_url(str(resolved_proxy_url)), False

    mode = cfg.proxy_mode
    if mode == "direct":
        return None, False
    if mode == "system":
        return None, True
    if mode == "custom":
        if not cfg.proxy_url.strip():
            raise CloudSyncError("代理模式为自定义代理 (custom)，但未配置 proxy_url")
        return _validate_proxy_url(cfg.proxy_url), False
    if mode == "node":
        raise CloudSyncError("代理模式为节点代理 (node)，但未提供解析后的本地代理地址 (resolved_proxy_url)")
    raise CloudSyncError(f"不支持的代理模式: {mode!r}")


# ---------------------------------------------------------------------------
# WebDAV Client (Basic Auth + Digest Auth Fallback)
# ---------------------------------------------------------------------------


class WebDAVClient:
    """Pure-stdlib + ``httpx`` WebDAV client with Basic and Digest Auth support."""

    def __init__(
        self,
        base_url: str,
        *,
        username: str = "",
        password: str = "",
        verify_tls: bool = True,
        proxy: str | None = None,
        trust_env: bool = False,
        timeout: float = _DEFAULT_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url: str = _validate_http_url(base_url, label="WebDAV 地址")
        self._base_path: str = unquote(urlsplit(self.base_url).path).rstrip("/")
        self.username: str = str(username or "")
        self.password: str = str(password or "")
        self._auth_mode: str = "none"
        self._auth: httpx.Auth | None = None
        if self.username or self.password:
            self._auth_mode = "basic"
            self._auth = httpx.BasicAuth(self.username, self.password)
        self._client: httpx.Client = _build_httpx_client(
            verify_tls=verify_tls,
            proxy=proxy,
            trust_env=trust_env,
            timeout=timeout,
            transport=transport,
        )

    def __enter__(self) -> WebDAVClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying ``httpx.Client`` connection pool."""
        self._client.close()

    @property
    def auth_mode(self) -> str:
        """Currently active authentication mode (``'none'``, ``'basic'``, or ``'digest'``)."""
        return self._auth_mode

    def _build_url(self, rel_path: str = "", *, trailing_slash: bool = False) -> str:
        norm = _normalize_rel_path(rel_path)
        if not norm:
            return f"{self.base_url}/" if trailing_slash else self.base_url
        encoded = "/".join(quote(seg, safe="-_.~") for seg in norm.split("/"))
        suffix = "/" if trailing_slash else ""
        return f"{self.base_url}/{encoded}{suffix}"

    def _has_digest_challenge(self, response: httpx.Response) -> bool:
        for header in response.headers.get_list("www-authenticate"):
            if re.search(r"(^|,)\s*digest\b", header, re.IGNORECASE):
                return True
        return False

    def _request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        content: bytes | None = None,
        follow_redirects: bool = False,
    ) -> httpx.Response:
        req_headers = dict(headers or {})
        try:
            resp = self._client.request(
                method,
                url,
                headers=req_headers,
                content=content,
                auth=self._auth,
                follow_redirects=follow_redirects,
            )
            if (
                resp.status_code == 401
                and self._auth_mode == "basic"
                and (self.username or self.password)
                and self._has_digest_challenge(resp)
            ):
                self._auth_mode = "digest"
                self._auth = httpx.DigestAuth(self.username, self.password)
                resp = self._client.request(
                    method,
                    url,
                    headers=req_headers,
                    content=content,
                    auth=self._auth,
                    follow_redirects=follow_redirects,
                )
        except httpx.HTTPError as exc:
            raise CloudSyncError(f"WebDAV 网络请求失败 ({method}): {exc}") from exc

        if resp.status_code in (401, 403):
            raise CloudSyncAuthError(f"WebDAV 认证或权限失败 (HTTP {resp.status_code})")
        return resp

    def _href_to_rel_path(self, href: str) -> str:
        parsed_path = unquote(urlsplit(href).path)
        if self._base_path:
            base_with_slash = self._base_path + "/"
            if parsed_path == self._base_path or parsed_path == base_with_slash:
                return ""
            if parsed_path.startswith(base_with_slash):
                rel = parsed_path[len(base_with_slash) :]
            elif parsed_path.startswith(self._base_path):
                rel = parsed_path[len(self._base_path) :]
            else:
                rel = parsed_path
        else:
            rel = parsed_path
        return rel.strip("/")

    def _parse_propfind_xml(self, xml_bytes: bytes) -> list[dict[str, Any]]:
        if not xml_bytes or not xml_bytes.strip():
            return []
        try:
            root = ET.fromstring(xml_bytes)
        except ET.ParseError as exc:
            raise CloudSyncError(f"WebDAV PROPFIND XML 解析失败: {exc}") from exc

        entries: list[dict[str, Any]] = []
        for elem in root.iter():
            if _xml_local_name(elem.tag) != "response":
                continue

            raw_href = ""
            prop_nodes: list[ET.Element] = []
            fallback_prop_nodes: list[ET.Element] = []

            for child in elem:
                lname = _xml_local_name(child.tag)
                if lname == "href":
                    raw_href = (child.text or "").strip()
                elif lname == "propstat":
                    status_text = ""
                    prop_el: ET.Element | None = None
                    for sub in child:
                        sub_name = _xml_local_name(sub.tag)
                        if sub_name == "status":
                            status_text = (sub.text or "").strip()
                        elif sub_name == "prop":
                            prop_el = sub
                    if prop_el is not None:
                        if not status_text or " 200 " in status_text:
                            prop_nodes.append(prop_el)
                        else:
                            fallback_prop_nodes.append(prop_el)

            chosen_props = prop_nodes if prop_nodes else fallback_prop_nodes
            is_dir = False
            saw_resourcetype = False
            size = 0
            last_modified = ""
            etag = ""
            content_type = ""
            display_name = ""

            for prop_el in chosen_props:
                for prop_child in prop_el:
                    pname = _xml_local_name(prop_child.tag)
                    if pname == "resourcetype":
                        saw_resourcetype = True
                        for rt in prop_child:
                            if _xml_local_name(rt.tag) == "collection":
                                is_dir = True
                                break
                    elif pname == "getcontentlength":
                        text = (prop_child.text or "").strip()
                        if text.isdigit():
                            size = int(text)
                    elif pname == "getlastmodified":
                        last_modified = (prop_child.text or "").strip()
                    elif pname == "getetag":
                        etag = _clean_etag(prop_child.text)
                    elif pname == "getcontenttype":
                        content_type = (prop_child.text or "").strip()
                    elif pname == "displayname":
                        display_name = (prop_child.text or "").strip()

            if not saw_resourcetype and raw_href.endswith("/"):
                is_dir = True

            rel_key = self._href_to_rel_path(raw_href)
            name = rel_key.rsplit("/", 1)[-1] if rel_key else display_name
            entries.append(
                {
                    "href": raw_href,
                    "path": rel_key,
                    "key": rel_key,
                    "name": name,
                    "is_dir": is_dir,
                    "size": size,
                    "etag": etag,
                    "last_modified": last_modified,
                    "content_type": content_type,
                }
            )
        return entries

    def propfind(self, rel_path: str = "", depth: str = "1") -> list[dict[str, Any]]:
        """Execute WebDAV ``PROPFIND`` and return parsed multistatus resource dicts."""
        norm = _normalize_rel_path(rel_path)
        url = self._build_url(norm, trailing_slash=True)
        headers = {
            "Depth": str(depth),
            "Content-Type": "application/xml; charset=utf-8",
        }
        resp = self._request("PROPFIND", url, headers=headers, content=_PROPFIND_REQUEST_BODY)
        if resp.status_code in (301, 302, 307, 308):
            location = resp.headers.get("location")
            if location:
                resp = self._request("PROPFIND", location, headers=headers, content=_PROPFIND_REQUEST_BODY)
        if resp.status_code == 404:
            return []
        if resp.status_code not in (200, 207):
            raise CloudSyncError(f"WebDAV PROPFIND 失败 (HTTP {resp.status_code}): {norm or '/'}")
        return self._parse_propfind_xml(resp.content)

    def mkcol(self, rel_path: str) -> None:
        """Recursively create WebDAV collection segments, ignoring existing directories (405/301/201)."""
        norm = _normalize_rel_path(rel_path)
        if not norm:
            return
        cur = ""
        for seg in norm.split("/"):
            cur = f"{cur}/{seg}" if cur else seg
            url = self._build_url(cur, trailing_slash=False)
            resp = self._request("MKCOL", url)
            if resp.status_code in (200, 201, 204, 301, 302, 308, 405):
                continue
            raise CloudSyncError(f"WebDAV MKCOL 创建目录失败 (HTTP {resp.status_code}): {cur}")

    def head(self, rel_path: str) -> dict[str, Any] | None:
        """Inspect remote resource metadata via ``HEAD``; returns ``None`` if not found (404)."""
        norm = _normalize_rel_path(rel_path)
        url = self._build_url(norm, trailing_slash=False)
        resp = self._request("HEAD", url, follow_redirects=True)
        if resp.status_code == 404:
            return None
        if not (200 <= resp.status_code < 300):
            raise CloudSyncError(f"WebDAV HEAD 失败 (HTTP {resp.status_code}): {norm}")
        content_length = resp.headers.get("content-length", "")
        size = int(content_length) if content_length.isdigit() else 0
        return {
            "key": norm,
            "path": norm,
            "name": norm.rsplit("/", 1)[-1] if norm else "",
            "size": size,
            "etag": _clean_etag(resp.headers.get("etag")),
            "last_modified": (resp.headers.get("last-modified") or "").strip(),
            "content_type": (resp.headers.get("content-type") or "").strip(),
        }

    def get_bytes(self, rel_path: str) -> bytes:
        """Download raw bytes from ``rel_path`` via ``GET``."""
        norm = _normalize_rel_path(rel_path)
        url = self._build_url(norm, trailing_slash=False)
        resp = self._request("GET", url, follow_redirects=True)
        if resp.status_code == 404:
            raise CloudSyncError(f"WebDAV 远程文件不存在: {norm}")
        if not (200 <= resp.status_code < 300):
            raise CloudSyncError(f"WebDAV GET 失败 (HTTP {resp.status_code}): {norm}")
        return resp.content

    def put_bytes(
        self,
        rel_path: str,
        data: bytes,
        content_type: str = "application/octet-stream",
    ) -> None:
        """Upload raw bytes to ``rel_path`` via ``PUT``, auto-creating missing parent collections."""
        norm = _normalize_rel_path(rel_path)
        if not norm:
            raise CloudSyncError("WebDAV PUT 目标路径不能为空")
        payload = bytes(data)
        url = self._build_url(norm, trailing_slash=False)
        headers = {"Content-Type": content_type}
        resp = self._request("PUT", url, headers=headers, content=payload)
        if resp.status_code in (404, 409) and "/" in norm:
            self.mkcol(norm.rsplit("/", 1)[0])
            resp = self._request("PUT", url, headers=headers, content=payload)
        if not (200 <= resp.status_code < 300):
            raise CloudSyncError(f"WebDAV PUT 失败 (HTTP {resp.status_code}): {norm}")

    def delete(self, rel_path: str) -> bool:
        """Delete ``rel_path`` via ``DELETE``; returns ``False`` if not found (404), ``True`` otherwise."""
        norm = _normalize_rel_path(rel_path)
        if not norm:
            raise CloudSyncError("WebDAV DELETE 目标路径不能为空")
        url = self._build_url(norm, trailing_slash=False)
        resp = self._request("DELETE", url)
        if resp.status_code == 404:
            return False
        if not (200 <= resp.status_code < 300):
            raise CloudSyncError(f"WebDAV DELETE 失败 (HTTP {resp.status_code}): {norm}")
        return True

    def list_files(self, rel_prefix: str = "") -> list[dict[str, Any]]:
        """List non-directory files directly inside ``rel_prefix``."""
        norm_prefix = _normalize_rel_path(rel_prefix)
        entries = self.propfind(norm_prefix, depth="1")
        files: list[dict[str, Any]] = []
        for entry in entries:
            if entry.get("is_dir"):
                continue
            entry_path = str(entry.get("path") or "").strip("/")
            if not entry_path or entry_path == norm_prefix:
                continue
            files.append(entry)
        files.sort(key=lambda item: item["key"])
        return files


# ---------------------------------------------------------------------------
# AWS Signature Version 4 (Pure Stdlib) & S3-Compatible Client
# ---------------------------------------------------------------------------


def _aws_uri_encode(value: str, *, encode_slash: bool = True) -> str:
    """Percent-encode a string strictly according to RFC 3986 / AWS SigV4 rules."""
    safe = "-_.~" if encode_slash else "/-_.~"
    return quote(value, safe=safe)


def _canonicalize_uri_path(path: str, *, service: str = "s3") -> str:
    if not path:
        return "/"
    segments = path.split("/")
    encoded_segments: list[str] = []
    for seg in segments:
        raw_seg = unquote(seg)
        enc = _aws_uri_encode(raw_seg, encode_slash=True)
        if service != "s3":
            enc = _aws_uri_encode(enc, encode_slash=True)
        encoded_segments.append(enc)
    canonical = "/".join(encoded_segments)
    if not canonical.startswith("/"):
        canonical = "/" + canonical
    return canonical


def _canonicalize_query_string(query: str) -> str:
    if not query:
        return ""
    pairs = parse_qsl(query, keep_blank_values=True)
    encoded_pairs = [
        (_aws_uri_encode(k, encode_slash=True), _aws_uri_encode(v, encode_slash=True))
        for k, v in pairs
    ]
    encoded_pairs.sort(key=lambda pair: (pair[0], pair[1]))
    return "&".join(f"{k}={v}" for k, v in encoded_pairs)


def _format_host_header(parsed_url: Any) -> str:
    hostname = parsed_url.hostname or ""
    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"
    port = parsed_url.port
    scheme = (parsed_url.scheme or "").lower()
    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        return f"{hostname}:{port}"
    return hostname


def _hmac_sha256_bytes(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def sign_aws_v4_request(
    *,
    method: str,
    url: str,
    access_key_id: str,
    secret_access_key: str,
    region: str = "us-east-1",
    service: str = "s3",
    headers: Mapping[str, str] | None = None,
    payload: bytes = b"",
    session_token: str = "",
    amz_datetime: datetime | str | None = None,
) -> dict[str, str]:
    """Compute AWS Signature Version 4 headers for an HTTP request.

    Returns a new headers dict containing the signed headers (``Host``,
    ``X-Amz-Date``, ``X-Amz-Content-Sha256``, optional ``X-Amz-Security-Token``,
    any caller-supplied headers, and ``Authorization``).
    """
    if not access_key_id or not secret_access_key:
        raise CloudSyncAuthError("AWS Signature V4 需要 access_key_id 和 secret_access_key")

    if amz_datetime is None:
        dt = datetime.now(timezone.utc)
        amz_date = dt.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = dt.strftime("%Y%m%d")
    elif isinstance(amz_datetime, datetime):
        dt = amz_datetime if amz_datetime.tzinfo is not None else amz_datetime.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc)
        amz_date = dt.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = dt.strftime("%Y%m%d")
    elif isinstance(amz_datetime, str):
        amz_date = amz_datetime.strip()
        if not re.fullmatch(r"\d{8}T\d{6}Z", amz_date):
            raise CloudSyncError(f"amz_datetime 格式必须为 YYYYMMDDTHHMMSSZ: {amz_datetime!r}")
        date_stamp = amz_date[:8]
    else:
        raise TypeError("amz_datetime 必须为 datetime、ISO 基本格式字符串或 None")

    parsed = urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise CloudSyncError(f"无效的 S3 请求地址: {url!r}")

    eff_region = str(region or "").strip() or "us-east-1"
    eff_service = str(service or "s3").strip() or "s3"

    # Normalize caller headers (preserve single canonical casing per lowercase key)
    out_headers: dict[str, str] = {}
    lower_to_key: dict[str, str] = {}
    lower_values: dict[str, str] = {}

    for raw_k, raw_v in (headers or {}).items():
        lk = str(raw_k).strip().lower()
        if not lk or lk == "authorization":
            continue
        cleaned_v = re.sub(r"\s+", " ", str(raw_v).strip())
        out_headers[str(raw_k).strip()] = cleaned_v
        lower_to_key[lk] = str(raw_k).strip()
        lower_values[lk] = cleaned_v

    if "host" not in lower_values:
        host_val = _format_host_header(parsed)
        out_headers["Host"] = host_val
        lower_to_key["host"] = "Host"
        lower_values["host"] = host_val

    if "x-amz-content-sha256" in lower_values:
        payload_hash = lower_values["x-amz-content-sha256"]
    else:
        payload_hash = hashlib.sha256(bytes(payload)).hexdigest()
        out_headers["X-Amz-Content-Sha256"] = payload_hash
        lower_to_key["x-amz-content-sha256"] = "X-Amz-Content-Sha256"
        lower_values["x-amz-content-sha256"] = payload_hash

    if "x-amz-date" in lower_to_key:
        out_headers[lower_to_key["x-amz-date"]] = amz_date
    else:
        out_headers["X-Amz-Date"] = amz_date
        lower_to_key["x-amz-date"] = "X-Amz-Date"
    lower_values["x-amz-date"] = amz_date

    token = str(session_token or "").strip()
    if token and "x-amz-security-token" not in lower_values:
        out_headers["X-Amz-Security-Token"] = token
        lower_to_key["x-amz-security-token"] = "X-Amz-Security-Token"
        lower_values["x-amz-security-token"] = token

    sorted_header_names = sorted(lower_values.keys())
    canonical_headers = "".join(f"{name}:{lower_values[name]}\n" for name in sorted_header_names)
    signed_headers = ";".join(sorted_header_names)

    canonical_uri = _canonicalize_uri_path(parsed.path, service=eff_service)
    canonical_query_string = _canonicalize_query_string(parsed.query)

    canonical_request = "\n".join(
        [
            method.upper(),
            canonical_uri,
            canonical_query_string,
            canonical_headers,
            signed_headers,
            payload_hash,
        ]
    )

    algorithm = "AWS4-HMAC-SHA256"
    credential_scope = f"{date_stamp}/{eff_region}/{eff_service}/aws4_request"
    canonical_request_hash = hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    string_to_sign = "\n".join(
        [
            algorithm,
            amz_date,
            credential_scope,
            canonical_request_hash,
        ]
    )

    k_date = _hmac_sha256_bytes(("AWS4" + secret_access_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256_bytes(k_date, eff_region)
    k_service = _hmac_sha256_bytes(k_region, eff_service)
    k_signing = _hmac_sha256_bytes(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    out_headers["Authorization"] = (
        f"{algorithm} "
        f"Credential={access_key_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, "
        f"Signature={signature}"
    )
    return out_headers


class S3CompatClient:
    """Pure-stdlib + ``httpx`` S3-compatible client using AWS Signature V4."""

    def __init__(
        self,
        *,
        endpoint: str,
        bucket: str,
        access_key_id: str,
        secret_access_key: str,
        region: str = "auto",
        addressing_style: str = "path",
        session_token: str = "",
        verify_tls: bool = True,
        proxy: str | None = None,
        trust_env: bool = False,
        timeout: float = _DEFAULT_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.endpoint: str = _validate_http_url(endpoint, label="S3 Endpoint")
        self.bucket: str = str(bucket or "").strip()
        if not self.bucket or "/" in self.bucket or "\\" in self.bucket:
            raise CloudSyncError(f"S3 Bucket 名称无效: {bucket!r}")
        self.access_key_id: str = str(access_key_id or "").strip()
        self.secret_access_key: str = str(secret_access_key or "")
        if not self.access_key_id or not self.secret_access_key:
            raise CloudSyncAuthError("S3 Access Key ID 和 Secret Access Key 不能为空")
        self.region: str = str(region or "").strip() or "auto"
        style = str(addressing_style or "path").strip().lower()
        if style not in VALID_S3_ADDRESSING_STYLES:
            raise CloudSyncError(f"不支持的 S3 寻址模式: {addressing_style!r}")
        self.addressing_style: str = style
        self.session_token: str = str(session_token or "").strip()
        self._endpoint_parsed = urlsplit(self.endpoint)
        self._client: httpx.Client = _build_httpx_client(
            verify_tls=verify_tls,
            proxy=proxy,
            trust_env=trust_env,
            timeout=timeout,
            transport=transport,
        )

    def __enter__(self) -> S3CompatClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying ``httpx.Client`` connection pool."""
        self._client.close()

    def build_url(self, key: str = "", query_params: Mapping[str, str] | None = None) -> str:
        """Build a path-style or virtual-hosted-style S3 URL with RFC 3986 encoding."""
        scheme = self._endpoint_parsed.scheme
        netloc = self._endpoint_parsed.netloc
        base_path = self._endpoint_parsed.path.rstrip("/")

        norm_key = _normalize_rel_path(key) if key else ""
        encoded_key = (
            "/".join(_aws_uri_encode(seg, encode_slash=True) for seg in norm_key.split("/"))
            if norm_key
            else ""
        )

        if self.addressing_style == "virtual":
            host_netloc = f"{self.bucket}.{netloc}"
            if encoded_key:
                path = f"{base_path}/{encoded_key}"
            else:
                path = base_path or "/"
        else:
            host_netloc = netloc
            encoded_bucket = _aws_uri_encode(self.bucket, encode_slash=True)
            if encoded_key:
                path = f"{base_path}/{encoded_bucket}/{encoded_key}"
            else:
                path = f"{base_path}/{encoded_bucket}"

        url = f"{scheme}://{host_netloc}{path}"
        if query_params:
            encoded_pairs = sorted(
                (_aws_uri_encode(str(k), encode_slash=True), _aws_uri_encode(str(v), encode_slash=True))
                for k, v in query_params.items()
            )
            qs = "&".join(f"{k}={v}" for k, v in encoded_pairs)
            if qs:
                url = f"{url}?{qs}"
        return url

    def _parse_s3_error(self, response: httpx.Response) -> tuple[str, str]:
        code = ""
        message = ""
        if response.content:
            try:
                root = ET.fromstring(response.content)
                for elem in root.iter():
                    lname = _xml_local_name(elem.tag)
                    if lname == "code" and not code:
                        code = (elem.text or "").strip()
                    elif lname == "message" and not message:
                        message = (elem.text or "").strip()
            except ET.ParseError:
                pass
        return code, message

    def _request(
        self,
        method: str,
        *,
        key: str = "",
        query_params: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
        payload: bytes = b"",
    ) -> httpx.Response:
        url = self.build_url(key=key, query_params=query_params)
        signed_headers = sign_aws_v4_request(
            method=method,
            url=url,
            access_key_id=self.access_key_id,
            secret_access_key=self.secret_access_key,
            region=self.region,
            service="s3",
            headers=headers,
            payload=payload,
            session_token=self.session_token,
        )
        req_kwargs: dict[str, Any] = {"headers": signed_headers}
        if method.upper() in ("PUT", "POST") or payload:
            req_kwargs["content"] = bytes(payload)
        try:
            resp = self._client.request(method.upper(), url, **req_kwargs)
        except httpx.HTTPError as exc:
            raise CloudSyncError(f"S3 网络请求失败 ({method}): {exc}") from exc

        if resp.status_code in (401, 403):
            err_code, err_msg = self._parse_s3_error(resp)
            detail = f"{err_code}: {err_msg}" if err_code or err_msg else f"HTTP {resp.status_code}"
            raise CloudSyncAuthError(f"S3 认证或权限失败 ({detail})")
        if resp.status_code >= 400 and resp.status_code != 404:
            err_code, err_msg = self._parse_s3_error(resp)
            if err_code in _S3_AUTH_ERROR_CODES:
                raise CloudSyncAuthError(f"S3 认证失败 ({err_code}: {err_msg})")
        return resp

    def list_objects_v2(self, prefix: str = "") -> list[dict[str, Any]]:
        """List objects under ``prefix`` using S3 ``ListObjectsV2`` with full pagination."""
        results: list[dict[str, Any]] = []
        continuation_token: str | None = None

        for _ in range(_MAX_S3_LIST_PAGES):
            params: dict[str, str] = {"list-type": "2"}
            if prefix:
                params["prefix"] = str(prefix)
            if continuation_token:
                params["continuation-token"] = continuation_token

            resp = self._request("GET", key="", query_params=params)
            if resp.status_code == 404:
                err_code, err_msg = self._parse_s3_error(resp)
                raise CloudSyncError(
                    f"S3 存储桶不存在或不可访问 ({self.bucket}): {err_code or '404'} {err_msg}".strip()
                )
            if not (200 <= resp.status_code < 300):
                err_code, err_msg = self._parse_s3_error(resp)
                raise CloudSyncError(
                    f"S3 ListObjectsV2 失败 (HTTP {resp.status_code}): {err_code} {err_msg}".strip()
                )

            try:
                root = ET.fromstring(resp.content)
            except ET.ParseError as exc:
                raise CloudSyncError(f"S3 ListObjectsV2 XML 解析失败: {exc}") from exc

            is_truncated = False
            next_token = ""

            for child in root:
                lname = _xml_local_name(child.tag)
                if lname == "istruncated":
                    is_truncated = (child.text or "").strip().lower() == "true"
                elif lname == "nextcontinuationtoken":
                    next_token = (child.text or "").strip()
                elif lname == "contents":
                    obj_key = ""
                    obj_size = 0
                    obj_etag = ""
                    obj_last_modified = ""
                    for sub in child:
                        sub_name = _xml_local_name(sub.tag)
                        if sub_name == "key":
                            obj_key = (sub.text or "").strip()
                        elif sub_name == "size":
                            text = (sub.text or "").strip()
                            if text.isdigit():
                                obj_size = int(text)
                        elif sub_name == "etag":
                            obj_etag = _clean_etag(sub.text)
                        elif sub_name == "lastmodified":
                            obj_last_modified = (sub.text or "").strip()
                    if obj_key:
                        results.append(
                            {
                                "key": obj_key,
                                "path": obj_key,
                                "name": obj_key.rsplit("/", 1)[-1],
                                "size": obj_size,
                                "etag": obj_etag,
                                "last_modified": obj_last_modified,
                                "is_dir": obj_key.endswith("/"),
                            }
                        )

            if is_truncated and next_token:
                continuation_token = next_token
            else:
                break

        return results

    def head_object(self, key: str) -> dict[str, Any] | None:
        """Inspect object metadata via ``HEAD``; returns ``None`` if not found (404)."""
        norm_key = _normalize_rel_path(key)
        if not norm_key:
            raise CloudSyncError("S3 对象键 (key) 不能为空")
        resp = self._request("HEAD", key=norm_key)
        if resp.status_code == 404:
            return None
        if not (200 <= resp.status_code < 300):
            raise CloudSyncError(f"S3 HEAD 失败 (HTTP {resp.status_code}): {norm_key}")
        content_length = resp.headers.get("content-length", "")
        size = int(content_length) if content_length.isdigit() else 0
        return {
            "key": norm_key,
            "path": norm_key,
            "name": norm_key.rsplit("/", 1)[-1],
            "size": size,
            "etag": _clean_etag(resp.headers.get("etag")),
            "last_modified": (resp.headers.get("last-modified") or "").strip(),
            "content_type": (resp.headers.get("content-type") or "").strip(),
        }

    def get_object(self, key: str) -> bytes:
        """Download raw object bytes via ``GET``."""
        norm_key = _normalize_rel_path(key)
        if not norm_key:
            raise CloudSyncError("S3 对象键 (key) 不能为空")
        resp = self._request("GET", key=norm_key)
        if resp.status_code == 404:
            raise CloudSyncError(f"S3 远程对象不存在: {norm_key}")
        if not (200 <= resp.status_code < 300):
            err_code, err_msg = self._parse_s3_error(resp)
            raise CloudSyncError(f"S3 GET 失败 (HTTP {resp.status_code}): {err_code} {err_msg}".strip())
        return resp.content

    def put_object(
        self,
        key: str,
        data: bytes,
        content_type: str = "application/octet-stream",
    ) -> None:
        """Upload raw object bytes via ``PUT``."""
        norm_key = _normalize_rel_path(key)
        if not norm_key:
            raise CloudSyncError("S3 对象键 (key) 不能为空")
        resp = self._request(
            "PUT",
            key=norm_key,
            headers={"Content-Type": content_type},
            payload=bytes(data),
        )
        if not (200 <= resp.status_code < 300):
            err_code, err_msg = self._parse_s3_error(resp)
            raise CloudSyncError(f"S3 PUT 失败 (HTTP {resp.status_code}): {err_code} {err_msg}".strip())

    def delete_object(self, key: str) -> bool:
        """Delete an object via ``DELETE``; returns ``False`` on 404, ``True`` on 2xx."""
        norm_key = _normalize_rel_path(key)
        if not norm_key:
            raise CloudSyncError("S3 对象键 (key) 不能为空")
        resp = self._request("DELETE", key=norm_key)
        if resp.status_code == 404:
            return False
        if not (200 <= resp.status_code < 300):
            err_code, err_msg = self._parse_s3_error(resp)
            raise CloudSyncError(f"S3 DELETE 失败 (HTTP {resp.status_code}): {err_code} {err_msg}".strip())
        return True

    # Unified storage adapter methods matching WebDAVClient
    def mkcol(self, rel_path: str) -> None:
        """No-op for S3 flat object namespace (kept for unified storage interface)."""
        if rel_path:
            _normalize_rel_path(rel_path)

    def head(self, rel_path: str) -> dict[str, Any] | None:
        return self.head_object(rel_path)

    def get_bytes(self, rel_path: str) -> bytes:
        return self.get_object(rel_path)

    def put_bytes(
        self,
        rel_path: str,
        data: bytes,
        content_type: str = "application/octet-stream",
    ) -> None:
        self.put_object(rel_path, data, content_type=content_type)

    def delete(self, rel_path: str) -> bool:
        return self.delete_object(rel_path)

    def list_files(self, rel_prefix: str = "") -> list[dict[str, Any]]:
        """List non-directory objects under ``rel_prefix``."""
        norm_prefix = _normalize_rel_path(rel_prefix)
        query_prefix = f"{norm_prefix}/" if norm_prefix else ""
        items = self.list_objects_v2(prefix=query_prefix)
        files = [item for item in items if not item.get("is_dir") and not str(item.get("key", "")).endswith("/")]
        files.sort(key=lambda item: item["key"])
        return files


# ---------------------------------------------------------------------------
# Storage Client Factory
# ---------------------------------------------------------------------------


def create_storage_client(
    config: CloudSyncConfig | Mapping[str, Any],
    *,
    resolved_proxy_url: str | None = None,
    timeout: float = _DEFAULT_TIMEOUT,
    transport: httpx.BaseTransport | None = None,
) -> WebDAVClient | S3CompatClient:
    """Create a configured :class:`WebDAVClient` or :class:`S3CompatClient`."""
    cfg = normalize_cloud_config(config)
    effective_proxy, trust_env = _resolve_proxy_settings(cfg, resolved_proxy_url=resolved_proxy_url)

    if cfg.provider == "webdav":
        if not cfg.webdav_url:
            raise CloudSyncError("请先配置 WebDAV 服务器地址 (webdav_url)")
        return WebDAVClient(
            base_url=cfg.webdav_url,
            username=cfg.webdav_username,
            password=cfg.webdav_password,
            verify_tls=cfg.verify_tls,
            proxy=effective_proxy,
            trust_env=trust_env,
            timeout=timeout,
            transport=transport,
        )

    if cfg.provider == "s3":
        if not cfg.s3_endpoint:
            raise CloudSyncError("请先配置 S3 Endpoint (s3_endpoint)")
        if not cfg.s3_bucket:
            raise CloudSyncError("请先配置 S3 Bucket (s3_bucket)")
        if not cfg.s3_access_key_id or not cfg.s3_secret_access_key:
            raise CloudSyncAuthError("请先配置 S3 Access Key ID 和 Secret Access Key")
        return S3CompatClient(
            endpoint=cfg.s3_endpoint,
            bucket=cfg.s3_bucket,
            access_key_id=cfg.s3_access_key_id,
            secret_access_key=cfg.s3_secret_access_key,
            region=cfg.s3_region,
            addressing_style=cfg.s3_addressing_style,
            session_token=cfg.s3_session_token,
            verify_tls=cfg.verify_tls,
            proxy=effective_proxy,
            trust_env=trust_env,
            timeout=timeout,
            transport=transport,
        )

    raise CloudSyncError(f"不支持的云同步存储类型: {cfg.provider!r}")


# ---------------------------------------------------------------------------
# E2E Encrypted Profile Sync & Vault Backup Operations
# ---------------------------------------------------------------------------


def _require_passphrase(cfg: CloudSyncConfig) -> str:
    if not isinstance(cfg.passphrase, str) or not cfg.passphrase:
        raise CloudSyncAuthError("云同步与云端备份必须设置端到端加密口令 (passphrase)")
    return cfg.passphrase


def _list_remote_backups_with_client(
    client: WebDAVClient | S3CompatClient,
    prefix: str,
) -> list[dict[str, Any]]:
    files = client.list_files(_remote_backups_prefix(prefix))
    backups: list[dict[str, Any]] = []
    for entry in files:
        filename = str(entry.get("name") or "").strip()
        if not filename.endswith(".nebula-bak"):
            continue
        match = _BACKUP_FILENAME_RE.match(filename)
        ts = match.group(1) if match else ""
        remote_key = str(entry.get("key") or _remote_backup_key(prefix, filename))
        size_val = int(entry.get("size") or 0)
        backups.append(
            {
                "filename": filename,
                "remote_key": remote_key,
                "key": remote_key,
                "timestamp": ts,
                "size_bytes": size_val,
                "size": size_val,
                "last_modified": str(entry.get("last_modified") or ""),
                "etag": str(entry.get("etag") or ""),
            }
        )
    # Newest first (lexicographical descending on vault_backup_YYYYMMDD_HHMMSS.nebula-bak)
    backups.sort(key=lambda b: (b["filename"], b["last_modified"]), reverse=True)
    return backups


def test_cloud_connection(
    config: CloudSyncConfig | Mapping[str, Any],
    *,
    resolved_proxy_url: str | None = None,
) -> dict[str, Any]:
    """Verify remote storage connectivity with create/write/read/delete probe and counts."""
    cfg = normalize_cloud_config(config)
    t0 = time.perf_counter()

    with create_storage_client(cfg, resolved_proxy_url=resolved_proxy_url) as client:
        if cfg.prefix:
            client.mkcol(cfg.prefix)
        profiles_prefix = _remote_profiles_prefix(cfg.prefix)
        backups_prefix = _remote_backups_prefix(cfg.prefix)
        client.mkcol(profiles_prefix)
        client.mkcol(backups_prefix)

        probe_key = _join_remote_key(cfg.prefix, f".aether_probe_{secrets.token_hex(8)}.tmp")
        probe_payload = f"aether-nebula-probe:{secrets.token_hex(12)}".encode("utf-8")

        client.put_bytes(probe_key, probe_payload, content_type="application/octet-stream")
        primary_error: Exception | None = None
        try:
            read_back = client.get_bytes(probe_key)
            if read_back != probe_payload:
                raise CloudSyncError("云端连通性探针读写内容校验不一致")
        except Exception as exc:
            primary_error = exc
            raise
        finally:
            try:
                client.delete(probe_key)
            except Exception:
                if primary_error is None:
                    raise

        profile_files = client.list_files(profiles_prefix)
        profile_codes: set[str] = set()
        for item in profile_files:
            name = str(item.get("name") or "")
            if name.endswith(".meta.json"):
                profile_codes.add(name[: -len(".meta.json")])
            elif name.endswith(".nebula"):
                profile_codes.add(name[: -len(".nebula")])

        backups = _list_remote_backups_with_client(client, cfg.prefix)

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "ok": True,
        "provider": cfg.provider,
        "latency_ms": latency_ms,
        "remote_profiles_count": len(profile_codes),
        "remote_backups_count": len(backups),
    }


# Prevent pytest from misidentifying this public connectivity-probe helper as a test case
test_cloud_connection.__test__ = False  # type: ignore[attr-defined]


def push_profile_encrypted(
    config: CloudSyncConfig | Mapping[str, Any],
    *,
    code: str,
    name: str,
    bundle_bytes: bytes,
    local_revision: int = 0,
    host_os: str = "",
    resolved_proxy_url: str | None = None,
) -> dict[str, Any]:
    """E2E-encrypt a profile bundle with ``NEBENC01`` and upload ``.nebula`` + ``.meta.json``."""
    cfg = normalize_cloud_config(config)
    passphrase = _require_passphrase(cfg)
    norm_code = _validate_profile_code(code)

    if not isinstance(bundle_bytes, (bytes, bytearray, memoryview)):
        raise TypeError("bundle_bytes 必须为字节串")
    raw_bundle = bytes(bundle_bytes)
    if not raw_bundle:
        raise CloudSyncError("待上传的环境数据 bundle_bytes 不能为空")

    # Guarantee remote storage ALWAYS receives NEBENC01 ciphertext encrypted with sync passphrase,
    # and meta["sha256"] matches the decrypted plaintext returned by pull_profile_encrypted.
    if is_encrypted_bundle(raw_bundle):
        try:
            decrypted_inner = decrypt_payload_bytes(raw_bundle, passphrase)
            plaintext_sha256 = hashlib.sha256(decrypted_inner).hexdigest()
            encrypted_blob = raw_bundle
        except ProfileTransferAuthError:
            plaintext_sha256 = hashlib.sha256(raw_bundle).hexdigest()
            encrypted_blob = encrypt_payload_bytes(raw_bundle, passphrase)
        except ProfileTransferError as exc:
            raise CloudSyncError(f"加密环境数据校验失败: {exc}") from exc
    else:
        plaintext_sha256 = hashlib.sha256(raw_bundle).hexdigest()
        encrypted_blob = encrypt_payload_bytes(raw_bundle, passphrase)

    profiles_prefix = _remote_profiles_prefix(cfg.prefix)
    blob_key = _remote_profile_blob_key(cfg.prefix, norm_code)
    meta_key = _remote_profile_meta_key(cfg.prefix, norm_code)

    with create_storage_client(cfg, resolved_proxy_url=resolved_proxy_url) as client:
        client.mkcol(profiles_prefix)

        remote_revision = 0
        if client.head(meta_key) is not None:
            try:
                existing_meta_raw = client.get_bytes(meta_key)
                existing_meta = json.loads(existing_meta_raw.decode("utf-8"))
                if isinstance(existing_meta, dict):
                    remote_revision = int(existing_meta.get("revision") or 0)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
                remote_revision = 0

        new_revision = max(int(local_revision or 0), remote_revision) + 1
        meta: dict[str, Any] = {
            "schema_version": CLOUD_SYNC_SCHEMA_VERSION,
            "code": norm_code,
            "name": str(name or norm_code),
            "updated_at": _utc_now_iso(),
            "revision": new_revision,
            "sha256": plaintext_sha256,
            "host_os": str(host_os or _current_os_name()),
            "size_bytes": len(encrypted_blob),
        }

        # Upload ciphertext blob before metadata so partial failures never advertise stale metadata.
        client.put_bytes(blob_key, encrypted_blob, content_type="application/octet-stream")
        meta_bytes = json.dumps(meta, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        client.put_bytes(meta_key, meta_bytes, content_type="application/json; charset=utf-8")

    return meta


def pull_profile_encrypted(
    config: CloudSyncConfig | Mapping[str, Any],
    code: str,
    *,
    resolved_proxy_url: str | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Download ``.nebula`` + ``.meta.json``, decrypt via ``NEBENC01``, and verify SHA-256."""
    cfg = normalize_cloud_config(config)
    passphrase = _require_passphrase(cfg)
    norm_code = _validate_profile_code(code)

    blob_key = _remote_profile_blob_key(cfg.prefix, norm_code)
    meta_key = _remote_profile_meta_key(cfg.prefix, norm_code)

    with create_storage_client(cfg, resolved_proxy_url=resolved_proxy_url) as client:
        meta_raw = client.get_bytes(meta_key)
        try:
            meta = json.loads(meta_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CloudSyncError(f"云端元数据 JSON 解析失败 ({norm_code}): {exc}") from exc
        if not isinstance(meta, dict):
            raise CloudSyncError(f"云端元数据格式非法 ({norm_code})")

        encrypted_blob = client.get_bytes(blob_key)

    if not is_encrypted_bundle(encrypted_blob):
        raise CloudSyncError(f"云端环境数据未采用 NEBENC01 加密格式 ({norm_code})")

    try:
        plaintext_bytes = decrypt_payload_bytes(encrypted_blob, passphrase)
    except ProfileTransferAuthError as exc:
        raise CloudSyncAuthError(f"云端环境解密失败 (口令错误或数据已被篡改): {exc}") from exc
    except ProfileTransferError as exc:
        raise CloudSyncError(f"云端环境解密失败: {exc}") from exc

    expected_sha256 = str(meta.get("sha256") or "").strip().lower()
    if not expected_sha256:
        raise CloudSyncError(f"云端元数据缺少 sha256 校验摘要 ({norm_code})")

    actual_sha256 = hashlib.sha256(plaintext_bytes).hexdigest().lower()
    if not hmac.compare_digest(actual_sha256, expected_sha256):
        raise CloudSyncError(f"云端环境 SHA-256 完整性校验失败 ({norm_code})")

    return plaintext_bytes, meta


def list_remote_profiles(
    config: CloudSyncConfig | Mapping[str, Any],
    *,
    resolved_proxy_url: str | None = None,
) -> list[dict[str, Any]]:
    """List all remote profile metadata records under ``<prefix>/profiles/``."""
    cfg = normalize_cloud_config(config)
    profiles_prefix = _remote_profiles_prefix(cfg.prefix)

    metas: list[dict[str, Any]] = []
    with create_storage_client(cfg, resolved_proxy_url=resolved_proxy_url) as client:
        files = client.list_files(profiles_prefix)
        for item in files:
            filename = str(item.get("name") or "")
            if not filename.endswith(".meta.json"):
                continue
            meta_key = str(item.get("key") or _join_remote_key(profiles_prefix, filename))
            try:
                raw = client.get_bytes(meta_key)
                parsed = json.loads(raw.decode("utf-8"))
            except (CloudSyncError, UnicodeDecodeError, json.JSONDecodeError):
                continue
            if not isinstance(parsed, dict):
                continue
            code = str(parsed.get("code") or filename[: -len(".meta.json")]).strip()
            if not code:
                continue
            metas.append(
                {
                    "schema_version": int(parsed.get("schema_version") or CLOUD_SYNC_SCHEMA_VERSION),
                    "code": code,
                    "name": str(parsed.get("name") or code),
                    "updated_at": str(parsed.get("updated_at") or ""),
                    "revision": int(parsed.get("revision") or 0),
                    "sha256": str(parsed.get("sha256") or ""),
                    "host_os": str(parsed.get("host_os") or ""),
                    "size_bytes": int(parsed.get("size_bytes") or 0),
                }
            )

    metas.sort(key=lambda m: m["code"])
    return metas


def compute_sync_diff(
    local_profiles: list[dict[str, Any]],
    remote_metas: list[dict[str, Any]],
    sync_ledger: Mapping[str, Mapping[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Compute three-way sync status for every local and remote profile.

    Each returned item has ``sync_status`` set to one of:
    ``"synced"``, ``"local_only"``, ``"remote_only"``, ``"local_newer"``,
    ``"remote_newer"``, or ``"conflict"``.
    """
    local_by_code: dict[str, dict[str, Any]] = {}
    for prof in local_profiles or []:
        if not isinstance(prof, Mapping):
            continue
        code = str(prof.get("code") or "").strip()
        if code:
            local_by_code[code] = dict(prof)

    remote_by_code: dict[str, dict[str, Any]] = {}
    for meta in remote_metas or []:
        if not isinstance(meta, Mapping):
            continue
        code = str(meta.get("code") or "").strip()
        if code:
            remote_by_code[code] = dict(meta)

    ledger_map = sync_ledger if isinstance(sync_ledger, Mapping) else {}
    all_codes = sorted(set(local_by_code.keys()) | set(remote_by_code.keys()))

    results: list[dict[str, Any]] = []
    for code in all_codes:
        local = local_by_code.get(code)
        remote = remote_by_code.get(code)
        raw_ledger = ledger_map.get(code)
        ledger = dict(raw_ledger) if isinstance(raw_ledger, Mapping) else None

        local_hash = (
            str(
                local.get("local_hash")
                or local.get("content_hash")
                or local.get("sha256")
                or ""
            ).strip()
            if local
            else ""
        )
        local_updated_at = str(local.get("updated_at") or "").strip() if local else ""
        local_revision = local.get("revision") if local and local.get("revision") is not None else None

        remote_revision = int(remote.get("revision") or 0) if remote else None
        remote_sha256 = str(remote.get("sha256") or "").strip() if remote else ""
        remote_updated_at = str(remote.get("updated_at") or "").strip() if remote else ""

        last_revision = (
            int(ledger["last_revision"])
            if ledger and ledger.get("last_revision") is not None
            else None
        )
        last_local_hash = str(ledger.get("last_local_hash") or "").strip() if ledger else ""
        last_remote_sha256 = str(ledger.get("last_remote_sha256") or "").strip() if ledger else ""
        last_synced_at = str(ledger.get("last_synced_at") or "").strip() if ledger else ""

        if local is not None and remote is None:
            status = "local_only"
        elif local is None and remote is not None:
            status = "remote_only"
        else:
            # Both local and remote exist
            if local_hash and remote_sha256 and local_hash.lower() == remote_sha256.lower():
                status = "synced"
            elif ledger is None:
                # Independent local and remote copies with no common sync history
                status = "conflict"
            else:
                # Determine whether remote changed since last sync
                remote_changed = False
                if last_revision is not None and remote_revision is not None and remote_revision != last_revision:
                    remote_changed = True
                elif last_remote_sha256 and remote_sha256 and remote_sha256.lower() != last_remote_sha256.lower():
                    remote_changed = True

                # Determine whether local changed since last sync
                local_changed = False
                if local_hash and last_local_hash:
                    local_changed = local_hash.lower() != last_local_hash.lower()
                elif local_updated_at and last_synced_at:
                    local_ts = _parse_iso_timestamp(local_updated_at)
                    synced_ts = _parse_iso_timestamp(last_synced_at)
                    if local_ts is not None and synced_ts is not None:
                        local_changed = local_ts > synced_ts
                    else:
                        local_changed = local_updated_at > last_synced_at
                elif local_revision is not None and last_revision is not None:
                    local_changed = int(local_revision) > int(last_revision)

                if local_changed and remote_changed:
                    status = "conflict"
                elif local_changed:
                    status = "local_newer"
                elif remote_changed:
                    status = "remote_newer"
                else:
                    status = "synced"

        results.append(
            {
                "code": code,
                "name": (
                    (str(local.get("name") or "").strip() if local else "")
                    or (str(remote.get("name") or "").strip() if remote else "")
                    or code
                ),
                "sync_status": status,
                "local_exists": local is not None,
                "remote_exists": remote is not None,
                "local_id": local.get("id") if local else None,
                "local_hash": local_hash,
                "local_updated_at": local_updated_at,
                "remote_revision": remote_revision,
                "remote_sha256": remote_sha256,
                "remote_updated_at": remote_updated_at,
                "remote_host_os": str(remote.get("host_os") or "") if remote else "",
                "remote_size_bytes": int(remote.get("size_bytes") or 0) if remote else 0,
                "last_revision": last_revision,
                "last_local_hash": last_local_hash,
                "last_remote_sha256": last_remote_sha256,
                "last_synced_at": last_synced_at,
            }
        )

    return results


def _safe_mod_arcname(path: Path, used_names: set[str]) -> str:
    base_name = path.name
    if not base_name or base_name in (".", "..") or "/" in base_name or "\\" in base_name:
        raise CloudSyncError(f"非法的 Mod 备份文件名: {path}")
    candidate = f"mods/{base_name}"
    if candidate not in used_names:
        return candidate
    parent_name = path.parent.name or "mod"
    candidate = f"mods/{parent_name}/{base_name}"
    idx = 1
    while candidate in used_names:
        candidate = f"mods/{parent_name}_{idx}/{base_name}"
        idx += 1
    return candidate


def upload_encrypted_vault_backup(
    config: CloudSyncConfig | Mapping[str, Any],
    vault_db_backup_path: Path | str,
    *,
    mod_backup_paths: list[Path | str] | None = None,
    retain_count: int | None = None,
    timestamp: str | None = None,
    resolved_proxy_url: str | None = None,
) -> dict[str, Any]:
    """Package ``vault.db`` + optional ``mods/*`` + ``manifest.json``, encrypt with ``NEBENC01``, upload, and prune."""
    cfg = normalize_cloud_config(config)
    passphrase = _require_passphrase(cfg)

    vault_path = Path(vault_db_backup_path)
    if not vault_path.is_file():
        raise CloudSyncError(f"Vault 备份文件不存在: {vault_path}")

    if timestamp is not None and str(timestamp).strip():
        ts = str(timestamp).strip()
        if not _VALID_TIMESTAMP_RE.fullmatch(ts):
            raise CloudSyncError(f"非法的备份时间戳格式: {timestamp!r}")
    else:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    effective_retain = max(1, int(cfg.backup_retain_count if retain_count is None else retain_count))
    filename = f"vault_backup_{ts}.nebula-bak"
    remote_key = _remote_backup_key(cfg.prefix, filename)

    vault_bytes = vault_path.read_bytes()
    vault_sha256 = hashlib.sha256(vault_bytes).hexdigest()

    mod_manifest_entries: list[dict[str, Any]] = []
    used_arcnames: set[str] = set()

    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("vault.db", vault_bytes)

        for raw_mod_path in mod_backup_paths or []:
            mod_p = Path(raw_mod_path)
            if mod_p.is_symlink():
                continue
            if mod_p.is_file():
                arcname = _safe_mod_arcname(mod_p, used_arcnames)
                used_arcnames.add(arcname)
                mod_bytes = mod_p.read_bytes()
                zf.writestr(arcname, mod_bytes)
                mod_manifest_entries.append(
                    {
                        "arcname": arcname,
                        "sha256": hashlib.sha256(mod_bytes).hexdigest(),
                        "size_bytes": len(mod_bytes),
                    }
                )
            elif mod_p.is_dir():
                dir_label = mod_p.name or "mod"
                for sub in sorted(mod_p.rglob("*")):
                    if sub.is_symlink() or not sub.is_file():
                        continue
                    rel_posix = sub.relative_to(mod_p).as_posix()
                    arcname = f"mods/{dir_label}/{rel_posix}"
                    if arcname in used_arcnames:
                        continue
                    used_arcnames.add(arcname)
                    mod_bytes = sub.read_bytes()
                    zf.writestr(arcname, mod_bytes)
                    mod_manifest_entries.append(
                        {
                            "arcname": arcname,
                            "sha256": hashlib.sha256(mod_bytes).hexdigest(),
                            "size_bytes": len(mod_bytes),
                        }
                    )
            else:
                raise CloudSyncError(f"Mod 备份路径不存在: {mod_p}")

        manifest: dict[str, Any] = {
            "schema_version": VAULT_BACKUP_SCHEMA_VERSION,
            "created_at": _utc_now_iso(),
            "timestamp": ts,
            "host_os": _current_os_name(),
            "vault_db_sha256": vault_sha256,
            "vault_db_size_bytes": len(vault_bytes),
            "mod_files": mod_manifest_entries,
        }
        zf.writestr(
            "manifest.json",
            json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8"),
        )

    zip_bytes = zip_buffer.getvalue()
    encrypted_bytes = encrypt_payload_bytes(zip_bytes, passphrase)
    encrypted_sha256 = hashlib.sha256(encrypted_bytes).hexdigest()

    pruned: list[str] = []
    with create_storage_client(cfg, resolved_proxy_url=resolved_proxy_url) as client:
        client.mkcol(_remote_backups_prefix(cfg.prefix))
        client.put_bytes(remote_key, encrypted_bytes, content_type="application/octet-stream")

        all_backups = _list_remote_backups_with_client(client, cfg.prefix)
        for old_backup in all_backups[effective_retain:]:
            old_key = old_backup["remote_key"]
            old_name = old_backup["filename"]
            if client.delete(old_key):
                pruned.append(old_name)

    return {
        "remote_key": remote_key,
        "filename": filename,
        "size_bytes": len(encrypted_bytes),
        "sha256": encrypted_sha256,
        "manifest": manifest,
        "pruned": pruned,
    }


def list_remote_backups(
    config: CloudSyncConfig | Mapping[str, Any],
    *,
    resolved_proxy_url: str | None = None,
) -> list[dict[str, Any]]:
    """List encrypted vault backups under ``<prefix>/backups/``, sorted newest-first."""
    cfg = normalize_cloud_config(config)
    with create_storage_client(cfg, resolved_proxy_url=resolved_proxy_url) as client:
        return _list_remote_backups_with_client(client, cfg.prefix)


def _validate_zip_member_safe(info: zipfile.ZipInfo, dest_root: Path) -> Path | None:
    """Validate a ZIP member against Zip Slip, symlinks, and disallowed paths.

    Returns the resolved target ``Path`` for regular files, or ``None`` for safe
    directory entries. Raises :class:`CloudSyncError` for any unsafe member.
    """
    raw_name = info.filename
    if not raw_name or "\x00" in raw_name:
        raise CloudSyncError(f"检测到非法备份条目名: {raw_name!r}")

    # Reject absolute paths, Windows drive letters, and backslashes
    if raw_name.startswith("/") or raw_name.startswith("\\") or re.match(r"^[A-Za-z]:", raw_name):
        raise CloudSyncError(f"检测到非法绝对路径条目 (Zip Slip): {raw_name!r}")
    if "\\" in raw_name:
        raise CloudSyncError(f"检测到非法反斜杠路径条目 (Zip Slip): {raw_name!r}")

    # Reject symlinks encoded in POSIX external_attr
    unix_mode = (info.external_attr >> 16) & 0o170000
    if unix_mode == 0o120000:
        raise CloudSyncError(f"检测到不允许的符号链接条目: {raw_name!r}")

    parts = [p for p in raw_name.split("/") if p != ""]
    if not parts or any(p in (".", "..") for p in parts):
        raise CloudSyncError(f"检测到非法路径穿越条目 (Zip Slip): {raw_name!r}")

    if info.is_dir():
        if parts[0] != "mods":
            raise CloudSyncError(f"备份包包含未授权目录条目: {raw_name!r}")
        target_dir = (dest_root / Path(*parts)).resolve()
        if not target_dir.is_relative_to(dest_root):
            raise CloudSyncError(f"检测到路径穿越目录 (Zip Slip): {raw_name!r}")
        return None

    # Allow only vault.db, manifest.json, and files inside mods/
    rel_posix = "/".join(parts)
    if rel_posix not in ("vault.db", "manifest.json") and parts[0] != "mods":
        raise CloudSyncError(f"备份包包含未授权文件条目: {raw_name!r}")

    target_path = (dest_root / Path(*parts)).resolve()
    if not target_path.is_relative_to(dest_root) or target_path == dest_root:
        raise CloudSyncError(f"检测到路径穿越文件 (Zip Slip): {raw_name!r}")
    return target_path


def download_and_decrypt_vault_backup(
    config: CloudSyncConfig | Mapping[str, Any],
    filename_or_key: str,
    dest_dir: Path | str,
    *,
    resolved_proxy_url: str | None = None,
) -> dict[str, Any]:
    """Download, decrypt (``NEBENC01``), and safely extract a vault backup into ``dest_dir``."""
    cfg = normalize_cloud_config(config)
    passphrase = _require_passphrase(cfg)

    raw_ref = str(filename_or_key or "").strip()
    if not raw_ref:
        raise CloudSyncError("备份文件名或远程键不能为空")

    if "/" in raw_ref or "\\" in raw_ref:
        remote_key = _normalize_rel_path(raw_ref)
    else:
        remote_key = _remote_backup_key(cfg.prefix, raw_ref)

    with create_storage_client(cfg, resolved_proxy_url=resolved_proxy_url) as client:
        encrypted_bytes = client.get_bytes(remote_key)

    if not is_encrypted_bundle(encrypted_bytes):
        raise CloudSyncError("云端备份文件未采用 NEBENC01 加密格式")

    try:
        zip_bytes = decrypt_payload_bytes(encrypted_bytes, passphrase)
    except ProfileTransferAuthError as exc:
        raise CloudSyncAuthError(f"云端备份解密失败 (口令错误或数据已损坏): {exc}") from exc
    except ProfileTransferError as exc:
        raise CloudSyncError(f"云端备份解密失败: {exc}") from exc

    dest_root = Path(dest_dir).resolve()
    dest_root.mkdir(parents=True, exist_ok=True)

    manifest: dict[str, Any] = {}
    vault_db_path: Path | None = None
    extracted_mod_files: list[Path] = []
    extracted_mod_hashes: dict[str, str] = {}

    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes), mode="r")
    except zipfile.BadZipFile as exc:
        raise CloudSyncError(f"解密后的备份文件不是有效的 ZIP 归档: {exc}") from exc

    with zf:
        total_uncompressed = 0
        validated_members: list[tuple[zipfile.ZipInfo, Path | None]] = []
        for info in zf.infolist():
            target = _validate_zip_member_safe(info, dest_root)
            total_uncompressed += max(0, int(info.file_size))
            if total_uncompressed > _MAX_BACKUP_EXTRACT_BYTES:
                raise CloudSyncError("备份归档解压体积超过安全上限")
            validated_members.append((info, target))

        total_written = 0
        for info, target in validated_members:
            if target is None:
                continue
            data = zf.read(info)
            total_written += len(data)
            if total_written > _MAX_BACKUP_EXTRACT_BYTES:
                raise CloudSyncError("备份归档实际写入体积超过安全上限")

            rel_posix = target.relative_to(dest_root).as_posix()
            if rel_posix == "manifest.json":
                try:
                    parsed = json.loads(data.decode("utf-8"))
                    if isinstance(parsed, dict):
                        manifest = parsed
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise CloudSyncError(f"备份 manifest.json 解析失败: {exc}") from exc
                continue

            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)

            if rel_posix == "vault.db":
                vault_db_path = target
            elif rel_posix.startswith("mods/"):
                extracted_mod_files.append(target)
                extracted_mod_hashes[rel_posix] = hashlib.sha256(data).hexdigest()

    if vault_db_path is None or not vault_db_path.is_file():
        raise CloudSyncError("云端备份归档缺少 vault.db")

    expected_vault_sha = str(manifest.get("vault_db_sha256") or "").strip().lower()
    if expected_vault_sha:
        actual_vault_sha = hashlib.sha256(vault_db_path.read_bytes()).hexdigest().lower()
        if not hmac.compare_digest(actual_vault_sha, expected_vault_sha):
            raise CloudSyncError("恢复的 vault.db SHA-256 完整性校验失败")

    for mod_entry in manifest.get("mod_files") or []:
        if not isinstance(mod_entry, Mapping):
            continue
        arcname = str(mod_entry.get("arcname") or "").strip()
        expected_sha = str(mod_entry.get("sha256") or "").strip().lower()
        if arcname and expected_sha:
            actual_sha = extracted_mod_hashes.get(arcname, "").lower()
            if not actual_sha or not hmac.compare_digest(actual_sha, expected_sha):
                raise CloudSyncError(f"恢复的 Mod 备份文件校验失败: {arcname}")

    extracted_mod_files.sort()
    return {
        "vault_db_path": vault_db_path,
        "mod_files": extracted_mod_files,
        "manifest": manifest,
    }


# ---------------------------------------------------------------------------
# Background Auto-Backup Scheduler
# ---------------------------------------------------------------------------


class CloudAutoBackupScheduler:
    """Clean daemon-thread scheduler that invokes a backup callback periodically."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        interval_hours: float = 24.0,
        callback: Callable[[], Any] | None = None,
        check_interval_seconds: float = 1.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if float(interval_hours) <= 0:
            raise ValueError("interval_hours 必须大于 0")
        self._cond = threading.Condition(threading.Lock())
        self._clock = clock
        self._check_interval_seconds = max(0.01, float(check_interval_seconds))
        self._enabled: bool = bool(enabled)
        self._interval_seconds: float = float(interval_hours) * 3600.0
        self._callback: Callable[[], Any] | None = callback
        self._stop_requested: bool = False
        self._thread: threading.Thread | None = None
        self._last_run_at: float | None = None
        self._run_count: int = 0
        self._last_error: str | None = None
        self._last_run_utc: str | None = None

    @property
    def is_running(self) -> bool:
        with self._cond:
            return self._thread is not None and self._thread.is_alive()

    @property
    def run_count(self) -> int:
        with self._cond:
            return self._run_count

    @property
    def last_error(self) -> str | None:
        with self._cond:
            return self._last_error

    @property
    def last_run_utc(self) -> str | None:
        with self._cond:
            return self._last_run_utc

    def configure(
        self,
        enabled: bool,
        interval_hours: float = 24.0,
        callback: Callable[[], Any] | None = None,
    ) -> None:
        """Dynamically update scheduler settings and wake the background thread."""
        if float(interval_hours) <= 0:
            raise ValueError("interval_hours 必须大于 0")
        with self._cond:
            was_enabled = self._enabled
            self._enabled = bool(enabled)
            self._interval_seconds = float(interval_hours) * 3600.0
            if callback is not None:
                self._callback = callback
            if self._enabled and (not was_enabled or self._last_run_at is None):
                self._last_run_at = self._clock()
            self._cond.notify_all()

    def start(self) -> None:
        """Start the background daemon thread if not already running."""
        with self._cond:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_requested = False
            if self._last_run_at is None:
                self._last_run_at = self._clock()
            thread = threading.Thread(
                target=self._run_loop,
                name="CloudAutoBackupScheduler",
                daemon=True,
            )
            self._thread = thread
            thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Signal the daemon thread to exit and wait up to ``timeout`` seconds."""
        with self._cond:
            self._stop_requested = True
            self._cond.notify_all()
            thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)
        with self._cond:
            if self._thread is thread and (thread is None or not thread.is_alive()):
                self._thread = None

    def _run_loop(self) -> None:
        while True:
            cb_to_run: Callable[[], Any] | None = None
            with self._cond:
                if self._stop_requested:
                    return
                if not self._enabled or self._callback is None:
                    self._cond.wait(timeout=self._check_interval_seconds)
                    continue

                now = self._clock()
                if self._last_run_at is None:
                    self._last_run_at = now
                remaining = self._interval_seconds - (now - self._last_run_at)
                if remaining > 0:
                    self._cond.wait(timeout=min(remaining, self._check_interval_seconds))
                    continue

                cb_to_run = self._callback
                self._last_run_at = now

            if cb_to_run is not None:
                try:
                    cb_to_run()
                    with self._cond:
                        self._run_count += 1
                        self._last_error = None
                        self._last_run_utc = _utc_now_iso()
                        self._last_run_at = self._clock()
                except Exception as exc:
                    with self._cond:
                        self._last_error = str(exc)
                        self._last_run_at = self._clock()


__all__ = [
    "CLOUD_CONFIG_SETTING_KEY",
    "CLOUD_SYNC_LEDGER_SETTING_KEY",
    "CLOUD_SYNC_SCHEMA_VERSION",
    "SECRET_CONFIG_FIELDS",
    "SYNC_STATUSES",
    "VALID_PROVIDERS",
    "VALID_PROXY_MODES",
    "VALID_S3_ADDRESSING_STYLES",
    "VAULT_BACKUP_SCHEMA_VERSION",
    "CloudAutoBackupScheduler",
    "CloudSyncAuthError",
    "CloudSyncConfig",
    "CloudSyncConflictError",
    "CloudSyncError",
    "S3CompatClient",
    "WebDAVClient",
    "compute_sync_diff",
    "create_storage_client",
    "download_and_decrypt_vault_backup",
    "list_remote_backups",
    "list_remote_profiles",
    "merge_cloud_config_update",
    "normalize_cloud_config",
    "normalize_prefix",
    "pull_profile_encrypted",
    "push_profile_encrypted",
    "sanitize_cloud_config_for_ui",
    "sign_aws_v4_request",
    "test_cloud_connection",
    "upload_encrypted_vault_backup",
]
