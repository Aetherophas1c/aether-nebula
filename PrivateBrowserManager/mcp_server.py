"""Built-in Model Context Protocol (MCP) server for Aether Nebula.

Implements the standard MCP JSON-RPC 2.0 specification (``2025-03-26`` and
``2024-11-05`` compatible) using pure Python stdlib + ``httpx`` ONLY (zero
Playwright, zero external MCP SDK, zero FastAPI):

- **27 MCP Tools**: full lifecycle management for profiles, groups, sanitized
  proxy nodes, IP/GeoIP probing, offline footprint generation, Cloud Sync,
  Mods, and built-in loopback-only (``127.0.0.1``) CDP browser automation.
- **4 MCP Resources**: ``nebula://status``, ``nebula://profiles``,
  ``nebula://nodes`` (sanitized), and ``nebula://mods``.
- **Streamable HTTP Transport Adapter**: thread-safe ``Mcp-Session-Id``
  lifecycle with TTL tracking, JSON and ``text/event-stream`` SSE negotiation,
  and JSON-RPC batch support for mounting on ``LocalAPIServer`` at ``/mcp``.
- **``stdio`` Transport CLI**: supports proxying to a running Aether Nebula
  Local HTTP API (explicit or auto-discovered from ``config.local.json`` +
  ``vault.db``) as well as standalone headless Vault execution.
"""

from __future__ import annotations

import argparse
import base64
from collections.abc import Callable, Mapping
import http.client
import inspect
import json
import math
import os
from pathlib import Path
import random
import secrets
import shlex
import socket
import sqlite3
import sys
import tempfile
import threading
import time
from typing import Any, TextIO
import unicodedata
from urllib.parse import urlsplit

import httpx

try:
    from .profile_transfer import (
        LoopbackTransferCDPClient,
        ProfileTransferCDPError,
        ProfileTransferCDPTimeoutError,
        _assert_loopback_ws_url,
    )
except ImportError:  # Support direct script execution or PyInstaller frozen imports
    from profile_transfer import (  # type: ignore[no-redef]
        LoopbackTransferCDPClient,
        ProfileTransferCDPError,
        ProfileTransferCDPTimeoutError,
        _assert_loopback_ws_url,
    )


# ---------------------------------------------------------------------------
# Protocol & Module Constants
# ---------------------------------------------------------------------------

MCP_SERVER_NAME: str = "aether-nebula"
MCP_PROTOCOL_VERSION: str = "2025-03-26"
SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-03-26", "2024-11-05")
DEFAULT_APP_VERSION: str = "1.4.0"

JSONRPC_PARSE_ERROR: int = -32700
JSONRPC_INVALID_REQUEST: int = -32600
JSONRPC_METHOD_NOT_FOUND: int = -32601
JSONRPC_INVALID_PARAMS: int = -32602
JSONRPC_INTERNAL_ERROR: int = -32603
MCP_RESOURCE_NOT_FOUND: int = -32002

DEFAULT_SESSION_TTL_SECONDS: float = 3600.0
MAX_ACTIVE_SESSIONS: int = 1024
MAX_BATCH_PROFILE_COUNT: int = 200
MAX_WAIT_MS: int = 30000
MIN_PAGE_CONTENT_CHARS: int = 500
MAX_PAGE_CONTENT_CHARS: int = 100000
DEFAULT_PAGE_CONTENT_CHARS: int = 20000
MIN_EVAL_TIMEOUT_SECONDS: float = 0.5
MAX_EVAL_TIMEOUT_SECONDS: float = 30.0
DEFAULT_EVAL_TIMEOUT_SECONDS: float = 10.0

HUMANIZE_FAST_ENV_VAR: str = "NEBULA_MCP_HUMANIZE_FAST"
MAX_HUMANIZE_TYPE_SECONDS: float = 3.5

# Strict allowlist of non-secret proxy node fields exposed via MCP tools/resources.
_SAFE_NODE_FIELDS: tuple[str, ...] = (
    "id",
    "name",
    "protocol",
    "engine",
    "host",
    "port",
    "network",
    "security",
    "group_id",
    "group_name",
    "group_color",
    "subscription_id",
    "subscription_name",
    "relay_node_id",
    "relay_node_name",
    "last_ip",
    "last_country",
    "last_city",
    "last_timezone",
    "last_latency_ms",
    "last_asn",
    "last_isp",
    "last_usage_type",
    "last_cf_colo",
    "last_ip_risk",
    "bound_profile_count",
    "bound_profile_codes",
    "bound_profiles",
)

# Secret keys redacted defensively from cloud sync status responses.
_SENSITIVE_CLOUD_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "webdav_password",
        "secret_access_key",
        "s3_secret_access_key",
        "s3_session_token",
        "access_key_secret",
        "passphrase",
        "sync_passphrase",
        "master_password",
        "encryption_key",
        "private_key",
        "token",
        "api_key",
    }
)


def _resolve_app_version() -> str:
    """Resolve ``APP_VERSION`` from loaded ``api`` module without circular imports."""
    for mod_name in ("PrivateBrowserManager.api", "api"):
        mod = sys.modules.get(mod_name)
        ver = getattr(mod, "APP_VERSION", None)
        if isinstance(ver, str) and ver.strip():
            return ver.strip()
    try:
        from . import __version__ as pkg_ver

        if isinstance(pkg_ver, str) and pkg_ver.strip():
            return pkg_ver.strip()
    except Exception:
        pass
    return DEFAULT_APP_VERSION


APP_VERSION: str = _resolve_app_version()


class MCPError(RuntimeError):
    """Structured MCP / JSON-RPC error with standard error code."""

    def __init__(
        self,
        message: str,
        *,
        code: int = JSONRPC_INTERNAL_ERROR,
        data: Any = None,
    ) -> None:
        super().__init__(str(message))
        self.code = int(code)
        self.message = str(message)
        self.data = data


# ---------------------------------------------------------------------------
# Security & Input Validation Helpers
# ---------------------------------------------------------------------------

def validate_browser_navigate_url(url: str) -> str:
    """Strictly validate a browser navigation URL.

    Allows ONLY ``http://``, ``https://``, and exact ``about:blank``.
    Rejects control characters and dangerous schemes such as ``file://``,
    ``javascript:``, ``chrome://``, ``chrome-extension://``, and ``data:``.
    """
    if not isinstance(url, str):
        raise ValueError("URL must be a string")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError("URL contains forbidden control characters")

    cleaned = url.strip()
    if not cleaned:
        raise ValueError("URL must not be empty")
    if cleaned.lower() == "about:blank":
        return "about:blank"

    parsed = urlsplit(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(
            f"Unsupported or blocked URL scheme {scheme!r}: only http://, https://, and about:blank are allowed"
        )
    if not parsed.hostname:
        raise ValueError(f"URL is missing a valid hostname: {cleaned!r}")
    # Accessing parsed.port validates port syntax and 0..65535 range.
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"URL contains an invalid port: {exc}") from exc

    return cleaned


def _coerce_bool(value: Any, *, default: bool = False, field: str = "value") -> bool:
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
    raise ValueError(f"Invalid boolean for {field}: {value!r}")


def _coerce_int(
    value: Any,
    *,
    default: int | None = None,
    field: str = "value",
    minimum: int | None = None,
    maximum: int | None = None,
    clamp: bool = False,
) -> int:
    if value is None or (isinstance(value, str) and value.strip() == ""):
        if default is not None:
            parsed = int(default)
        else:
            raise ValueError(f"Missing required integer parameter: {field}")
    elif isinstance(value, bool):
        raise ValueError(f"Invalid integer for {field}: booleans are not allowed")
    else:
        try:
            parsed = int(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid integer for {field}: {value!r}") from exc

    if clamp:
        if minimum is not None:
            parsed = max(minimum, parsed)
        if maximum is not None:
            parsed = min(maximum, parsed)
    else:
        if minimum is not None and parsed < minimum:
            raise ValueError(f"{field} must be >= {minimum} (got {parsed})")
        if maximum is not None and parsed > maximum:
            raise ValueError(f"{field} must be <= {maximum} (got {parsed})")
    return parsed


def _coerce_float(
    value: Any,
    *,
    default: float | None = None,
    field: str = "value",
    minimum: float | None = None,
    maximum: float | None = None,
    clamp: bool = False,
) -> float:
    if value is None or (isinstance(value, str) and value.strip() == ""):
        if default is not None:
            parsed = float(default)
        else:
            raise ValueError(f"Missing required number parameter: {field}")
    elif isinstance(value, bool):
        raise ValueError(f"Invalid number for {field}: booleans are not allowed")
    else:
        try:
            parsed = float(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid number for {field}: {value!r}") from exc

    if math.isnan(parsed) or math.isinf(parsed):
        raise ValueError(f"Invalid non-finite number for {field}: {value!r}")

    if clamp:
        if minimum is not None:
            parsed = max(minimum, parsed)
        if maximum is not None:
            parsed = min(maximum, parsed)
    else:
        if minimum is not None and parsed < minimum:
            raise ValueError(f"{field} must be >= {minimum} (got {parsed})")
        if maximum is not None and parsed > maximum:
            raise ValueError(f"{field} must be <= {maximum} (got {parsed})")
    return parsed


def _sanitize_node(node: Mapping[str, Any]) -> dict[str, Any]:
    """Return a sanitized node dict excluding all raw URIs, UUIDs, and proxy secrets."""
    out = {field: node.get(field) for field in _SAFE_NODE_FIELDS if field in node}
    raw_bound = node.get("bound_profiles")
    if isinstance(raw_bound, list):
        safe_bound = [
            {
                "id": item.get("id"),
                "code": item.get("code"),
                "name": item.get("name"),
                "group_name": item.get("group_name"),
            }
            for item in raw_bound
            if isinstance(item, Mapping)
        ]
        out["bound_profiles"] = safe_bound
        if "bound_profile_codes" not in out:
            out["bound_profile_codes"] = [
                str(item["code"]) for item in safe_bound if item.get("code")
            ]
        if "bound_profile_count" not in out:
            out["bound_profile_count"] = len(safe_bound)
    return out


def _redact_sensitive_dict(obj: Any) -> Any:
    """Recursively strip known credential keys from status dicts."""
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).strip().lower() in _SENSITIVE_CLOUD_KEYS:
                continue
            cleaned[k] = _redact_sensitive_dict(v)
        return cleaned
    if isinstance(obj, list):
        return [_redact_sensitive_dict(item) for item in obj]
    return obj


def _to_json_text(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str)


def _tool_text_result(payload: Any, *, is_error: bool = False) -> dict[str, Any]:
    text = payload if isinstance(payload, str) else _to_json_text(payload)
    return {
        "content": [{"type": "text", "text": text}],
        "isError": bool(is_error),
    }


def _callable_accepts_kwarg(fn: Callable[..., Any], kwarg_name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
        if param.name == kwarg_name and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


# ---------------------------------------------------------------------------
# Behavioral Humanization Helpers (Pure Stdlib)
# ---------------------------------------------------------------------------

def _is_humanize_fast_mode() -> bool:
    raw = str(os.environ.get(HUMANIZE_FAST_ENV_VAR) or "").strip().lower()
    return raw in ("1", "true", "yes", "on")


def _humanize_sleep(seconds: float) -> None:
    if seconds <= 0.0 or _is_humanize_fast_mode():
        return
    time.sleep(seconds)


def generate_bezier_mouse_path(
    start_x: float,
    start_y: float,
    end_x: float,
    end_y: float,
    *,
    steps: int | None = None,
    rng: random.Random | None = None,
) -> list[tuple[float, float]]:
    """Compute a smooth cubic Bézier mouse trajectory with ease-in-out velocity.

    Uses two perpendicular-offset cubic control points for natural arc deviation,
    a cosine ease-in-out timing curve (slower at launch and target approach,
    faster mid-flight), and guarantees the final point lands strictly at
    ``(float(end_x), float(end_y))``.
    """
    sx = float(start_x)
    sy = float(start_y)
    ex = float(end_x)
    ey = float(end_y)
    if any(math.isnan(v) or math.isinf(v) for v in (sx, sy, ex, ey)):
        raise ValueError("Mouse trajectory coordinates must be finite numbers")

    gen = rng if rng is not None else random.Random()
    dx = ex - sx
    dy = ey - sy
    dist = math.hypot(dx, dy)

    if steps is not None:
        if isinstance(steps, bool):
            raise ValueError("steps must be a positive integer")
        num_steps = int(steps)
        if num_steps < 1:
            raise ValueError(f"steps must be >= 1 (got {num_steps})")
    else:
        if dist < 1e-6:
            return [(ex, ey)]
        base_steps = int(round(8.0 + min(20.0, math.sqrt(dist) * 0.65)))
        num_steps = max(6, min(28, base_steps + gen.randint(-2, 2)))

    if num_steps == 1:
        return [(ex, ey)]

    if dist < 1e-6:
        return [(ex, ey)] * num_steps

    if num_steps == 2:
        return [(sx, sy), (ex, ey)]

    # Perpendicular unit normal to the chord from start -> end
    nx = -dy / dist
    ny = dx / dist
    arc_sign = gen.choice((-1.0, 1.0))

    max_dev = min(dist * 0.25, 140.0)
    min_dev = dist * 0.08
    t1 = gen.uniform(0.20, 0.38)
    t2 = gen.uniform(0.62, 0.84)
    dev1 = arc_sign * gen.uniform(min_dev, max_dev)
    dev2 = arc_sign * gen.uniform(min_dev * 0.5, max_dev * 0.9)

    c1x = sx + dx * t1 + nx * dev1
    c1y = sy + dy * t1 + ny * dev1
    c2x = sx + dx * t2 + nx * dev2
    c2y = sy + dy * t2 + ny * dev2

    path: list[tuple[float, float]] = []
    denom = float(num_steps - 1)
    for i in range(num_steps):
        if i == 0:
            path.append((sx, sy))
            continue
        if i == num_steps - 1:
            path.append((ex, ey))
            continue
        t = i / denom
        # Cosine ease-in-out: zero velocity at t=0 and t=1, peak speed at t=0.5
        u = 0.5 * (1.0 - math.cos(math.pi * t))
        om = 1.0 - u
        om2 = om * om
        u2 = u * u
        px = (om2 * om) * sx + 3.0 * om2 * u * c1x + 3.0 * om * u2 * c2x + (u2 * u) * ex
        py = (om2 * om) * sy + 3.0 * om2 * u * c1y + 3.0 * om * u2 * c2y + (u2 * u) * ey
        path.append((round(px, 2), round(py, 2)))

    return path


def _is_regional_indicator(ch: str) -> bool:
    return 0x1F1E6 <= ord(ch) <= 0x1F1FF


def _is_grapheme_extender(ch: str) -> bool:
    cp = ord(ch)
    if 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:
        return True  # Variation selectors
    if 0x1F3FB <= cp <= 0x1F3FF:
        return True  # Emoji Fitzpatrick skin-tone modifiers
    if cp == 0x20E3:
        return True  # Combining enclosing keycap
    return unicodedata.category(ch) in ("Mn", "Mc", "Me")


def _split_text_graphemes(text: str) -> list[str]:
    """Split text into Unicode-safe grapheme clusters (ASCII, CJK, combining marks, ZWJ/flag emoji)."""
    if not text:
        return []
    clusters: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\r" and i + 1 < n and text[i + 1] == "\n":
            clusters.append("\r\n")
            i += 2
            continue
        if _is_regional_indicator(ch) and i + 1 < n and _is_regional_indicator(text[i + 1]):
            cluster = text[i : i + 2]
            i += 2
        else:
            cluster = ch
            i += 1
        while i < n:
            nxt = text[i]
            if nxt == "\u200d":
                cluster += nxt
                i += 1
                if i < n:
                    cluster += text[i]
                    i += 1
                continue
            if _is_grapheme_extender(nxt):
                cluster += nxt
                i += 1
                continue
            break
        clusters.append(cluster)
    return clusters


# ---------------------------------------------------------------------------
# MCP Tool & Resource Catalogs (27 Tools, 4 Resources)
# ---------------------------------------------------------------------------

_PROFILE_IDENT_SCHEMA: dict[str, Any] = {
    "anyOf": [{"type": "integer"}, {"type": "string"}],
    "description": "Profile numeric ID or profile code (e.g. 1 or 'ACC-001').",
}

MCP_TOOLS: list[dict[str, Any]] = [
    # ---- Profiles / Groups / Nodes / Footprint (14) ----
    {
        "name": "list_profiles",
        "description": "List isolated browser profiles with optional group, search, and pagination filters.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "group_id": {
                    "anyOf": [{"type": "integer"}, {"type": "null"}],
                    "description": "Optional profile group ID filter.",
                },
                "search": {
                    "type": "string",
                    "description": "Optional search keyword matching profile code, name, or notes.",
                },
                "page": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 1,
                    "description": "1-based page number.",
                },
                "page_size": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 1000,
                    "default": 50,
                    "description": "Number of profiles per page (1-1000).",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "get_profile",
        "description": "Get detailed metadata and live running status for a single profile by ID or code.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": _PROFILE_IDENT_SCHEMA,
            },
            "required": ["profile"],
            "additionalProperties": False,
        },
    },
    {
        "name": "create_profile",
        "description": "Create a new isolated browser profile with conflict-free port and unique fingerprint seed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Display name for the new profile."},
                "platform": {
                    "type": "string",
                    "enum": ["windows", "macos", "linux"],
                    "description": "Target OS fingerprint platform.",
                },
                "group_id": {
                    "anyOf": [{"type": "integer"}, {"type": "null"}],
                    "description": "Optional profile group ID.",
                },
                "node_id": {
                    "anyOf": [{"type": "integer"}, {"type": "null"}],
                    "description": "Optional proxy node ID to bind.",
                },
                "timezone": {"type": "string", "description": "IANA timezone (e.g. 'America/Los_Angeles')."},
                "lang": {"type": "string", "description": "Browser locale/language (e.g. 'en-US')."},
                "cpu_cores": {"type": "integer", "minimum": 1, "description": "Spoofed logical CPU core count."},
                "memory_gb": {"type": "integer", "minimum": 1, "description": "Spoofed device memory in GB."},
                "screen_resolution": {
                    "type": "string",
                    "description": "Screen resolution ('auto' or 'WxH' such as '1920x1080').",
                },
                "device_scale_factor": {
                    "anyOf": [{"type": "string"}, {"type": "number"}],
                    "description": "Device scale factor ('auto' or float in 0.5..4.0).",
                },
                "color_scheme": {
                    "type": "string",
                    "enum": ["auto", "light", "dark"],
                    "description": "Preferred CSS color scheme.",
                },
                "refresh_rate": {"type": "integer", "minimum": 1, "description": "Spoofed display refresh rate (Hz). Defaults to 60."},
                "disable_canvas_audio_noise": {
                    "type": "boolean",
                    "description": "Disable Canvas/Audio noise (pure compatibility mode; keeps 48 kHz sample rate parity).",
                },
                "strict_software_raster": {
                    "type": "boolean",
                    "description": "Enable strict cross-machine software rasterization (SwiftShader ANGLE + unaccelerated 2D canvas) on Windows/Linux for identical canvas/WebGL pixels across different GPUs.",
                },
                "window_size": {"type": "string", "description": "Initial browser window size (e.g. '1280,860')."},
                "notes": {"type": "string", "description": "Optional notes for the profile."},
            },
            "required": ["name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "update_profile",
        "description": "Update configuration fields of an existing profile by ID or code.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": _PROFILE_IDENT_SCHEMA,
                "fields": {
                    "type": "object",
                    "description": "Dictionary of profile fields to update.",
                    "additionalProperties": True,
                },
            },
            "required": ["profile", "fields"],
            "additionalProperties": False,
        },
    },
    {
        "name": "delete_profile",
        "description": "Stop (if running) and delete a profile record, optionally deleting its browser data directory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": _PROFILE_IDENT_SCHEMA,
                "delete_data_dir": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, permanently delete the profile's on-disk user data directory.",
                },
            },
            "required": ["profile"],
            "additionalProperties": False,
        },
    },
    {
        "name": "open_profile",
        "description": "Launch a managed browser profile and return its PID, loopback CDP port, WebSocket URL, and HTTP endpoint.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": _PROFILE_IDENT_SCHEMA,
                "cdp": {
                    "type": "boolean",
                    "default": True,
                    "description": "Enable loopback 127.0.0.1 CDP debugging port.",
                },
                "headless": {
                    "type": "boolean",
                    "default": False,
                    "description": "Run browser in headless mode.",
                },
                "start_url": {
                    "anyOf": [{"type": "string"}, {"type": "null"}],
                    "description": "Optional initial URL (https:// or about:blank).",
                },
                "allow_direct": {
                    "type": "boolean",
                    "default": False,
                    "description": "Allow direct launch without a bound proxy node.",
                },
            },
            "required": ["profile"],
            "additionalProperties": False,
        },
    },
    {
        "name": "close_profile",
        "description": "Gracefully close a running browser profile by ID or code.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": _PROFILE_IDENT_SCHEMA,
            },
            "required": ["profile"],
            "additionalProperties": False,
        },
    },
    {
        "name": "batch_open_profiles",
        "description": "Open multiple profiles sequentially with a configurable launch interval.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile_ids": {
                    "type": "array",
                    "items": _PROFILE_IDENT_SCHEMA,
                    "minItems": 1,
                    "maxItems": MAX_BATCH_PROFILE_COUNT,
                    "description": "List of profile IDs or codes to open.",
                },
                "interval_ms": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_WAIT_MS,
                    "default": 300,
                    "description": "Delay in milliseconds between launching consecutive profiles.",
                },
                "cdp": {
                    "type": "boolean",
                    "default": True,
                    "description": "Enable loopback CDP debugging port for launched profiles.",
                },
                "headless": {
                    "type": "boolean",
                    "default": False,
                    "description": "Launch profiles in headless mode.",
                },
                "allow_direct": {
                    "type": "boolean",
                    "default": False,
                    "description": "Allow direct launch for profiles without a bound proxy node.",
                },
            },
            "required": ["profile_ids"],
            "additionalProperties": False,
        },
    },
    {
        "name": "batch_close_profiles",
        "description": "Gracefully close multiple browser profiles by ID or code.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile_ids": {
                    "type": "array",
                    "items": _PROFILE_IDENT_SCHEMA,
                    "minItems": 1,
                    "maxItems": MAX_BATCH_PROFILE_COUNT,
                    "description": "List of profile IDs or codes to close.",
                },
            },
            "required": ["profile_ids"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_groups",
        "description": "List all browser profile groups.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "list_nodes",
        "description": "List configured proxy nodes (sanitized; raw proxy credentials/UUIDs are never exposed).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "group_id": {
                    "anyOf": [{"type": "integer"}, {"type": "null"}],
                    "description": "Optional proxy node group ID filter.",
                },
                "search": {
                    "type": "string",
                    "description": "Optional search keyword matching node name or host.",
                },
                "protocol": {
                    "type": "string",
                    "description": "Optional protocol filter (e.g. 'vless', 'socks5', 'hysteria2').",
                },
                "occupancy": {
                    "type": "string",
                    "enum": ["all", "unused", "used"],
                    "default": "all",
                    "description": "Optional occupancy filter: 'all' (default), 'unused' (not bound to any profile), or 'used' (bound to at least one profile).",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "list_node_groups",
        "description": "List all proxy node groups.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "probe_profile",
        "description": "Probe a profile's proxy exit IP, geolocation, and latency, optionally syncing timezone and language.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": _PROFILE_IDENT_SCHEMA,
                "sync_timezone": {
                    "type": "boolean",
                    "default": True,
                    "description": "If true, sync profile timezone and language to the probed exit IP geolocation.",
                },
            },
            "required": ["profile"],
            "additionalProperties": False,
        },
    },
    {
        "name": "generate_footprint",
        "description": "Generate realistic offline browsing history, bookmarks, and shortcuts for a stopped profile.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": _PROFILE_IDENT_SCHEMA,
                "style": {
                    "type": "string",
                    "description": "Browsing persona style (e.g. 'general', 'developer', 'ecommerce').",
                },
                "intensity": {
                    "type": "string",
                    "description": "Footprint density ('light', 'standard', 'heavy').",
                },
                "days": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 180,
                    "description": "Historical time span in days (1-180).",
                },
                "include_history": {"type": "boolean", "description": "Generate Chromium History entries."},
                "include_bookmarks": {"type": "boolean", "description": "Generate Chromium Bookmarks."},
                "include_shortcuts": {"type": "boolean", "description": "Generate Chromium Top Sites / Shortcuts."},
                "mode": {
                    "type": "string",
                    "enum": ["append", "replace"],
                    "description": "Whether to append to or replace existing footprint artifacts.",
                },
            },
            "required": ["profile"],
            "additionalProperties": False,
        },
    },
    # ---- Cloud Sync & Mods (6) ----
    {
        "name": "cloud_sync_status",
        "description": "Get the current Cloud Sync configuration and synchronization status (credentials redacted).",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "cloud_push_profile",
        "description": "Encrypt and push a local browser profile bundle to the configured Cloud Sync remote.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": _PROFILE_IDENT_SCHEMA,
            },
            "required": ["profile"],
            "additionalProperties": False,
        },
    },
    {
        "name": "cloud_pull_profile",
        "description": "Pull and decrypt a browser profile bundle by code from the configured Cloud Sync remote.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "Remote profile code to pull (e.g. 'ACC-001').",
                },
                "conflict_strategy": {
                    "type": "string",
                    "enum": ["overwrite_local", "save_as_new"],
                    "default": "overwrite_local",
                    "description": "How to resolve conflicts if the profile code already exists locally.",
                },
            },
            "required": ["code"],
            "additionalProperties": False,
        },
    },
    {
        "name": "cloud_backup_vault",
        "description": "Create an encrypted snapshot backup of the Vault database and upload it to Cloud Sync.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "list_mods",
        "description": "List all discovered Aether Nebula Mods and their loaded status.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "invoke_mod",
        "description": "Invoke a named action on a loaded Aether Nebula Mod.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mod_id": {"type": "string", "description": "Unique Mod identifier."},
                "action": {"type": "string", "description": "Mod action name to execute."},
                "payload": {
                    "type": "object",
                    "description": "Optional action payload object.",
                    "additionalProperties": True,
                },
            },
            "required": ["mod_id", "action"],
            "additionalProperties": False,
        },
    },
    # ---- Built-in Lightweight Loopback CDP Browser Control Tools (7) ----
    {
        "name": "browser_list_tabs",
        "description": "List open browser page tabs of a running managed profile over loopback CDP.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": _PROFILE_IDENT_SCHEMA,
            },
            "required": ["profile"],
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_navigate",
        "description": "Navigate a browser tab to a validated http://, https://, or about:blank URL over loopback CDP.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": _PROFILE_IDENT_SCHEMA,
                "url": {
                    "type": "string",
                    "description": "Destination URL (strictly http://, https://, or about:blank).",
                },
                "tab_id": {
                    "anyOf": [{"type": "string"}, {"type": "null"}],
                    "description": "Optional target tab ID (defaults to first open page tab).",
                },
                "wait_ms": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_WAIT_MS,
                    "default": 500,
                    "description": "Optional wait duration in milliseconds after triggering navigation (0-30000).",
                },
            },
            "required": ["profile", "url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_screenshot",
        "description": "Capture a PNG screenshot of a browser tab over loopback CDP and return it as an MCP image content block.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": _PROFILE_IDENT_SCHEMA,
                "tab_id": {
                    "anyOf": [{"type": "string"}, {"type": "null"}],
                    "description": "Optional target tab ID (defaults to first open page tab).",
                },
                "full_page": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, capture beyond the viewport to include the full scrollable page.",
                },
            },
            "required": ["profile"],
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_get_page_content",
        "description": "Extract current URL, title, visible text, and optional HTML from a browser tab with strict size bounds.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": _PROFILE_IDENT_SCHEMA,
                "tab_id": {
                    "anyOf": [{"type": "string"}, {"type": "null"}],
                    "description": "Optional target tab ID (defaults to first open page tab).",
                },
                "max_chars": {
                    "type": "integer",
                    "minimum": MIN_PAGE_CONTENT_CHARS,
                    "maximum": MAX_PAGE_CONTENT_CHARS,
                    "default": DEFAULT_PAGE_CONTENT_CHARS,
                    "description": "Maximum characters to return for text/html (clamped 500..100000).",
                },
                "include_html": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, also include truncated document outerHTML.",
                },
            },
            "required": ["profile"],
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_click",
        "description": "Click an element by CSS selector (scrolling it into view) or at explicit viewport (x, y) coordinates.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": _PROFILE_IDENT_SCHEMA,
                "selector": {
                    "anyOf": [{"type": "string"}, {"type": "null"}],
                    "description": "CSS selector of the element to click.",
                },
                "x": {
                    "anyOf": [{"type": "number"}, {"type": "null"}],
                    "description": "Viewport X coordinate in CSS pixels (used when selector is omitted).",
                },
                "y": {
                    "anyOf": [{"type": "number"}, {"type": "null"}],
                    "description": "Viewport Y coordinate in CSS pixels (used when selector is omitted).",
                },
                "tab_id": {
                    "anyOf": [{"type": "string"}, {"type": "null"}],
                    "description": "Optional target tab ID (defaults to first open page tab).",
                },
                "humanize": {
                    "type": "boolean",
                    "default": True,
                    "description": "If true (default), move cursor along a natural cubic Bézier path with sub-box offset and human press/release timing; set false for instant legacy click.",
                },
            },
            "required": ["profile"],
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_type",
        "description": "Focus an optional CSS selector, optionally clear its value, insert text, and optionally press Enter.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": _PROFILE_IDENT_SCHEMA,
                "text": {"type": "string", "description": "Text to insert into the focused element."},
                "selector": {
                    "anyOf": [{"type": "string"}, {"type": "null"}],
                    "description": "Optional CSS selector to scroll into view and focus before typing.",
                },
                "clear_first": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, clear existing value/textContent before inserting text.",
                },
                "press_enter": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, dispatch Enter key press after typing.",
                },
                "tab_id": {
                    "anyOf": [{"type": "string"}, {"type": "null"}],
                    "description": "Optional target tab ID (defaults to first open page tab).",
                },
                "humanize": {
                    "type": "boolean",
                    "default": True,
                    "description": "If true (default), type characters with natural human-like keystroke timing; set false for instant bulk insertText.",
                },
            },
            "required": ["profile", "text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_eval_js",
        "description": "Evaluate a JavaScript expression in a browser tab (awaiting promises) with a bounded timeout.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": _PROFILE_IDENT_SCHEMA,
                "expression": {"type": "string", "description": "JavaScript expression to evaluate."},
                "tab_id": {
                    "anyOf": [{"type": "string"}, {"type": "null"}],
                    "description": "Optional target tab ID (defaults to first open page tab).",
                },
                "timeout": {
                    "type": "number",
                    "minimum": MIN_EVAL_TIMEOUT_SECONDS,
                    "maximum": MAX_EVAL_TIMEOUT_SECONDS,
                    "default": DEFAULT_EVAL_TIMEOUT_SECONDS,
                    "description": "Evaluation timeout in seconds (clamped 0.5..30.0).",
                },
            },
            "required": ["profile", "expression"],
            "additionalProperties": False,
        },
    },
]

_TOOL_NAMES: frozenset[str] = frozenset(tool["name"] for tool in MCP_TOOLS)

MCP_RESOURCES: list[dict[str, Any]] = [
    {
        "uri": "nebula://status",
        "name": "System Status",
        "description": "Vault mount status, proxy core status, running browser count, and Local API summary.",
        "mimeType": "application/json",
    },
    {
        "uri": "nebula://profiles",
        "name": "Browser Profiles",
        "description": "All managed isolated browser profiles with running status and bound proxy metadata.",
        "mimeType": "application/json",
    },
    {
        "uri": "nebula://nodes",
        "name": "Proxy Nodes",
        "description": "Sanitized list of configured proxy nodes (credentials redacted).",
        "mimeType": "application/json",
    },
    {
        "uri": "nebula://mods",
        "name": "Loaded Mods",
        "description": "Discovered and loaded Aether Nebula Mods and their metadata.",
        "mimeType": "application/json",
    },
]


# ---------------------------------------------------------------------------
# Loopback CDP Controller
# ---------------------------------------------------------------------------

class ManagedCDPController:
    """Strictly loopback (``127.0.0.1``) CDP browser controller for running managed profiles.

    Resolves each profile's active ``cdp_port`` from ``ManagerAPI._launcher``,
    queries ``http://127.0.0.1:{cdp_port}/json/list`` via ``http.client`` (zero
    proxy interference), verifies the WebSocket target with
    ``_assert_loopback_ws_url``, and communicates via ``LoopbackTransferCDPClient``.
    """

    def __init__(
        self,
        api: Any,
        *,
        cdp_client_factory: Callable[..., Any] | None = None,
        targets_fetcher: Callable[[int, float], list[dict[str, Any]]] | None = None,
        default_timeout: float = 15.0,
    ) -> None:
        self._api = api
        self._cdp_client_factory = cdp_client_factory
        self._targets_fetcher = targets_fetcher
        self._default_timeout = max(1.0, float(default_timeout))
        self._cursor_lock = threading.Lock()
        self._cursor_positions: dict[tuple[int, str], tuple[float, float]] = {}
        self._max_cursor_entries: int = 512

    def get_cursor_position(self, profile_id: int, tab_id: str) -> tuple[float, float] | None:
        """Return the last recorded cursor position for ``(profile_id, tab_id)``, if any."""
        key = (int(profile_id), str(tab_id))
        with self._cursor_lock:
            return self._cursor_positions.get(key)

    def _resolve_start_cursor(
        self,
        profile_id: int,
        tab_id: str,
        *,
        target_x: float,
        target_y: float,
        rng: random.Random,
    ) -> tuple[float, float]:
        key = (int(profile_id), str(tab_id))
        with self._cursor_lock:
            existing = self._cursor_positions.get(key)
        if existing is not None:
            return existing
        # Realistic viewport starting region for an unseen tab
        start_x = round(rng.uniform(48.0, 260.0), 2)
        start_y = round(rng.uniform(48.0, 180.0), 2)
        if math.hypot(target_x - start_x, target_y - start_y) < 30.0:
            start_x = round(start_x + 180.0, 2)
            start_y = round(start_y + 90.0, 2)
        return start_x, start_y

    def _record_cursor_position(self, profile_id: int, tab_id: str, x: float, y: float) -> None:
        key = (int(profile_id), str(tab_id))
        with self._cursor_lock:
            if key not in self._cursor_positions and len(self._cursor_positions) >= self._max_cursor_entries:
                oldest_key = next(iter(self._cursor_positions))
                self._cursor_positions.pop(oldest_key, None)
            self._cursor_positions[key] = (float(x), float(y))

    def _resolve_profile_record(self, profile_ident: int | str) -> tuple[int, str]:
        if isinstance(profile_ident, bool) or profile_ident is None:
            raise MCPError("Missing or invalid profile identifier", code=JSONRPC_INVALID_PARAMS)
        raw = str(profile_ident).strip()
        if not raw:
            raise MCPError("Profile identifier must not be empty", code=JSONRPC_INVALID_PARAMS)

        resolver = getattr(self._api, "resolve_profile_identifier", None)
        if callable(resolver):
            resp = resolver(profile_ident)
            if not isinstance(resp, dict) or not resp.get("ok"):
                err = resp.get("error") if isinstance(resp, dict) else "Failed to resolve profile"
                raise MCPError(str(err or f"Profile not found: {profile_ident!r}"))
            data = resp.get("data") or {}
            pid = int(data["id"])
            code = str(data.get("code") or pid)
            return pid, code

        if raw.isdigit():
            getter = getattr(self._api, "get_profile", None)
            if callable(getter):
                resp = getter(int(raw))
                if isinstance(resp, dict) and resp.get("ok"):
                    data = resp.get("data") or {}
                    return int(data["id"]), str(data.get("code") or data["id"])
        raise MCPError(f"Profile not found or cannot resolve identifier: {profile_ident!r}")

    def _resolve_running_cdp(self, profile_ident: int | str) -> tuple[int, str, int]:
        pid, code = self._resolve_profile_record(profile_ident)
        launcher = getattr(self._api, "_launcher", None)
        get_running_map = getattr(launcher, "get_running_map", None) if launcher is not None else None
        if not callable(get_running_map):
            raise MCPError(
                f"Browser launcher is unavailable; mount the Vault and call open_profile(profile={code!r}, cdp=True) first."
            )

        running_map = get_running_map() or {}
        info = running_map.get(pid)
        if info is None:
            info = running_map.get(str(pid))
        if not isinstance(info, dict):
            raise MCPError(
                f"Profile {code} (id={pid}) is not running. Call open_profile(profile={code!r}, cdp=True) first."
            )

        raw_port = info.get("cdp_port")
        if raw_port is None:
            raise MCPError(
                f"Profile {code} (id={pid}) is running without a CDP port. Call open_profile(profile={code!r}, cdp=True) first."
            )
        try:
            cdp_port = int(raw_port)
        except (TypeError, ValueError) as exc:
            raise MCPError(f"Invalid CDP port recorded for profile {code}: {raw_port!r}") from exc
        if cdp_port <= 0 or cdp_port > 65535:
            raise MCPError(f"Invalid CDP port recorded for profile {code}: {cdp_port}")

        return pid, code, cdp_port

    @staticmethod
    def _fetch_loopback_targets(cdp_port: int, timeout: float = 5.0) -> list[dict[str, Any]]:
        conn: http.client.HTTPConnection | None = None
        try:
            conn = http.client.HTTPConnection("127.0.0.1", int(cdp_port), timeout=max(1.0, float(timeout)))
            conn.request("GET", "/json/list")
            resp = conn.getresponse()
            raw = resp.read()
            if resp.status != 200:
                raise MCPError(f"Loopback CDP /json/list returned HTTP {resp.status} on port {cdp_port}")
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, list):
                raise MCPError("Loopback CDP /json/list did not return a JSON array")
            return [item for item in parsed if isinstance(item, dict)]
        except MCPError:
            raise
        except Exception as exc:
            raise MCPError(f"Failed to query loopback CDP targets on 127.0.0.1:{cdp_port}: {exc}") from exc
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _get_targets(self, cdp_port: int, *, timeout: float = 5.0) -> list[dict[str, Any]]:
        fetcher = self._targets_fetcher if self._targets_fetcher is not None else self._fetch_loopback_targets
        targets = fetcher(int(cdp_port), float(timeout))
        if not isinstance(targets, list):
            raise MCPError("CDP target discovery returned an invalid target list")
        return [item for item in targets if isinstance(item, dict)]

    def _select_target(
        self,
        targets: list[dict[str, Any]],
        cdp_port: int,
        tab_id: str | None = None,
    ) -> tuple[dict[str, Any], str]:
        selected: dict[str, Any] | None = None
        wanted = str(tab_id).strip() if tab_id is not None else ""
        if wanted:
            for target in targets:
                if str(target.get("id") or "").strip() == wanted:
                    selected = target
                    break
            if selected is None:
                raise MCPError(f"Browser tab not found: {wanted!r}")
        else:
            for target in targets:
                if (
                    target.get("type") == "page"
                    and isinstance(target.get("webSocketDebuggerUrl"), str)
                    and target["webSocketDebuggerUrl"].strip()
                ):
                    selected = target
                    break
            if selected is None:
                raise MCPError("No debuggable browser page tab is currently open")

        ws_url = str(selected.get("webSocketDebuggerUrl") or "").strip()
        if not ws_url:
            raise MCPError(
                f"Selected tab {selected.get('id')!r} does not have an available webSocketDebuggerUrl"
            )
        try:
            _assert_loopback_ws_url(ws_url, int(cdp_port))
        except ProfileTransferCDPError as exc:
            raise MCPError(str(exc)) from exc
        return selected, ws_url

    def _open_client(self, ws_url: str, cdp_port: int, *, timeout: float | None = None) -> Any:
        factory = self._cdp_client_factory if self._cdp_client_factory is not None else LoopbackTransferCDPClient
        eff_timeout = float(timeout if timeout is not None else self._default_timeout)
        try:
            return factory(ws_url, int(cdp_port), timeout=eff_timeout)
        except (ProfileTransferCDPTimeoutError, ProfileTransferCDPError) as exc:
            raise MCPError(str(exc)) from exc
        except OSError as exc:
            raise MCPError(f"Failed to connect to loopback CDP WebSocket: {exc}") from exc

    def _run_cdp_on_tab(
        self,
        profile_ident: int | str,
        *,
        tab_id: str | None = None,
        timeout: float | None = None,
        action: Callable[[Any, dict[str, Any], int, str, int], Any],
    ) -> Any:
        pid, code, cdp_port = self._resolve_running_cdp(profile_ident)
        targets = self._get_targets(cdp_port, timeout=min(5.0, float(timeout or self._default_timeout)))
        target, ws_url = self._select_target(targets, cdp_port, tab_id=tab_id)
        try:
            with self._open_client(ws_url, cdp_port, timeout=timeout) as cdp:
                return action(cdp, target, pid, code, cdp_port)
        except MCPError:
            raise
        except (ProfileTransferCDPTimeoutError, ProfileTransferCDPError) as exc:
            raise MCPError(str(exc)) from exc
        except Exception as exc:
            raise MCPError(f"CDP operation failed: {exc}") from exc

    @staticmethod
    def _extract_eval_result(res: dict[str, Any]) -> tuple[Any, str]:
        exc_details = res.get("exceptionDetails")
        if isinstance(exc_details, dict):
            exc_obj = exc_details.get("exception")
            detail_msg = ""
            if isinstance(exc_obj, dict):
                detail_msg = str(exc_obj.get("description") or exc_obj.get("value") or "").strip()
            if not detail_msg:
                detail_msg = str(exc_details.get("text") or "JavaScript exception").strip()
            raise MCPError(f"JavaScript evaluation error: {detail_msg}")

        result_obj = res.get("result")
        if not isinstance(result_obj, dict):
            return None, "undefined"
        val_type = str(result_obj.get("type") or "undefined")
        if "value" in result_obj:
            return result_obj["value"], val_type
        if val_type == "undefined":
            return None, val_type
        if "unserializableValue" in result_obj:
            return result_obj["unserializableValue"], val_type
        return result_obj.get("description"), val_type

    # ---- High-level Browser Operations ----

    def list_tabs(self, profile_ident: int | str) -> dict[str, Any]:
        pid, code, cdp_port = self._resolve_running_cdp(profile_ident)
        targets = self._get_targets(cdp_port)
        tabs: list[dict[str, Any]] = []
        for target in targets:
            if target.get("type") != "page":
                continue
            tid = str(target.get("id") or "")
            tabs.append(
                {
                    "id": tid,
                    "tab_id": tid,
                    "title": str(target.get("title") or ""),
                    "url": str(target.get("url") or ""),
                    "type": "page",
                }
            )
        return {
            "profile_id": pid,
            "code": code,
            "cdp_port": cdp_port,
            "count": len(tabs),
            "tabs": tabs,
        }

    def navigate(
        self,
        profile_ident: int | str,
        url: str,
        *,
        tab_id: str | None = None,
        wait_ms: int = 500,
    ) -> dict[str, Any]:
        # Validate URL strictly before resolving/opening any CDP socket.
        try:
            validated_url = validate_browser_navigate_url(url)
        except ValueError as exc:
            raise MCPError(str(exc), code=JSONRPC_INVALID_PARAMS) from exc

        clamped_wait = _coerce_int(wait_ms, default=500, field="wait_ms", minimum=0, maximum=MAX_WAIT_MS, clamp=True)

        def _do(cdp: Any, target: dict[str, Any], pid: int, code: str, _port: int) -> dict[str, Any]:
            try:
                cdp.send("Page.enable", {}, timeout=5.0)
            except Exception:
                pass
            nav_res = cdp.send("Page.navigate", {"url": validated_url}, timeout=15.0)
            if isinstance(nav_res, dict) and nav_res.get("errorText"):
                raise MCPError(f"Navigation failed: {nav_res['errorText']}")
            if clamped_wait > 0:
                time.sleep(clamped_wait / 1000.0)
            return {
                "profile_id": pid,
                "code": code,
                "tab_id": str(target.get("id") or ""),
                "url": validated_url,
                "frame_id": str((nav_res or {}).get("frameId") or ""),
                "loader_id": str((nav_res or {}).get("loaderId") or ""),
                "waited_ms": clamped_wait,
            }

        return self._run_cdp_on_tab(profile_ident, tab_id=tab_id, timeout=15.0, action=_do)

    def screenshot(
        self,
        profile_ident: int | str,
        *,
        tab_id: str | None = None,
        full_page: bool = False,
    ) -> dict[str, Any]:
        want_full = _coerce_bool(full_page, default=False, field="full_page")

        def _do(cdp: Any, target: dict[str, Any], pid: int, code: str, _port: int) -> dict[str, Any]:
            params: dict[str, Any] = {"format": "png"}
            if want_full:
                params["captureBeyondViewport"] = True
                try:
                    metrics = cdp.send("Page.getLayoutMetrics", {}, timeout=5.0)
                    content_size = (
                        metrics.get("cssContentSize")
                        or metrics.get("contentSize")
                        if isinstance(metrics, dict)
                        else None
                    )
                    if isinstance(content_size, dict):
                        width = float(content_size.get("width") or 0)
                        height = float(content_size.get("height") or 0)
                        if width > 0 and height > 0:
                            params["clip"] = {
                                "x": 0,
                                "y": 0,
                                "width": width,
                                "height": height,
                                "scale": 1,
                            }
                except Exception:
                    pass

            shot = cdp.send("Page.captureScreenshot", params, timeout=20.0)
            b64_data = str((shot or {}).get("data") or "").strip()
            if not b64_data:
                raise MCPError("CDP Page.captureScreenshot returned empty image data")
            try:
                byte_len = len(base64.b64decode(b64_data, validate=False))
            except Exception:
                byte_len = 0
            return {
                "profile_id": pid,
                "code": code,
                "tab_id": str(target.get("id") or ""),
                "mime_type": "image/png",
                "full_page": want_full,
                "data": b64_data,
                "bytes": byte_len,
            }

        return self._run_cdp_on_tab(profile_ident, tab_id=tab_id, timeout=20.0, action=_do)

    def get_page_content(
        self,
        profile_ident: int | str,
        *,
        tab_id: str | None = None,
        max_chars: int = DEFAULT_PAGE_CONTENT_CHARS,
        include_html: bool = False,
    ) -> dict[str, Any]:
        capped_chars = _coerce_int(
            max_chars,
            default=DEFAULT_PAGE_CONTENT_CHARS,
            field="max_chars",
            minimum=MIN_PAGE_CONTENT_CHARS,
            maximum=MAX_PAGE_CONTENT_CHARS,
            clamp=True,
        )
        want_html = _coerce_bool(include_html, default=False, field="include_html")

        expression = (
            "(() => {"
            f" const maxChars = {capped_chars};"
            f" const includeHtml = {'true' if want_html else 'false'};"
            ' const rawText = (document.body && (document.body.innerText || document.body.textContent)) || "";'
            " const out = {"
            '   url: String(location.href || ""),'
            '   title: String(document.title || ""),'
            "   text: rawText.slice(0, maxChars),"
            "   truncated: rawText.length > maxChars"
            " };"
            " if (includeHtml) {"
            '   const rawHtml = (document.documentElement && document.documentElement.outerHTML) || "";'
            "   out.html = rawHtml.slice(0, maxChars);"
            "   out.html_truncated = rawHtml.length > maxChars;"
            " }"
            " return out;"
            "})()"
        )

        def _do(cdp: Any, target: dict[str, Any], pid: int, code: str, _port: int) -> dict[str, Any]:
            res = cdp.send(
                "Runtime.evaluate",
                {"expression": expression, "returnByValue": True, "awaitPromise": False},
                timeout=15.0,
            )
            val, _ = self._extract_eval_result(res)
            data = val if isinstance(val, dict) else {}
            raw_text = str(data.get("text") or "")
            truncated = bool(data.get("truncated")) or len(raw_text) > capped_chars
            out: dict[str, Any] = {
                "profile_id": pid,
                "code": code,
                "tab_id": str(target.get("id") or ""),
                "url": str(data.get("url") or target.get("url") or ""),
                "title": str(data.get("title") or target.get("title") or ""),
                "text": raw_text[:capped_chars],
                "truncated": truncated,
                "max_chars": capped_chars,
            }
            if want_html:
                raw_html = str(data.get("html") or "")
                out["html"] = raw_html[:capped_chars]
                out["html_truncated"] = bool(data.get("html_truncated")) or len(raw_html) > capped_chars
            return out

        return self._run_cdp_on_tab(profile_ident, tab_id=tab_id, timeout=15.0, action=_do)

    def click(
        self,
        profile_ident: int | str,
        *,
        selector: str | None = None,
        x: float | None = None,
        y: float | None = None,
        tab_id: str | None = None,
        humanize: bool = True,
    ) -> dict[str, Any]:
        clean_selector = str(selector).strip() if selector is not None else ""
        if not clean_selector and (x is None or y is None):
            raise MCPError(
                "browser_click requires either a CSS 'selector' or both 'x' and 'y' coordinates",
                code=JSONRPC_INVALID_PARAMS,
            )

        do_humanize = _coerce_bool(humanize, default=True, field="humanize")

        coord_x: float | None = None
        coord_y: float | None = None
        if not clean_selector:
            try:
                coord_x = _coerce_float(x, field="x")
                coord_y = _coerce_float(y, field="y")
            except ValueError as exc:
                raise MCPError(str(exc), code=JSONRPC_INVALID_PARAMS) from exc

        def _do(cdp: Any, target: dict[str, Any], pid: int, code: str, _port: int) -> dict[str, Any]:
            rng = random.Random()
            cx = coord_x
            cy = coord_y
            tag = ""
            resolved_tab_id = str(target.get("id") or "")
            if clean_selector:
                sel_json = json.dumps(clean_selector)
                expr = (
                    "(() => {"
                    f" const el = document.querySelector({sel_json});"
                    " if (!el) return { found: false };"
                    ' if (typeof el.scrollIntoView === "function") {'
                    '   el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });'
                    " }"
                    " const rect = el.getBoundingClientRect();"
                    " return {"
                    "   found: true,"
                    "   x: rect.left + rect.width / 2,"
                    "   y: rect.top + rect.height / 2,"
                    "   width: rect.width,"
                    "   height: rect.height,"
                    '   tag: String(el.tagName || "").toLowerCase()'
                    " };"
                    "})()"
                )
                res = cdp.send(
                    "Runtime.evaluate",
                    {"expression": expr, "returnByValue": True, "awaitPromise": False},
                    timeout=10.0,
                )
                val, _ = self._extract_eval_result(res)
                if not isinstance(val, dict) or not val.get("found"):
                    raise MCPError(f"Element not found for CSS selector: {clean_selector!r}")
                cx = _coerce_float(val.get("x"), field="x")
                cy = _coerce_float(val.get("y"), field="y")
                tag = str(val.get("tag") or "")
                if do_humanize:
                    raw_w = val.get("width")
                    raw_h = val.get("height")
                    box_w = _coerce_float(raw_w, default=0.0, field="width") if raw_w is not None else 0.0
                    box_h = _coerce_float(raw_h, default=0.0, field="height") if raw_h is not None else 0.0
                    # Natural sub-box random landing within the central 40% (+/-20% of width/height)
                    if box_w > 0.0:
                        cx = round(cx + rng.uniform(-0.2 * box_w, 0.2 * box_w), 2)
                    if box_h > 0.0:
                        cy = round(cy + rng.uniform(-0.2 * box_h, 0.2 * box_h), 2)

            assert cx is not None and cy is not None
            trajectory_steps: int | None = None
            if do_humanize:
                start_x, start_y = self._resolve_start_cursor(
                    pid,
                    resolved_tab_id,
                    target_x=cx,
                    target_y=cy,
                    rng=rng,
                )
                trajectory = generate_bezier_mouse_path(start_x, start_y, cx, cy, rng=rng)
                trajectory_steps = len(trajectory)
                total_move_s = rng.uniform(0.08, 0.22)
                num_intervals = max(1, trajectory_steps - 1)
                raw_weights = [rng.uniform(0.85, 1.15) for _ in range(num_intervals)]
                weight_sum = sum(raw_weights) or 1.0
                for idx, (px, py) in enumerate(trajectory):
                    cdp.send(
                        "Input.dispatchMouseEvent",
                        {"type": "mouseMoved", "x": px, "y": py},
                        timeout=5.0,
                    )
                    if idx < trajectory_steps - 1:
                        _humanize_sleep(total_move_s * (raw_weights[idx] / weight_sum))

                # Micro-pause after settling on target before pressing mouse button
                _humanize_sleep(rng.uniform(0.015, 0.045))
                cdp.send(
                    "Input.dispatchMouseEvent",
                    {"type": "mousePressed", "x": cx, "y": cy, "button": "left", "clickCount": 1},
                    timeout=5.0,
                )
                # Realistic press-to-release hold duration
                _humanize_sleep(rng.uniform(0.025, 0.075))
                cdp.send(
                    "Input.dispatchMouseEvent",
                    {"type": "mouseReleased", "x": cx, "y": cy, "button": "left", "clickCount": 1},
                    timeout=5.0,
                )
            else:
                cdp.send("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": cx, "y": cy}, timeout=5.0)
                cdp.send(
                    "Input.dispatchMouseEvent",
                    {"type": "mousePressed", "x": cx, "y": cy, "button": "left", "clickCount": 1},
                    timeout=5.0,
                )
                cdp.send(
                    "Input.dispatchMouseEvent",
                    {"type": "mouseReleased", "x": cx, "y": cy, "button": "left", "clickCount": 1},
                    timeout=5.0,
                )

            self._record_cursor_position(pid, resolved_tab_id, cx, cy)
            out: dict[str, Any] = {
                "profile_id": pid,
                "code": code,
                "tab_id": resolved_tab_id,
                "clicked": True,
                "x": cx,
                "y": cy,
                "humanized": bool(do_humanize),
            }
            if trajectory_steps is not None:
                out["trajectory_steps"] = trajectory_steps
            if clean_selector:
                out["selector"] = clean_selector
                if tag:
                    out["tag"] = tag
            return out

        return self._run_cdp_on_tab(profile_ident, tab_id=tab_id, timeout=15.0, action=_do)

    def type_text(
        self,
        profile_ident: int | str,
        text: str,
        *,
        selector: str | None = None,
        clear_first: bool = False,
        press_enter: bool = False,
        tab_id: str | None = None,
        humanize: bool = True,
    ) -> dict[str, Any]:
        if not isinstance(text, str):
            raise MCPError("browser_type requires 'text' to be a string", code=JSONRPC_INVALID_PARAMS)
        clean_selector = str(selector).strip() if selector is not None else ""
        do_clear = _coerce_bool(clear_first, default=False, field="clear_first")
        do_enter = _coerce_bool(press_enter, default=False, field="press_enter")
        do_humanize = _coerce_bool(humanize, default=True, field="humanize")

        def _do(cdp: Any, target: dict[str, Any], pid: int, code: str, _port: int) -> dict[str, Any]:
            rng = random.Random()
            if clean_selector:
                sel_json = json.dumps(clean_selector)
                expr = (
                    "(() => {"
                    f" const el = document.querySelector({sel_json});"
                    " if (!el) return { found: false };"
                    ' if (typeof el.scrollIntoView === "function") {'
                    '   el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });'
                    " }"
                    ' if (typeof el.focus === "function") el.focus();'
                    f" if ({'true' if do_clear else 'false'}) {{"
                    '   if ("value" in el) {'
                    '     el.value = "";'
                    '     el.dispatchEvent(new Event("input", { bubbles: true }));'
                    '     el.dispatchEvent(new Event("change", { bubbles: true }));'
                    "   } else if (el.isContentEditable) {"
                    '     el.textContent = "";'
                    '     el.dispatchEvent(new Event("input", { bubbles: true }));'
                    "   }"
                    " }"
                    ' return { found: true, tag: String(el.tagName || "").toLowerCase() };'
                    "})()"
                )
                res = cdp.send(
                    "Runtime.evaluate",
                    {"expression": expr, "returnByValue": True, "awaitPromise": False},
                    timeout=10.0,
                )
                val, _ = self._extract_eval_result(res)
                if not isinstance(val, dict) or not val.get("found"):
                    raise MCPError(f"Element not found for CSS selector: {clean_selector!r}")
            elif do_clear:
                clear_expr = (
                    "(() => {"
                    " const el = document.activeElement;"
                    " if (!el) return false;"
                    ' if ("value" in el) {'
                    '   el.value = "";'
                    '   el.dispatchEvent(new Event("input", { bubbles: true }));'
                    '   el.dispatchEvent(new Event("change", { bubbles: true }));'
                    "   return true;"
                    " }"
                    " if (el.isContentEditable) {"
                    '   el.textContent = "";'
                    '   el.dispatchEvent(new Event("input", { bubbles: true }));'
                    "   return true;"
                    " }"
                    " return false;"
                    "})()"
                )
                cdp.send(
                    "Runtime.evaluate",
                    {"expression": clear_expr, "returnByValue": True, "awaitPromise": False},
                    timeout=5.0,
                )

            if text:
                if do_humanize:
                    graphemes = _split_text_graphemes(text)
                    if len(graphemes) > 200:
                        chunk_size = max(2, math.ceil(len(graphemes) / 160))
                        chunks = [
                            "".join(graphemes[i : i + chunk_size])
                            for i in range(0, len(graphemes), chunk_size)
                        ]
                    else:
                        chunks = graphemes

                    delays: list[float] = []
                    for idx in range(max(0, len(chunks) - 1)):
                        delay = rng.uniform(0.020, 0.065)
                        # Natural rhythm variation: slight pause on punctuation/whitespace or occasional hesitation
                        cur = chunks[idx]
                        if cur in (" ", ".", ",", "!", "?", ";", ":", "\n", "\r\n", "。", "，", "！", "？"):
                            delay *= rng.uniform(1.10, 1.40)
                        elif rng.random() < 0.12:
                            delay *= rng.uniform(1.25, 1.75)
                        delays.append(delay)

                    total_delay = sum(delays)
                    if total_delay > MAX_HUMANIZE_TYPE_SECONDS and total_delay > 0.0:
                        scale = MAX_HUMANIZE_TYPE_SECONDS / total_delay
                        delays = [d * scale for d in delays]

                    for idx, chunk in enumerate(chunks):
                        cdp.send("Input.insertText", {"text": chunk}, timeout=10.0)
                        if idx < len(delays):
                            _humanize_sleep(delays[idx])
                else:
                    cdp.send("Input.insertText", {"text": text}, timeout=10.0)

            if do_enter:
                if do_humanize:
                    _humanize_sleep(rng.uniform(0.040, 0.110))
                cdp.send(
                    "Input.dispatchKeyEvent",
                    {
                        "type": "rawKeyDown",
                        "key": "Enter",
                        "code": "Enter",
                        "windowsVirtualKeyCode": 13,
                        "nativeVirtualKeyCode": 13,
                        "text": "\r",
                    },
                    timeout=5.0,
                )
                if do_humanize:
                    _humanize_sleep(rng.uniform(0.020, 0.055))
                cdp.send(
                    "Input.dispatchKeyEvent",
                    {
                        "type": "keyUp",
                        "key": "Enter",
                        "code": "Enter",
                        "windowsVirtualKeyCode": 13,
                        "nativeVirtualKeyCode": 13,
                    },
                    timeout=5.0,
                )

            out: dict[str, Any] = {
                "profile_id": pid,
                "code": code,
                "tab_id": str(target.get("id") or ""),
                "typed": True,
                "length": len(text),
                "clear_first": do_clear,
                "press_enter": do_enter,
                "humanized": bool(do_humanize),
            }
            if clean_selector:
                out["selector"] = clean_selector
            return out

        return self._run_cdp_on_tab(profile_ident, tab_id=tab_id, timeout=15.0, action=_do)

    def eval_js(
        self,
        profile_ident: int | str,
        expression: str,
        *,
        tab_id: str | None = None,
        timeout: float = DEFAULT_EVAL_TIMEOUT_SECONDS,
    ) -> dict[str, Any]:
        if not isinstance(expression, str) or not expression.strip():
            raise MCPError("browser_eval_js requires a non-empty 'expression' string", code=JSONRPC_INVALID_PARAMS)

        bounded_timeout = _coerce_float(
            timeout,
            default=DEFAULT_EVAL_TIMEOUT_SECONDS,
            field="timeout",
            minimum=MIN_EVAL_TIMEOUT_SECONDS,
            maximum=MAX_EVAL_TIMEOUT_SECONDS,
            clamp=True,
        )

        def _do(cdp: Any, target: dict[str, Any], pid: int, code: str, _port: int) -> dict[str, Any]:
            res = cdp.send(
                "Runtime.evaluate",
                {
                    "expression": expression,
                    "awaitPromise": True,
                    "returnByValue": True,
                },
                timeout=bounded_timeout,
            )
            value, val_type = self._extract_eval_result(res)
            # Ensure JSON-serializability even if a mock returns unusual values.
            try:
                json.dumps(value, ensure_ascii=False)
                safe_value = value
            except TypeError:
                safe_value = str(value)
            return {
                "profile_id": pid,
                "code": code,
                "tab_id": str(target.get("id") or ""),
                "type": val_type,
                "value": safe_value,
            }

        return self._run_cdp_on_tab(profile_ident, tab_id=tab_id, timeout=bounded_timeout, action=_do)


# ---------------------------------------------------------------------------
# Accept Header Negotiation Helper for Streamable HTTP
# ---------------------------------------------------------------------------

def _prefers_sse(accept_header: str) -> bool:
    """Return True if ``Accept`` selects ``text/event-stream`` over ``application/json``."""
    raw = str(accept_header or "").strip()
    if not raw:
        return False

    json_q: float | None = None
    sse_q: float | None = None
    wildcard_q: float | None = None

    for part in raw.split(","):
        piece = part.strip()
        if not piece:
            continue
        segments = [seg.strip() for seg in piece.split(";")]
        media = segments[0].lower()
        q = 1.0
        for param in segments[1:]:
            if param.lower().startswith("q="):
                try:
                    q = float(param[2:].strip())
                except ValueError:
                    q = 0.0
                break
        if media == "application/json":
            json_q = max(json_q or 0.0, q)
        elif media == "text/event-stream":
            sse_q = max(sse_q or 0.0, q)
        elif media in ("*/*", "application/*"):
            wildcard_q = max(wildcard_q or 0.0, q)

    if sse_q is None or sse_q <= 0.0:
        return False
    effective_json = json_q if json_q is not None else (wildcard_q if wildcard_q is not None else 0.0)
    if effective_json <= 0.0:
        return True
    return sse_q > effective_json


# ---------------------------------------------------------------------------
# MCP JSON-RPC 2.0 Server & Streamable HTTP Adapter
# ---------------------------------------------------------------------------

class NebulaMCPServer:
    """MCP JSON-RPC 2.0 server and Streamable HTTP adapter backed by ``ManagerAPI``."""

    def __init__(
        self,
        api: Any,
        *,
        cdp_controller: ManagedCDPController | None = None,
        server_version: str | None = None,
        session_ttl_seconds: float = DEFAULT_SESSION_TTL_SECONDS,
    ) -> None:
        self._api = api
        self._cdp = cdp_controller if cdp_controller is not None else ManagedCDPController(api)
        self._server_version = server_version
        self._session_ttl = max(1.0, float(session_ttl_seconds))
        self._session_lock = threading.RLock()
        self._sessions: dict[str, dict[str, Any]] = {}

    @property
    def server_version(self) -> str:
        if isinstance(self._server_version, str) and self._server_version.strip():
            return self._server_version.strip()
        return _resolve_app_version()

    @property
    def cdp_controller(self) -> ManagedCDPController:
        return self._cdp

    # ------------------------------------------------------------------
    # Session Management (Streamable HTTP)
    # ------------------------------------------------------------------

    def _prune_sessions_unlocked(self, now: float) -> None:
        expired = [
            sid
            for sid, meta in self._sessions.items()
            if (now - float(meta.get("last_seen", 0.0))) > self._session_ttl
        ]
        for sid in expired:
            self._sessions.pop(sid, None)

    def create_session(self, *, protocol_version: str = MCP_PROTOCOL_VERSION) -> str:
        now = time.monotonic()
        with self._session_lock:
            self._prune_sessions_unlocked(now)
            if len(self._sessions) >= MAX_ACTIVE_SESSIONS:
                oldest_sid = min(
                    self._sessions.items(),
                    key=lambda kv: float(kv[1].get("last_seen", 0.0)),
                )[0]
                self._sessions.pop(oldest_sid, None)
            sid = secrets.token_hex(16)
            self._sessions[sid] = {
                "created_at": now,
                "last_seen": now,
                "protocol_version": protocol_version,
            }
            return sid

    def validate_session(self, session_id: str) -> bool:
        sid = str(session_id or "").strip()
        if not sid:
            return False
        now = time.monotonic()
        with self._session_lock:
            self._prune_sessions_unlocked(now)
            meta = self._sessions.get(sid)
            if meta is None:
                return False
            meta["last_seen"] = now
            return True

    def close_session(self, session_id: str) -> bool:
        sid = str(session_id or "").strip()
        if not sid:
            return False
        with self._session_lock:
            return self._sessions.pop(sid, None) is not None

    def active_session_count(self) -> int:
        now = time.monotonic()
        with self._session_lock:
            self._prune_sessions_unlocked(now)
            return len(self._sessions)

    # ------------------------------------------------------------------
    # JSON-RPC 2.0 Core Dispatcher
    # ------------------------------------------------------------------

    @staticmethod
    def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
        err_obj: dict[str, Any] = {"code": int(code), "message": str(message)}
        if data is not None:
            err_obj["data"] = data
        return {"jsonrpc": "2.0", "id": req_id, "error": err_obj}

    def handle_jsonrpc(self, payload: Any) -> dict[str, Any] | list[dict[str, Any]] | None:
        """Process a single JSON-RPC 2.0 message or a batch array."""
        if isinstance(payload, list):
            if not payload:
                return self._jsonrpc_error(None, JSONRPC_INVALID_REQUEST, "Empty JSON-RPC batch")
            responses: list[dict[str, Any]] = []
            for item in payload:
                resp = self._handle_single_message(item)
                if resp is not None:
                    responses.append(resp)
            return responses if responses else None

        if isinstance(payload, dict):
            return self._handle_single_message(payload)

        return self._jsonrpc_error(None, JSONRPC_INVALID_REQUEST, "JSON-RPC payload must be an object or array")

    def _handle_single_message(self, msg: Any) -> dict[str, Any] | None:
        if not isinstance(msg, dict):
            return self._jsonrpc_error(None, JSONRPC_INVALID_REQUEST, "JSON-RPC request must be an object")

        has_id = "id" in msg
        req_id = msg.get("id")
        if msg.get("jsonrpc") != "2.0":
            return self._jsonrpc_error(req_id if has_id else None, JSONRPC_INVALID_REQUEST, "Invalid jsonrpc version (expected '2.0')")

        method = msg.get("method")
        if not isinstance(method, str) or not method.strip():
            return self._jsonrpc_error(req_id if has_id else None, JSONRPC_INVALID_REQUEST, "Missing or invalid 'method'")

        params = msg.get("params")
        if params is not None and not isinstance(params, dict):
            if not has_id:
                return None
            return self._jsonrpc_error(req_id, JSONRPC_INVALID_PARAMS, "'params' must be a JSON object")
        params_dict: dict[str, Any] = params if isinstance(params, dict) else {}

        # Notifications (no id, or MCP notifications/* methods)
        if method == "notifications/initialized" or (method.startswith("notifications/") and not has_id):
            return None
        if not has_id:
            # JSON-RPC 2.0 notifications never receive a response.
            try:
                self._dispatch_method(method, params_dict)
            except Exception:
                pass
            return None

        try:
            result = self._dispatch_method(method, params_dict)
            return self._jsonrpc_result(req_id, result)
        except MCPError as exc:
            return self._jsonrpc_error(req_id, exc.code, exc.message, exc.data)
        except Exception as exc:
            return self._jsonrpc_error(req_id, JSONRPC_INTERNAL_ERROR, f"Internal server error: {exc}")

    def _dispatch_method(self, method: str, params: dict[str, Any]) -> Any:
        if method == "initialize":
            return self._handle_initialize(params)
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": list(MCP_TOOLS)}
        if method == "tools/call":
            return self._handle_tools_call(params)
        if method == "resources/list":
            return {"resources": list(MCP_RESOURCES)}
        if method == "resources/read":
            return self._handle_resources_read(params)
        raise MCPError(f"Method not found: {method}", code=JSONRPC_METHOD_NOT_FOUND)

    def _handle_initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        requested = str(params.get("protocolVersion") or "").strip()
        negotiated = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else MCP_PROTOCOL_VERSION
        return {
            "protocolVersion": negotiated,
            "capabilities": {
                "tools": {"listChanged": False},
                "resources": {"subscribe": False, "listChanged": False},
            },
            "serverInfo": {
                "name": MCP_SERVER_NAME,
                "version": self.server_version,
            },
        }

    # ------------------------------------------------------------------
    # Resources
    # ------------------------------------------------------------------

    def _call_api_method(self, method_name: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        fn = getattr(self._api, method_name, None)
        if not callable(fn):
            raise MCPError(f"Backend ManagerAPI does not support '{method_name}'")
        resp = fn(*args, **kwargs)
        if not isinstance(resp, dict):
            return {"ok": True, "data": resp, "error": None}
        return resp

    def _handle_resources_read(self, params: dict[str, Any]) -> dict[str, Any]:
        uri = params.get("uri")
        if not isinstance(uri, str) or not uri.strip():
            raise MCPError("Missing required parameter 'uri'", code=JSONRPC_INVALID_PARAMS)
        uri = uri.strip()

        if uri == "nebula://status":
            resp = self._call_api_method("get_system_status")
            if not resp.get("ok"):
                raise MCPError(str(resp.get("error") or "Failed to read system status"))
            data: Any = resp.get("data")
        elif uri == "nebula://profiles":
            resp = self._call_api_method("list_profiles", page=1, page_size=1000)
            if not resp.get("ok"):
                raise MCPError(str(resp.get("error") or "Failed to read profiles"))
            data = resp.get("data")
        elif uri == "nebula://nodes":
            resp = self._call_api_method("list_nodes")
            if not resp.get("ok"):
                raise MCPError(str(resp.get("error") or "Failed to read nodes"))
            raw_nodes = resp.get("data") or []
            data = [_sanitize_node(n) for n in raw_nodes if isinstance(n, Mapping)]
        elif uri == "nebula://mods":
            resp = self._call_api_method("list_mods")
            if not resp.get("ok"):
                raise MCPError(str(resp.get("error") or "Failed to read mods"))
            data = resp.get("data")
        else:
            raise MCPError(f"Resource not found: {uri}", code=MCP_RESOURCE_NOT_FOUND)

        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": _to_json_text(data),
                }
            ]
        }

    # ------------------------------------------------------------------
    # Tools Dispatch (27 Tools)
    # ------------------------------------------------------------------

    def _resolve_profile_id(self, ident: Any) -> tuple[int, dict[str, Any]]:
        if isinstance(ident, bool) or ident is None or str(ident).strip() == "":
            raise MCPError("Missing required parameter 'profile'", code=JSONRPC_INVALID_PARAMS)

        resolver = getattr(self._api, "resolve_profile_identifier", None)
        if callable(resolver):
            resp = resolver(ident)
            if not isinstance(resp, dict) or not resp.get("ok"):
                err = resp.get("error") if isinstance(resp, dict) else "Profile resolution failed"
                raise MCPError(str(err or f"Profile not found: {ident!r}"))
            data = resp.get("data") or {}
            return int(data["id"]), data

        raw = str(ident).strip()
        if raw.isdigit():
            getter = getattr(self._api, "get_profile", None)
            if callable(getter):
                resp = getter(int(raw))
                if isinstance(resp, dict) and resp.get("ok"):
                    data = resp.get("data") or {}
                    return int(data["id"]), data
        raise MCPError(f"Profile not found or backend lacks resolve_profile_identifier: {ident!r}")

    def _enrich_open_profile_data(self, raw_data: Any) -> dict[str, Any]:
        data = dict(raw_data) if isinstance(raw_data, Mapping) else {"result": raw_data}
        ws_url = str(data.get("cdp_ws_url") or data.get("ws_endpoint") or "")
        data["ws_endpoint"] = ws_url
        data["cdp_ws_url"] = ws_url
        cdp_port = data.get("cdp_port")
        if cdp_port is not None and not data.get("http_endpoint"):
            try:
                data["http_endpoint"] = f"http://127.0.0.1:{int(cdp_port)}"
            except (TypeError, ValueError):
                pass
        data.setdefault("http_endpoint", "")
        data.setdefault("pid", None)
        data.setdefault("cdp_port", None)
        return data

    def _open_single_profile(
        self,
        profile_ident: Any,
        *,
        cdp: bool = True,
        headless: bool = False,
        start_url: str | None = None,
        allow_direct: bool = False,
    ) -> dict[str, Any]:
        if isinstance(profile_ident, bool) or profile_ident is None or str(profile_ident).strip() == "":
            return {"ok": False, "data": None, "error": "Missing required parameter 'profile'"}
        if start_url is not None and str(start_url).strip() != "":
            try:
                start_url = validate_browser_navigate_url(str(start_url))
            except ValueError as exc:
                return {"ok": False, "data": None, "error": str(exc)}

        fn = getattr(self._api, "open_profile_for_api", None)
        if not callable(fn):
            return {"ok": False, "data": None, "error": "Backend ManagerAPI does not support 'open_profile_for_api'"}

        resp = fn(
            profile_ident,
            cdp=bool(cdp),
            headless=bool(headless),
            start_url=start_url,
            allow_direct=bool(allow_direct),
        )
        if not isinstance(resp, dict):
            return {"ok": True, "data": self._enrich_open_profile_data(resp), "error": None}
        if not resp.get("ok"):
            return resp
        return {"ok": True, "data": self._enrich_open_profile_data(resp.get("data")), "error": None}

    def _unwrap_api_resp(self, resp: dict[str, Any], default_err: str) -> dict[str, Any]:
        if not resp.get("ok"):
            return _tool_text_result(str(resp.get("error") or default_err), is_error=True)
        return _tool_text_result(resp.get("data"))

    def _handle_tools_call(self, params: dict[str, Any]) -> dict[str, Any]:
        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise MCPError("Missing required parameter 'name'", code=JSONRPC_INVALID_PARAMS)
        tool_name = tool_name.strip()

        if tool_name not in _TOOL_NAMES:
            raise MCPError(f"Unknown tool: {tool_name}", code=JSONRPC_INVALID_PARAMS)

        raw_args = params.get("arguments")
        if raw_args is None:
            args: dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            args = raw_args
        else:
            raise MCPError("Tool 'arguments' must be a JSON object", code=JSONRPC_INVALID_PARAMS)

        try:
            return self._execute_tool(tool_name, args)
        except (MCPError, ValueError, TypeError) as exc:
            return _tool_text_result(str(exc), is_error=True)
        except Exception as exc:
            return _tool_text_result(f"Tool '{tool_name}' failed: {exc}", is_error=True)

    def _execute_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        # ---- 1. Profiles / Groups / Nodes / Footprint ----
        if name == "list_profiles":
            gid_raw = args.get("group_id")
            gid = _coerce_int(gid_raw, field="group_id") if gid_raw is not None else None
            search = str(args.get("search") or "")
            page = _coerce_int(args.get("page"), default=1, field="page", minimum=1)
            page_size = _coerce_int(args.get("page_size"), default=50, field="page_size", minimum=1, maximum=1000)
            resp = self._call_api_method(
                "list_profiles",
                group_id=gid,
                search=search,
                page=page,
                page_size=page_size,
            )
            return self._unwrap_api_resp(resp, "Failed to list profiles")

        if name == "get_profile":
            _pid, profile_data = self._resolve_profile_id(args.get("profile"))
            return _tool_text_result(profile_data)

        if name == "create_profile":
            raw_name = args.get("name")
            if not isinstance(raw_name, str) or not raw_name.strip():
                raise ValueError("Missing required non-empty string parameter 'name'")
            allowed_create_keys = (
                "name",
                "platform",
                "group_id",
                "node_id",
                "timezone",
                "lang",
                "cpu_cores",
                "memory_gb",
                "screen_resolution",
                "device_scale_factor",
                "color_scheme",
                "refresh_rate",
                "disable_canvas_audio_noise",
                "strict_software_raster",
                "window_size",
                "notes",
            )
            payload: dict[str, Any] = {}
            for key in allowed_create_keys:
                if key in args and args[key] is not None:
                    payload[key] = args[key]
            payload["name"] = raw_name.strip()
            resp = self._call_api_method("create_profile", payload)
            return self._unwrap_api_resp(resp, "Failed to create profile")

        if name == "update_profile":
            pid, _ = self._resolve_profile_id(args.get("profile"))
            fields = args.get("fields")
            if not isinstance(fields, dict):
                raise ValueError("Missing or invalid 'fields' object for update_profile")
            resp = self._call_api_method("update_profile", pid, fields)
            return self._unwrap_api_resp(resp, "Failed to update profile")

        if name == "delete_profile":
            pid, _ = self._resolve_profile_id(args.get("profile"))
            del_dir = _coerce_bool(args.get("delete_data_dir"), default=False, field="delete_data_dir")
            resp = self._call_api_method("delete_profile", pid, delete_data_dir=del_dir)
            return self._unwrap_api_resp(resp, "Failed to delete profile")

        if name == "open_profile":
            cdp = _coerce_bool(args.get("cdp"), default=True, field="cdp")
            headless = _coerce_bool(args.get("headless"), default=False, field="headless")
            allow_direct = _coerce_bool(args.get("allow_direct"), default=False, field="allow_direct")
            start_url = args.get("start_url")
            if start_url is not None and not isinstance(start_url, str):
                raise ValueError("'start_url' must be a string or null")
            resp = self._open_single_profile(
                args.get("profile"),
                cdp=cdp,
                headless=headless,
                start_url=start_url,
                allow_direct=allow_direct,
            )
            return self._unwrap_api_resp(resp, "Failed to open profile")

        if name == "close_profile":
            pid, _ = self._resolve_profile_id(args.get("profile"))
            resp = self._call_api_method("stop_profile", pid)
            return self._unwrap_api_resp(resp, "Failed to close profile")

        if name == "batch_open_profiles":
            profile_ids = args.get("profile_ids")
            if not isinstance(profile_ids, list) or not profile_ids:
                raise ValueError("'profile_ids' must be a non-empty list")
            if len(profile_ids) > MAX_BATCH_PROFILE_COUNT:
                raise ValueError(f"'profile_ids' exceeds maximum batch size ({MAX_BATCH_PROFILE_COUNT})")
            interval_ms = _coerce_int(
                args.get("interval_ms"),
                default=300,
                field="interval_ms",
                minimum=0,
                maximum=MAX_WAIT_MS,
                clamp=True,
            )
            cdp = _coerce_bool(args.get("cdp"), default=True, field="cdp")
            headless = _coerce_bool(args.get("headless"), default=False, field="headless")
            allow_direct = _coerce_bool(args.get("allow_direct"), default=False, field="allow_direct")

            results: list[dict[str, Any]] = []
            succeeded = 0
            failed = 0
            for idx, ident in enumerate(profile_ids):
                if idx > 0 and interval_ms > 0:
                    time.sleep(interval_ms / 1000.0)
                one = self._open_single_profile(
                    ident,
                    cdp=cdp,
                    headless=headless,
                    allow_direct=allow_direct,
                )
                ok = bool(one.get("ok"))
                if ok:
                    succeeded += 1
                else:
                    failed += 1
                results.append(
                    {
                        "profile": ident,
                        "ok": ok,
                        "data": one.get("data"),
                        "error": one.get("error"),
                    }
                )
            return _tool_text_result(
                {
                    "total": len(results),
                    "succeeded": succeeded,
                    "failed": failed,
                    "results": results,
                },
                is_error=(succeeded == 0 and failed > 0),
            )

        if name == "batch_close_profiles":
            profile_ids = args.get("profile_ids")
            if not isinstance(profile_ids, list) or not profile_ids:
                raise ValueError("'profile_ids' must be a non-empty list")
            if len(profile_ids) > MAX_BATCH_PROFILE_COUNT:
                raise ValueError(f"'profile_ids' exceeds maximum batch size ({MAX_BATCH_PROFILE_COUNT})")

            results = []
            succeeded = 0
            failed = 0
            for ident in profile_ids:
                try:
                    pid, _ = self._resolve_profile_id(ident)
                    one = self._call_api_method("stop_profile", pid)
                    ok = bool(one.get("ok"))
                    if ok:
                        succeeded += 1
                    else:
                        failed += 1
                    results.append(
                        {
                            "profile": ident,
                            "ok": ok,
                            "data": one.get("data"),
                            "error": one.get("error"),
                        }
                    )
                except Exception as exc:
                    failed += 1
                    results.append(
                        {
                            "profile": ident,
                            "ok": False,
                            "data": None,
                            "error": str(exc),
                        }
                    )
            return _tool_text_result(
                {
                    "total": len(results),
                    "succeeded": succeeded,
                    "failed": failed,
                    "results": results,
                },
                is_error=(succeeded == 0 and failed > 0),
            )

        if name == "list_groups":
            resp = self._call_api_method("list_groups")
            return self._unwrap_api_resp(resp, "Failed to list groups")

        if name == "list_nodes":
            gid_raw = args.get("group_id")
            gid = _coerce_int(gid_raw, field="group_id") if gid_raw is not None else None
            search = str(args.get("search") or "")
            protocol = str(args.get("protocol") or "")
            raw_occ = args.get("occupancy")
            occupancy = str(raw_occ).strip().lower() if raw_occ is not None else "all"
            if occupancy == "":
                occupancy = "all"
            if occupancy not in ("all", "unused", "used"):
                raise ValueError("occupancy must be one of 'all', 'unused', or 'used'")

            list_kwargs: dict[str, Any] = {
                "search": search,
                "protocol": protocol,
                "group_id": gid,
            }
            list_fn = getattr(self._api, "list_nodes", None)
            accepts_occ = callable(list_fn) and _callable_accepts_kwarg(list_fn, "occupancy")
            if accepts_occ and (raw_occ is not None or occupancy != "all"):
                list_kwargs["occupancy"] = occupancy

            resp = self._call_api_method("list_nodes", **list_kwargs)
            if not resp.get("ok"):
                return _tool_text_result(str(resp.get("error") or "Failed to list nodes"), is_error=True)
            raw_nodes = [n for n in (resp.get("data") or []) if isinstance(n, Mapping)]
            if occupancy != "all" and not accepts_occ:
                filtered_nodes: list[Mapping[str, Any]] = []
                for n in raw_nodes:
                    cnt = n.get("bound_profile_count")
                    if cnt is not None:
                        is_used = int(cnt) > 0
                        if (occupancy == "used" and is_used) or (occupancy == "unused" and not is_used):
                            filtered_nodes.append(n)
                    else:
                        filtered_nodes.append(n)
                raw_nodes = filtered_nodes
            sanitized = [_sanitize_node(n) for n in raw_nodes]
            return _tool_text_result(sanitized)

        if name == "list_node_groups":
            resp = self._call_api_method("list_node_groups")
            return self._unwrap_api_resp(resp, "Failed to list node groups")

        if name == "probe_profile":
            pid, _ = self._resolve_profile_id(args.get("profile"))
            sync_tz = _coerce_bool(args.get("sync_timezone"), default=True, field="sync_timezone")
            resp = self._call_api_method("probe_profile", pid, sync_timezone=sync_tz)
            return self._unwrap_api_resp(resp, "Failed to probe profile")

        if name == "generate_footprint":
            pid, _ = self._resolve_profile_id(args.get("profile"))
            opts: dict[str, Any] = {}
            for key in ("style", "intensity", "days", "include_history", "include_bookmarks", "include_shortcuts", "mode"):
                if key in args and args[key] is not None:
                    opts[key] = args[key]
            if "days" in opts:
                opts["days"] = _coerce_int(opts["days"], field="days", minimum=1, maximum=180)
            for bkey in ("include_history", "include_bookmarks", "include_shortcuts"):
                if bkey in opts:
                    opts[bkey] = _coerce_bool(opts[bkey], field=bkey)
            resp = self._call_api_method("generate_profile_footprint", pid, opts)
            return self._unwrap_api_resp(resp, "Failed to generate footprint")

        # ---- 2. Cloud Sync & Mods ----
        if name == "cloud_sync_status":
            fn = (
                getattr(self._api, "cloud_sync_status", None)
                or getattr(self._api, "get_cloud_sync_status", None)
                or getattr(self._api, "get_cloud_sync_config", None)
            )
            if not callable(fn):
                return _tool_text_result(
                    "Cloud Sync is not available on this ManagerAPI instance.",
                    is_error=True,
                )
            resp = fn()
            if isinstance(resp, dict) and "ok" in resp:
                if not resp.get("ok"):
                    return _tool_text_result(str(resp.get("error") or "Failed to get Cloud Sync status"), is_error=True)
                return _tool_text_result(_redact_sensitive_dict(resp.get("data")))
            return _tool_text_result(_redact_sensitive_dict(resp))

        if name == "cloud_push_profile":
            fn = (
                getattr(self._api, "cloud_push_profile", None)
                or getattr(self._api, "push_profile_to_cloud", None)
            )
            if not callable(fn):
                return _tool_text_result(
                    "Cloud Sync push is not available on this ManagerAPI instance.",
                    is_error=True,
                )
            pid, _ = self._resolve_profile_id(args.get("profile"))
            resp = fn(pid)
            return self._unwrap_api_resp(resp, "Failed to push profile to Cloud Sync")

        if name == "cloud_pull_profile":
            fn = (
                getattr(self._api, "cloud_pull_profile", None)
                or getattr(self._api, "pull_profile_from_cloud", None)
            )
            if not callable(fn):
                return _tool_text_result(
                    "Cloud Sync pull is not available on this ManagerAPI instance.",
                    is_error=True,
                )
            code = str(args.get("code") or "").strip()
            if not code:
                raise ValueError("Missing required non-empty string parameter 'code'")
            strategy = str(args.get("conflict_strategy") or "overwrite_local").strip()
            if strategy not in ("overwrite_local", "save_as_new"):
                raise ValueError("conflict_strategy must be 'overwrite_local' or 'save_as_new'")
            resp = self._invoke_cloud_pull(fn, code, strategy)
            return self._unwrap_api_resp(resp, "Failed to pull profile from Cloud Sync")

        if name == "cloud_backup_vault":
            fn = (
                getattr(self._api, "cloud_backup_vault", None)
                or getattr(self._api, "backup_vault_to_cloud", None)
                or getattr(self._api, "cloud_push_vault_backup", None)
            )
            if not callable(fn):
                return _tool_text_result(
                    "Cloud Sync vault backup is not available on this ManagerAPI instance.",
                    is_error=True,
                )
            resp = fn()
            return self._unwrap_api_resp(resp, "Failed to back up vault to Cloud Sync")

        if name == "list_mods":
            resp = self._call_api_method("list_mods")
            return self._unwrap_api_resp(resp, "Failed to list mods")

        if name == "invoke_mod":
            mod_id = str(args.get("mod_id") or "").strip()
            action = str(args.get("action") or "").strip()
            if not mod_id or not action:
                raise ValueError("invoke_mod requires non-empty 'mod_id' and 'action'")
            payload = args.get("payload")
            if payload is not None and not isinstance(payload, dict):
                raise ValueError("'payload' must be a JSON object or null")
            resp = self._call_api_method("invoke_mod", mod_id, action, payload or {})
            return self._unwrap_api_resp(resp, f"Failed to invoke mod '{mod_id}.{action}'")

        # ---- 3. Built-in Loopback CDP Browser Control Tools ----
        if name == "browser_list_tabs":
            data = self._cdp.list_tabs(args.get("profile"))
            return _tool_text_result(data)

        if name == "browser_navigate":
            url = args.get("url")
            if not isinstance(url, str):
                raise ValueError("browser_navigate requires a string 'url'")
            tab_id = args.get("tab_id")
            wait_ms = _coerce_int(args.get("wait_ms"), default=500, field="wait_ms", minimum=0, maximum=MAX_WAIT_MS, clamp=True)
            data = self._cdp.navigate(
                args.get("profile"),
                url,
                tab_id=str(tab_id) if tab_id is not None else None,
                wait_ms=wait_ms,
            )
            return _tool_text_result(data)

        if name == "browser_screenshot":
            tab_id = args.get("tab_id")
            full_page = _coerce_bool(args.get("full_page"), default=False, field="full_page")
            shot = self._cdp.screenshot(
                args.get("profile"),
                tab_id=str(tab_id) if tab_id is not None else None,
                full_page=full_page,
            )
            b64_png = str(shot["data"])
            meta = {
                "profile_id": shot.get("profile_id"),
                "code": shot.get("code"),
                "tab_id": shot.get("tab_id"),
                "mime_type": "image/png",
                "full_page": bool(shot.get("full_page")),
                "bytes": int(shot.get("bytes") or 0),
            }
            return {
                "content": [
                    {
                        "type": "image",
                        "data": b64_png,
                        "mimeType": "image/png",
                    },
                    {
                        "type": "text",
                        "text": _to_json_text(meta),
                    },
                ],
                "isError": False,
            }

        if name == "browser_get_page_content":
            tab_id = args.get("tab_id")
            max_chars = _coerce_int(
                args.get("max_chars"),
                default=DEFAULT_PAGE_CONTENT_CHARS,
                field="max_chars",
                minimum=MIN_PAGE_CONTENT_CHARS,
                maximum=MAX_PAGE_CONTENT_CHARS,
                clamp=True,
            )
            include_html = _coerce_bool(args.get("include_html"), default=False, field="include_html")
            data = self._cdp.get_page_content(
                args.get("profile"),
                tab_id=str(tab_id) if tab_id is not None else None,
                max_chars=max_chars,
                include_html=include_html,
            )
            return _tool_text_result(data)

        if name == "browser_click":
            tab_id = args.get("tab_id")
            selector = args.get("selector")
            humanize = _coerce_bool(args.get("humanize"), default=True, field="humanize")
            data = self._cdp.click(
                args.get("profile"),
                selector=str(selector) if selector is not None else None,
                x=args.get("x"),
                y=args.get("y"),
                tab_id=str(tab_id) if tab_id is not None else None,
                humanize=humanize,
            )
            return _tool_text_result(data)

        if name == "browser_type":
            tab_id = args.get("tab_id")
            selector = args.get("selector")
            text = args.get("text")
            if not isinstance(text, str):
                raise ValueError("browser_type requires a string 'text'")
            clear_first = _coerce_bool(args.get("clear_first"), default=False, field="clear_first")
            press_enter = _coerce_bool(args.get("press_enter"), default=False, field="press_enter")
            humanize = _coerce_bool(args.get("humanize"), default=True, field="humanize")
            data = self._cdp.type_text(
                args.get("profile"),
                text,
                selector=str(selector) if selector is not None else None,
                clear_first=clear_first,
                press_enter=press_enter,
                tab_id=str(tab_id) if tab_id is not None else None,
                humanize=humanize,
            )
            return _tool_text_result(data)

        if name == "browser_eval_js":
            tab_id = args.get("tab_id")
            expression = args.get("expression")
            if not isinstance(expression, str) or not expression.strip():
                raise ValueError("browser_eval_js requires a non-empty string 'expression'")
            timeout = _coerce_float(
                args.get("timeout"),
                default=DEFAULT_EVAL_TIMEOUT_SECONDS,
                field="timeout",
                minimum=MIN_EVAL_TIMEOUT_SECONDS,
                maximum=MAX_EVAL_TIMEOUT_SECONDS,
                clamp=True,
            )
            data = self._cdp.eval_js(
                args.get("profile"),
                expression,
                tab_id=str(tab_id) if tab_id is not None else None,
                timeout=timeout,
            )
            return _tool_text_result(data)

        raise MCPError(f"Unknown tool: {name}", code=JSONRPC_INVALID_PARAMS)

    @staticmethod
    def _invoke_cloud_pull(fn: Callable[..., Any], code: str, conflict_strategy: str) -> dict[str, Any]:
        """Adapt cleanly across possible ``ManagerAPI.cloud_pull_profile`` call signatures."""
        if _callable_accepts_kwarg(fn, "conflict_strategy"):
            resp = fn(code, conflict_strategy=conflict_strategy)
        else:
            try:
                params = list(inspect.signature(fn).parameters.values())
            except (TypeError, ValueError):
                params = []
            if len(params) == 1 and params[0].name in ("payload", "options", "opts", "data"):
                resp = fn({"code": code, "conflict_strategy": conflict_strategy})
            elif len(params) >= 2 and params[1].name in ("options", "payload", "opts", "data"):
                resp = fn(code, {"conflict_strategy": conflict_strategy})
            elif len(params) >= 2:
                resp = fn(code, conflict_strategy)
            else:
                resp = fn(code)
        if not isinstance(resp, dict):
            return {"ok": True, "data": resp, "error": None}
        return resp

    # ------------------------------------------------------------------
    # Streamable HTTP Adapter (POST /mcp, DELETE /mcp, GET /mcp)
    # ------------------------------------------------------------------

    @staticmethod
    def _is_initialize_payload(payload: Any) -> bool:
        if isinstance(payload, dict):
            return payload.get("method") == "initialize"
        if isinstance(payload, list):
            return any(isinstance(item, dict) and item.get("method") == "initialize" for item in payload)
        return False

    @staticmethod
    def _extract_initialized_version(response: Any) -> str | None:
        items = response if isinstance(response, list) else [response]
        for item in items:
            if isinstance(item, dict) and isinstance(item.get("result"), dict):
                ver = item["result"].get("protocolVersion")
                if isinstance(ver, str) and ver.strip():
                    return ver.strip()
        return None

    def handle_http_request(
        self,
        method: str,
        headers: Mapping[str, str] | None = None,
        body: bytes | str | dict[str, Any] | list[Any] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        """Handle a Streamable HTTP MCP request and return ``(status, headers, body_bytes)``."""
        http_method = str(method or "").strip().upper()
        norm_headers: dict[str, str] = {
            str(k).strip().lower(): str(v).strip()
            for k, v in (headers.items() if headers is not None else ())
        }
        base_headers: dict[str, str] = {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        }
        session_id = norm_headers.get("mcp-session-id", "")

        if http_method == "GET":
            resp_headers = {
                **base_headers,
                "Allow": "POST, DELETE",
                "Content-Type": "application/json; charset=utf-8",
            }
            payload = {
                "ok": False,
                "error": "GET SSE stream is not enabled on this endpoint; use POST /mcp (Streamable HTTP) and DELETE /mcp.",
            }
            return 405, resp_headers, json.dumps(payload, ensure_ascii=False).encode("utf-8")

        if http_method == "DELETE":
            resp_headers = {
                **base_headers,
                "Content-Type": "application/json; charset=utf-8",
            }
            if not session_id:
                payload = {"ok": False, "error": "Missing Mcp-Session-Id header"}
                return 400, resp_headers, json.dumps(payload, ensure_ascii=False).encode("utf-8")
            if not self.close_session(session_id):
                payload = {"ok": False, "error": "Unknown or expired MCP session"}
                return 404, resp_headers, json.dumps(payload, ensure_ascii=False).encode("utf-8")
            payload = {"ok": True, "closed": True, "session_id": session_id}
            return 200, resp_headers, json.dumps(payload, ensure_ascii=False).encode("utf-8")

        if http_method != "POST":
            resp_headers = {
                **base_headers,
                "Allow": "POST, DELETE",
                "Content-Type": "application/json; charset=utf-8",
            }
            payload = {"ok": False, "error": f"Method not allowed: {http_method}"}
            return 405, resp_headers, json.dumps(payload, ensure_ascii=False).encode("utf-8")

        # Parse POST body
        parsed_body: Any
        if isinstance(body, (dict, list)):
            parsed_body = body
        elif isinstance(body, (bytes, bytearray)):
            raw_text = bytes(body).decode("utf-8", errors="strict") if body else ""
            if not raw_text.strip():
                err = self._jsonrpc_error(None, JSONRPC_PARSE_ERROR, "Empty request body")
                return (
                    400,
                    {**base_headers, "Content-Type": "application/json; charset=utf-8"},
                    json.dumps(err, ensure_ascii=False).encode("utf-8"),
                )
            try:
                parsed_body = json.loads(raw_text)
            except json.JSONDecodeError as exc:
                err = self._jsonrpc_error(None, JSONRPC_PARSE_ERROR, f"Parse error: {exc}")
                return (
                    400,
                    {**base_headers, "Content-Type": "application/json; charset=utf-8"},
                    json.dumps(err, ensure_ascii=False).encode("utf-8"),
                )
        elif isinstance(body, str):
            if not body.strip():
                err = self._jsonrpc_error(None, JSONRPC_PARSE_ERROR, "Empty request body")
                return (
                    400,
                    {**base_headers, "Content-Type": "application/json; charset=utf-8"},
                    json.dumps(err, ensure_ascii=False).encode("utf-8"),
                )
            try:
                parsed_body = json.loads(body)
            except json.JSONDecodeError as exc:
                err = self._jsonrpc_error(None, JSONRPC_PARSE_ERROR, f"Parse error: {exc}")
                return (
                    400,
                    {**base_headers, "Content-Type": "application/json; charset=utf-8"},
                    json.dumps(err, ensure_ascii=False).encode("utf-8"),
                )
        else:
            err = self._jsonrpc_error(None, JSONRPC_PARSE_ERROR, "Missing request body")
            return (
                400,
                {**base_headers, "Content-Type": "application/json; charset=utf-8"},
                json.dumps(err, ensure_ascii=False).encode("utf-8"),
            )

        is_init = self._is_initialize_payload(parsed_body)
        if session_id and not is_init:
            if not self.validate_session(session_id):
                err = self._jsonrpc_error(
                    parsed_body.get("id") if isinstance(parsed_body, dict) else None,
                    JSONRPC_INVALID_REQUEST,
                    "Unknown or expired Mcp-Session-Id; please re-initialize.",
                )
                return (
                    404,
                    {**base_headers, "Content-Type": "application/json; charset=utf-8"},
                    json.dumps(err, ensure_ascii=False).encode("utf-8"),
                )

        rpc_response = self.handle_jsonrpc(parsed_body)
        resp_headers = dict(base_headers)

        if is_init:
            init_ver = self._extract_initialized_version(rpc_response)
            if init_ver is not None:
                new_sid = self.create_session(protocol_version=init_ver)
                resp_headers["Mcp-Session-Id"] = new_sid
                resp_headers["MCP-Protocol-Version"] = init_ver
        elif session_id:
            resp_headers["Mcp-Session-Id"] = session_id

        if rpc_response is None:
            return 202, resp_headers, b""

        serialized = json.dumps(rpc_response, ensure_ascii=False)
        if _prefers_sse(norm_headers.get("accept", "")):
            resp_headers["Content-Type"] = "text/event-stream; charset=utf-8"
            sse_body = f"event: message\ndata: {serialized}\n\n".encode("utf-8")
            return 200, resp_headers, sse_body

        resp_headers["Content-Type"] = "application/json; charset=utf-8"
        return 200, resp_headers, serialized.encode("utf-8")


# ---------------------------------------------------------------------------
# Client Configuration Snippets Helper
# ---------------------------------------------------------------------------

def _split_executable_cmd(executable_cmd: str | list[str] | tuple[str, ...]) -> tuple[str, list[str]]:
    if isinstance(executable_cmd, (list, tuple)):
        items = [str(x).strip() for x in executable_cmd if str(x).strip()]
        if not items:
            return "python", ["-m", "PrivateBrowserManager.mcp_server", "--stdio"]
        return items[0], items[1:]

    raw = str(executable_cmd or "").strip()
    if not raw:
        return "python", ["-m", "PrivateBrowserManager.mcp_server", "--stdio"]
    if " -m " in raw or " --" in raw:
        parts = shlex.split(raw, posix=(os.name != "nt"))
        if parts:
            return parts[0], parts[1:]
    return raw, ["--mcp", "--stdio"]


def build_client_config_snippets(
    *,
    executable_cmd: str | list[str],
    http_endpoint: str,
    api_key: str,
) -> dict[str, Any]:
    """Build ready-to-paste MCP client JSON configs for Antigravity, Claude Desktop, and Cursor."""
    command, args = _split_executable_cmd(executable_cmd)

    clean_endpoint = str(http_endpoint or "").strip().rstrip("/")
    if clean_endpoint and not clean_endpoint.endswith("/mcp"):
        mcp_url = f"{clean_endpoint}/mcp"
        base_api_url = clean_endpoint
    elif clean_endpoint.endswith("/mcp"):
        mcp_url = clean_endpoint
        base_api_url = clean_endpoint[:-4]
    else:
        base_api_url = "http://127.0.0.1:38100"
        mcp_url = f"{base_api_url}/mcp"

    clean_key = str(api_key or "").strip()
    auth_value = f"Bearer {clean_key}" if clean_key else "Bearer <YOUR_NEBULA_API_KEY>"

    stdio_entry: dict[str, Any] = {
        "command": command,
        "args": args,
        "env": {
            "NEBULA_API_URL": base_api_url,
            "NEBULA_API_KEY": clean_key,
        },
    }
    stdio_config: dict[str, Any] = {"mcpServers": {MCP_SERVER_NAME: stdio_entry}}

    http_entry: dict[str, Any] = {
        "url": mcp_url,
        "headers": {"Authorization": auth_value},
    }
    http_config: dict[str, Any] = {"mcpServers": {MCP_SERVER_NAME: http_entry}}

    antigravity_http_entry: dict[str, Any] = {
        "serverUrl": mcp_url,
        "headers": {"Authorization": auth_value},
    }
    antigravity_http_config: dict[str, Any] = {"mcpServers": {MCP_SERVER_NAME: antigravity_http_entry}}

    stdio_json = json.dumps(stdio_config, ensure_ascii=False, indent=2)
    http_json = json.dumps(http_config, ensure_ascii=False, indent=2)
    antigravity_http_json = json.dumps(antigravity_http_config, ensure_ascii=False, indent=2)

    return {
        "server_name": MCP_SERVER_NAME,
        "http_endpoint": mcp_url,
        "stdio": stdio_config,
        "streamable_http": http_config,
        "stdio_json": stdio_json,
        "streamable_http_json": http_json,
        "clients": {
            "antigravity": {
                "stdio": stdio_config,
                "streamable_http": antigravity_http_config,
                "stdio_json": stdio_json,
                "streamable_http_json": antigravity_http_json,
            },
            "claude_desktop": {
                "stdio": stdio_config,
                "streamable_http": http_config,
                "stdio_json": stdio_json,
                "streamable_http_json": http_json,
            },
            "cursor": {
                "stdio": stdio_config,
                "streamable_http": http_config,
                "stdio_json": stdio_json,
                "streamable_http_json": http_json,
            },
        },
    }


# ---------------------------------------------------------------------------
# Local API Discovery & stdio Transport
# ---------------------------------------------------------------------------

def _default_app_dir() -> Path:
    if getattr(sys, "frozen", False):
        exe = Path(sys.executable).resolve()
        if (
            sys.platform == "darwin"
            and exe.parent.name == "MacOS"
            and exe.parent.parent.name == "Contents"
            and exe.parent.parent.parent.suffix == ".app"
        ):
            bundle_parent = exe.parent.parent.parent.parent
            if (bundle_parent / "config.local.json").is_file() or (bundle_parent / "bin").is_dir():
                return bundle_parent.resolve()
            return (Path.home() / "Library" / "Application Support" / "Nebula").resolve()
        return exe.parent
    return Path(__file__).resolve().parent


def _read_config_json(config_path: Path) -> dict[str, Any] | None:
    if not config_path.is_file():
        return None
    try:
        raw = config_path.read_bytes()
    except OSError:
        return None
    for enc in ("utf-8-sig", "utf-8", "gbk"):
        try:
            parsed = json.loads(raw.decode(enc))
            if isinstance(parsed, dict):
                return parsed
        except (UnicodeError, json.JSONDecodeError, ValueError):
            continue
    return None


def _is_loopback_port_open(port: int, timeout: float = 0.75) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=max(0.2, float(timeout))):
            return True
    except OSError:
        return False


def discover_local_api_connection(
    config_path: str | Path | None = None,
    *,
    probe_timeout: float = 1.0,
) -> dict[str, Any] | None:
    """Auto-discover a running local Nebula HTTP API from ``config.local.json`` and ``vault.db``."""
    cfg_path = Path(config_path).resolve() if config_path is not None else (_default_app_dir() / "config.local.json")
    cfg = _read_config_json(cfg_path)
    if not cfg:
        return None

    vault_root_raw = str(cfg.get("vault_root") or "").strip()
    if not vault_root_raw:
        return None
    vault_db = Path(vault_root_raw) / "vault.db"
    if not vault_db.is_file():
        return None

    settings: dict[str, str] = {}
    conn: sqlite3.Connection | None = None
    try:
        try:
            conn = sqlite3.connect(f"file:{vault_db.resolve().as_posix()}?mode=ro", uri=True, timeout=2.0)
        except sqlite3.Error:
            conn = sqlite3.connect(str(vault_db), timeout=2.0)
        rows = conn.execute(
            "SELECT key, value FROM app_settings WHERE key IN ('local_api_enabled', 'local_api_port', 'local_api_key')"
        ).fetchall()
        for k, v in rows:
            settings[str(k)] = str(v)
    except sqlite3.Error:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    enabled = settings.get("local_api_enabled", "").strip().lower() in ("1", "true", "yes", "on")
    if not enabled:
        return None
    try:
        port = int(settings.get("local_api_port", ""))
    except ValueError:
        return None
    if not (1024 <= port <= 65535):
        return None
    api_key = settings.get("local_api_key", "").strip()
    if len(api_key) < 12:
        return None

    if not _is_loopback_port_open(port, timeout=probe_timeout):
        return None

    base_url = f"http://127.0.0.1:{port}"
    try:
        with httpx.Client(trust_env=False, timeout=max(0.5, float(probe_timeout))) as client:
            resp = client.get(
                f"{base_url}/api/v1/status",
                headers={"Authorization": f"Bearer {api_key}"},
            )
            if resp.status_code == 401:
                return None
    except httpx.HTTPError:
        return None

    return {
        "api_url": base_url,
        "mcp_url": f"{base_url}/mcp",
        "api_key": api_key,
        "port": port,
        "vault_root": str(Path(vault_root_raw).resolve()),
    }


def _write_json_line(stream: TextIO, payload: Any) -> None:
    stream.write(json.dumps(payload, ensure_ascii=False) + "\n")
    stream.flush()


def _parse_sse_json_events(text: str) -> list[Any]:
    events: list[Any] = []
    data_lines: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if line == "":
            if data_lines:
                joined = "\n".join(data_lines).strip()
                data_lines.clear()
                if joined:
                    try:
                        events.append(json.loads(joined))
                    except json.JSONDecodeError:
                        pass
            continue
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))
    if data_lines:
        joined = "\n".join(data_lines).strip()
        if joined:
            try:
                events.append(json.loads(joined))
            except json.JSONDecodeError:
                pass
    return events


def _run_stdio_http_proxy(
    api_url: str,
    api_key: str | None,
    *,
    stdin: TextIO,
    stdout: TextIO,
    stderr: TextIO,
    http_client: httpx.Client | None = None,
) -> int:
    clean_base = str(api_url or "").strip().rstrip("/")
    mcp_url = clean_base if clean_base.endswith("/mcp") else f"{clean_base}/mcp"
    clean_key = str(api_key or "").strip()

    owns_client = http_client is None
    client = http_client if http_client is not None else httpx.Client(trust_env=False, timeout=120.0)
    session_id: str | None = None

    try:
        for raw_line in stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req_obj = json.loads(line)
            except json.JSONDecodeError as exc:
                _write_json_line(
                    stdout,
                    NebulaMCPServer._jsonrpc_error(None, JSONRPC_PARSE_ERROR, f"Parse error: {exc}"),
                )
                continue

            req_headers: dict[str, str] = {
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            }
            if clean_key:
                req_headers["Authorization"] = f"Bearer {clean_key}"
            if session_id:
                req_headers["Mcp-Session-Id"] = session_id

            try:
                resp = client.post(mcp_url, headers=req_headers, content=line.encode("utf-8"))
            except Exception as exc:
                stderr.write(f"[nebula-mcp] HTTP proxy error: {exc}\n")
                stderr.flush()
                if isinstance(req_obj, dict) and "id" in req_obj:
                    _write_json_line(
                        stdout,
                        NebulaMCPServer._jsonrpc_error(
                            req_obj.get("id"),
                            JSONRPC_INTERNAL_ERROR,
                            f"Failed to reach Nebula HTTP MCP endpoint: {exc}",
                        ),
                    )
                continue

            new_sid = resp.headers.get("mcp-session-id")
            if new_sid:
                session_id = new_sid.strip()

            if resp.status_code == 202 or not resp.content.strip():
                continue

            ctype = (resp.headers.get("content-type") or "").lower()
            if "text/event-stream" in ctype:
                for evt in _parse_sse_json_events(resp.text):
                    _write_json_line(stdout, evt)
                continue

            try:
                resp_json = resp.json()
            except ValueError:
                if isinstance(req_obj, dict) and "id" in req_obj:
                    _write_json_line(
                        stdout,
                        NebulaMCPServer._jsonrpc_error(
                            req_obj.get("id"),
                            JSONRPC_INTERNAL_ERROR,
                            f"Nebula MCP HTTP endpoint returned status {resp.status_code}",
                        ),
                    )
                continue

            if isinstance(resp_json, dict) and "jsonrpc" in resp_json:
                _write_json_line(stdout, resp_json)
            elif isinstance(resp_json, list):
                _write_json_line(stdout, resp_json)
            elif isinstance(req_obj, dict) and "id" in req_obj:
                err_msg = (
                    resp_json.get("error")
                    if isinstance(resp_json, dict)
                    else f"Unexpected HTTP {resp.status_code} response"
                )
                _write_json_line(
                    stdout,
                    NebulaMCPServer._jsonrpc_error(
                        req_obj.get("id"),
                        JSONRPC_INTERNAL_ERROR,
                        str(err_msg or f"HTTP {resp.status_code}"),
                    ),
                )
    finally:
        if session_id:
            try:
                del_headers: dict[str, str] = {"Mcp-Session-Id": session_id}
                if clean_key:
                    del_headers["Authorization"] = f"Bearer {clean_key}"
                client.delete(mcp_url, headers=del_headers, timeout=1.5)
            except Exception:
                pass
        if owns_client:
            try:
                client.close()
            except Exception:
                pass
    return 0


def run_stdio_server(
    server: NebulaMCPServer | None = None,
    *,
    api_url: str | None = None,
    api_key: str | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    http_client: httpx.Client | None = None,
) -> int:
    """Run MCP over newline-delimited JSON-RPC ``stdio`` (in-process or HTTP proxy)."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    err_stream = stderr if stderr is not None else sys.stderr

    if server is None:
        if not api_url:
            raise ValueError("run_stdio_server requires either 'server' or 'api_url'")
        return _run_stdio_http_proxy(
            api_url,
            api_key,
            stdin=in_stream,
            stdout=out_stream,
            stderr=err_stream,
            http_client=http_client,
        )

    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as exc:
            _write_json_line(
                out_stream,
                NebulaMCPServer._jsonrpc_error(None, JSONRPC_PARSE_ERROR, f"Parse error: {exc}"),
            )
            continue

        response = server.handle_jsonrpc(payload)
        if response is not None:
            _write_json_line(out_stream, response)

    return 0


def _import_manager_api() -> type[Any]:
    try:
        from .api import ManagerAPI

        return ManagerAPI
    except ImportError:
        pkg_dir = str(Path(__file__).resolve().parent)
        if pkg_dir not in sys.path:
            sys.path.insert(0, pkg_dir)
        from api import ManagerAPI  # type: ignore[no-redef]

        return ManagerAPI


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nebula-mcp",
        description="Aether Nebula Model Context Protocol (MCP) Server",
    )
    parser.add_argument(
        "--stdio",
        action="store_true",
        default=True,
        help="Run MCP JSON-RPC 2.0 transport over stdin/stdout (default).",
    )
    parser.add_argument(
        "--api-url",
        default=None,
        help="Running Aether Nebula Local API base URL (e.g. http://127.0.0.1:41234). Also reads NEBULA_API_URL.",
    )
    parser.add_argument(
        "--api-key",
        default=None,
        help="Bearer API key for the Local API. Also reads NEBULA_API_KEY.",
    )
    parser.add_argument(
        "--headless-vault",
        default=None,
        help="Run standalone in-process MCP server directly against the specified mounted Vault directory.",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Path to config.local.json.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for the Aether Nebula MCP ``stdio`` server."""
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    env_api_url = (os.environ.get("NEBULA_API_URL") or "").strip()
    env_api_key = (os.environ.get("NEBULA_API_KEY") or "").strip()
    explicit_api_url = (args.api_url or env_api_url or "").strip()
    explicit_api_key = (args.api_key or env_api_key or "").strip()

    # Mode 1: Proxy to running Nebula Local HTTP API (unless --headless-vault forces standalone mode)
    if not args.headless_vault:
        if explicit_api_url:
            return run_stdio_server(api_url=explicit_api_url, api_key=explicit_api_key)

        discovered = discover_local_api_connection(config_path=args.config)
        if discovered is not None:
            return run_stdio_server(
                api_url=discovered["api_url"],
                api_key=discovered["api_key"],
            )

    # Mode 2: Standalone headless Vault (in-process ManagerAPI + NebulaMCPServer)
    ManagerAPI = _import_manager_api()
    tmp_cfg_path: Path | None = None
    api: Any = None
    try:
        base_dir = _default_app_dir()
        cfg_path = Path(args.config).resolve() if args.config else (base_dir / "config.local.json")

        if args.headless_vault:
            base_cfg = _read_config_json(cfg_path) or {}
            base_cfg["vault_root"] = str(Path(args.headless_vault).resolve())
            fd, tmp_name = tempfile.mkstemp(prefix="nebula_mcp_cfg_", suffix=".json")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(base_cfg, fh, ensure_ascii=False, indent=2)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
            tmp_cfg_path = Path(tmp_name)
            api = ManagerAPI(config_path=tmp_cfg_path, base_dir=base_dir, auto_start_xray=True)
        else:
            api = ManagerAPI(config_path=cfg_path, base_dir=base_dir, auto_start_xray=True)

        server = NebulaMCPServer(api)
        return run_stdio_server(server)
    finally:
        if api is not None:
            try:
                api.safe_shutdown_all()
            except Exception:
                pass
        if tmp_cfg_path is not None and tmp_cfg_path.exists():
            try:
                tmp_cfg_path.unlink()
            except OSError:
                pass


__all__ = [
    "APP_VERSION",
    "DEFAULT_APP_VERSION",
    "JSONRPC_INTERNAL_ERROR",
    "JSONRPC_INVALID_PARAMS",
    "JSONRPC_INVALID_REQUEST",
    "JSONRPC_METHOD_NOT_FOUND",
    "JSONRPC_PARSE_ERROR",
    "MCP_PROTOCOL_VERSION",
    "MCP_RESOURCE_NOT_FOUND",
    "MCP_RESOURCES",
    "MCP_SERVER_NAME",
    "MCP_TOOLS",
    "SUPPORTED_PROTOCOL_VERSIONS",
    "MCPError",
    "ManagedCDPController",
    "NebulaMCPServer",
    "build_client_config_snippets",
    "discover_local_api_connection",
    "generate_bezier_mouse_path",
    "main",
    "run_stdio_server",
    "validate_browser_navigate_url",
]


if __name__ == "__main__":
    raise SystemExit(main())
