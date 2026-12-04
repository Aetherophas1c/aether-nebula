"""PrivateBrowserManager backend core package."""

from __future__ import annotations

from .browser_launcher import BrowserLauncher
from .db import VaultDB
from .vless_parser import (
    ParsedVlessNode,
    VlessParseError,
    parse_vless_batch,
    parse_vless_uri,
)
from .xray_manager import XrayManager, allocate_port, is_port_available

__version__ = "1.4.0"

__all__ = [
    "__version__",
    "ParsedVlessNode",
    "VlessParseError",
    "parse_vless_uri",
    "parse_vless_batch",
    "VaultDB",
    "XrayManager",
    "is_port_available",
    "allocate_port",
    "BrowserLauncher",
]
