"""PyWebView JS <-> Python IPC API for PrivateBrowserManager.

Exposes every contract method under ``window.pywebview.api`` with unified
``{"ok": bool, "data": Any, "error": str | None}`` responses.

Critical security invariants:
- Vault gatekeeper verifies ``vault_root`` exists, is accessible, and is
  writable before opening ``vault.db`` or launching Xray. Never creates
  ``vault_root`` silently and never falls back to ``C:\\``.
- Zero local HTTP management server.
- All proxy probing routes exclusively through ``socks5://127.0.0.1:{local_port}``.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import ctypes
from datetime import datetime, timezone
import hashlib
import inspect
import ipaddress
import json
import locale
import os
from pathlib import Path
import random
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Mapping
from urllib.parse import quote, urlsplit

import httpx

try:
    from .browser_launcher import (
        BrowserLauncher,
        _sync_profile_locale_prefs,
        clear_profile_gpu_caches,
        parse_device_scale_factor,
        parse_screen_resolution,
        resolve_chromium_executable,
    )
    from .cloud_sync import (
        CloudAutoBackupScheduler,
        CloudSyncAuthError,
        CloudSyncConfig,
        CloudSyncConflictError,
        CloudSyncError,
        compute_sync_diff,
        download_and_decrypt_vault_backup,
        list_remote_backups,
        list_remote_profiles,
        merge_cloud_config_update,
        normalize_cloud_config,
        pull_profile_encrypted,
        push_profile_encrypted,
        sanitize_cloud_config_for_ui,
        test_cloud_connection,
        upload_encrypted_vault_backup,
    )
    from .db import VaultDB
    from .footprint_generator import generate_browser_footprint
    from .local_api_server import (
        LocalAPIServer,
        generate_api_key,
        hash_remote_password,
        normalize_ip_allowlist_text,
        parse_ip_allowlist,
        pick_random_local_api_port,
        validate_bind_host,
        validate_local_api_port,
    )
    from .mod_manager import ModError, ModManager, ModPermissionError
    from .mod_store import (
        OFFICIAL_CATALOG_URL,
        OFFICIAL_REGISTRY_URL,
        ModStoreError,
        ModStoreSecurityError,
        ModStoreService,
    )
    from .profile_transfer import (
        ProfileTransferAuthError,
        ProfileTransferCDPError,
        ProfileTransferError,
        decode_profile_clipboard,
        detect_host_color_scheme,
        encode_profile_clipboard,
        export_profile_bundle,
        extract_cookies_via_cdp,
        extract_profile_bundle,
        inject_cookies_via_cdp,
        inspect_profile_bundle,
    )
    from .proxy_parser import (
        SUPPORTED_PROTOCOLS,
        ProxyParseError,
        build_manual_node,
        fetch_subscription,
        parse_proxy_content,
    )
    from .updater import (
        DEFAULT_UPDATE_REPO,
        UpdateChecksumError,
        UpdateManager,
        UpdaterError,
        detect_platform_arch,
    )
    from .vless_parser import parse_vless_batch
    from .xray_manager import (
        XrayManager,
        _parse_chain_socks,
        allocate_port,
        get_entry_engine,
        get_node_engine,
        is_port_available,
    )
except ImportError:  # Support running as `python PrivateBrowserManager/main.py` or PyInstaller
    from browser_launcher import (  # type: ignore[no-redef]
        BrowserLauncher,
        _sync_profile_locale_prefs,
        clear_profile_gpu_caches,
        parse_device_scale_factor,
        parse_screen_resolution,
        resolve_chromium_executable,
    )
    from cloud_sync import (  # type: ignore[no-redef]
        CloudAutoBackupScheduler,
        CloudSyncAuthError,
        CloudSyncConfig,
        CloudSyncConflictError,
        CloudSyncError,
        compute_sync_diff,
        download_and_decrypt_vault_backup,
        list_remote_backups,
        list_remote_profiles,
        merge_cloud_config_update,
        normalize_cloud_config,
        pull_profile_encrypted,
        push_profile_encrypted,
        sanitize_cloud_config_for_ui,
        test_cloud_connection,
        upload_encrypted_vault_backup,
    )
    from db import VaultDB  # type: ignore[no-redef]
    from footprint_generator import generate_browser_footprint  # type: ignore[no-redef]
    from local_api_server import (  # type: ignore[no-redef]
        LocalAPIServer,
        generate_api_key,
        hash_remote_password,
        normalize_ip_allowlist_text,
        parse_ip_allowlist,
        pick_random_local_api_port,
        validate_bind_host,
        validate_local_api_port,
    )
    from mod_manager import ModError, ModManager, ModPermissionError  # type: ignore[no-redef]
    from mod_store import (  # type: ignore[no-redef]
        OFFICIAL_CATALOG_URL,
        OFFICIAL_REGISTRY_URL,
        ModStoreError,
        ModStoreSecurityError,
        ModStoreService,
    )
    from profile_transfer import (  # type: ignore[no-redef]
        ProfileTransferAuthError,
        ProfileTransferCDPError,
        ProfileTransferError,
        decode_profile_clipboard,
        detect_host_color_scheme,
        encode_profile_clipboard,
        export_profile_bundle,
        extract_cookies_via_cdp,
        extract_profile_bundle,
        inject_cookies_via_cdp,
        inspect_profile_bundle,
    )
    from proxy_parser import (  # type: ignore[no-redef]
        SUPPORTED_PROTOCOLS,
        ProxyParseError,
        build_manual_node,
        fetch_subscription,
        parse_proxy_content,
    )
    from updater import (  # type: ignore[no-redef]
        DEFAULT_UPDATE_REPO,
        UpdateChecksumError,
        UpdateManager,
        UpdaterError,
        detect_platform_arch,
    )
    from vless_parser import parse_vless_batch  # type: ignore[no-redef]
    from xray_manager import (  # type: ignore[no-redef]
        XrayManager,
        _parse_chain_socks,
        allocate_port,
        get_entry_engine,
        get_node_engine,
        is_port_available,
    )

APP_VERSION = "1.5.0"
CLIPBOARD_LARGE_WARNING_CHARS = 16384


def _callable_accepts_kwarg(fn: Callable[..., Any], kwarg_name: str) -> bool:
    """Return True if ``fn`` accepts ``kwarg_name`` as a keyword argument."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for name, param in sig.parameters.items():
        if param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
        if name == kwarg_name and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


def _invoke_file_dialog_handler(
    handler: Callable[..., str | None],
    mode: str,
    default_filename: str,
    initial_dir: str,
) -> str | None:
    """Invoke a 2-arg or 3-arg native file-dialog callback cleanly."""
    accepts_three = False
    keyword_only_initial_dir = False
    try:
        sig = inspect.signature(handler)
        positional_count = 0
        for name, param in sig.parameters.items():
            if param.kind == inspect.Parameter.VAR_POSITIONAL:
                accepts_three = True
                break
            if param.kind in (
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
            ):
                positional_count += 1
            elif param.kind == inspect.Parameter.KEYWORD_ONLY and name == "initial_dir":
                keyword_only_initial_dir = True
        if positional_count >= 3:
            accepts_three = True
    except (TypeError, ValueError):
        accepts_three = True

    if accepts_three:
        return handler(mode, default_filename, initial_dir)
    if keyword_only_initial_dir:
        return handler(mode, default_filename, initial_dir=initial_dir)
    return handler(mode, default_filename)


def get_host_os(platform_name: str | None = None) -> str:
    """Return normalized host OS identifier: ``'windows'``, ``'macos'``, or ``'linux'``."""
    plat = (platform_name or sys.platform).lower()
    if plat == "darwin":
        return "macos"
    if plat.startswith("win") or (platform_name is None and os.name == "nt"):
        return "windows"
    return "linux"


def get_bundle_root() -> Path | None:
    """Return enclosing ``*.app`` bundle path when running frozen on macOS, else None."""
    if getattr(sys, "frozen", False) and sys.platform == "darwin":
        exe = Path(sys.executable).resolve()
        if (
            exe.parent.name == "MacOS"
            and exe.parent.parent.name == "Contents"
            and exe.parent.parent.parent.suffix == ".app"
        ):
            return exe.parent.parent.parent
    return None


def get_resource_dir() -> Path:
    """Return directory containing bundled read-only resources (``ui/``, ``assets/``)."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(getattr(sys, "_MEIPASS")).resolve()
    return Path(__file__).resolve().parent


def get_app_dir() -> Path:
    """Return directory containing external runtime files (``config.local.json``, ``bin/``)."""
    if getattr(sys, "frozen", False):
        bundle_root = get_bundle_root()
        if bundle_root is not None:
            bundle_parent = bundle_root.parent
            if (bundle_parent / "config.local.json").is_file() or (bundle_parent / "bin").is_dir():
                return bundle_parent.resolve()
            return (Path.home() / "Library" / "Application Support" / "Nebula").resolve()
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


BASE_DIR = get_app_dir()

CLOUDFLARE_META_URL = "https://speed.cloudflare.com/meta"
CLOUDFLARE_META_HEADERS: dict[str, str] = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/134.0.0.0 Safari/537.36"
    ),
    "Referer": "https://speed.cloudflare.com/",
    "Origin": "https://speed.cloudflare.com",
    "Accept": "application/json",
}

DEFAULT_IP_CHECK_URL = CLOUDFLARE_META_URL
FALLBACK_IP_CHECK_URL = "https://ipwho.is/"
IP_API_ENRICHED_FIELDS = (
    "status,message,country,countryCode,regionName,city,timezone,"
    "isp,org,as,hosting,proxy,mobile,query"
)
FALLBACK_IP_API_URL = f"http://ip-api.com/json/?fields={IP_API_ENRICHED_FIELDS}"
IP2LOCATION_IO_URL = "https://api.ip2location.io/"
IP2LOCATION_DEMO_URL_BASE = "https://www.ip2location.com/demo/"
PROXY_WARMUP_URL = "https://cp.cloudflare.com/generate_204"
PROXY_WARMUP_MAX_TIMEOUT: float = 2.5
IP_QUALITY_SECONDARY_TIMEOUT: float = 5.0
_ASN_RE = re.compile(r"^(?:AS)?(\d+)\b", re.IGNORECASE)
_ASN_PREFIX_RE = re.compile(r"^AS\d+\s*", re.IGNORECASE)


def get_default_config(platform_name: str | None = None) -> dict[str, Any]:
    """Return OS-appropriate default non-sensitive runtime configuration."""
    host_os = get_host_os(platform_name)
    if host_os == "macos":
        return {
            "vault_root": "/Volumes/NebulaVault",
            "chrome_exe": "bin/chromium/Chromium.app/Contents/MacOS/Chromium",
            "xray_exe": "bin/xray",
            "mihomo_exe": "bin/mihomo",
            "port_start": 20001,
            "port_end": 29999,
            "ip_check_url": DEFAULT_IP_CHECK_URL,
        }
    if host_os == "linux":
        return {
            "vault_root": "/mnt/NebulaVault",
            "chrome_exe": "bin/chromium/chrome",
            "xray_exe": "bin/xray",
            "mihomo_exe": "bin/mihomo",
            "port_start": 20001,
            "port_end": 29999,
            "ip_check_url": DEFAULT_IP_CHECK_URL,
        }
    return {
        "vault_root": "Z:/",
        "chrome_exe": "bin/chromium/chrome.exe",
        "xray_exe": "bin/xray.exe",
        "mihomo_exe": "bin/mihomo.exe",
        "port_start": 20001,
        "port_end": 29999,
        "ip_check_url": DEFAULT_IP_CHECK_URL,
    }


DEFAULT_CONFIG: dict[str, Any] = get_default_config()

_CONFIG_KEYS: tuple[str, ...] = (
    "vault_root",
    "chrome_exe",
    "xray_exe",
    "port_start",
    "port_end",
    "ip_check_url",
)

_WINDOW_SIZE_PRESETS: tuple[str, ...] = (
    "1366,768",
    "1440,900",
    "1536,864",
    "1600,900",
)

COUNTRY_LANG_MAP: dict[str, str] = {
    "US": "en-US",
    "GB": "en-GB",
    "UK": "en-GB",
    "CA": "en-CA",
    "AU": "en-AU",
    "NZ": "en-NZ",
    "IE": "en-IE",
    "JP": "ja-JP",
    "KR": "ko-KR",
    "DE": "de-DE",
    "AT": "de-AT",
    "CH": "de-CH",
    "FR": "fr-FR",
    "NL": "nl-NL",
    "ES": "es-ES",
    "IT": "it-IT",
    "PT": "pt-PT",
    "BR": "pt-BR",
    "SG": "en-SG",
    "HK": "zh-HK",
    "TW": "zh-TW",
    "MO": "zh-MO",
    "CN": "zh-CN",
    "SE": "sv-SE",
    "NO": "nb-NO",
    "FI": "fi-FI",
    "DK": "da-DK",
    "PL": "pl-PL",
    "RU": "ru-RU",
    "IN": "en-IN",
    "MY": "ms-MY",
    "TH": "th-TH",
    "VN": "vi-VN",
    "ID": "id-ID",
    "PH": "en-PH",
    "TR": "tr-TR",
    "MX": "es-MX",
    "AR": "es-AR",
}


def _ok(data: Any = None) -> dict[str, Any]:
    return {"ok": True, "data": data, "error": None}


def _err(message: str) -> dict[str, Any]:
    return {"ok": False, "data": None, "error": str(message)}


def map_country_to_lang(country_code: str | None) -> str:
    """Map an ISO-3166 alpha-2 country code to a browser locale string."""
    code = str(country_code or "").strip().upper()
    return COUNTRY_LANG_MAP.get(code, "en-US")


COUNTRY_NAME_MAP: dict[str, str] = {
    "US": "United States",
    "GB": "United Kingdom",
    "UK": "United Kingdom",
    "CA": "Canada",
    "AU": "Australia",
    "NZ": "New Zealand",
    "IE": "Ireland",
    "JP": "Japan",
    "KR": "South Korea",
    "DE": "Germany",
    "AT": "Austria",
    "CH": "Switzerland",
    "FR": "France",
    "NL": "Netherlands",
    "BE": "Belgium",
    "LU": "Luxembourg",
    "ES": "Spain",
    "IT": "Italy",
    "PT": "Portugal",
    "BR": "Brazil",
    "SG": "Singapore",
    "HK": "Hong Kong",
    "TW": "Taiwan",
    "MO": "Macau",
    "CN": "China",
    "SE": "Sweden",
    "NO": "Norway",
    "FI": "Finland",
    "DK": "Denmark",
    "PL": "Poland",
    "CZ": "Czechia",
    "HU": "Hungary",
    "RO": "Romania",
    "BG": "Bulgaria",
    "GR": "Greece",
    "UA": "Ukraine",
    "RU": "Russia",
    "IN": "India",
    "MY": "Malaysia",
    "TH": "Thailand",
    "VN": "Vietnam",
    "ID": "Indonesia",
    "PH": "Philippines",
    "TR": "Turkey",
    "AE": "United Arab Emirates",
    "IL": "Israel",
    "ZA": "South Africa",
    "MX": "Mexico",
    "AR": "Argentina",
    "CL": "Chile",
    "CO": "Colombia",
    "PE": "Peru",
}

_SINGLE_TZ_COUNTRY_MAP: dict[str, str] = {
    "GB": "Europe/London",
    "UK": "Europe/London",
    "IE": "Europe/Dublin",
    "JP": "Asia/Tokyo",
    "KR": "Asia/Seoul",
    "DE": "Europe/Berlin",
    "AT": "Europe/Vienna",
    "CH": "Europe/Zurich",
    "FR": "Europe/Paris",
    "NL": "Europe/Amsterdam",
    "BE": "Europe/Brussels",
    "LU": "Europe/Luxembourg",
    "IT": "Europe/Rome",
    "SE": "Europe/Stockholm",
    "NO": "Europe/Oslo",
    "FI": "Europe/Helsinki",
    "DK": "Europe/Copenhagen",
    "IS": "Atlantic/Reykjavik",
    "PL": "Europe/Warsaw",
    "CZ": "Europe/Prague",
    "SK": "Europe/Bratislava",
    "HU": "Europe/Budapest",
    "RO": "Europe/Bucharest",
    "BG": "Europe/Sofia",
    "GR": "Europe/Athens",
    "HR": "Europe/Zagreb",
    "SI": "Europe/Ljubljana",
    "RS": "Europe/Belgrade",
    "LT": "Europe/Vilnius",
    "LV": "Europe/Riga",
    "EE": "Europe/Tallinn",
    "UA": "Europe/Kyiv",
    "SG": "Asia/Singapore",
    "HK": "Asia/Hong_Kong",
    "TW": "Asia/Taipei",
    "MO": "Asia/Macau",
    "CN": "Asia/Shanghai",
    "IN": "Asia/Kolkata",
    "MY": "Asia/Kuala_Lumpur",
    "TH": "Asia/Bangkok",
    "VN": "Asia/Ho_Chi_Minh",
    "PH": "Asia/Manila",
    "KH": "Asia/Phnom_Penh",
    "LA": "Asia/Vientiane",
    "MM": "Asia/Yangon",
    "PK": "Asia/Karachi",
    "BD": "Asia/Dhaka",
    "LK": "Asia/Colombo",
    "NP": "Asia/Kathmandu",
    "TR": "Europe/Istanbul",
    "AE": "Asia/Dubai",
    "SA": "Asia/Riyadh",
    "QA": "Asia/Qatar",
    "KW": "Asia/Kuwait",
    "IL": "Asia/Jerusalem",
    "EG": "Africa/Cairo",
    "ZA": "Africa/Johannesburg",
    "NG": "Africa/Lagos",
    "KE": "Africa/Nairobi",
    "MA": "Africa/Casablanca",
    "NZ": "Pacific/Auckland",
    "AR": "America/Argentina/Buenos_Aires",
    "CL": "America/Santiago",
    "CO": "America/Bogota",
    "PE": "America/Lima",
    "UY": "America/Montevideo",
    "EC": "America/Guayaquil",
    "PA": "America/Panama",
    "CR": "America/Costa_Rica",
    "VE": "America/Caracas",
    "PR": "America/Puerto_Rico",
}

_US_STATE_TZ_MAP: dict[str, str] = {
    # Eastern
    "connecticut": "America/New_York",
    "ct": "America/New_York",
    "delaware": "America/New_York",
    "de": "America/New_York",
    "district of columbia": "America/New_York",
    "washington, d.c.": "America/New_York",
    "dc": "America/New_York",
    "florida": "America/New_York",
    "fl": "America/New_York",
    "georgia": "America/New_York",
    "ga": "America/New_York",
    "indiana": "America/Indiana/Indianapolis",
    "in": "America/Indiana/Indianapolis",
    "kentucky": "America/New_York",
    "ky": "America/New_York",
    "maine": "America/New_York",
    "me": "America/New_York",
    "maryland": "America/New_York",
    "md": "America/New_York",
    "massachusetts": "America/New_York",
    "ma": "America/New_York",
    "michigan": "America/Detroit",
    "mi": "America/Detroit",
    "new hampshire": "America/New_York",
    "nh": "America/New_York",
    "new jersey": "America/New_York",
    "nj": "America/New_York",
    "new york": "America/New_York",
    "ny": "America/New_York",
    "north carolina": "America/New_York",
    "nc": "America/New_York",
    "ohio": "America/New_York",
    "oh": "America/New_York",
    "pennsylvania": "America/New_York",
    "pa": "America/New_York",
    "rhode island": "America/New_York",
    "ri": "America/New_York",
    "south carolina": "America/New_York",
    "sc": "America/New_York",
    "vermont": "America/New_York",
    "vt": "America/New_York",
    "virginia": "America/New_York",
    "va": "America/New_York",
    "west virginia": "America/New_York",
    "wv": "America/New_York",
    # Central
    "alabama": "America/Chicago",
    "al": "America/Chicago",
    "arkansas": "America/Chicago",
    "ar": "America/Chicago",
    "illinois": "America/Chicago",
    "il": "America/Chicago",
    "iowa": "America/Chicago",
    "ia": "America/Chicago",
    "kansas": "America/Chicago",
    "ks": "America/Chicago",
    "louisiana": "America/Chicago",
    "la": "America/Chicago",
    "minnesota": "America/Chicago",
    "mn": "America/Chicago",
    "mississippi": "America/Chicago",
    "ms": "America/Chicago",
    "missouri": "America/Chicago",
    "mo": "America/Chicago",
    "nebraska": "America/Chicago",
    "ne": "America/Chicago",
    "north dakota": "America/Chicago",
    "nd": "America/Chicago",
    "oklahoma": "America/Chicago",
    "ok": "America/Chicago",
    "south dakota": "America/Chicago",
    "sd": "America/Chicago",
    "tennessee": "America/Chicago",
    "tn": "America/Chicago",
    "texas": "America/Chicago",
    "tx": "America/Chicago",
    "wisconsin": "America/Chicago",
    "wi": "America/Chicago",
    # Mountain
    "colorado": "America/Denver",
    "co": "America/Denver",
    "idaho": "America/Boise",
    "id": "America/Boise",
    "montana": "America/Denver",
    "mt": "America/Denver",
    "new mexico": "America/Denver",
    "nm": "America/Denver",
    "utah": "America/Denver",
    "ut": "America/Denver",
    "wyoming": "America/Denver",
    "wy": "America/Denver",
    "arizona": "America/Phoenix",
    "az": "America/Phoenix",
    # Pacific & Non-contiguous
    "california": "America/Los_Angeles",
    "ca": "America/Los_Angeles",
    "nevada": "America/Los_Angeles",
    "nv": "America/Los_Angeles",
    "oregon": "America/Los_Angeles",
    "or": "America/Los_Angeles",
    "washington": "America/Los_Angeles",
    "wa": "America/Los_Angeles",
    "alaska": "America/Anchorage",
    "ak": "America/Anchorage",
    "hawaii": "Pacific/Honolulu",
    "hi": "Pacific/Honolulu",
    "puerto rico": "America/Puerto_Rico",
    "guam": "Pacific/Guam",
}

_CA_PROVINCE_TZ_MAP: dict[str, str] = {
    "british columbia": "America/Vancouver",
    "bc": "America/Vancouver",
    "yukon": "America/Whitehorse",
    "yt": "America/Whitehorse",
    "alberta": "America/Edmonton",
    "ab": "America/Edmonton",
    "northwest territories": "America/Yellowknife",
    "nt": "America/Yellowknife",
    "saskatchewan": "America/Regina",
    "sk": "America/Regina",
    "manitoba": "America/Winnipeg",
    "mb": "America/Winnipeg",
    "ontario": "America/Toronto",
    "on": "America/Toronto",
    "quebec": "America/Toronto",
    "québec": "America/Toronto",
    "qc": "America/Toronto",
    "nunavut": "America/Iqaluit",
    "nu": "America/Iqaluit",
    "nova scotia": "America/Halifax",
    "ns": "America/Halifax",
    "new brunswick": "America/Halifax",
    "nb": "America/Halifax",
    "prince edward island": "America/Halifax",
    "pe": "America/Halifax",
    "newfoundland and labrador": "America/St_Johns",
    "nl": "America/St_Johns",
}

_AU_STATE_TZ_MAP: dict[str, str] = {
    "new south wales": "Australia/Sydney",
    "nsw": "Australia/Sydney",
    "australian capital territory": "Australia/Sydney",
    "act": "Australia/Sydney",
    "victoria": "Australia/Melbourne",
    "vic": "Australia/Melbourne",
    "queensland": "Australia/Brisbane",
    "qld": "Australia/Brisbane",
    "south australia": "Australia/Adelaide",
    "sa": "Australia/Adelaide",
    "western australia": "Australia/Perth",
    "wa": "Australia/Perth",
    "tasmania": "Australia/Hobart",
    "tas": "Australia/Hobart",
    "northern territory": "Australia/Darwin",
    "nt": "Australia/Darwin",
}


def _to_float_or_none(value: Any) -> float | None:
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def resolve_timezone_from_geo(
    country_code: str | None,
    region: str | None = "",
    city: str | None = "",
    latitude: Any = None,
    longitude: Any = None,
) -> str:
    """Resolve an IANA timezone aligned with Cloudflare's GeoIP (country/region/city/coords)."""
    cc = str(country_code or "").strip().upper()
    reg = str(region or "").strip().lower()
    cty = str(city or "").strip().lower()
    lat = _to_float_or_none(latitude)
    lon = _to_float_or_none(longitude)

    if not cc:
        return ""

    if cc in _SINGLE_TZ_COUNTRY_MAP:
        return _SINGLE_TZ_COUNTRY_MAP[cc]

    if cc == "US":
        # Split-state refinements matching Cloudflare request.cf.timezone
        if reg in ("texas", "tx") and (
            "el paso" in cty or (lon is not None and lon < -104.85)
        ):
            return "America/Denver"
        if reg in ("florida", "fl") and (
            cty in ("pensacola", "panama city", "destin", "fort walton beach")
            or (lon is not None and lon < -85.2)
        ):
            return "America/Chicago"
        if reg in ("tennessee", "tn") and (
            cty in ("knoxville", "chattanooga", "johnson city", "kingsport", "bristol")
            or (lon is not None and lon > -85.0)
        ):
            return "America/New_York"
        if reg in ("kentucky", "ky") and (
            cty in ("bowling green", "owensboro", "paducah", "hopkinsville")
            or (lon is not None and lon < -86.0)
        ):
            return "America/Chicago"
        if reg in ("indiana", "in") and (
            cty in ("gary", "hammond", "evansville", "merrillville", "valparaiso")
            or (lon is not None and lon < -87.0 and lat is not None and (lat > 41.0 or lat < 38.2))
        ):
            return "America/Chicago"
        if reg in ("idaho", "id") and (
            cty in ("coeur d'alene", "moscow", "lewiston", "post falls")
            or (lat is not None and lat > 45.5)
        ):
            return "America/Los_Angeles"
        if reg in ("south dakota", "sd", "north dakota", "nd", "nebraska", "ne", "kansas", "ks"):
            if lon is not None and lon < -101.5:
                return "America/Denver"
        if reg in _US_STATE_TZ_MAP:
            return _US_STATE_TZ_MAP[reg]
        # Coordinate fallback across continental US when region is omitted
        if lon is not None:
            if lon < -130.0:
                return "Pacific/Honolulu" if (lat is not None and lat < 30.0) else "America/Anchorage"
            if lon < -114.5:
                return "America/Los_Angeles"
            if lon < -102.0:
                return "America/Denver"
            if lon < -87.0:
                return "America/Chicago"
            return "America/New_York"
        return "America/New_York"

    if cc == "CA":
        if reg in _CA_PROVINCE_TZ_MAP:
            return _CA_PROVINCE_TZ_MAP[reg]
        if lon is not None:
            if lon < -115.0:
                return "America/Vancouver"
            if lon < -102.0:
                return "America/Edmonton"
            if lon < -90.0:
                return "America/Winnipeg"
            if lon < -66.0:
                return "America/Toronto"
            return "America/Halifax"
        return "America/Toronto"

    if cc == "AU":
        if reg in _AU_STATE_TZ_MAP:
            return _AU_STATE_TZ_MAP[reg]
        if lon is not None:
            if lon < 129.0:
                return "Australia/Perth"
            if lon < 141.0:
                return "Australia/Adelaide"
            return "Australia/Sydney"
        return "Australia/Sydney"

    if cc == "ES":
        if "canary" in reg or "canarias" in reg or (lon is not None and lon < -12.0):
            return "Atlantic/Canary"
        return "Europe/Madrid"

    if cc == "PT":
        if "azores" in reg or "açores" in reg or (lon is not None and lon < -20.0):
            return "Atlantic/Azores"
        return "Europe/Lisbon"

    if cc == "MX":
        if "baja california" in reg and "sur" not in reg:
            return "America/Tijuana"
        if "chihuahua" in reg or "sonora" in reg or "sinaloa" in reg or "baja california sur" in reg:
            return "America/Mazatlan"
        if "quintana roo" in reg:
            return "America/Cancun"
        return "America/Mexico_City"

    if cc == "BR":
        if "amazonas" in reg or "roraima" in reg or "rondônia" in reg or "mato grosso" in reg:
            return "America/Manaus"
        return "America/Sao_Paulo"

    if cc == "ID":
        if "bali" in reg or "kalimantan" in reg or "sulawesi" in reg:
            return "Asia/Makassar"
        if "papua" in reg or "maluku" in reg:
            return "Asia/Jayapura"
        return "Asia/Jakarta"

    if cc == "RU":
        if lon is not None:
            if lon > 120.0:
                return "Asia/Vladivostok"
            if lon > 80.0:
                return "Asia/Novosibirsk"
            if lon > 55.0:
                return "Asia/Yekaterinburg"
        return "Europe/Moscow"

    return ""


def _normalize_optional_int(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"整数参数不能为布尔值: {value!r}")
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        return int(stripped)
    return int(value)


_ALLOWED_BROWSER_BRANDS: tuple[str, ...] = ("chrome", "edge", "opera", "vivaldi")


def default_screen_resolution_for_platform(platform: str | None) -> str:
    """Return a realistic default spoofed screen resolution for newly created profiles."""
    plat = str(platform or "windows").strip().lower()
    if plat == "macos":
        return "1440x900"
    return "1920x1080"


def default_dpr_for_platform(platform: str | None) -> str:
    """Return a realistic default ``device_scale_factor`` for newly created profiles.

    Prevents Retina macOS (DPR=2) ↔ Windows/Linux (DPR=1) scale drift when migrating
    profiles across hosts while still allowing users to explicitly choose ``'auto'``.
    """
    plat = str(platform or "windows").strip().lower()
    if plat == "macos":
        return "2"
    return "1"


def _validate_profile_hardware_fields(fields: dict[str, Any]) -> None:
    """Validate and normalize ``browser_brand``, ``brand_version``, ``cpu_cores``, ``memory_gb``, ``refresh_rate``, ``screen_resolution``, and ``device_scale_factor``."""
    if "browser_brand" in fields:
        raw_brand = fields["browser_brand"]
        cleaned_brand = str(raw_brand or "chrome").strip().lower() or "chrome"
        if cleaned_brand not in _ALLOWED_BROWSER_BRANDS:
            raise ValueError(
                f"不支持的浏览器标识 (browser_brand): {raw_brand!r}，"
                f"允许值: {', '.join(_ALLOWED_BROWSER_BRANDS)}"
            )
        fields["browser_brand"] = cleaned_brand

    if "brand_version" in fields:
        raw_ver = fields["brand_version"]
        fields["brand_version"] = "" if raw_ver is None else str(raw_ver).strip()

    if "cpu_cores" in fields and fields["cpu_cores"] not in (None, ""):
        cpu_cores = _normalize_optional_int(fields["cpu_cores"])
        if cpu_cores is None or not (1 <= cpu_cores <= 96):
            raise ValueError(f"CPU 核心数超出有效范围 (1-96): {fields['cpu_cores']!r}")
        fields["cpu_cores"] = cpu_cores

    if "memory_gb" in fields and fields["memory_gb"] not in (None, ""):
        memory_gb = _normalize_optional_int(fields["memory_gb"])
        if memory_gb is None or not (4 <= memory_gb <= 192):
            raise ValueError(f"内存配置超出有效范围 (4-192 GB): {fields['memory_gb']!r}")
        fields["memory_gb"] = memory_gb

    if "refresh_rate" in fields and fields["refresh_rate"] not in (None, ""):
        refresh_rate = _normalize_optional_int(fields["refresh_rate"])
        if refresh_rate is None or not (1 <= refresh_rate <= 1000):
            raise ValueError(f"刷新率超出有效范围 (1-1000 Hz): {fields['refresh_rate']!r}")
        fields["refresh_rate"] = refresh_rate

    if "screen_resolution" in fields:
        parsed_res = parse_screen_resolution(fields["screen_resolution"])
        fields["screen_resolution"] = (
            f"{parsed_res[0]}x{parsed_res[1]}" if parsed_res is not None else "auto"
        )

    if "device_scale_factor" in fields:
        parsed_dpr = parse_device_scale_factor(fields["device_scale_factor"])
        fields["device_scale_factor"] = parsed_dpr if parsed_dpr is not None else "auto"


def _normalize_bool_int(value: Any, default: int = 0) -> int:
    """Normalize a boolean/int flag into SQLite integer ``0`` or ``1``."""
    if value is None:
        return default
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, (int, float)):
        return 1 if int(value) else 0
    if isinstance(value, str):
        stripped = value.strip().lower()
        if not stripped:
            return default
        if stripped in ("0", "false", "no", "off"):
            return 0
        if stripped in ("1", "true", "yes", "on"):
            return 1
    return 1 if bool(value) else 0


def _mask_api_key(raw_key: str | None) -> str:
    """Mask an API key for UI display (never returns plaintext)."""
    cleaned = str(raw_key or "").strip()
    if not cleaned:
        return ""
    if len(cleaned) <= 4:
        return "****"
    return f"****{cleaned[-4:]}"


def _clean_geo_str(value: Any) -> str:
    if value is None:
        return ""
    cleaned = str(value).strip()
    if not cleaned or cleaned == "-":
        return ""
    return cleaned


def _normalize_asn(raw: Any) -> str:
    """Normalize an ASN integer/string (e.g. ``7922`` or ``'AS7922 Comcast'``) to ``'AS7922'``."""
    if raw is None or isinstance(raw, bool):
        return ""
    if isinstance(raw, int):
        return f"AS{raw}" if raw > 0 else ""
    cleaned = _clean_geo_str(raw)
    if not cleaned:
        return ""
    match = _ASN_RE.match(cleaned)
    if not match:
        return ""
    num = int(match.group(1))
    return f"AS{num}" if num > 0 else ""


def _strip_asn_prefix(raw: Any) -> str:
    cleaned = _clean_geo_str(raw)
    if not cleaned:
        return ""
    return _ASN_PREFIX_RE.sub("", cleaned).strip()


def _parse_optional_bool(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1", "yes"):
            return True
        if low in ("false", "0", "no"):
            return False
    return None


def _parse_optional_score(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(round(value))
    cleaned = _clean_geo_str(value)
    if not cleaned:
        return None
    try:
        return int(round(float(cleaned)))
    except ValueError:
        return None


def warmup_profile_proxy(local_port: int, timeout: float = PROXY_WARMUP_MAX_TIMEOUT) -> dict[str, Any]:
    """Pre-warm a profile's local SOCKS5 proxy tunnel without ever blocking launch or leaking direct IP.

    Routes strictly through ``socks5://127.0.0.1:<local_port>`` with a hard timeout cap <= 2.5s.
    """
    try:
        port_num = int(local_port)
    except (TypeError, ValueError):
        return {
            "warmup_ok": False,
            "warmup_ms": 0,
            "proxy": "",
            "endpoint": PROXY_WARMUP_URL,
            "error": f"无效的本地代理端口: {local_port!r}",
        }
    if not (1 <= port_num <= 65535):
        return {
            "warmup_ok": False,
            "warmup_ms": 0,
            "proxy": "",
            "endpoint": PROXY_WARMUP_URL,
            "error": f"本地代理端口超出范围: {port_num}",
        }

    try:
        eff_timeout = float(timeout)
    except (TypeError, ValueError):
        eff_timeout = PROXY_WARMUP_MAX_TIMEOUT
    if eff_timeout <= 0:
        eff_timeout = PROXY_WARMUP_MAX_TIMEOUT
    eff_timeout = min(eff_timeout, PROXY_WARMUP_MAX_TIMEOUT)

    proxy_url = f"socks5://127.0.0.1:{port_num}"
    t0 = time.perf_counter()
    try:
        with httpx.Client(
            proxy=proxy_url,
            timeout=eff_timeout,
            follow_redirects=False,
            trust_env=False,
        ) as client:
            resp = client.get(PROXY_WARMUP_URL)
        elapsed_ms = max(1, int(round((time.perf_counter() - t0) * 1000)))
        status_code = getattr(resp, "status_code", 204)
        ok = isinstance(status_code, int) and status_code < 500
        return {
            "warmup_ok": ok,
            "warmup_ms": elapsed_ms,
            "proxy": proxy_url,
            "endpoint": PROXY_WARMUP_URL,
            "error": None if ok else f"HTTP {status_code}",
        }
    except Exception as exc:
        elapsed_ms = max(1, int(round((time.perf_counter() - t0) * 1000)))
        return {
            "warmup_ok": False,
            "warmup_ms": elapsed_ms,
            "proxy": proxy_url,
            "endpoint": PROXY_WARMUP_URL,
            "error": str(exc),
        }


def _parse_cloudflare_meta_dict(payload: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """Normalize raw or pre-parsed Cloudflare ``/meta`` data."""
    if not isinstance(payload, Mapping) or not payload:
        return None
    ip = _clean_geo_str(payload.get("clientIp") or payload.get("ip"))
    raw_country = _clean_geo_str(payload.get("country"))
    country_code = _clean_geo_str(payload.get("country_code")).upper()
    if not country_code and len(raw_country) == 2:
        country_code = raw_country.upper()
    raw_colo = payload.get("colo")
    cf_colo = _clean_geo_str(payload.get("cf_colo")).upper()
    if isinstance(raw_colo, Mapping):
        if not country_code:
            country_code = _clean_geo_str(raw_colo.get("cca2")).upper()
        if not cf_colo:
            cf_colo = _clean_geo_str(raw_colo.get("iata") or raw_colo.get("code")).upper()
    elif not cf_colo:
        cf_colo = _clean_geo_str(raw_colo).upper()

    country = COUNTRY_NAME_MAP.get(country_code, raw_country or country_code)
    region = _clean_geo_str(payload.get("region"))
    city = _clean_geo_str(payload.get("city"))
    tz = _clean_geo_str(payload.get("timezone"))
    if not tz and country_code:
        tz = resolve_timezone_from_geo(
            country_code=country_code,
            region=region,
            city=city,
            latitude=payload.get("latitude"),
            longitude=payload.get("longitude"),
        )
    asn = _normalize_asn(payload.get("asn"))
    as_org = _clean_geo_str(payload.get("asOrganization") or payload.get("as_org"))
    cf_latency_ms = _parse_optional_score(
        payload.get("cf_latency_ms")
        if payload.get("cf_latency_ms") is not None
        else payload.get("latency_ms")
    )
    if not any((ip, country_code, region, city, tz, cf_colo, asn, as_org)):
        return None
    return {
        "ip": ip,
        "country": country,
        "country_code": country_code,
        "region": region,
        "city": city,
        "timezone": tz,
        "cf_colo": cf_colo,
        "asn": asn,
        "as_org": as_org,
        "cf_latency_ms": cf_latency_ms,
    }


def _parse_ip2location_json(payload: Any) -> dict[str, Any] | None:
    """Normalize an IP2Location.io JSON payload (returns None on errors or unrelated schemas)."""
    if not isinstance(payload, Mapping) or not payload:
        return None
    if "error" in payload:
        return None
    # Ignore unrelated schemas when test stubs return Cloudflare / ip-api payloads for every URL
    if "clientIp" in payload:
        return None
    if "status" in payload and "query" in payload:
        return None

    ip2_keys = (
        "country_name",
        "region_name",
        "city_name",
        "usage_type",
        "is_proxy",
        "proxy_type",
        "fraud_score",
        "as",
        "as_name",
        "asn",
        "proxy",
        "ip",
        "country_code",
    )
    if not any(k in payload for k in ip2_keys):
        return None

    nested_proxy = payload.get("proxy") if isinstance(payload.get("proxy"), Mapping) else {}
    ip = _clean_geo_str(payload.get("ip"))
    country_code = _clean_geo_str(payload.get("country_code")).upper()
    country = _clean_geo_str(payload.get("country_name") or payload.get("country"))
    if not country and country_code:
        country = COUNTRY_NAME_MAP.get(country_code, country_code)
    region = _clean_geo_str(payload.get("region_name") or payload.get("region"))
    city = _clean_geo_str(payload.get("city_name") or payload.get("city"))
    asn = _normalize_asn(payload.get("asn"))
    as_name = _clean_geo_str(payload.get("as_name") or payload.get("as"))
    is_proxy = _parse_optional_bool(payload.get("is_proxy"))
    usage_type = _clean_geo_str(
        payload.get("usage_type") or nested_proxy.get("usage_type")
    ).upper()
    proxy_type = _clean_geo_str(
        payload.get("proxy_type") or nested_proxy.get("proxy_type")
    ).upper()
    fraud_score = _parse_optional_score(payload.get("fraud_score"))
    is_data_center = _parse_optional_bool(
        payload.get("is_data_center")
        if "is_data_center" in payload
        else nested_proxy.get("is_data_center")
    )
    is_vpn = _parse_optional_bool(
        payload.get("is_vpn") if "is_vpn" in payload else nested_proxy.get("is_vpn")
    )
    is_tor = _parse_optional_bool(
        payload.get("is_tor") if "is_tor" in payload else nested_proxy.get("is_tor")
    )
    is_residential_proxy = _parse_optional_bool(
        payload.get("is_residential_proxy")
        if "is_residential_proxy" in payload
        else nested_proxy.get("is_residential_proxy")
    )
    if is_proxy is None and any(v is True for v in (is_vpn, is_tor, is_residential_proxy)):
        is_proxy = True

    if not any(
        (
            ip,
            country_code,
            country,
            region,
            city,
            asn,
            as_name,
            usage_type,
            proxy_type,
            is_proxy is not None,
            fraud_score is not None,
            is_data_center is not None,
        )
    ):
        return None

    return {
        "ip": ip,
        "country": country,
        "country_code": country_code,
        "region": region,
        "city": city,
        "asn": asn,
        "as_name": as_name,
        "is_proxy": is_proxy,
        "usage_type": usage_type,
        "proxy_type": proxy_type,
        "fraud_score": fraud_score,
        "is_data_center": is_data_center,
        "is_vpn": is_vpn,
        "is_tor": is_tor,
        "is_residential_proxy": is_residential_proxy,
    }


def _parse_ipapi_json(payload: Any) -> dict[str, Any] | None:
    """Normalize an ``ip-api.com`` JSON payload (returns None on errors or unrelated schemas)."""
    if not isinstance(payload, Mapping) or not payload:
        return None
    if "clientIp" in payload:
        return None
    if str(payload.get("status") or "").strip().lower() == "fail":
        return None
    if "error" in payload and "query" not in payload:
        return None
    if ("country_name" in payload or "is_proxy" in payload) and "query" not in payload and "status" not in payload:
        return None

    ipapi_keys = (
        "query",
        "status",
        "hosting",
        "proxy",
        "mobile",
        "isp",
        "org",
        "as",
        "countryCode",
        "regionName",
        "timezone",
        "ip",
        "country_code",
        "asn",
        "as_org",
    )
    if not any(k in payload for k in ipapi_keys):
        return None

    ip = _clean_geo_str(payload.get("query") or payload.get("ip"))
    country_code = _clean_geo_str(
        payload.get("countryCode") or payload.get("country_code")
    ).upper()
    country = _clean_geo_str(payload.get("country"))
    if not country and country_code:
        country = COUNTRY_NAME_MAP.get(country_code, country_code)
    region = _clean_geo_str(payload.get("regionName") or payload.get("region"))
    city = _clean_geo_str(payload.get("city"))
    tz_raw = payload.get("timezone")
    tz = _clean_geo_str(tz_raw.get("id") if isinstance(tz_raw, Mapping) else tz_raw)
    isp = _clean_geo_str(payload.get("isp"))
    org = _clean_geo_str(payload.get("org"))
    as_raw = _clean_geo_str(payload.get("as"))
    asn = _normalize_asn(payload.get("asn") or as_raw)
    as_org = _clean_geo_str(payload.get("as_org")) or _strip_asn_prefix(as_raw)
    hosting = _parse_optional_bool(payload.get("hosting"))
    proxy = _parse_optional_bool(payload.get("proxy"))
    mobile = _parse_optional_bool(payload.get("mobile"))

    if not any(
        (
            ip,
            country_code,
            country,
            region,
            city,
            tz,
            isp,
            org,
            asn,
            as_org,
            hosting is not None,
            proxy is not None,
            mobile is not None,
        )
    ):
        return None

    return {
        "ip": ip,
        "country": country,
        "country_code": country_code,
        "region": region,
        "city": city,
        "timezone": tz,
        "isp": isp,
        "org": org,
        "as_raw": as_raw,
        "asn": asn,
        "as_org": as_org,
        "hosting": hosting,
        "proxy": proxy,
        "mobile": mobile,
    }


def evaluate_ip_quality(
    cf_data: Mapping[str, Any] | None,
    ip2loc_data: Mapping[str, Any] | None,
    ipapi_data: Mapping[str, Any] | None,
    *,
    profile_timezone: str = "",
    profile_lang: str = "",
) -> dict[str, Any]:
    """Evaluate multi-source exit-IP quality, type, risk level, and timezone/locale alignment.

    Pure helper accepting raw or pre-parsed Cloudflare ``/meta``, IP2Location.io, and
    ``ip-api.com`` dictionaries.
    """
    cf = _parse_cloudflare_meta_dict(cf_data)
    ip2 = _parse_ip2location_json(ip2loc_data)
    ipapi = _parse_ipapi_json(ipapi_data)

    sources_used: list[str] = []
    if cf is not None:
        sources_used.append("cloudflare")
    if ip2 is not None:
        sources_used.append("ip2location")
    if ipapi is not None:
        sources_used.append("ip-api")

    ip = (cf or {}).get("ip") or (ipapi or {}).get("ip") or (ip2 or {}).get("ip") or ""
    country_code = (
        (cf or {}).get("country_code")
        or (ip2 or {}).get("country_code")
        or (ipapi or {}).get("country_code")
        or ""
    )
    country = (
        (cf or {}).get("country")
        or (ipapi or {}).get("country")
        or (ip2 or {}).get("country")
        or COUNTRY_NAME_MAP.get(country_code, country_code)
    )
    region = (
        (cf or {}).get("region")
        or (ipapi or {}).get("region")
        or (ip2 or {}).get("region")
        or ""
    )
    city = (
        (cf or {}).get("city")
        or (ipapi or {}).get("city")
        or (ip2 or {}).get("city")
        or ""
    )
    tz = (cf or {}).get("timezone") or (ipapi or {}).get("timezone") or ""
    if not tz and country_code:
        tz = resolve_timezone_from_geo(country_code=country_code, region=region, city=city)

    cf_colo = (cf or {}).get("cf_colo") or ""
    cf_latency_ms = (cf or {}).get("cf_latency_ms")
    asn = (cf or {}).get("asn") or (ip2 or {}).get("asn") or (ipapi or {}).get("asn") or ""
    as_org = (
        (cf or {}).get("as_org")
        or (ip2 or {}).get("as_name")
        or (ipapi or {}).get("as_org")
        or (ipapi or {}).get("org")
        or ""
    )
    isp = (
        (ipapi or {}).get("isp")
        or (cf or {}).get("as_org")
        or (ip2 or {}).get("as_name")
        or (ipapi or {}).get("org")
        or ""
    )
    org = (ipapi or {}).get("org") or as_org

    usage_type = (ip2 or {}).get("usage_type") or ""
    proxy_type = (ip2 or {}).get("proxy_type") or ""
    fraud_score = (ip2 or {}).get("fraud_score")

    ip2_is_proxy = (ip2 or {}).get("is_proxy")
    ipapi_proxy = (ipapi or {}).get("proxy")
    ipapi_hosting = (ipapi or {}).get("hosting")
    ipapi_mobile = (ipapi or {}).get("mobile")
    ip2_is_dc = (ip2 or {}).get("is_data_center")

    if ip2_is_proxy is True or ipapi_proxy is True:
        is_proxy: bool | None = True
    elif ip2_is_proxy is False or ipapi_proxy is False:
        is_proxy = False
    else:
        is_proxy = None

    if ipapi_hosting is True or usage_type in ("DCH", "CDN", "SES") or ip2_is_dc is True:
        is_hosting: bool | None = True
    elif ipapi_hosting is False or (usage_type and usage_type not in ("DCH", "CDN", "SES")):
        is_hosting = False
    else:
        is_hosting = None

    if ipapi_mobile is True or usage_type == "MOB":
        is_mobile: bool | None = True
    elif ipapi_mobile is False or (usage_type and usage_type not in ("MOB", "ISP/MOB")):
        is_mobile = False
    else:
        is_mobile = None

    # Determine ip_type in ("residential", "mobile", "commercial", "datacenter", "unknown")
    if ipapi_mobile is True or usage_type == "MOB":
        ip_type = "mobile"
    elif ipapi_hosting is True or usage_type in ("DCH", "CDN", "SES") or ip2_is_dc is True:
        ip_type = "datacenter"
    elif usage_type in ("COM", "ORG", "EDU", "GOV", "LIB", "MIL"):
        ip_type = "commercial"
    elif usage_type in ("ISP", "ISP/MOB") or (
        ipapi_hosting is False and ipapi_proxy is False and is_proxy is not True and bool(isp or asn)
    ):
        ip_type = "residential"
    else:
        ip_type = "unknown"

    expected_lang = map_country_to_lang(country_code) if country_code else ""
    prof_tz = str(profile_timezone or "").strip()
    if prof_tz and tz:
        timezone_match: bool | None = prof_tz.lower() == tz.lower()
    else:
        timezone_match = None

    prof_lang_raw = str(profile_lang or "").strip()
    if prof_lang_raw and expected_lang:
        p_norm = prof_lang_raw.replace("_", "-").lower()
        e_norm = expected_lang.replace("_", "-").lower()
        if "-" in p_norm:
            lang_match: bool | None = p_norm == e_norm
        else:
            lang_match = p_norm == e_norm.split("-")[0]
    else:
        lang_match = None

    high_reasons: list[str] = []
    medium_reasons: list[str] = []

    if ipapi_hosting is True or usage_type in ("DCH", "CDN", "SES") or is_hosting is True:
        tag = f"（usage_type={usage_type}）" if usage_type else "（Hosting）"
        high_reasons.append(
            f"检测到数据中心/机房托管 IP{tag}，在 Claude / Google 等站点极易触发人机验证失败或风控拦截"
        )

    if is_proxy is True:
        p_tag = f"（{proxy_type}）" if proxy_type else ""
        high_reasons.append(
            f"检测到代理/VPN/匿名出口特征{p_tag}，在 Claude / Google 等高敏站点容易触发验证失败或账号风控"
        )

    if fraud_score is not None and fraud_score >= 75:
        high_reasons.append(
            f"IP2Location 风险评分过高（{fraud_score}/100），易在 Claude / Google 等站点触发风控或验证失败"
        )
    elif fraud_score is not None and fraud_score >= 40:
        medium_reasons.append(
            f"IP2Location 风险评分偏高（{fraud_score}/100），建议留意目标站点风控表现"
        )

    if timezone_match is False:
        medium_reasons.append(
            f"环境时区（{prof_tz}）与出口 IP 时区（{tz}）不一致，建议同步时区以降低风控概率"
        )

    if lang_match is False:
        medium_reasons.append(
            f"环境语言（{prof_lang_raw}）与出口地区推荐语言（{expected_lang}）不一致，建议同步语言设置"
        )

    if high_reasons:
        risk_level = "high"
        risk_reasons = [*high_reasons, *medium_reasons]
    elif medium_reasons:
        risk_level = "medium"
        risk_reasons = list(medium_reasons)
    elif ip_type in ("residential", "mobile") and is_hosting is not True and is_proxy is not True:
        risk_level = "low"
        risk_reasons = []
    elif ip_type == "commercial":
        risk_level = "medium"
        risk_reasons = ["商业/机构网络 IP（非原生家庭宽带），在高风控站点可能加强核验"]
    else:
        risk_level = "medium"
        risk_reasons = ["IP 类型未知（部分风控数据源暂不可用），建议点击核验链接进一步确认"]

    return {
        "ip": ip,
        "country": country,
        "country_code": country_code,
        "region": region,
        "city": city,
        "timezone": tz,
        "cf_colo": cf_colo,
        "cf_latency_ms": cf_latency_ms,
        "asn": asn,
        "as_org": as_org,
        "isp": isp,
        "org": org,
        "usage_type": usage_type,
        "proxy_type": proxy_type,
        "fraud_score": fraud_score,
        "is_proxy": is_proxy,
        "is_hosting": is_hosting,
        "is_mobile": is_mobile,
        "ip_type": ip_type,
        "risk_level": risk_level,
        "risk_reasons": risk_reasons,
        "timezone_match": timezone_match,
        "lang_match": lang_match,
        "expected_lang": expected_lang,
        "sources_used": sources_used,
    }


def _validate_local_vault_path(raw_path: str) -> tuple[str | None, str | None]:
    """Validate that ``raw_path`` is non-empty and not a dangerous OS/system root."""
    target = str(raw_path or "").strip()
    if not target:
        return None, "本地数据目录路径不能为空"

    norm_raw = target.replace("\\", "/").rstrip("/")
    norm_lower = norm_raw.lower()
    if norm_raw == "" and target.startswith("/"):
        norm_lower = "/"
    if norm_lower in ("c:", "/", "/volumes", "/mnt", "/media"):
        return None, f"禁止使用系统根目录作为数据目录: {target}"

    try:
        resolved = Path(target).resolve()
    except OSError as exc:
        return None, f"无效的路径: {target} ({exc})"

    resolved_posix = resolved.as_posix().rstrip("/")
    resolved_lower = resolved_posix.lower() or "/"

    if resolved_lower in ("c:", "/", "/volumes", "/mnt", "/media"):
        return None, f"禁止使用系统根目录作为数据目录: {target}"

    forbidden_prefixes: list[str] = [
        "c:/windows",
        "c:/program files",
        "c:/program files (x86)",
        "/system",
        "/library",
        "/applications",
        "/usr",
        "/bin",
        "/sbin",
        "/etc",
        "/private/etc",
        "/dev",
        "/boot",
        "/proc",
        "/sys",
        "/lib",
        "/lib64",
        "/root",
        "/cores",
        "/private/var/db",
        "/private/var/root",
        "/private/var/vm",
    ]
    for env_key in ("SYSTEMROOT", "WINDIR"):
        env_val = os.environ.get(env_key)
        if env_val:
            try:
                env_posix = Path(env_val).resolve().as_posix().rstrip("/").lower()
                if env_posix and env_posix not in forbidden_prefixes:
                    forbidden_prefixes.append(env_posix)
            except OSError:
                pass

    for candidate in (norm_lower, resolved_lower):
        for prefix in forbidden_prefixes:
            if candidate == prefix or candidate.startswith(prefix + "/"):
                return None, f"禁止将系统敏感目录作为本地数据目录: {target}"

    return target, None


def _normalize_chain_socks_payload(raw_value: Any) -> str | None:
    """Validate and normalize ``chain_socks_json`` for compatibility with XrayManager.

    Accepts flat ``{"address", "port", "user", "pass"}``, Xray server object
    ``{"address", "port", "users": [{"user", "pass"}]}``, ``{"servers": [...]}``,
    or full Xray outbound JSON ``{"protocol": "socks", "settings": {"servers": [...]}}``.
    Raises ``ValueError`` instead of silently dropping malformed configs.
    """
    if raw_value is None:
        return None
    if isinstance(raw_value, str):
        stripped = raw_value.strip()
        if not stripped:
            return None
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"chain_socks_json 不是合法的 JSON: {exc}") from exc
    elif isinstance(raw_value, dict):
        parsed = dict(raw_value)
    else:
        raise ValueError("chain_socks_json 必须为 JSON 对象字符串、字典或 None")

    if not isinstance(parsed, dict):
        raise ValueError("chain_socks_json 必须为 JSON 对象")

    normalized = _parse_chain_socks(parsed)
    if normalized is None:
        raise ValueError(
            "chain_socks_json 缺少有效的 address/port（支持平铺格式或完整 Xray socks outbound JSON）"
        )

    out: dict[str, Any] = {
        "address": normalized["address"],
        "port": normalized["port"],
    }
    if normalized["users"]:
        out["users"] = normalized["users"]
        out["user"] = normalized["users"][0]["user"]
        out["pass"] = normalized["users"][0]["pass"]

    return json.dumps(out, ensure_ascii=False)


class _ManagerModHost:
    """Private bridge implementing :class:`ModHostAdapter` without exposing internals to PyWebView JS."""

    def __init__(self, api: "ManagerAPI") -> None:
        self._api = api

    def get_vault_root(self) -> Path | None:
        with self._api._lock:
            if not self._api._vault_mounted:
                return None
            raw = str(self._api._config.get("vault_root") or "").strip()
            return Path(raw).resolve() if raw else None

    def is_vault_mounted(self) -> bool:
        with self._api._lock:
            return bool(self._api._vault_mounted and self._api._db is not None and not self._api._db_closed)

    def list_profiles_for_mod(self) -> list[dict[str, Any]]:
        with self._api._lock:
            err = self._api._require_vault()
            if err:
                raise ModError(err)
            assert self._api._db is not None and self._api._launcher is not None
            running_map = self._api._launcher.get_running_map()
            items: list[dict[str, Any]] = []
            page = 1
            while True:
                res = self._api._db.list_profiles(page=page, page_size=1000)
                batch = res.get("items") or []
                items.extend(self._api._annotate_profile(row, running_map) for row in batch)
                total = int(res.get("total") or 0)
                if not batch or len(items) >= total:
                    break
                page += 1
            return items

    def get_profile_for_mod(self, profile_id: int) -> dict[str, Any] | None:
        with self._api._lock:
            err = self._api._require_vault()
            if err:
                raise ModError(err)
            assert self._api._db is not None and self._api._launcher is not None
            row = self._api._db.get_profile(int(profile_id))
            if row is None:
                return None
            running_map = self._api._launcher.get_running_map()
            return self._api._annotate_profile(row, running_map)

    def is_profile_running_for_mod(self, profile_id: int) -> bool:
        with self._api._lock:
            if self._api._launcher is None:
                return False
            return self._api._launcher.is_running(int(profile_id))

    def update_profile_meta_for_mod(
        self,
        profile_id: int,
        *,
        name: str | None = None,
        notes: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        if name is not None:
            payload["name"] = name
        if notes is not None:
            payload["notes"] = notes
        resp = self._api.quick_update_profile_meta(int(profile_id), payload)
        if not resp.get("ok"):
            raise ModError(str(resp.get("error") or "更新环境名称或备注失败"))
        return dict(resp["data"])

    def ensure_profile_gateway_for_mod(
        self,
        profile_id: int,
        *,
        allow_direct: bool = False,
    ) -> dict[str, Any]:
        pid_num = int(profile_id)
        with self._api._lock:
            err = self._api._require_vault()
            if err:
                raise ModError(err)
            assert self._api._db is not None and self._api._xray is not None
            profile = self._api._db.get_profile(pid_num)
            if profile is None:
                raise ModError(f"环境不存在: id={pid_num}")

            if profile.get("node_id") is None:
                if not bool(allow_direct):
                    raise ModError(f"环境 {profile['code']} 尚未绑定代理节点，禁止直连")
                out = dict(profile)
                out["_direct_mode"] = True
                out["_direct_cli_fallback"] = True
                return out

            self._api._direct_profile_ids.discard(pid_num)
            if profile.get("local_port") is None:
                raise ModError(f"环境 {profile['code']} 未分配本地代理端口，禁止直连")

            gateway_engine = self._api._get_profile_gateway_engine(profile)
            if gateway_engine == "mihomo":
                mihomo_status = self._api._xray.mihomo_status()
                if not mihomo_status["running"]:
                    if not mihomo_status["binary_exists"]:
                        raise ModError(
                            f"未找到 Mihomo 可执行文件 ({self._api._xray.mihomo_exe})，已阻止直连"
                        )
                    self._api._heal_occupied_bound_ports()
                    profile = self._api._db.get_profile(pid_num) or profile
                    self._api._xray.start(self._api._collect_gateway_entries())
                    mihomo_status = self._api._xray.mihomo_status()
                    if not mihomo_status["running"]:
                        raise ModError(
                            f"Mihomo 网关启动失败: {mihomo_status.get('last_error') or '未知错误'}"
                        )
            else:
                xray_status = self._api._xray.status()
                if not xray_status["running"]:
                    if not xray_status["binary_exists"]:
                        raise ModError(
                            f"未找到 Xray 可执行文件 ({self._api._xray.xray_exe})，已阻止直连"
                        )
                    self._api._heal_occupied_bound_ports()
                    profile = self._api._db.get_profile(pid_num) or profile
                    xray_status = self._api._xray.start(self._api._collect_gateway_entries())
                    if not xray_status["running"]:
                        raise ModError(
                            f"Xray 网关启动失败: {xray_status.get('last_error') or '未知错误'}"
                        )
            return dict(profile)

    def release_ephemeral_direct_gateway_for_mod(self, profile_id: int) -> None:
        pid_num = int(profile_id)
        with self._api._lock:
            if pid_num not in self._api._direct_profile_ids:
                return
            if self._api._launcher is not None and self._api._launcher.is_running(pid_num):
                return
            self._api._direct_profile_ids.discard(pid_num)
            if self._api._db is not None and self._api._xray is not None:
                self._api._sync_xray()

    def launch_profile_for_mod(
        self,
        profile_id: int,
        *,
        start_url: str | None = None,
        allow_direct: bool = False,
    ) -> dict[str, Any]:
        pid_num = int(profile_id)
        profile = self.ensure_profile_gateway_for_mod(pid_num, allow_direct=allow_direct)
        direct_cli = bool(profile.get("_direct_cli_fallback"))
        is_bare = bool(profile.get("_direct_mode"))
        with self._api._lock:
            err = self._api._require_vault()
            if err:
                raise ModError(err)
            assert self._api._db is not None and self._api._launcher is not None
            try:
                clean_prof = {k: v for k, v in profile.items() if not k.startswith("_")}
                result = (
                    self._api._launcher.launch(clean_prof, start_url=start_url, direct_mode=True)
                    if direct_cli
                    else self._api._launcher.launch(clean_prof, start_url=start_url)
                )
                out = dict(result)
                if is_bare:
                    out["direct_mode"] = True
                self._api._db.touch_profile_opened(pid_num)
                return out
            except Exception:
                if is_bare and pid_num in self._api._direct_profile_ids:
                    if not self._api._launcher.is_running(pid_num):
                        self._api._direct_profile_ids.discard(pid_num)
                        self._api._sync_xray()
                raise

    def launch_profile_with_cdp_for_mod(
        self,
        profile_id: int,
        *,
        start_url: str = "about:blank",
        allow_direct: bool = False,
    ) -> dict[str, Any]:
        pid_num = int(profile_id)
        profile = self.ensure_profile_gateway_for_mod(pid_num, allow_direct=allow_direct)
        direct_cli = bool(profile.get("_direct_cli_fallback"))
        is_bare = bool(profile.get("_direct_mode"))
        with self._api._lock:
            err = self._api._require_vault()
            if err:
                raise ModError(err)
            assert self._api._db is not None and self._api._launcher is not None
            try:
                clean_prof = {k: v for k, v in profile.items() if not k.startswith("_")}
                result = (
                    self._api._launcher.launch_with_cdp(
                        clean_prof,
                        start_url=start_url,
                        direct_mode=True,
                    )
                    if direct_cli
                    else self._api._launcher.launch_with_cdp(clean_prof, start_url=start_url)
                )
                out = dict(result)
                if is_bare:
                    out["direct_mode"] = True
                self._api._db.touch_profile_opened(pid_num)
                return out
            except Exception:
                if is_bare and pid_num in self._api._direct_profile_ids:
                    if not self._api._launcher.is_running(pid_num):
                        self._api._direct_profile_ids.discard(pid_num)
                        self._api._sync_xray()
                raise

    def stop_profile_for_mod(
        self,
        profile_id: int,
        *,
        keep_direct_gateway: bool = False,
    ) -> dict[str, Any]:
        pid_num = int(profile_id)
        with self._api._lock:
            err = self._api._require_vault()
            if err:
                raise ModError(err)
            assert self._api._launcher is not None
            res = self._api._launcher.stop(pid_num)
            if not keep_direct_gateway and pid_num in self._api._direct_profile_ids:
                self._api._direct_profile_ids.discard(pid_num)
                if self._api._db is not None and self._api._xray is not None:
                    self._api._sync_xray()
            return res


class ManagerAPI:
    """PyWebView ``js_api`` controller implementing all IPC methods."""

    def __init__(
        self,
        config_path: str | Path | None = None,
        base_dir: str | Path | None = None,
        auto_start_xray: bool = True,
    ) -> None:
        self._base_dir = Path(base_dir).resolve() if base_dir is not None else get_app_dir()
        self._config_path = (
            Path(config_path) if config_path is not None else (self._base_dir / "config.local.json")
        )
        self._lock = threading.RLock()

        self._config: dict[str, Any] = self._load_config()
        default_cfg = get_default_config()
        self._chrome_exe = self._resolve_local_path(str(self._config["chrome_exe"]))
        self._xray_exe = self._resolve_local_path(str(self._config["xray_exe"]))
        self._mihomo_exe = self._resolve_local_path(
            str(self._config.get("mihomo_exe") or default_cfg["mihomo_exe"])
        )
        try:
            self._port_start = int(self._config.get("port_start", default_cfg["port_start"]))
        except (TypeError, ValueError):
            self._port_start = int(default_cfg["port_start"])
        try:
            self._port_end = int(self._config.get("port_end", default_cfg["port_end"]))
        except (TypeError, ValueError):
            self._port_end = int(default_cfg["port_end"])

        self._vault_mounted: bool = False
        self._vault_error: str | None = None
        self._db_closed: bool = False
        self._db: VaultDB | None = None
        self._xray: XrayManager | None = None
        self._launcher: BrowserLauncher | None = None
        self._direct_profile_ids: set[int] = set()
        self._exit_callback: Callable[[], None] | None = None
        self._file_dialog_handler: Callable[..., str | None] | None = None
        self._mod_manager: ModManager | None = None
        self._mod_store: ModStoreService | None = None
        self._local_api: LocalAPIServer = LocalAPIServer(self, resource_dir=get_resource_dir())
        self._updater: UpdateManager = UpdateManager()
        self._cloud_scheduler: CloudAutoBackupScheduler = CloudAutoBackupScheduler(
            enabled=False,
            interval_hours=24,
            callback=self._scheduled_cloud_backup_tick,
        )
        self._cloud_auto_sync_inflight: set[int] = set()
        self._known_running_profiles: set[int] = set()

        self._try_initialize_vault(auto_start_xray=auto_start_xray)

        mod_search_dirs: list[Path] = [self._base_dir / "mods"]
        res_mods_dir = get_resource_dir() / "mods"
        if res_mods_dir.resolve() != mod_search_dirs[0].resolve():
            mod_search_dirs.append(res_mods_dir)
        self._mod_manager = ModManager(
            search_dirs=mod_search_dirs,
            writable_mods_dir=self._resolve_user_mods_dir(),
            disabled_mod_ids=self._load_disabled_mod_ids(),
            host=_ManagerModHost(self),
            app_version=APP_VERSION,
            host_os=get_host_os(),
        )

    def _resolve_user_mods_dir(self) -> Path:
        """Return writable user-installed Mods directory, strictly separate from Mod runtime data."""
        if self._vault_mounted and self._config.get("vault_root"):
            return (Path(str(self._config["vault_root"])) / "installed_mods").resolve()
        return (self._base_dir / "installed_mods").resolve()

    def _get_mod_store_service(self) -> ModStoreService:
        user_mods_dir = self._resolve_user_mods_dir()
        cache_root = (
            Path(str(self._config["vault_root"])) / ".mod_store_cache"
            if (self._vault_mounted and self._config.get("vault_root"))
            else Path(tempfile.gettempdir()) / "aether_nebula_mod_store"
        )
        if self._mod_store is None or self._mod_store.user_mods_dir != user_mods_dir:
            self._mod_store = ModStoreService(
                user_mods_dir=user_mods_dir,
                cache_dir=cache_root / "cache",
                staging_dir=cache_root / "staging",
            )
        return self._mod_store

    def _load_disabled_mod_ids(self) -> set[str]:
        if not self._vault_mounted or self._db is None:
            return set()
        try:
            raw = self._db.get_setting("disabled_mods")
            if not raw:
                return set()
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                return {str(item).strip() for item in parsed if str(item).strip()}
        except Exception:
            pass
        return set()

    def _save_disabled_mod_ids(self, disabled_ids: set[str]) -> None:
        if not self._vault_mounted or self._db is None:
            return
        self._db.set_setting(
            "disabled_mods",
            json.dumps(sorted(disabled_ids), ensure_ascii=False),
        )

    def set_exit_callback(self, cb: Callable[[], None] | None) -> None:
        """Register the host window teardown callback used by :meth:`exit_app`."""
        with self._lock:
            self._exit_callback = cb

    def set_file_dialog_handler(
        self,
        cb: Callable[..., str | None] | None,
    ) -> None:
        """Register native file save/open dialog callback from PyWebView host."""
        with self._lock:
            self._file_dialog_handler = cb

    @staticmethod
    def _resolve_dialog_initial_dir(vault_mounted: bool, vault_root: str) -> str:
        """Return initial dialog directory without ever creating an unmounted Vault path."""
        if not vault_mounted or not vault_root:
            return ""
        try:
            root = Path(vault_root)
            if not root.is_dir():
                return ""
            exports_dir = root / "exports"
            if exports_dir.is_dir():
                return str(exports_dir.resolve())
            return str(root.resolve())
        except OSError:
            return ""

    def pick_export_profile_path(self, default_filename: str = "profile.nebula") -> dict[str, Any]:
        """Open native save-file dialog (if available) or return default export path inside Vault."""
        with self._lock:
            handler = self._file_dialog_handler
            vault_mounted = self._vault_mounted
            vault_root = str(self._config.get("vault_root") or "").strip()
        safe_name = str(default_filename or "profile.nebula").strip() or "profile.nebula"
        if not safe_name.lower().endswith((".nebula", ".nebula-profile", ".zip")):
            safe_name += ".nebula"
        initial_dir = self._resolve_dialog_initial_dir(vault_mounted, vault_root)
        if callable(handler):
            try:
                chosen = _invoke_file_dialog_handler(handler, "save", safe_name, initial_dir)
            except Exception as exc:
                return _err(f"打开保存路径选择框失败: {exc}")
            return _ok({"path": chosen or "", "cancelled": not bool(chosen)})
        suggested = ""
        if vault_root:
            suggested = (Path(vault_root) / "exports" / safe_name).as_posix()
        return _ok({"path": suggested, "cancelled": False, "fallback": True})

    def pick_import_profile_path(self) -> dict[str, Any]:
        """Open native open-file dialog (if available) to select a ``.nebula`` / ``.nebula-profile`` / ``.zip``."""
        with self._lock:
            handler = self._file_dialog_handler
            vault_mounted = self._vault_mounted
            vault_root = str(self._config.get("vault_root") or "").strip()
        initial_dir = self._resolve_dialog_initial_dir(vault_mounted, vault_root)
        if callable(handler):
            try:
                chosen = _invoke_file_dialog_handler(handler, "open", "", initial_dir)
            except Exception as exc:
                return _err(f"打开文件选择框失败: {exc}")
            return _ok({"path": chosen or "", "cancelled": not bool(chosen)})
        return _ok({"path": "", "cancelled": False, "fallback": True})

    # ------------------------------------------------------------------
    # Internal Configuration & Vault Gatekeeper Helpers
    # ------------------------------------------------------------------

    def _resolve_local_path(self, raw_path: str) -> Path:
        p = Path(raw_path)
        if p.is_absolute():
            return p.resolve()
        primary = (self._base_dir / p).resolve()
        if primary.exists():
            return primary
        # When running from a macOS .app bundle or frozen build, fall back to bundled Resources/
        bundle_root = get_bundle_root()
        if bundle_root is not None:
            bundle_res = (bundle_root / "Contents" / "Resources" / p).resolve()
            if bundle_res.exists():
                return bundle_res
        if getattr(sys, "frozen", False):
            res_candidate = (get_resource_dir() / p).resolve()
            if res_candidate.exists():
                return res_candidate
        return primary

    @staticmethod
    def _config_candidate_encodings() -> list[str]:
        candidates: list[str] = ["utf-8-sig"]
        if os.name == "nt":
            candidates.append("mbcs")
        try:
            pref = locale.getpreferredencoding(False)
            if pref:
                candidates.append(pref)
        except Exception:
            pass
        candidates.extend(["gbk", "gb18030"])

        ordered: list[str] = []
        seen: set[str] = set()
        for enc in candidates:
            key = str(enc or "").strip().lower().replace("_", "-")
            if key and key not in seen:
                seen.add(key)
                ordered.append(enc)
        return ordered

    def _load_config(self) -> dict[str, Any]:
        cfg = dict(get_default_config())
        if not self._config_path.is_file():
            return cfg

        try:
            raw_bytes = self._config_path.read_bytes()
        except OSError:
            return cfg

        loaded: dict[str, Any] | None = None
        used_encoding: str | None = None
        for enc in self._config_candidate_encodings():
            try:
                text = raw_bytes.decode(enc)
                parsed = json.loads(text)
            except (UnicodeError, LookupError, json.JSONDecodeError, ValueError):
                continue
            if isinstance(parsed, dict):
                loaded = parsed
                used_encoding = enc
                break

        if loaded is None:
            return cfg

        for key in (*_CONFIG_KEYS, "mihomo_exe"):
            if key in loaded and loaded[key] is not None:
                cfg[key] = loaded[key]

        needs_utf8_rewrite = (used_encoding != "utf-8-sig") or raw_bytes.startswith(b"\xef\xbb\xbf")
        if needs_utf8_rewrite:
            try:
                self._write_config_dict(cfg)
            except OSError:
                pass
        return cfg

    def _write_config_dict(self, config_data: dict[str, Any]) -> None:
        default_cfg = get_default_config()
        safe_cfg = {k: config_data.get(k, default_cfg[k]) for k in _CONFIG_KEYS}
        if (
            config_data.get("mihomo_exe")
            and config_data.get("mihomo_exe") != default_cfg["mihomo_exe"]
        ):
            safe_cfg["mihomo_exe"] = config_data["mihomo_exe"]
        self._config_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self._config_path.parent / f".{self._config_path.name}.{os.getpid()}.tmp"
        serialized = json.dumps(safe_cfg, ensure_ascii=False, indent=2) + "\n"
        try:
            with open(tmp_path, "w", encoding="utf-8") as fh:
                fh.write(serialized)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, self._config_path)
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    def _save_config(self) -> None:
        self._write_config_dict(self._config)

    def _check_vault_mounted(self, path: str | Path) -> tuple[bool, str | None]:
        """Verify ``path`` exists, is an accessible directory, and is writable.

        Creates and immediately deletes a tiny temporary probe file inside
        ``path``. Never creates ``path`` and never falls back to ``C:\\``.
        """
        raw = str(path or "").strip()
        if not raw:
            return False, "加密卷路径不能为空"

        target = Path(raw)
        try:
            if not target.exists():
                return False, f"加密卷目录不存在或未挂载: {raw}"
            if not target.is_dir():
                return False, f"加密卷路径不是有效目录: {raw}"
            os.listdir(target)
        except OSError as exc:
            return False, f"无法访问加密卷目录 {raw}: {exc}"

        probe_name = f".pbm_mount_probe_{os.getpid()}_{secrets.token_hex(6)}.tmp"
        probe_path = target / probe_name
        try:
            with open(probe_path, "wb") as fh:
                fh.write(b"pbm-probe")
                fh.flush()
        except OSError as exc:
            return False, f"加密卷目录不可写: {raw} ({exc})"
        finally:
            try:
                if probe_path.exists():
                    probe_path.unlink()
            except OSError:
                pass

        return True, None

    def _teardown_vault_services(self, *, stop_browsers: bool = True) -> dict[str, Any]:
        """Stop Cloud Scheduler, Local API, Mods, browsers, Xray, and close SQLite handles cleanly."""
        try:
            self._cloud_scheduler.stop()
        except Exception:
            pass

        try:
            self._local_api.stop()
        except Exception:
            pass

        if self._mod_manager is not None:
            try:
                self._mod_manager.on_vault_close()
            except Exception:
                pass

        browser_res: dict[str, Any] = {
            "stopped_count": 0,
            "forced_count": 0,
            "results": [],
        }
        if stop_browsers and self._launcher is not None:
            try:
                browser_res = self._launcher.stop_all()
            except Exception:
                pass

        self._direct_profile_ids.clear()

        if self._xray is not None:
            try:
                self._xray.stop()
            except Exception:
                pass

        if self._db is not None:
            try:
                self._db.close()
            except Exception:
                pass
            self._db = None

        return browser_res

    def _try_initialize_vault(self, *, auto_start_xray: bool = True) -> bool:
        """Gatekeeper check + DB/Xray/BrowserLauncher initialization."""
        vault_root_str = str(self._config.get("vault_root") or "").strip()
        mounted, error = self._check_vault_mounted(vault_root_str)
        if not mounted:
            self._vault_mounted = False
            self._vault_error = error
            self._db_closed = False
            self._db = None
            self._xray = None
            self._launcher = None
            return False

        vault_root = Path(vault_root_str)
        try:
            db = VaultDB(vault_root / "vault.db")
            xray = XrayManager(self._xray_exe, vault_root, mihomo_exe=self._mihomo_exe)
            launcher = BrowserLauncher(self._chrome_exe, vault_root)
        except Exception as exc:
            self._vault_mounted = False
            self._vault_error = f"初始化加密卷数据库失败: {exc}"
            self._db = None
            self._xray = None
            self._launcher = None
            return False

        self._db = db
        self._xray = xray
        self._launcher = launcher
        self._vault_mounted = True
        self._vault_error = None
        self._db_closed = False

        bound_entries = self._db.list_all_bound_profiles()
        if auto_start_xray and (self._xray.xray_exe.is_file() or self._xray.mihomo_exe.is_file()):
            self._heal_occupied_bound_ports()
            bound_entries = self._db.list_all_bound_profiles()
            self._xray.start(bound_entries)
        else:
            config = self._xray.build_config(bound_entries)
            self._xray.write_config(config)
            self._xray._inbound_count = len(config["inbounds"])  # noqa: SLF001
            mihomo_config = self._xray.build_mihomo_config(bound_entries)
            if mihomo_config["listeners"]:
                self._xray.write_mihomo_config(mihomo_config)
            self._xray._mihomo_inbound_count = len(mihomo_config["listeners"])  # noqa: SLF001

        if self._mod_manager is not None:
            self._mod_manager.set_writable_mods_dir(self._resolve_user_mods_dir())
            self._mod_manager.set_disabled_mod_ids(self._load_disabled_mod_ids())
            self._mod_manager.discover_and_load()

        self._sync_local_api_from_db()
        self._sync_cloud_scheduler_from_db()

        return True

    def _get_or_init_local_api_settings(self) -> dict[str, Any]:
        """Read or initialize encrypted Local / Remote API & MCP settings inside ``vault.db``."""
        assert self._db is not None
        raw_enabled = self._db.get_setting("local_api_enabled")
        if raw_enabled is None:
            raw_enabled = "0"
            self._db.set_setting("local_api_enabled", raw_enabled)
        enabled = str(raw_enabled).strip().lower() in ("1", "true", "yes", "on")

        raw_port = self._db.get_setting("local_api_port")
        port: int | None = None
        if raw_port is not None:
            try:
                port = validate_local_api_port(raw_port)
            except ValueError:
                port = None
        if port is None:
            used_ports = self._db.get_used_ports()
            port = pick_random_local_api_port(avoid_ports=used_ports)
            self._db.set_setting("local_api_port", str(port))

        api_key = (self._db.get_setting("local_api_key") or "").strip()
        if len(api_key) < 12:
            api_key = generate_api_key()
            self._db.set_setting("local_api_key", api_key)

        raw_host = (self._db.get_setting("local_api_bind_host") or "127.0.0.1").strip()
        try:
            bind_host = validate_bind_host(raw_host)
        except ValueError:
            bind_host = "127.0.0.1"

        raw_remote_web = self._db.get_setting("local_api_remote_web_enabled")
        remote_web_enabled = str(raw_remote_web or "0").strip().lower() in ("1", "true", "yes", "on")

        remote_password_hash = (self._db.get_setting("local_api_remote_password_hash") or "").strip()

        raw_allowlist = (self._db.get_setting("local_api_ip_allowlist") or "").strip()
        try:
            ip_allowlist = normalize_ip_allowlist_text(raw_allowlist)
        except ValueError:
            ip_allowlist = ""

        raw_mcp = self._db.get_setting("local_api_mcp_enabled")
        mcp_enabled = True if raw_mcp is None else str(raw_mcp).strip().lower() in ("1", "true", "yes", "on")

        return {
            "enabled": enabled,
            "port": port,
            "api_key": api_key,
            "host": bind_host,
            "bind_host": bind_host,
            "remote_web_enabled": remote_web_enabled,
            "remote_password_hash": remote_password_hash,
            "has_remote_password": bool(remote_password_hash),
            "ip_allowlist": ip_allowlist,
            "mcp_enabled": mcp_enabled,
        }

    def _sync_local_api_from_db(self) -> None:
        """Start or stop ``self._local_api`` according to encrypted Vault settings."""
        if not self._vault_mounted or self._db is None:
            self._local_api.stop()
            return
        cfg = self._get_or_init_local_api_settings()
        if cfg["enabled"]:
            try:
                self._local_api.start(
                    port=int(cfg["port"]),
                    api_key=str(cfg["api_key"]),
                    host=str(cfg["bind_host"]),
                    remote_web_enabled=bool(cfg["remote_web_enabled"]),
                    remote_password_hash=str(cfg["remote_password_hash"]),
                    ip_allowlist=str(cfg["ip_allowlist"]),
                    mcp_enabled=bool(cfg["mcp_enabled"]),
                )
            except Exception:
                pass
        else:
            self._local_api.stop()

    def _build_local_api_summary(self) -> dict[str, Any]:
        """Build public non-secret status summary of the Local / Remote HTTP API & MCP."""
        srv = self._local_api.status()
        enabled = False
        configured_port = srv.get("port")
        configured_host = srv.get("host") or "127.0.0.1"
        remote_web_enabled = bool(srv.get("remote_web_enabled"))
        has_remote_password = bool(srv.get("has_remote_password"))
        ip_allowlist = str(srv.get("ip_allowlist") or "")
        mcp_enabled = bool(srv.get("mcp_enabled", True))
        if self._vault_mounted and self._db is not None:
            try:
                cfg = self._get_or_init_local_api_settings()
                enabled = bool(cfg["enabled"])
                configured_port = int(cfg["port"])
                configured_host = str(cfg["bind_host"])
                remote_web_enabled = bool(cfg["remote_web_enabled"])
                has_remote_password = bool(cfg["has_remote_password"])
                ip_allowlist = str(cfg["ip_allowlist"])
                mcp_enabled = bool(cfg["mcp_enabled"])
            except Exception:
                pass
        active_port = srv["port"] if srv["running"] else configured_port
        active_host = srv["host"] if srv["running"] else configured_host
        display_host = "127.0.0.1" if active_host in ("0.0.0.0", "::") else active_host
        base_url = f"http://{display_host}:{active_port}" if active_port else ""
        return {
            "enabled": enabled,
            "running": bool(srv["running"]),
            "host": active_host,
            "bind_host": active_host,
            "port": active_port,
            "base_url": base_url,
            "remote_web_enabled": remote_web_enabled,
            "has_remote_password": has_remote_password,
            "ip_allowlist": ip_allowlist,
            "mcp_enabled": mcp_enabled,
            "mcp_url": f"{base_url}/mcp" if (base_url and mcp_enabled) else "",
            "lan_urls": list(srv.get("lan_urls") or []),
            "last_error": srv.get("last_error"),
        }

    def _require_vault(self) -> str | None:
        if self._db_closed and self._db is None:
            return "系统已执行安全退出并关闭数据库连接，请卸载加密卷或点击「重新检测挂载」重新打开。"
        if not self._vault_mounted or self._db is None or self._xray is None or self._launcher is None:
            detail = f"（{self._vault_error}）" if self._vault_error else ""
            return f"加密卷未挂载，操作已拦截{detail}。请先在 VeraCrypt 中挂载加密卷后重试。"
        return None

    def _heal_occupied_bound_ports(self) -> None:
        """Reallocate any bound profile's ``local_port`` occupied by an external process before gateway start."""
        if self._db is None or self._xray is None:
            return
        if self._xray.status().get("running") or self._xray.mihomo_status().get("running"):
            return
        for entry in self._db.list_all_bound_profiles():
            pid_val = entry.get("profile_id")
            port_val = entry.get("local_port")
            if pid_val is None or port_val is None:
                continue
            pid_int = int(pid_val)
            if self._launcher is not None and self._launcher.is_running(pid_int):
                continue
            if not is_port_available(int(port_val), "127.0.0.1"):
                try:
                    new_port = allocate_port(
                        self._db.get_used_ports(),
                        start=self._port_start,
                        end=self._port_end,
                    )
                    self._db.update_profile(pid_int, {"local_port": new_port})
                except Exception:
                    pass

    def _collect_gateway_entries(self, *, keep_profile_id: int | None = None) -> list[dict[str, Any]]:
        """Collect all proxy-bound entries plus active user-confirmed bare-launch entries."""
        assert self._db is not None
        entries = list(self._db.list_all_bound_profiles())
        if not self._direct_profile_ids:
            return entries

        bound_ids = {int(e["profile_id"]) for e in entries if e.get("profile_id") is not None}
        stale_ids: list[int] = []
        for dpid in sorted(self._direct_profile_ids):
            if dpid in bound_ids:
                stale_ids.append(dpid)
                continue
            if (
                keep_profile_id != dpid
                and self._launcher is not None
                and not self._launcher.is_running(dpid)
            ):
                stale_ids.append(dpid)
                continue
            prof = self._db.get_profile(dpid)
            if prof is None or prof.get("node_id") is not None or prof.get("local_port") is None:
                stale_ids.append(dpid)
                continue
            entries.append(
                {
                    "profile_id": dpid,
                    "code": prof["code"],
                    "local_port": int(prof["local_port"]),
                    "protocol": "direct",
                }
            )
        for sid in stale_ids:
            self._direct_profile_ids.discard(sid)
        return entries

    def _sync_xray(self, *, keep_profile_id: int | None = None) -> dict[str, Any]:
        """Regenerate gateway configs and hot-reload Xray (+ on-demand Mihomo) if binary exists."""
        assert self._db is not None and self._xray is not None
        bound_entries = self._collect_gateway_entries(keep_profile_id=keep_profile_id)
        if self._xray.xray_exe.is_file() or self._xray.mihomo_exe.is_file():
            return self._xray.reload(bound_entries)
        config = self._xray.build_config(bound_entries)
        self._xray.write_config(config)
        self._xray._inbound_count = len(config["inbounds"])  # noqa: SLF001
        mihomo_config = self._xray.build_mihomo_config(bound_entries)
        if mihomo_config["listeners"]:
            self._xray.write_mihomo_config(mihomo_config)
        self._xray._mihomo_inbound_count = len(mihomo_config["listeners"])  # noqa: SLF001
        return self._xray.status()

    def _suggest_default_local_vault(self) -> str:
        """Return a safe, writable default local vault path for first-time users."""
        candidate = (self._base_dir / "Vault").resolve()
        _, dangerous = _validate_local_vault_path(str(candidate))
        if not dangerous:
            try:
                if self._base_dir.exists() and os.access(self._base_dir, os.W_OK):
                    return candidate.as_posix()
            except OSError:
                pass
        return (Path.home() / "NebulaVault").resolve().as_posix()

    def _build_system_status(self) -> dict[str, Any]:
        default_vault = str(get_default_config()["vault_root"])
        vault_root_str = str(self._config.get("vault_root") or default_vault)
        chrome_exists = (
            self._launcher.binary_exists()
            if self._launcher is not None
            else resolve_chromium_executable(self._chrome_exe).is_file()
        )
        mihomo_exists = self._mihomo_exe.is_file()
        if self._xray is not None:
            xray_status = self._xray.status()
            mihomo_status = self._xray.mihomo_status()
        else:
            mihomo_status = {
                "running": False,
                "pid": None,
                "config_path": str(Path(vault_root_str) / "mihomo_config.yaml"),
                "inbound_count": 0,
                "binary_exists": mihomo_exists,
                "last_error": None,
            }
            xray_status = {
                "running": False,
                "pid": None,
                "config_path": str(Path(vault_root_str) / "xray_config.json"),
                "inbound_count": 0,
                "binary_exists": self._xray_exe.is_file(),
                "last_error": None,
            }

        subscription_count = 0
        protocol_counts: dict[str, int] = {}
        if self._vault_mounted and self._db is not None:
            try:
                subscription_count = len(self._db.list_subscriptions())
                for node in self._db.list_nodes():
                    proto = str(node.get("protocol") or "vless").strip().lower()
                    protocol_counts[proto] = protocol_counts.get(proto, 0) + 1
            except Exception:
                subscription_count = 0
                protocol_counts = {}

        running_map = self._launcher.get_running_map() if self._launcher is not None else {}
        current_running_ids = set(running_map.keys())
        newly_exited = self._known_running_profiles - current_running_ids
        self._known_running_profiles = current_running_ids
        if newly_exited and self._vault_mounted and self._db is not None:
            for exited_pid in sorted(newly_exited):
                self._maybe_schedule_auto_cloud_sync(exited_pid)
        return {
            "app_version": APP_VERSION,
            "host_os": get_host_os(),
            "host_color_scheme": detect_host_color_scheme(),
            "default_vault_root": default_vault,
            "vault_mounted": self._vault_mounted,
            "vault_root": vault_root_str,
            "vault_error": self._vault_error,
            "default_local_vault": self._suggest_default_local_vault(),
            "db_closed": self._db_closed,
            "chrome_ready": chrome_exists,
            "chrome_exists": chrome_exists,
            "chrome_exe": str(self._chrome_exe),
            "xray_ready": bool(xray_status["binary_exists"]),
            "xray_exists": bool(xray_status["binary_exists"]),
            "xray_exe": str(self._xray_exe),
            "xray_running": bool(xray_status["running"]),
            "xray": xray_status,
            "mihomo_exists": mihomo_exists,
            "mihomo_path": self._mihomo_exe.as_posix(),
            "mihomo_running": bool(mihomo_status["running"]),
            "mihomo": mihomo_status,
            "subscription_count": subscription_count,
            "protocol_counts": protocol_counts,
            "running_browsers_count": len(running_map),
            "running_profile_ids": sorted(running_map.keys()),
            "port_start": self._port_start,
            "port_end": self._port_end,
            "mods_count": self._mod_manager.count_loaded() if self._mod_manager is not None else 0,
            "local_api": self._build_local_api_summary(),
        }

    # ------------------------------------------------------------------
    # System & Vault Gatekeeper IPC
    # ------------------------------------------------------------------

    def get_system_status(self) -> dict[str, Any]:
        """Return vault mount status, binary readiness, Xray/Mihomo status, and running browsers."""
        with self._lock:
            try:
                return _ok(self._build_system_status())
            except Exception as exc:
                return _err(f"获取系统状态失败: {exc}")

    def get_supported_protocols(self) -> dict[str, Any]:
        """Return all supported protocols annotated with local core availability."""
        with self._lock:
            try:
                xray_avail = self._xray_exe.is_file()
                mihomo_avail = self._mihomo_exe.is_file()
                protocols: list[dict[str, Any]] = []
                for spec in SUPPORTED_PROTOCOLS:
                    entry = dict(spec)
                    entry["available"] = (
                        xray_avail if entry.get("engine") == "xray" else mihomo_avail
                    )
                    protocols.append(entry)
                return _ok(protocols)
            except Exception as exc:
                return _err(f"获取支持协议列表失败: {exc}")

    # ------------------------------------------------------------------
    # Network & IP Quality Settings (stored inside encrypted vault.db)
    # ------------------------------------------------------------------

    def _load_network_settings_unlocked(self) -> dict[str, Any]:
        """Read proxy warmup & IP2Location API settings from ``app_settings``."""
        warmup_on = True
        api_key = ""
        if self._vault_mounted and self._db is not None:
            try:
                raw_warmup = self._db.get_setting("proxy_warmup_on_launch")
                if raw_warmup is not None:
                    warmup_on = _normalize_bool_int(raw_warmup, default=1) == 1
                raw_key = self._db.get_setting("ip2location_api_key")
                if raw_key is not None:
                    api_key = str(raw_key).strip()
            except Exception:
                pass
        return {
            "proxy_warmup_on_launch": warmup_on,
            "ip2location_api_key": api_key,
        }

    @staticmethod
    def _sanitize_network_settings(cfg: Mapping[str, Any]) -> dict[str, Any]:
        """Sanitize network settings for UI/API responses (NEVER exposes plaintext API key)."""
        raw_key = str(cfg.get("ip2location_api_key") or "").strip()
        return {
            "proxy_warmup_on_launch": bool(cfg.get("proxy_warmup_on_launch", True)),
            "has_ip2location_api_key": bool(raw_key),
            "ip2location_api_key_masked": _mask_api_key(raw_key),
        }

    def get_network_settings(self) -> dict[str, Any]:
        """Return sanitized network/probe settings (never returns plaintext API keys)."""
        with self._lock:
            try:
                cfg = self._load_network_settings_unlocked()
                return _ok(self._sanitize_network_settings(cfg))
            except Exception as exc:
                return _err(f"读取网络设置失败: {exc}")

    def update_network_settings(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Update ``proxy_warmup_on_launch`` and/or optional ``ip2location_api_key`` in ``app_settings``."""
        if payload is None:
            payload = {}
        if not isinstance(payload, dict):
            return _err("网络设置参数必须为对象")
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                if "proxy_warmup_on_launch" in payload and payload["proxy_warmup_on_launch"] is not None:
                    warmup_bool = _normalize_bool_int(payload["proxy_warmup_on_launch"], default=1) == 1
                    self._db.set_setting("proxy_warmup_on_launch", "1" if warmup_bool else "0")

                if _normalize_bool_int(payload.get("clear_ip2location_api_key"), default=0) == 1:
                    self._db.set_setting("ip2location_api_key", "")
                elif "ip2location_api_key" in payload and payload["ip2location_api_key"] is not None:
                    new_key = str(payload["ip2location_api_key"]).strip()
                    self._db.set_setting("ip2location_api_key", new_key)

                updated = self._load_network_settings_unlocked()
                return _ok(self._sanitize_network_settings(updated))
            except Exception as exc:
                return _err(f"保存网络设置失败: {exc}")

    def set_vault_root(self, path: str) -> dict[str, Any]:
        """Switch ``vault_root``, verify mount/writability, and initialize DB & Xray."""
        with self._lock:
            try:
                target = str(path or "").strip()
                if not target:
                    return _err("加密卷路径不能为空")

                mounted, error = self._check_vault_mounted(target)
                if not mounted:
                    return _err(error or f"目标路径未挂载或不可写: {target}")

                # Tear down previous vault cleanly before switching
                self._teardown_vault_services(stop_browsers=True)
                self._xray = None
                self._launcher = None

                self._config["vault_root"] = target
                self._save_config()

                initialized = self._try_initialize_vault(auto_start_xray=True)
                if not initialized:
                    return _err(self._vault_error or f"无法初始化加密卷: {target}")

                return _ok(self._build_system_status())
            except Exception as exc:
                return _err(f"切换加密卷路径失败: {exc}")

    def init_local_vault(self, path: str) -> dict[str, Any]:
        """Create a safe local vault directory and switch ``vault_root`` to it in one click."""
        with self._lock:
            try:
                target, validation_error = _validate_local_vault_path(path)
                if validation_error or not target:
                    return _err(validation_error or "本地数据目录路径无效")

                target_dir = Path(target)
                try:
                    target_dir.mkdir(parents=True, exist_ok=True)
                except OSError as exc:
                    return _err(f"无法创建本地数据目录 {target}: {exc}")

                return self.set_vault_root(target_dir.resolve().as_posix())
            except Exception as exc:
                return _err(f"初始化本地数据目录失败: {exc}")

    def retry_vault_mount(self) -> dict[str, Any]:
        """Re-check whether the configured ``vault_root`` is mounted and writable."""
        with self._lock:
            try:
                vault_root_str = str(self._config.get("vault_root") or "").strip()
                mounted, error = self._check_vault_mounted(vault_root_str)
                if not mounted:
                    self._teardown_vault_services(stop_browsers=False)
                    self._vault_mounted = False
                    self._vault_error = error
                    self._db_closed = False
                    self._xray = None
                    self._launcher = None
                    return _ok(self._build_system_status())

                if self._db is None or not self._vault_mounted or self._db_closed:
                    self._try_initialize_vault(auto_start_xray=True)
                else:
                    self._vault_error = None

                return _ok(self._build_system_status())
            except Exception as exc:
                return _err(f"重新检测加密卷挂载失败: {exc}")

    # ------------------------------------------------------------------
    # Group CRUD IPC
    # ------------------------------------------------------------------

    def list_groups(self) -> dict[str, Any]:
        """Return all profile groups."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                return _ok(self._db.list_groups())
            except Exception as exc:
                return _err(f"读取分组列表失败: {exc}")

    def create_group(self, name: str, color: str = "#3b82f6") -> dict[str, Any]:
        """Create a new profile group."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                group = self._db.create_group(name, color)
                return _ok(group)
            except sqlite3.IntegrityError:
                return _err(f"分组名称已存在: {str(name or '').strip()}")
            except ValueError as exc:
                return _err(str(exc))
            except Exception as exc:
                return _err(f"创建分组失败: {exc}")

    def update_group(self, group_id: int, name: str, color: str) -> dict[str, Any]:
        """Update an existing group's name and color."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                group = self._db.update_group(int(group_id), name, color)
                return _ok(group)
            except sqlite3.IntegrityError:
                return _err(f"分组名称已存在: {str(name or '').strip()}")
            except ValueError as exc:
                return _err(str(exc))
            except Exception as exc:
                return _err(f"更新分组失败: {exc}")

    def delete_group(self, group_id: int) -> dict[str, Any]:
        """Delete a group and detach its associated profiles."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                gid = int(group_id)
                deleted = self._db.delete_group(gid)
                if not deleted:
                    return _err(f"分组不存在: id={gid}")
                return _ok({"deleted": True, "group_id": gid})
            except Exception as exc:
                return _err(f"删除分组失败: {exc}")

    # ------------------------------------------------------------------
    # Node Group CRUD IPC
    # ------------------------------------------------------------------

    def list_node_groups(self) -> dict[str, Any]:
        """Return all proxy node groups annotated with ``node_count``."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                return _ok(self._db.list_node_groups())
            except Exception as exc:
                return _err(f"读取节点分组列表失败: {exc}")

    def create_node_group(self, name: str, color: str = "#C96442") -> dict[str, Any]:
        """Create a new proxy node group."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                group = self._db.create_node_group(name, color)
                return _ok(group)
            except sqlite3.IntegrityError:
                return _err(f"节点分组名称已存在: {str(name or '').strip()}")
            except ValueError as exc:
                return _err(str(exc))
            except Exception as exc:
                return _err(f"创建节点分组失败: {exc}")

    def update_node_group(self, group_id: int, name: str, color: str = "#C96442") -> dict[str, Any]:
        """Rename or recolor an existing proxy node group."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                group = self._db.update_node_group(int(group_id), name, color)
                return _ok(group)
            except sqlite3.IntegrityError:
                return _err(f"节点分组名称已存在: {str(name or '').strip()}")
            except ValueError as exc:
                return _err(str(exc))
            except Exception as exc:
                return _err(f"更新节点分组失败: {exc}")

    def delete_node_group(self, group_id: int) -> dict[str, Any]:
        """Delete a proxy node group and detach its nodes (nodes are preserved as ungrouped)."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                gid = int(group_id)
                deleted = self._db.delete_node_group(gid)
                if not deleted:
                    return _err(f"节点分组不存在: id={gid}")
                return _ok({"deleted": True, "group_id": gid})
            except Exception as exc:
                return _err(f"删除节点分组失败: {exc}")

    def batch_update_nodes_group(
        self,
        node_ids: list[int],
        group_id: int | None = None,
    ) -> dict[str, Any]:
        """Batch-assign proxy nodes to a node group (or clear group when ``group_id`` is None/empty)."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                raw_gid = _normalize_optional_int(group_id)
                if raw_gid is not None and raw_gid <= 0:
                    raw_gid = None
                ids = [int(nid) for nid in (node_ids or [])]
                updated_count = self._db.batch_update_nodes_group(ids, raw_gid)
                return _ok({"updated": updated_count, "group_id": raw_gid})
            except ValueError as exc:
                return _err(str(exc))
            except Exception as exc:
                return _err(f"批量更新节点分组失败: {exc}")

    # ------------------------------------------------------------------
    # Node CRUD, Multi-Protocol Batch Import & Manual Creation IPC
    # ------------------------------------------------------------------

    @staticmethod
    def _annotate_profile(
        item: dict[str, Any],
        running_map: dict[int, dict[str, Any]],
    ) -> dict[str, Any]:
        run_info = running_map.get(int(item["id"]))
        item["is_running"] = run_info is not None
        item["pid"] = run_info["pid"] if run_info is not None else None
        item.setdefault("node_protocol", None)
        if item.get("node_id") is not None:
            item["node_engine"] = get_node_engine(
                {
                    "protocol": item.get("node_protocol"),
                    "extra_json": item.get("node_extra_json"),
                }
            )
        else:
            item["node_engine"] = None
        return item

    def _create_profiles_for_nodes(
        self,
        nodes: list[dict[str, Any]],
        *,
        group_id: int | None = None,
    ) -> list[dict[str, Any]]:
        assert self._db is not None
        created_profiles: list[dict[str, Any]] = []
        used_ports = self._db.get_used_ports()
        default_plat = "macos" if sys.platform == "darwin" else "windows"
        default_screen = default_screen_resolution_for_platform(default_plat)
        default_dpr = default_dpr_for_platform(default_plat)
        default_scheme = detect_host_color_scheme()
        for idx, node in enumerate(nodes):
            port = allocate_port(
                used_ports,
                start=self._port_start,
                end=self._port_end,
            )
            used_ports.add(port)
            code = self._db.generate_next_code()
            seed = self._db.generate_unique_seed()
            window_size = _WINDOW_SIZE_PRESETS[idx % len(_WINDOW_SIZE_PRESETS)]
            profile = self._db.create_profile(
                {
                    "code": code,
                    "name": node.get("name") or code,
                    "group_id": group_id,
                    "node_id": node["id"],
                    "local_port": port,
                    "fingerprint_seed": seed,
                    "platform": default_plat,
                    "window_size": window_size,
                    "screen_resolution": default_screen,
                    "device_scale_factor": default_dpr,
                    "color_scheme": default_scheme,
                    "refresh_rate": 60,
                    "disable_canvas_audio_noise": 0,
                    "strict_software_raster": 0,
                }
            )
            self._annotate_profile(profile, {})
            created_profiles.append(profile)
        return created_profiles

    def _get_profile_gateway_engine(self, profile: dict[str, Any]) -> str:
        assert self._db is not None
        node_id = profile.get("node_id")
        if node_id is None:
            return "xray"
        node = self._db.get_node(int(node_id))
        if node is None:
            return "xray"
        if get_node_engine(node) == "mihomo":
            return "mihomo"
        relay_id = node.get("relay_node_id")
        if relay_id is not None:
            relay_node = self._db.get_node(int(relay_id))
            if relay_node is not None and get_node_engine(relay_node) == "mihomo":
                return "mihomo"
        return "xray"

    def list_nodes(
        self,
        search: str = "",
        protocol: str = "",
        subscription_id: int | None = None,
        group_id: int | None = None,
        occupancy: str = "all",
    ) -> dict[str, Any]:
        """List proxy nodes with optional search/protocol/subscription/node-group/occupancy filters."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                sub_id = _normalize_optional_int(subscription_id)
                ng_id = _normalize_optional_int(group_id)
                nodes = self._db.list_nodes(
                    search=str(search or ""),
                    protocol=str(protocol or ""),
                    subscription_id=sub_id,
                    group_id=ng_id,
                    occupancy=str(occupancy or "all"),
                )
                name_by_id: dict[int, str] = {
                    int(n["id"]): str(n.get("name") or "")
                    for n in nodes
                    if n.get("id") is not None
                }
                for node in nodes:
                    node["engine"] = get_node_engine(node)
                    node.setdefault("subscription_name", None)
                    node.setdefault("group_id", None)
                    node.setdefault("group_name", None)
                    node.setdefault("group_color", None)
                    node.setdefault("extra_json", "{}")
                    node.setdefault("bound_profile_count", 0)
                    node.setdefault("bound_profiles", [])
                    relay_id = node.get("relay_node_id")
                    if relay_id is None:
                        node.setdefault("relay_node_name", None)
                    elif not node.get("relay_node_name"):
                        rid = int(relay_id)
                        relay_name = name_by_id.get(rid)
                        if relay_name is None:
                            relay_row = self._db.get_node(rid)
                            relay_name = str(relay_row.get("name") or "") if relay_row else None
                            if relay_name is not None:
                                name_by_id[rid] = relay_name
                        node["relay_node_name"] = relay_name
                return _ok(nodes)
            except ValueError as exc:
                return _err(f"无效的节点筛选参数: {exc}")
            except Exception as exc:
                return _err(f"读取节点列表失败: {exc}")

    def import_nodes_batch(
        self,
        text: str,
        auto_create_profiles: bool = False,
        group_id: int | None = None,
        node_group_id: int | None = None,
    ) -> dict[str, Any]:
        """Batch-parse multi-protocol URIs, Base64 subscriptions, Clash YAML, or JSON."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                ng_id = _normalize_optional_int(node_group_id)
                if ng_id is not None and ng_id <= 0:
                    ng_id = None
                parsed_nodes, errors, detected_format = parse_proxy_content(str(text or ""))
                created_nodes: list[dict[str, Any]] = []
                if parsed_nodes:
                    node_dicts = []
                    for node in parsed_nodes:
                        nd = node.to_dict()
                        if ng_id is not None:
                            nd["group_id"] = ng_id
                        node_dicts.append(nd)
                    created_nodes = self._db.bulk_create_nodes(node_dicts)

                protocol_breakdown: dict[str, int] = {}
                for node in created_nodes:
                    node["engine"] = get_node_engine(node)
                    proto = str(node.get("protocol") or "vless").strip().lower()
                    protocol_breakdown[proto] = protocol_breakdown.get(proto, 0) + 1

                created_profiles: list[dict[str, Any]] = []
                xray_status: dict[str, Any] | None = None

                if bool(auto_create_profiles) and created_nodes:
                    gid = _normalize_optional_int(group_id)
                    created_profiles = self._create_profiles_for_nodes(
                        created_nodes,
                        group_id=gid,
                    )
                    xray_status = self._sync_xray()

                return _ok(
                    {
                        "imported_count": len(created_nodes),
                        "nodes": created_nodes,
                        "profiles_created": len(created_profiles),
                        "profiles": created_profiles,
                        "errors": errors,
                        "detected_format": detected_format,
                        "protocol_breakdown": protocol_breakdown,
                        "xray": xray_status,
                    }
                )
            except Exception as exc:
                return _err(f"批量导入节点失败: {exc}")

    def import_vless_batch(
        self,
        text: str,
        auto_create_profiles: bool = False,
        group_id: int | None = None,
        node_group_id: int | None = None,
    ) -> dict[str, Any]:
        """Backwards-compatible alias delegating to :meth:`import_nodes_batch`."""
        return self.import_nodes_batch(
            text,
            auto_create_profiles=auto_create_profiles,
            group_id=group_id,
            node_group_id=node_group_id,
        )

    def create_manual_node(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Manually create a single node (SOCKS5, HTTP, SS, Trojan, HY2, VLESS, etc.)."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                if not isinstance(payload, dict):
                    return _err("节点表单参数必须为对象")
                parsed = build_manual_node(payload)
                node_dict = parsed.to_dict()
                ng_id = _normalize_optional_int(payload.get("node_group_id"))
                if ng_id is not None and ng_id > 0:
                    node_dict["group_id"] = ng_id
                created_node = self._db.create_node(node_dict)
                created_node["engine"] = get_node_engine(created_node)

                created_profile: dict[str, Any] | None = None
                xray_status: dict[str, Any] | None = None
                if bool(payload.get("auto_create_profile")):
                    gid = _normalize_optional_int(payload.get("group_id"))
                    profiles = self._create_profiles_for_nodes(
                        [created_node],
                        group_id=gid,
                    )
                    created_profile = profiles[0] if profiles else None
                    xray_status = self._sync_xray()

                return _ok(
                    {
                        "node": created_node,
                        "profile": created_profile,
                        "xray": xray_status,
                    }
                )
            except (ProxyParseError, ValueError, RuntimeError) as exc:
                return _err(str(exc))
            except Exception as exc:
                return _err(f"手动创建节点失败: {exc}")

    def update_node(self, node_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        """Update node attributes (including ``group_id``, ``relay_node_id``, ``chain_socks_json``)."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                if not isinstance(payload, dict):
                    return _err("节点更新参数必须为对象")
                nid = int(node_id)
                fields = dict(payload)
                if "group_id" in fields:
                    raw_gid = _normalize_optional_int(fields["group_id"])
                    fields["group_id"] = raw_gid if (raw_gid is not None and raw_gid > 0) else None
                if "chain_socks_json" in fields:
                    fields["chain_socks_json"] = _normalize_chain_socks_payload(
                        fields["chain_socks_json"]
                    )
                if "relay_node_id" in fields:
                    raw_relay = fields["relay_node_id"]
                    if raw_relay is None or (isinstance(raw_relay, str) and not raw_relay.strip()):
                        fields["relay_node_id"] = None
                    else:
                        relay_id = int(raw_relay)
                        if relay_id <= 0:
                            fields["relay_node_id"] = None
                        elif relay_id == nid:
                            return _err("节点不能将自身设为前置中转节点 (relay_node_id)")
                        else:
                            fields["relay_node_id"] = relay_id
                updated = self._db.update_node(nid, fields)
                updated["engine"] = get_node_engine(updated)
                if set(fields.keys()) - {"group_id", "name"}:
                    self._sync_xray()
                return _ok(updated)
            except ValueError as exc:
                return _err(str(exc))
            except Exception as exc:
                return _err(f"更新节点失败: {exc}")

    def delete_node(self, node_id: int) -> dict[str, Any]:
        """Delete a proxy node and reload gateway."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                nid = int(node_id)
                deleted = self._db.delete_node(nid)
                if not deleted:
                    return _err(f"节点不存在: id={nid}")
                self._sync_xray()
                return _ok({"deleted": True, "node_id": nid})
            except Exception as exc:
                return _err(f"删除节点失败: {exc}")

    # ------------------------------------------------------------------
    # Subscription Management IPC
    # ------------------------------------------------------------------

    @staticmethod
    def _validate_subscription_url(raw_url: Any) -> tuple[str | None, str | None, str | None]:
        """Validate ``http(s)://`` subscription URL and return ``(url, default_name, error)``."""
        cleaned = str(raw_url or "").strip()
        if not cleaned:
            return None, None, "订阅链接不能为空"
        parsed = urlsplit(cleaned)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            return None, None, "订阅链接必须以 http:// 或 https:// 开头并包含有效主机名"
        default_name = parsed.hostname or parsed.netloc or "未命名订阅"
        return cleaned, default_name, None

    def list_subscriptions(self) -> dict[str, Any]:
        """Return all saved proxy subscriptions."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                return _ok(self._db.list_subscriptions())
            except Exception as exc:
                return _err(f"读取订阅列表失败: {exc}")

    def add_subscription(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Create a subscription record and optionally fetch & sync nodes immediately."""
        if not isinstance(payload, dict):
            return _err("订阅参数必须为对象")

        fetch_now = bool(payload.get("fetch_now", True))

        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                url, default_name, url_err = self._validate_subscription_url(payload.get("url"))
                if url_err or not url:
                    return _err(url_err or "订阅链接无效")

                name = str(payload.get("name") or "").strip() or (default_name or "未命名订阅")
                proxy_port = _normalize_optional_int(payload.get("proxy_port"))
                if proxy_port is not None and not (1 <= proxy_port <= 65535):
                    return _err(f"代理端口号超出有效范围 (1-65535): {proxy_port}")
                auto_create_profiles = _normalize_bool_int(
                    payload.get("auto_create_profiles"), default=0
                )
                default_group_id = _normalize_optional_int(payload.get("default_group_id"))

                created = self._db.create_subscription(
                    {
                        "name": name,
                        "url": url,
                        "proxy_port": proxy_port,
                        "auto_create_profiles": auto_create_profiles,
                        "default_group_id": default_group_id,
                    }
                )
            except sqlite3.IntegrityError:
                return _err(f"该订阅链接已存在: {str(payload.get('url') or '').strip()}")
            except ValueError as exc:
                return _err(str(exc))
            except Exception as exc:
                return _err(f"添加订阅失败: {exc}")

        if not fetch_now:
            return _ok(
                {
                    "subscription": created,
                    "added": 0,
                    "updated": 0,
                    "removed": 0,
                    "profiles_created": 0,
                    "errors": [],
                    "detected_format": "empty",
                    "xray": None,
                    "fetched": False,
                    "fetch_error": None,
                }
            )

        # Fetch outside self._lock via refresh_subscription
        refresh_resp = self.refresh_subscription(
            int(created["id"]),
            proxy_port=created.get("proxy_port"),
        )
        if refresh_resp.get("ok"):
            data = dict(refresh_resp.get("data") or {})
            data.setdefault("subscription", created)
            data["fetched"] = True
            data["fetch_error"] = None
            return _ok(data)

        # Subscription was persisted; return latest record along with fetch_error
        latest_sub = created
        with self._lock:
            if self._db is not None:
                try:
                    fetched_row = self._db.get_subscription(int(created["id"]))
                    if fetched_row is not None:
                        latest_sub = fetched_row
                except Exception:
                    pass
        return _ok(
            {
                "subscription": latest_sub,
                "added": 0,
                "updated": 0,
                "removed": 0,
                "profiles_created": 0,
                "errors": [],
                "detected_format": "empty",
                "xray": None,
                "fetched": False,
                "fetch_error": refresh_resp.get("error") or "首次拉取订阅失败",
            }
        )

    def update_subscription(self, sub_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        """Update editable settings on an existing subscription."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                if not isinstance(payload, dict):
                    return _err("订阅更新参数必须为对象")
                sid = int(sub_id)
                fields = dict(payload)
                if "url" in fields:
                    url, _, url_err = self._validate_subscription_url(fields["url"])
                    if url_err or not url:
                        return _err(url_err or "订阅链接无效")
                    fields["url"] = url
                if "proxy_port" in fields:
                    p_port = _normalize_optional_int(fields["proxy_port"])
                    if p_port is not None and not (1 <= p_port <= 65535):
                        return _err(f"代理端口号超出有效范围 (1-65535): {p_port}")
                    fields["proxy_port"] = p_port
                if "default_group_id" in fields:
                    fields["default_group_id"] = _normalize_optional_int(
                        fields["default_group_id"]
                    )
                if "auto_create_profiles" in fields:
                    fields["auto_create_profiles"] = _normalize_bool_int(
                        fields["auto_create_profiles"], default=0
                    )
                updated = self._db.update_subscription(sid, fields)
                return _ok(updated)
            except sqlite3.IntegrityError:
                return _err("该订阅链接已存在")
            except ValueError as exc:
                return _err(str(exc))
            except Exception as exc:
                return _err(f"更新订阅失败: {exc}")

    def refresh_subscription(
        self,
        sub_id: int,
        proxy_port: int | None = None,
    ) -> dict[str, Any]:
        """Fetch remote subscription outside the lock, incrementally sync nodes, and reload gateway."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._xray is not None
            try:
                sid = int(sub_id)
                sub = self._db.get_subscription(sid)
                if sub is None:
                    return _err(f"订阅不存在: id={sid}")

                explicit_port = _normalize_optional_int(proxy_port)
                effective_proxy_port = (
                    explicit_port if explicit_port is not None else sub.get("proxy_port")
                )
                if effective_proxy_port is not None:
                    effective_proxy_port = int(effective_proxy_port)
                    if not (1 <= effective_proxy_port <= 65535):
                        return _err(f"无效的代理端口: {effective_proxy_port}")
                    bound_entries = self._db.list_all_bound_profiles()
                    xray_st = self._xray.status()
                    mihomo_st = self._xray.mihomo_status()
                    need_mihomo = any(
                        get_entry_engine(e) == "mihomo" for e in bound_entries
                    )
                    need_start = (
                        self._xray.xray_exe.is_file() and not xray_st["running"]
                    ) or (
                        need_mihomo
                        and self._xray.mihomo_exe.is_file()
                        and not mihomo_st["running"]
                    )
                    if need_start:
                        self._xray.start(bound_entries)

                sub_url = str(sub["url"])
            except ValueError as exc:
                return _err(str(exc))
            except Exception as exc:
                return _err(f"准备刷新订阅失败: {exc}")

        # Perform network I/O OUTSIDE self._lock so UI stays responsive
        fetch_res: dict[str, Any] | None = None
        fetch_error: str | None = None
        try:
            fetch_res = fetch_subscription(sub_url, proxy_port=effective_proxy_port)
        except Exception as exc:
            fetch_error = str(exc)

        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                if fetch_error is not None or fetch_res is None:
                    msg = fetch_error or "拉取订阅失败"
                    try:
                        self._db.update_subscription(sid, {"last_error": msg})
                    except Exception:
                        pass
                    return _err(msg)

                sub_latest = self._db.get_subscription(sid)
                if sub_latest is None:
                    return _err(f"订阅不存在: id={sid}")

                sync_res = self._db.sync_subscription_nodes(
                    sid,
                    fetch_res["nodes"],
                    userinfo=fetch_res.get("userinfo"),
                    error=None,
                )

                created_profiles: list[dict[str, Any]] = []
                if bool(sub_latest.get("auto_create_profiles")) and sync_res.get("added_nodes"):
                    created_profiles = self._create_profiles_for_nodes(
                        sync_res["added_nodes"],
                        group_id=sub_latest.get("default_group_id"),
                    )

                xray_status = self._sync_xray()

                return _ok(
                    {
                        "subscription": sync_res["subscription"],
                        "added": sync_res["added"],
                        "updated": sync_res["updated"],
                        "removed": sync_res["removed"],
                        "profiles_created": len(created_profiles),
                        "errors": fetch_res.get("errors") or [],
                        "detected_format": fetch_res.get("format") or "empty",
                        "xray": xray_status,
                    }
                )
            except Exception as exc:
                return _err(f"同步订阅节点失败: {exc}")

    def refresh_all_subscriptions(self, proxy_port: int | None = None) -> dict[str, Any]:
        """Refresh all saved subscriptions with bounded concurrency."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                subs = self._db.list_subscriptions()
                if not subs:
                    return _ok({"total": 0, "succeeded": 0, "failed": 0, "results": []})
                targets = [(int(s["id"]), str(s.get("name") or "")) for s in subs]
            except Exception as exc:
                return _err(f"读取订阅列表失败: {exc}")

        ordered_results: list[dict[str, Any] | None] = [None] * len(targets)
        max_workers = min(4, len(targets))

        def _run_one(idx: int, sid: int, sname: str) -> tuple[int, dict[str, Any]]:
            resp = self.refresh_subscription(sid, proxy_port=proxy_port)
            if resp.get("ok"):
                data = dict(resp.get("data") or {})
                return idx, {
                    "subscription_id": sid,
                    "name": sname,
                    "ok": True,
                    **data,
                    "error": None,
                }
            return idx, {
                "subscription_id": sid,
                "name": sname,
                "ok": False,
                "error": resp.get("error") or "刷新订阅失败",
            }

        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [
                pool.submit(_run_one, idx, sid, sname)
                for idx, (sid, sname) in enumerate(targets)
            ]
            for fut in as_completed(futures):
                idx, item = fut.result()
                ordered_results[idx] = item

        results = [item for item in ordered_results if item is not None]
        succeeded = sum(1 for r in results if r["ok"])
        failed = len(results) - succeeded
        return _ok(
            {
                "total": len(results),
                "succeeded": succeeded,
                "failed": failed,
                "results": results,
            }
        )

    def delete_subscription(
        self,
        sub_id: int,
        delete_nodes: bool = False,
    ) -> dict[str, Any]:
        """Delete a subscription, optionally deleting its nodes and reloading gateway."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                sid = int(sub_id)
                purge_nodes = bool(delete_nodes)
                deleted = self._db.delete_subscription(sid, delete_nodes=purge_nodes)
                if not deleted:
                    return _err(f"订阅不存在: id={sid}")
                xray_status = self._sync_xray() if purge_nodes else None
                return _ok(
                    {
                        "deleted": True,
                        "subscription_id": sid,
                        "delete_nodes": purge_nodes,
                        "xray": xray_status,
                    }
                )
            except Exception as exc:
                return _err(f"删除订阅失败: {exc}")

    # ------------------------------------------------------------------
    # Profile CRUD & Browser Lifecycle IPC
    # ------------------------------------------------------------------

    def get_profile(self, profile_id: int) -> dict[str, Any]:
        """Return a single profile annotated with ``is_running`` and ``pid``."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._launcher is not None
            try:
                pid_num = int(profile_id)
                row = self._db.get_profile(pid_num)
                if row is None:
                    return _err(f"环境不存在: id={pid_num}")
                running_map = self._launcher.get_running_map()
                return _ok(self._annotate_profile(row, running_map))
            except Exception as exc:
                return _err(f"查询环境详情失败: {exc}")

    def list_profiles(
        self,
        group_id: int | None = None,
        search: str = "",
        status: str = "all",
        page: int = 1,
        page_size: int = 50,
    ) -> dict[str, Any]:
        """Return paginated profiles annotated with ``is_running`` and ``pid``."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._launcher is not None
            try:
                gid = _normalize_optional_int(group_id)
                search_str = str(search or "")
                status_norm = str(status or "all").strip().lower()
                if status_norm not in ("all", "running", "stopped"):
                    status_norm = "all"

                safe_page = max(1, int(page or 1))
                safe_size = max(1, min(1000, int(page_size or 50)))
                running_map = self._launcher.get_running_map()

                if status_norm == "all":
                    res = self._db.list_profiles(
                        group_id=gid,
                        search=search_str,
                        page=safe_page,
                        page_size=safe_size,
                    )
                    for item in res["items"]:
                        self._annotate_profile(item, running_map)
                    return _ok(res)

                # For running/stopped filters, collect all matching rows accurately
                all_items: list[dict[str, Any]] = []
                chunk_page = 1
                chunk_size = 1000
                while True:
                    chunk = self._db.list_profiles(
                        group_id=gid,
                        search=search_str,
                        page=chunk_page,
                        page_size=chunk_size,
                    )
                    batch = chunk["items"]
                    all_items.extend(batch)
                    if len(all_items) >= int(chunk["total"]) or not batch:
                        break
                    chunk_page += 1

                want_running = status_norm == "running"
                filtered: list[dict[str, Any]] = []
                for item in all_items:
                    run_info = running_map.get(int(item["id"]))
                    is_run = run_info is not None
                    if is_run == want_running:
                        self._annotate_profile(item, running_map)
                        filtered.append(item)

                total = len(filtered)
                offset = (safe_page - 1) * safe_size
                page_items = filtered[offset : offset + safe_size]
                return _ok(
                    {
                        "items": page_items,
                        "total": total,
                        "page": safe_page,
                        "page_size": safe_size,
                    }
                )
            except Exception as exc:
                return _err(f"读取环境列表失败: {exc}")

    def create_profile(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Create a profile with conflict-free port, unique seed, sequential code, and Xray reload."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                if not isinstance(payload, dict):
                    return _err("环境参数必须为对象")

                data = dict(payload)
                used_ports = self._db.get_used_ports()

                manual_code = str(data.get("code") or "").strip()
                if not manual_code:
                    data["code"] = self._db.generate_next_code()
                else:
                    # Reject manual codes that would mount leftover browser data from a deleted profile
                    profiles_root = (Path(str(self._config["vault_root"])) / "profiles").resolve()
                    manual_dir = (profiles_root / manual_code).resolve()
                    try:
                        manual_dir.relative_to(profiles_root)
                    except ValueError:
                        return _err(f"非法环境编号 (code): {manual_code!r}")
                    if manual_dir.is_dir() and any(manual_dir.iterdir()):
                        return _err(
                            f"环境数据目录 profiles/{manual_code} 已存在历史数据，"
                            "为防止 Cookie/账号串环境已阻止复用该编号"
                        )

                if data.get("fingerprint_seed") in (None, ""):
                    data["fingerprint_seed"] = self._db.generate_unique_seed()

                if data.get("local_port") in (None, ""):
                    data["local_port"] = allocate_port(
                        used_ports,
                        start=self._port_start,
                        end=self._port_end,
                    )
                else:
                    requested_port = int(data["local_port"])
                    if not (1 <= requested_port <= 65535):
                        return _err(f"端口号超出有效范围 (1-65535): {requested_port}")
                    if requested_port in used_ports:
                        return _err(f"本地端口已被其他环境占用: {requested_port}")
                    data["local_port"] = requested_port

                target_plat = str(data.get("platform") or ("macos" if sys.platform == "darwin" else "windows")).strip().lower()
                if data.get("screen_resolution") in (None, ""):
                    data["screen_resolution"] = default_screen_resolution_for_platform(target_plat)
                if data.get("device_scale_factor") in (None, ""):
                    data["device_scale_factor"] = default_dpr_for_platform(target_plat)
                if data.get("color_scheme") in (None, ""):
                    data["color_scheme"] = detect_host_color_scheme()
                if "refresh_rate" not in data:
                    data["refresh_rate"] = 60

                _validate_profile_hardware_fields(data)
                data["disable_canvas_audio_noise"] = _normalize_bool_int(
                    data.get("disable_canvas_audio_noise"),
                    default=0,
                )
                data["strict_software_raster"] = _normalize_bool_int(
                    data.get("strict_software_raster"),
                    default=0,
                )

                created = self._db.create_profile(data)
                self._annotate_profile(created, {})
                self._sync_xray()

                # Optional initial browsing footprint generation on new profile creation
                fp_opt = payload.get("generate_footprint")
                if fp_opt:
                    fp_cfg = dict(fp_opt) if isinstance(fp_opt, dict) else {}
                    vault_root = Path(str(self._config["vault_root"])).resolve()
                    profile_dir = (vault_root / "profiles" / str(created["code"])).resolve()
                    fp_kwargs: dict[str, Any] = {
                        "lang": str(created.get("lang") or "en-US"),
                        "timezone": str(created.get("timezone") or "America/Los_Angeles"),
                        "fingerprint_seed": int(created.get("fingerprint_seed") or 1),
                        "profile_code": str(created.get("code") or ""),
                        "style": str(fp_cfg.get("style") or "general"),
                        "intensity": str(fp_cfg.get("intensity") or "standard"),
                        "days": max(1, min(180, int(fp_cfg.get("days") or 30))),
                        "include_history": bool(fp_cfg.get("include_history", True)),
                        "include_bookmarks": bool(fp_cfg.get("include_bookmarks", True)),
                        "include_shortcuts": bool(fp_cfg.get("include_shortcuts", True)),
                        "mode": str(fp_cfg.get("mode") or "replace"),
                    }
                    if (
                        "show_bookmark_bar" in fp_cfg
                        and fp_cfg.get("show_bookmark_bar") is not None
                        and _callable_accepts_kwarg(generate_browser_footprint, "show_bookmark_bar")
                    ):
                        fp_kwargs["show_bookmark_bar"] = bool(fp_cfg["show_bookmark_bar"])
                    fp_stats = generate_browser_footprint(profile_dir, **fp_kwargs)
                    _sync_profile_locale_prefs(
                        profile_dir,
                        str(created.get("lang") or "en-US"),
                        platform=str(created.get("platform") or target_plat),
                        screen_dims=parse_screen_resolution(created.get("screen_resolution")),
                    )
                    created["footprint"] = fp_stats

                return _ok(created)
            except sqlite3.IntegrityError as exc:
                return _err(f"创建环境发生唯一性冲突: {exc}")
            except (ValueError, RuntimeError) as exc:
                return _err(str(exc))
            except Exception as exc:
                return _err(f"创建环境失败: {exc}")

    def update_profile(self, profile_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        """Update profile configuration and reload Xray when routing fields change."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._launcher is not None
            try:
                if not isinstance(payload, dict):
                    return _err("环境更新参数必须为对象")

                pid_num = int(profile_id)
                existing = self._db.get_profile(pid_num)
                if existing is None:
                    return _err(f"环境不存在: id={pid_num}")

                fields = dict(payload)
                _validate_profile_hardware_fields(fields)
                if "disable_canvas_audio_noise" in fields:
                    fields["disable_canvas_audio_noise"] = _normalize_bool_int(
                        fields["disable_canvas_audio_noise"],
                        default=0,
                    )
                if "strict_software_raster" in fields:
                    fields["strict_software_raster"] = _normalize_bool_int(
                        fields["strict_software_raster"],
                        default=0,
                    )
                new_node_id = (
                    _normalize_optional_int(fields["node_id"])
                    if "node_id" in fields
                    else existing.get("node_id")
                )
                has_port = (
                    _normalize_optional_int(fields["local_port"])
                    if "local_port" in fields
                    else existing.get("local_port")
                )
                if new_node_id is not None and has_port is None:
                    fields["local_port"] = allocate_port(
                        self._db.get_used_ports(),
                        start=self._port_start,
                        end=self._port_end,
                    )

                updated = self._db.update_profile(pid_num, fields)

                raster_changed = bool(updated.get("strict_software_raster")) != bool(
                    existing.get("strict_software_raster")
                )
                if raster_changed and not self._launcher.is_running(pid_num):
                    vault_root = Path(str(self._config["vault_root"])).resolve()
                    prof_dir = (vault_root / "profiles" / str(updated["code"])).resolve()
                    clear_profile_gpu_caches(prof_dir)

                xray_changed = (
                    updated.get("node_id") != existing.get("node_id")
                    or updated.get("local_port") != existing.get("local_port")
                    or updated.get("code") != existing.get("code")
                )
                if xray_changed:
                    self._sync_xray()

                running_map = self._launcher.get_running_map()
                self._annotate_profile(updated, running_map)
                return _ok(updated)
            except sqlite3.IntegrityError as exc:
                return _err(f"更新环境发生唯一性冲突: {exc}")
            except (ValueError, RuntimeError) as exc:
                return _err(str(exc))
            except Exception as exc:
                return _err(f"更新环境失败: {exc}")

    def quick_update_profile_meta(
        self,
        profile_id: int,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Lightweight inline update of ``name`` and/or ``notes`` without restarting gateways."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._launcher is not None
            try:
                if not isinstance(payload, dict):
                    return _err("环境名称/备注更新参数必须为对象")
                pid_num = int(profile_id)
                existing = self._db.get_profile(pid_num)
                if existing is None:
                    return _err(f"环境不存在: id={pid_num}")
                fields: dict[str, Any] = {}
                if "name" in payload:
                    cleaned_name = str(payload.get("name") or "").strip()
                    if not cleaned_name:
                        return _err("环境名称不能为空")
                    fields["name"] = cleaned_name
                if "notes" in payload:
                    fields["notes"] = str(payload.get("notes") or "").strip()
                updated = self._db.update_profile(pid_num, fields) if fields else existing
                running_map = self._launcher.get_running_map()
                self._annotate_profile(updated, running_map)
                return _ok(updated)
            except ValueError as exc:
                return _err(str(exc))
            except Exception as exc:
                return _err(f"更新环境名称/备注失败: {exc}")

    def delete_profile(self, profile_id: int, delete_data_dir: bool = False) -> dict[str, Any]:
        """Stop profile browser if running, delete DB record, reload Xray, and optionally purge data dir."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._launcher is not None
            try:
                pid_num = int(profile_id)
                existing = self._db.get_profile(pid_num)
                if existing is None:
                    return _err(f"环境不存在: id={pid_num}")

                if self._launcher.is_running(pid_num):
                    self._launcher.stop(pid_num)
                self._direct_profile_ids.discard(pid_num)

                deleted = self._db.delete_profile(pid_num)
                if not deleted:
                    return _err(f"删除环境失败: id={pid_num}")

                self._sync_xray()

                data_dir_deleted = False
                if bool(delete_data_dir):
                    profiles_root = (Path(str(self._config["vault_root"])) / "profiles").resolve()
                    target_dir = (profiles_root / str(existing["code"])).resolve()
                    try:
                        target_dir.relative_to(profiles_root)
                    except ValueError:
                        return _err("检测到非法环境目录路径，已阻止删除数据目录")
                    if target_dir != profiles_root and target_dir.exists():
                        shutil.rmtree(target_dir)
                        data_dir_deleted = True

                return _ok(
                    {
                        "deleted": True,
                        "profile_id": pid_num,
                        "code": existing["code"],
                        "data_dir_deleted": data_dir_deleted,
                    }
                )
            except Exception as exc:
                return _err(f"删除环境失败: {exc}")

    def launch_profile(
        self,
        profile_id: int,
        auto_sync_timezone: bool = False,
        allow_direct: bool = False,
    ) -> dict[str, Any]:
        """Ensure Xray gateway is running, optionally sync GeoIP timezone/lang, and launch Chromium."""
        pid_num = int(profile_id)
        is_bare_launch = False
        launch_direct_cli = False
        warmup_port: int | None = None
        warmup_enabled = False
        already_running_before = False
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._xray is not None and self._launcher is not None
            try:
                profile = self._db.get_profile(pid_num)
                if profile is None:
                    return _err(f"环境不存在: id={pid_num}")

                already_running_before = self._launcher.is_running(pid_num)
                warmup_enabled = bool(
                    self._load_network_settings_unlocked().get("proxy_warmup_on_launch", True)
                )

                if profile.get("node_id") is None:
                    if not bool(allow_direct):
                        return _err(f"环境 {profile['code']} 尚未绑定代理节点，禁止直连启动")
                    is_bare_launch = True
                    launch_direct_cli = True
                else:
                    self._direct_profile_ids.discard(pid_num)
                    if profile.get("local_port") is None:
                        return _err(f"环境 {profile['code']} 未分配本地代理端口，禁止直连启动")

                    gateway_engine = self._get_profile_gateway_engine(profile)
                    if gateway_engine == "mihomo":
                        mihomo_status = self._xray.mihomo_status()
                        if not mihomo_status["running"]:
                            if not mihomo_status["binary_exists"]:
                                return _err(
                                    f"未找到 Mihomo 可执行文件 ({self._xray.mihomo_exe})，"
                                    "该节点协议需要 Mihomo 伴随引擎，为防直连泄漏已阻止启动浏览器"
                                )
                            self._heal_occupied_bound_ports()
                            self._xray.start(self._collect_gateway_entries())
                            mihomo_status = self._xray.mihomo_status()
                            if not mihomo_status["running"]:
                                return _err(
                                    "Mihomo 网关启动失败，已阻止启动浏览器: "
                                    f"{mihomo_status.get('last_error') or '未知错误'}"
                                )
                    else:
                        xray_status = self._xray.status()
                        if not xray_status["running"]:
                            if not xray_status["binary_exists"]:
                                return _err(
                                    f"未找到 Xray 可执行文件 ({self._xray.xray_exe})，"
                                    "为防直连泄漏已阻止启动浏览器"
                                )
                            self._heal_occupied_bound_ports()
                            xray_status = self._xray.start(self._collect_gateway_entries())
                            if not xray_status["running"]:
                                return _err(
                                    "Xray 网关启动失败，已阻止启动浏览器: "
                                    f"{xray_status.get('last_error') or '未知错误'}"
                                )
                    latest_prof = self._db.get_profile(pid_num) or profile
                    if latest_prof.get("local_port") is not None:
                        warmup_port = int(latest_prof["local_port"])
            except Exception as exc:
                if is_bare_launch:
                    self._direct_profile_ids.discard(pid_num)
                return _err(f"启动浏览器前校验失败: {exc}")

        probe_meta: dict[str, Any] | None = None
        probe_error: str | None = None
        warmup_meta: dict[str, Any] | None = None
        if bool(auto_sync_timezone) and not is_bare_launch:
            probe_resp = self.probe_profile(pid_num, sync_timezone=True)
            if probe_resp.get("ok"):
                probe_meta = probe_resp.get("data")
            else:
                probe_error = str(probe_resp.get("error") or "时区同步失败")
        elif (
            warmup_enabled
            and not is_bare_launch
            and not already_running_before
            and warmup_port is not None
        ):
            # Pre-warm proxy tunnel OUTSIDE self._lock; failure/timeout NEVER blocks launch
            warmup_meta = warmup_profile_proxy(warmup_port, timeout=PROXY_WARMUP_MAX_TIMEOUT)

        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._launcher is not None
            try:
                refreshed = self._db.get_profile(pid_num)
                if refreshed is None:
                    if is_bare_launch:
                        self._direct_profile_ids.discard(pid_num)
                    return _err(f"环境不存在: id={pid_num}")
                raw_res = (
                    self._launcher.launch(refreshed, direct_mode=True)
                    if launch_direct_cli
                    else self._launcher.launch(refreshed)
                )
                result = dict(raw_res)
                self._db.touch_profile_opened(pid_num)
                if is_bare_launch:
                    result["direct_mode"] = True
                if warmup_meta is not None:
                    result["warmup_ok"] = bool(warmup_meta["warmup_ok"])
                    result["warmup_ms"] = int(warmup_meta["warmup_ms"])
                    if warmup_meta.get("error"):
                        result["warmup_error"] = warmup_meta["error"]
                if bool(auto_sync_timezone) and not is_bare_launch:
                    result["probe_synced"] = probe_meta is not None
                    if probe_meta is not None:
                        result["probe"] = probe_meta
                    if probe_error is not None:
                        result["probe_error"] = probe_error
                    if "warmup_ok" not in result:
                        result["warmup_ok"] = probe_meta is not None
                        result["warmup_ms"] = (
                            int(probe_meta.get("latency_ms") or 0)
                            if probe_meta is not None
                            else 0
                        )
                return _ok(result)
            except FileNotFoundError as exc:
                if is_bare_launch and pid_num in self._direct_profile_ids:
                    self._direct_profile_ids.discard(pid_num)
                    self._sync_xray()
                return _err(str(exc))
            except ValueError as exc:
                if is_bare_launch and pid_num in self._direct_profile_ids:
                    self._direct_profile_ids.discard(pid_num)
                    self._sync_xray()
                return _err(str(exc))
            except Exception as exc:
                if is_bare_launch and pid_num in self._direct_profile_ids:
                    self._direct_profile_ids.discard(pid_num)
                    self._sync_xray()
                return _err(f"启动浏览器失败: {exc}")

    def stop_profile(self, profile_id: int) -> dict[str, Any]:
        """Gracefully close a single running profile browser."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._launcher is not None
            try:
                pid_num = int(profile_id)
                was_running = self._launcher.is_running(pid_num)
                result = self._launcher.stop(pid_num)
                self._known_running_profiles.discard(pid_num)
                if pid_num in self._direct_profile_ids:
                    self._direct_profile_ids.discard(pid_num)
                    self._sync_xray()
                if was_running:
                    self._maybe_schedule_auto_cloud_sync(pid_num)
                return _ok(result)
            except Exception as exc:
                return _err(f"关闭浏览器失败: {exc}")

    # ------------------------------------------------------------------
    # Proxy Exit-IP Probing & Timezone/Lang Sync IPC
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_probe_json(payload: dict[str, Any]) -> dict[str, str]:
        """Normalize responses from Cloudflare ``/meta``, ``ipwho.is``, and ``ip-api.com``."""
        if payload.get("status") == "fail":
            raise ValueError(str(payload.get("message") or "IP 检测接口返回失败"))
        if payload.get("success") is False:
            raise ValueError(str(payload.get("message") or "IP 检测接口返回失败"))

        # Cloudflare speed.cloudflare.com/meta schema:
        # {"clientIp": "...", "country": "US", "region": "Colorado", "city": "Englewood",
        #  "latitude": "...", "longitude": "...", "colo": {"iata": "DEN", ...} | "DEN",
        #  "asn": 7922, "asOrganization": "..."}
        if "clientIp" in payload:
            cf_parsed = _parse_cloudflare_meta_dict(payload)
            if not cf_parsed or not cf_parsed.get("ip"):
                raise ValueError("Cloudflare 检测响应缺少 clientIp 字段")
            return {
                "ip": cf_parsed["ip"],
                "country": cf_parsed["country"],
                "country_code": cf_parsed["country_code"],
                "region": cf_parsed["region"],
                "city": cf_parsed["city"],
                "timezone": cf_parsed["timezone"],
                "cf_colo": cf_parsed["cf_colo"],
                "asn": cf_parsed["asn"],
                "as_org": cf_parsed["as_org"],
                "source": "cloudflare",
            }

        ip = str(payload.get("query") or payload.get("ip") or "").strip()
        country = str(payload.get("country") or "").strip()
        country_code = str(
            payload.get("countryCode") or payload.get("country_code") or ""
        ).strip().upper()
        region = str(payload.get("regionName") or payload.get("region") or "").strip()
        city = str(payload.get("city") or "").strip()

        tz_raw = payload.get("timezone")
        if isinstance(tz_raw, dict):
            tz = str(tz_raw.get("id") or "").strip()
            source = "ipwho.is"
        else:
            tz = str(tz_raw or "").strip()
            source = "ip-api"

        if not tz and country_code:
            tz = resolve_timezone_from_geo(
                country_code=country_code,
                region=region,
                city=city,
                latitude=payload.get("latitude") or payload.get("lat"),
                longitude=payload.get("longitude") or payload.get("lon"),
            )

        if not ip:
            raise ValueError("IP 检测响应缺少出口 IP 字段")

        return {
            "ip": ip,
            "country": country or COUNTRY_NAME_MAP.get(country_code, country_code),
            "country_code": country_code,
            "region": region,
            "city": city,
            "timezone": tz,
            "source": source,
        }

    def probe_profile(
        self,
        profile_id: int,
        sync_timezone: bool = True,
    ) -> dict[str, Any]:
        """Multi-source exit-IP quality probe (Cloudflare + IP2Location.io + ip-api) via local SOCKS5."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._xray is not None

            pid_num = int(profile_id)
            profile = self._db.get_profile(pid_num)
            if profile is None:
                return _err(f"环境不存在: id={pid_num}")

            node_id = profile.get("node_id")
            local_port = profile.get("local_port")
            if node_id is None:
                return _err(f"环境 {profile['code']} 尚未绑定代理节点，无法测速")
            if local_port is None:
                return _err(f"环境 {profile['code']} 未分配本地代理端口，无法测速")

            gateway_engine = self._get_profile_gateway_engine(profile)
            if gateway_engine == "mihomo":
                mihomo_status = self._xray.mihomo_status()
                if self._xray.mihomo_exe.is_file() and not mihomo_status["running"]:
                    self._xray.start(self._db.list_all_bound_profiles())
                    mihomo_status = self._xray.mihomo_status()
                    if not mihomo_status["running"]:
                        return _err(
                            f"Mihomo 网关启动失败: {mihomo_status.get('last_error') or '未知错误'}"
                        )
            else:
                xray_status = self._xray.status()
                if self._xray.xray_exe.is_file() and not xray_status["running"]:
                    xray_status = self._xray.start(self._db.list_all_bound_profiles())
                    if not xray_status["running"]:
                        return _err(
                            f"Xray 网关启动失败: {xray_status.get('last_error') or '未知错误'}"
                        )

            configured_url = str(self._config.get("ip_check_url") or "").strip()
            urls: list[str] = [CLOUDFLARE_META_URL]
            for candidate in (configured_url, FALLBACK_IP_CHECK_URL, FALLBACK_IP_API_URL):
                if candidate and candidate not in urls:
                    urls.append(candidate)

            net_cfg = self._load_network_settings_unlocked()
            ip2loc_api_key = str(net_cfg.get("ip2location_api_key") or "").strip()
            existing_prof_tz = str(profile.get("timezone") or "")
            existing_prof_lang = str(profile.get("lang") or "")
            proxy_url = f"socks5://127.0.0.1:{int(local_port)}"

        # Perform ALL network I/O outside self._lock and STRICTLY via socks5://127.0.0.1:<local_port>
        parsed_result: dict[str, str] | None = None
        cf_data: dict[str, Any] | None = None
        ip2loc_data: dict[str, Any] | None = None
        ipapi_data: dict[str, Any] | None = None
        latency_ms: int = 0
        last_error: str = ""

        try:
            with httpx.Client(
                proxy=proxy_url,
                timeout=12.0,
                follow_redirects=True,
                trust_env=False,
            ) as client:
                # 1. Primary exit-IP + GeoIP probe (Cloudflare /meta with fallback chain)
                for url in urls:
                    try:
                        t0 = time.perf_counter()
                        if "speed.cloudflare.com" in url:
                            resp = client.get(url, headers=CLOUDFLARE_META_HEADERS)
                        else:
                            resp = client.get(url)
                        elapsed_ms = max(1, int(round((time.perf_counter() - t0) * 1000)))
                        resp.raise_for_status()
                        body = resp.json()
                        if not isinstance(body, dict):
                            raise ValueError("检测接口未返回 JSON 对象")
                        candidate_res = self._parse_probe_json(body)
                        if "clientIp" in body and cf_data is None:
                            cf_parsed = _parse_cloudflare_meta_dict(body)
                            if cf_parsed is not None:
                                cf_parsed["cf_latency_ms"] = elapsed_ms
                                cf_data = cf_parsed
                        elif candidate_res.get("source") == "ip-api" and ipapi_data is None:
                            ipapi_data = _parse_ipapi_json(body)

                        if parsed_result is None:
                            parsed_result = candidate_res
                            latency_ms = elapsed_ms
                            if parsed_result.get("timezone"):
                                break
                        elif not parsed_result.get("timezone") and candidate_res.get("timezone"):
                            parsed_result["timezone"] = candidate_res["timezone"]
                            break
                    except Exception as exc:
                        last_error = str(exc)

                # 2. Secondary quality enrichment (IP2Location.io + ip-api.com) strictly via SOCKS5
                if parsed_result is not None:
                    valid_exit_ip = ""
                    try:
                        valid_exit_ip = str(ipaddress.ip_address(parsed_result["ip"]))
                    except ValueError:
                        valid_exit_ip = ""

                    if valid_exit_ip:
                        # 2a. IP2Location.io (optional API key from encrypted app_settings)
                        try:
                            ip2_url = f"{IP2LOCATION_IO_URL}?ip={quote(valid_exit_ip, safe='.:')}&format=json"
                            if ip2loc_api_key:
                                ip2_url = f"{ip2_url}&key={quote(ip2loc_api_key, safe='')}"
                            ip2_resp = client.get(ip2_url, timeout=IP_QUALITY_SECONDARY_TIMEOUT)
                            if getattr(ip2_resp, "status_code", 200) == 200:
                                ip2_body = ip2_resp.json()
                                ip2loc_data = _parse_ip2location_json(ip2_body)
                        except Exception:
                            ip2loc_data = None

                        # 2b. ip-api.com (hosting / proxy / mobile / ISP / org / AS)
                        if ipapi_data is None or (
                            ipapi_data.get("hosting") is None
                            and ipapi_data.get("proxy") is None
                            and ipapi_data.get("mobile") is None
                        ):
                            try:
                                ipapi_url = (
                                    f"http://ip-api.com/json/{quote(valid_exit_ip, safe='.:')}"
                                    f"?fields={IP_API_ENRICHED_FIELDS}"
                                )
                                ipapi_resp = client.get(
                                    ipapi_url, timeout=IP_QUALITY_SECONDARY_TIMEOUT
                                )
                                if getattr(ipapi_resp, "status_code", 200) == 200:
                                    ipapi_body = ipapi_resp.json()
                                    parsed_ipapi = _parse_ipapi_json(ipapi_body)
                                    if parsed_ipapi is not None:
                                        ipapi_data = parsed_ipapi
                            except Exception:
                                pass
        except ImportError as exc:
            return _err(f"缺少 SOCKS5 代理依赖 (请安装 httpx[socks] / socksio): {exc}")
        except Exception as exc:
            msg = str(exc)
            if "socksio" in msg.lower():
                return _err(f"缺少 SOCKS5 代理依赖 (请安装 httpx[socks] / socksio): {msg}")
            last_error = msg

        if parsed_result is None:
            hint = ""
            with self._lock:
                if self._xray is not None and not self._xray.status()["running"]:
                    hint = f"（提示：Xray 网关当前未运行，请确认 bin/{self._xray_exe.name} 已就绪）"
            return _err(f"通过 {proxy_url} 测速/验真失败: {last_error or '请求超时'}{hint}")

        # Merge fallback geo fields from secondary sources if primary missed them
        effective_ip = parsed_result["ip"]
        effective_cc = (
            parsed_result.get("country_code")
            or (ip2loc_data or {}).get("country_code")
            or (ipapi_data or {}).get("country_code")
            or ""
        )
        effective_country = (
            parsed_result.get("country")
            or (ipapi_data or {}).get("country")
            or (ip2loc_data or {}).get("country")
            or COUNTRY_NAME_MAP.get(effective_cc, effective_cc)
        )
        effective_region = (
            parsed_result.get("region")
            or (ipapi_data or {}).get("region")
            or (ip2loc_data or {}).get("region")
            or ""
        )
        effective_city = (
            parsed_result.get("city")
            or (ipapi_data or {}).get("city")
            or (ip2loc_data or {}).get("city")
            or ""
        )
        effective_tz = (
            parsed_result.get("timezone")
            or (ipapi_data or {}).get("timezone")
            or resolve_timezone_from_geo(
                country_code=effective_cc,
                region=effective_region,
                city=effective_city,
            )
        )
        mapped_lang = map_country_to_lang(effective_cc)

        eval_tz = (effective_tz or existing_prof_tz) if bool(sync_timezone) else existing_prof_tz
        eval_lang = mapped_lang if bool(sync_timezone) else existing_prof_lang
        quality = evaluate_ip_quality(
            cf_data,
            ip2loc_data,
            ipapi_data,
            profile_timezone=eval_tz,
            profile_lang=eval_lang,
        )
        # Ensure primary source is represented when fallback-only sources (e.g. ipwho.is) responded
        sources_used = list(quality["sources_used"])
        primary_src = parsed_result.get("source") or ""
        if primary_src and primary_src not in sources_used:
            sources_used.insert(0, primary_src)

        probed_at = datetime.now(timezone.utc).isoformat()
        probe_snapshot: dict[str, Any] = {
            "ip": effective_ip,
            "country": effective_country,
            "country_code": effective_cc,
            "region": effective_region,
            "city": effective_city,
            "timezone": effective_tz or quality["timezone"],
            "latency_ms": latency_ms,
            "cf_colo": quality["cf_colo"],
            "cf_latency_ms": quality["cf_latency_ms"],
            "asn": quality["asn"],
            "as_org": quality["as_org"],
            "isp": quality["isp"],
            "org": quality["org"],
            "usage_type": quality["usage_type"],
            "proxy_type": quality["proxy_type"],
            "fraud_score": quality["fraud_score"],
            "is_proxy": quality["is_proxy"],
            "is_hosting": quality["is_hosting"],
            "is_mobile": quality["is_mobile"],
            "ip_type": quality["ip_type"],
            "risk_level": quality["risk_level"],
            "risk_reasons": quality["risk_reasons"],
            "timezone_match": quality["timezone_match"],
            "lang_match": quality["lang_match"],
            "expected_lang": quality["expected_lang"],
            "sources_used": sources_used,
            "probed_at": probed_at,
        }

        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                self._db.update_node_probe(
                    int(node_id),
                    ip=effective_ip,
                    country=effective_country,
                    city=effective_city,
                    timezone=effective_tz or quality["timezone"],
                    latency_ms=latency_ms,
                    asn=quality["asn"] or None,
                    isp=quality["isp"] or None,
                    usage_type=quality["usage_type"] or None,
                    is_proxy=quality["is_proxy"],
                    is_hosting=quality["is_hosting"],
                    cf_colo=quality["cf_colo"] or None,
                    ip_risk=quality["risk_level"],
                    probe_json=probe_snapshot,
                )

                applied_tz = profile.get("timezone")
                applied_lang = profile.get("lang")
                if bool(sync_timezone):
                    update_fields: dict[str, Any] = {"lang": mapped_lang}
                    if effective_tz:
                        update_fields["timezone"] = effective_tz
                    updated_profile = self._db.update_profile(pid_num, update_fields)
                    applied_tz = updated_profile.get("timezone")
                    applied_lang = updated_profile.get("lang")

                return _ok(
                    {
                        "profile_id": pid_num,
                        "node_id": int(node_id),
                        "ip": effective_ip,
                        "country": effective_country,
                        "country_code": effective_cc,
                        "region": effective_region,
                        "city": effective_city,
                        "timezone": effective_tz or applied_tz,
                        "lang": applied_lang,
                        "latency_ms": latency_ms,
                        "source": primary_src,
                        "synced": bool(sync_timezone),
                        "cf_colo": quality["cf_colo"],
                        "cf_latency_ms": quality["cf_latency_ms"],
                        "asn": quality["asn"],
                        "as_org": quality["as_org"],
                        "isp": quality["isp"],
                        "org": quality["org"],
                        "usage_type": quality["usage_type"],
                        "proxy_type": quality["proxy_type"],
                        "fraud_score": quality["fraud_score"],
                        "is_proxy": quality["is_proxy"],
                        "is_hosting": quality["is_hosting"],
                        "is_mobile": quality["is_mobile"],
                        "ip_type": quality["ip_type"],
                        "risk_level": quality["risk_level"],
                        "risk_reasons": quality["risk_reasons"],
                        "timezone_match": quality["timezone_match"],
                        "lang_match": quality["lang_match"],
                        "expected_lang": quality["expected_lang"],
                        "sources_used": sources_used,
                        "probed_at": probed_at,
                    }
                )
            except Exception as exc:
                return _err(f"保存测速结果失败: {exc}")

    def open_ip2location_in_profile(
        self,
        profile_id: int,
        ip: str = "",
    ) -> dict[str, Any]:
        """Open ``https://www.ip2location.com/demo/<ip>`` strictly inside the isolated profile browser.

        Validates ``ip`` strictly via :func:`ipaddress.ip_address` (preventing URL injection) and
        NEVER opens the host system browser.
        """
        try:
            pid_num = int(profile_id)
        except (TypeError, ValueError):
            return _err(f"无效的环境 ID: {profile_id!r}")

        target_url = ""
        clean_ip = ""
        already_running = False
        cdp_port: int | None = None
        warmup_port: int | None = None
        warmup_enabled = False

        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._xray is not None and self._launcher is not None
            try:
                profile = self._db.get_profile(pid_num)
                if profile is None:
                    return _err(f"环境不存在: id={pid_num}")

                raw_ip = str(ip or "").strip() or str(profile.get("node_last_ip") or "").strip()
                if not raw_ip:
                    return _err("未提供有效的出口 IP，请先执行测速验真后再打开 IP2Location 核验页")
                try:
                    parsed_ip = ipaddress.ip_address(raw_ip)
                except ValueError:
                    return _err(f"无效的 IP 地址，已拒绝打开外部页面: {raw_ip!r}")
                clean_ip = str(parsed_ip)
                target_url = f"{IP2LOCATION_DEMO_URL_BASE}{quote(clean_ip, safe='.:')}"

                if profile.get("node_id") is None:
                    return _err(
                        f"环境 {profile['code']} 尚未绑定代理节点，禁止直连打开 IP2Location 核验页"
                    )
                if profile.get("local_port") is None:
                    return _err(
                        f"环境 {profile['code']} 未分配本地代理端口，禁止直连打开 IP2Location 核验页"
                    )

                gateway_engine = self._get_profile_gateway_engine(profile)
                if gateway_engine == "mihomo":
                    mihomo_status = self._xray.mihomo_status()
                    if not mihomo_status["running"]:
                        if not mihomo_status["binary_exists"]:
                            return _err(
                                f"未找到 Mihomo 可执行文件 ({self._xray.mihomo_exe})，已阻止启动浏览器"
                            )
                        self._heal_occupied_bound_ports()
                        self._xray.start(self._collect_gateway_entries())
                        mihomo_status = self._xray.mihomo_status()
                        if not mihomo_status["running"]:
                            return _err(
                                f"Mihomo 网关启动失败: {mihomo_status.get('last_error') or '未知错误'}"
                            )
                else:
                    xray_status = self._xray.status()
                    if not xray_status["running"]:
                        if not xray_status["binary_exists"]:
                            return _err(
                                f"未找到 Xray 可执行文件 ({self._xray.xray_exe})，已阻止启动浏览器"
                            )
                        self._heal_occupied_bound_ports()
                        xray_status = self._xray.start(self._collect_gateway_entries())
                        if not xray_status["running"]:
                            return _err(
                                f"Xray 网关启动失败: {xray_status.get('last_error') or '未知错误'}"
                            )

                run_info = self._launcher.get_running_info(pid_num)
                already_running = run_info is not None
                if run_info is not None and run_info.get("cdp_port") is not None:
                    cdp_port = int(run_info["cdp_port"])
                warmup_enabled = bool(
                    self._load_network_settings_unlocked().get("proxy_warmup_on_launch", True)
                )
                latest_prof = self._db.get_profile(pid_num) or profile
                if latest_prof.get("local_port") is not None:
                    warmup_port = int(latest_prof["local_port"])
            except Exception as exc:
                return _err(f"准备打开 IP2Location 核验页失败: {exc}")

        # Optional non-blocking proxy warmup outside lock when launching a fresh browser
        if not already_running and warmup_enabled and warmup_port is not None:
            warmup_profile_proxy(warmup_port, timeout=PROXY_WARMUP_MAX_TIMEOUT)

        # If already running with CDP, open a new tab strictly inside that isolated Chromium via loopback CDP
        tab_opened_via_cdp = False
        if already_running and cdp_port is not None:
            try:
                cdp_new_url = f"http://127.0.0.1:{cdp_port}/json/new?{quote(target_url, safe='')}"
                with httpx.Client(trust_env=False, timeout=2.5) as cdp_client:
                    r_cdp = cdp_client.put(cdp_new_url)
                    if r_cdp.status_code >= 400:
                        r_cdp = cdp_client.get(cdp_new_url)
                    tab_opened_via_cdp = 200 <= r_cdp.status_code < 300
            except Exception:
                tab_opened_via_cdp = False

        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._launcher is not None
            try:
                refreshed = self._db.get_profile(pid_num)
                if refreshed is None:
                    return _err(f"环境不存在: id={pid_num}")

                if already_running and not tab_opened_via_cdp:
                    # Delegate URL directly to the running isolated profile via Chromium's
                    # --user-data-dir ProcessSingleton (NEVER opens the host browser)
                    exe_path = self._launcher.resolve_executable()
                    if exe_path.is_file():
                        try:
                            args = self._launcher.build_launch_args(
                                refreshed, start_url=target_url
                            )
                            popen_kw: dict[str, Any] = {
                                "cwd": str(exe_path.parent),
                                "stdout": subprocess.DEVNULL,
                                "stderr": subprocess.DEVNULL,
                            }
                            if os.name != "nt":
                                popen_kw["start_new_session"] = True
                            subprocess.Popen(args, **popen_kw)
                        except Exception:
                            pass

                raw_res = self._launcher.launch(refreshed, start_url=target_url)
                result = dict(raw_res)
                self._db.touch_profile_opened(pid_num)
                result["ip"] = clean_ip
                result["url"] = target_url
                result["opened_in_profile"] = True
                return _ok(result)
            except (FileNotFoundError, ValueError, RuntimeError) as exc:
                return _err(str(exc))
            except Exception as exc:
                return _err(f"在隔离环境中打开 IP2Location 失败: {exc}")

    def probe_all_profiles(self, sync_timezone: bool = True) -> dict[str, Any]:
        """Probe all bound profiles with bounded concurrency and optionally sync timezone/lang."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._xray is not None

            bound = self._db.list_all_bound_profiles()
            if not bound:
                return _ok({"total": 0, "succeeded": 0, "failed": 0, "results": []})

            xray_status = self._xray.status()
            if self._xray.xray_exe.is_file() and not xray_status["running"]:
                xray_status = self._xray.start(bound)
                if not xray_status["running"]:
                    return _err(
                        f"Xray 网关启动失败: {xray_status.get('last_error') or '未知错误'}"
                    )

            targets = [
                (int(entry.get("profile_id") or entry["id"]), str(entry.get("code") or ""))
                for entry in bound
            ]

        ordered_results: list[dict[str, Any] | None] = [None] * len(targets)
        max_workers = min(8, len(targets))

        def _run_one(idx: int, pid: int, code: str) -> tuple[int, dict[str, Any]]:
            resp = self.probe_profile(pid, sync_timezone=sync_timezone)
            if resp.get("ok"):
                data = dict(resp.get("data") or {})
                return idx, {
                    "profile_id": pid,
                    "code": code,
                    "ok": True,
                    **data,
                    "error": None,
                }
            return idx, {
                "profile_id": pid,
                "code": code,
                "ok": False,
                "error": resp.get("error") or "测速失败",
            }

        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [
                pool.submit(_run_one, idx, pid, code)
                for idx, (pid, code) in enumerate(targets)
            ]
            for fut in as_completed(futures):
                idx, item = fut.result()
                ordered_results[idx] = item

        results = [item for item in ordered_results if item is not None]
        succeeded = sum(1 for r in results if r["ok"])
        failed = len(results) - succeeded
        return _ok(
            {
                "total": len(results),
                "succeeded": succeeded,
                "failed": failed,
                "results": results,
            }
        )

    # ------------------------------------------------------------------
    # Xray Reload, Access Logs, Backup, and Safe Shutdown IPC
    # ------------------------------------------------------------------

    def reload_xray(self) -> dict[str, Any]:
        """Regenerate ``xray_config.json`` and restart Xray cleanly."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._xray is not None
            try:
                bound = self._collect_gateway_entries()
                status = self._xray.reload(bound)
                need_mihomo = any(get_entry_engine(e) == "mihomo" for e in bound)
                if not status["running"]:
                    return _err(status.get("last_error") or "Xray 启动失败")
                if need_mihomo and not status.get("mihomo", {}).get("running"):
                    mihomo_err = status.get("mihomo", {}).get("last_error") or "Mihomo 启动失败"
                    return _err(mihomo_err)
                return _ok(status)
            except Exception as exc:
                return _err(f"热重载 Xray 失败: {exc}")

    def get_access_logs(
        self,
        profile_code: str = "",
        keyword: str = "",
        limit: int = 200,
    ) -> dict[str, Any]:
        """Read and filter ``xray_access.log`` entries."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._xray is not None
            try:
                entries = self._xray.read_access_logs(
                    profile_code=str(profile_code or ""),
                    keyword=str(keyword or ""),
                    limit=max(1, int(limit or 200)),
                )
                return _ok(entries)
            except Exception as exc:
                return _err(f"读取访问日志失败: {exc}")

    def backup_vault(self) -> dict[str, Any]:
        """Create a timestamped online SQLite snapshot inside ``{vault_root}/backups/``."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                backup_dir = Path(str(self._config["vault_root"])) / "backups"
                dest = backup_dir / f"vault_backup_{timestamp}.db"
                backup_path = self._db.backup_to(dest)
                mod_backups = (
                    self._mod_manager.on_backup(backup_dir)
                    if self._mod_manager is not None
                    else []
                )
                return _ok(
                    {
                        "backup_path": backup_path,
                        "filename": Path(backup_path).name,
                        "mod_backups": mod_backups,
                    }
                )
            except Exception as exc:
                return _err(f"备份数据库失败: {exc}")

    def safe_shutdown_all(self) -> dict[str, Any]:
        """Gracefully close all browsers, stop Xray, close SQLite DB, and remind user to dismount VeraCrypt."""
        with self._lock:
            try:
                browser_res = self._teardown_vault_services(stop_browsers=True)
                self._vault_mounted = False
                self._db_closed = True
                self._xray = None
                self._launcher = None
                default_vault = str(get_default_config()["vault_root"])
                vault_root_str = str(self._config.get("vault_root") or default_vault)
                self._vault_error = "已执行安全退出并关闭加密卷连接，如需继续使用请重新挂载并点击「重新检测挂载」。"
                if get_host_os() == "macos":
                    reminder = (
                        f"全部浏览器进程、Xray 网关与数据库连接已安全关闭，"
                        f"请立即在 VeraCrypt 或访达 (Finder) 中推出加密卷 ({vault_root_str})。"
                    )
                else:
                    reminder = (
                        f"全部浏览器进程、Xray 网关与数据库连接已安全关闭，"
                        f"请立即在 VeraCrypt 中卸载加密卷 ({vault_root_str})。"
                    )
                return _ok(
                    {
                        "closed_browsers": int(browser_res.get("stopped_count", 0)),
                        "forced_browsers": int(browser_res.get("forced_count", 0)),
                        "xray_stopped": True,
                        "db_closed": True,
                        "vault_root": vault_root_str,
                        "reminder": reminder,
                        "message": reminder,
                    }
                )
            except Exception as exc:
                return _err(f"安全退出失败: {exc}")

    # ------------------------------------------------------------------
    # Pluggable Mod System IPC
    # ------------------------------------------------------------------

    def list_mods(self) -> dict[str, Any]:
        """Return metadata and readiness status of all discovered Mods."""
        with self._lock:
            if self._mod_manager is None:
                return _ok([])
            try:
                return _ok(self._mod_manager.list_mods())
            except Exception as exc:
                return _err(f"读取 Mod 列表失败: {exc}")

    def reload_mods(self) -> dict[str, Any]:
        """Re-scan ``mods/`` directories and reload all Mod backends cleanly."""
        with self._lock:
            if self._mod_manager is None:
                return _ok([])
            try:
                return _ok(self._mod_manager.discover_and_load())
            except Exception as exc:
                return _err(f"重载 Mod 失败: {exc}")

    def get_mod_ui(self, mod_id: str) -> dict[str, Any]:
        """Return a Mod's offline HTML/JS/CSS bundle over IPC (zero HTTP)."""
        with self._lock:
            if self._mod_manager is None:
                return _err("Mod 宿主未初始化")
            try:
                return _ok(self._mod_manager.get_ui_bundle(mod_id))
            except (ModError, ModPermissionError) as exc:
                return _err(str(exc))
            except Exception as exc:
                return _err(f"读取 Mod 界面失败: {exc}")

    def invoke_mod(
        self,
        mod_id: str,
        action: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Invoke a named action on a loaded Mod (enforcing Vault Gatekeeper)."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            if self._mod_manager is None:
                return _err("Mod 宿主未初始化")
            mod_manager = self._mod_manager

        try:
            result = mod_manager.invoke(mod_id, action, payload)
            return _ok(result)
        except (ModError, ModPermissionError, ValueError) as exc:
            return _err(str(exc))
        except Exception as exc:
            return _err(f"Mod 执行失败 ({mod_id}.{action}): {exc}")

    def get_mod_profile_columns(
        self,
        profile_ids: list[int] | None = None,
    ) -> dict[str, Any]:
        """Collect externalized main-table column cells from all loaded Mods."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            if self._mod_manager is None:
                return _ok({})
            assert self._db is not None
            mod_manager = self._mod_manager
            if isinstance(profile_ids, list):
                ids = [int(pid) for pid in profile_ids if pid not in (None, "")]
            else:
                res = self._db.list_profiles(page=1, page_size=1000)
                ids = [int(item["id"]) for item in (res.get("items") or [])]
        try:
            return _ok(mod_manager.collect_profile_columns(ids))
        except Exception as exc:
            return _err(f"收集 Mod 外置列失败: {exc}")

    # ------------------------------------------------------------------
    # On-Demand Loopback Local HTTP API IPC & Automation Helpers
    # ------------------------------------------------------------------

    def get_local_api_config(self) -> dict[str, Any]:
        """Return full Local HTTP API configuration (including API Key) for UI settings."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            try:
                cfg = self._get_or_init_local_api_settings()
                summary = self._build_local_api_summary()
                summary["api_key"] = cfg["api_key"]
                return _ok(summary)
            except Exception as exc:
                return _err(f"读取 Local API 配置失败: {exc}")

    def configure_local_api(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Enable/disable Local/Remote HTTP API & MCP, change bind host/port, password, allowlist, or key."""
        data = dict(payload or {})
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                current = self._get_or_init_local_api_settings()
                new_enabled = (
                    bool(data["enabled"])
                    if "enabled" in data and data["enabled"] is not None
                    else bool(current["enabled"])
                )

                if data.get("randomize_port"):
                    new_port = pick_random_local_api_port(avoid_ports=self._db.get_used_ports())
                elif "port" in data and data["port"] is not None and str(data["port"]).strip() != "":
                    new_port = validate_local_api_port(data["port"])
                    if new_port in self._db.get_used_ports():
                        return _err(f"端口 {new_port} 已被某个环境的本地 SOCKS5 代理占用，请更换其他端口")
                else:
                    new_port = int(current["port"])

                if data.get("rotate_key"):
                    new_key = generate_api_key()
                elif "api_key" in data and data["api_key"] is not None and str(data["api_key"]).strip() != "":
                    new_key = str(data["api_key"]).strip()
                    if len(new_key) < 12:
                        return _err("API Key 长度不能少于 12 个字符")
                else:
                    new_key = str(current["api_key"])

                raw_host = data.get("bind_host", data.get("host"))
                if raw_host is not None and str(raw_host).strip() != "":
                    new_host = validate_bind_host(raw_host)
                else:
                    new_host = str(current["bind_host"])

                new_remote_web = (
                    bool(data["remote_web_enabled"])
                    if "remote_web_enabled" in data and data["remote_web_enabled"] is not None
                    else bool(current["remote_web_enabled"])
                )

                new_mcp_enabled = (
                    bool(data["mcp_enabled"])
                    if "mcp_enabled" in data and data["mcp_enabled"] is not None
                    else bool(current["mcp_enabled"])
                )

                if "ip_allowlist" in data and data["ip_allowlist"] is not None:
                    new_allowlist = normalize_ip_allowlist_text(data["ip_allowlist"])
                else:
                    new_allowlist = str(current["ip_allowlist"])

                new_pw_hash = str(current["remote_password_hash"])
                if data.get("clear_remote_password"):
                    new_pw_hash = ""
                elif "remote_password" in data and data["remote_password"] is not None and str(data["remote_password"]) != "":
                    new_pw_hash = hash_remote_password(str(data["remote_password"]))

                if new_enabled:
                    self._local_api.start(
                        port=new_port,
                        api_key=new_key,
                        host=new_host,
                        remote_web_enabled=new_remote_web,
                        remote_password_hash=new_pw_hash,
                        ip_allowlist=new_allowlist,
                        mcp_enabled=new_mcp_enabled,
                    )
                else:
                    self._local_api.stop()

                self._db.set_setting("local_api_enabled", "1" if new_enabled else "0")
                self._db.set_setting("local_api_port", str(new_port))
                self._db.set_setting("local_api_key", new_key)
                self._db.set_setting("local_api_bind_host", new_host)
                self._db.set_setting("local_api_remote_web_enabled", "1" if new_remote_web else "0")
                self._db.set_setting("local_api_remote_password_hash", new_pw_hash)
                self._db.set_setting("local_api_ip_allowlist", new_allowlist)
                self._db.set_setting("local_api_mcp_enabled", "1" if new_mcp_enabled else "0")

                summary = self._build_local_api_summary()
                summary["api_key"] = new_key
                return _ok(summary)
            except (ValueError, RuntimeError) as exc:
                return _err(str(exc))
            except Exception as exc:
                return _err(f"更新 Local API 配置失败: {exc}")

    def get_mcp_client_configs(self) -> dict[str, Any]:
        """Return ready-to-paste MCP client JSON snippets for Antigravity, Claude Desktop, and Cursor."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            try:
                cfg = self._get_or_init_local_api_settings()
                summary = self._build_local_api_summary()
                if __package__ in (None, ""):
                    from mcp_server import build_client_config_snippets
                else:
                    from .mcp_server import build_client_config_snippets

                if getattr(sys, "frozen", False):
                    exec_cmd = [str(Path(sys.executable).resolve()), "--mcp"]
                else:
                    exec_cmd = [sys.executable, "-m", "PrivateBrowserManager.mcp_server", "--stdio"]

                port = int(summary.get("port") or cfg["port"])
                http_endpoint = f"http://127.0.0.1:{port}/mcp"
                snippets = build_client_config_snippets(
                    executable_cmd=exec_cmd,
                    http_endpoint=http_endpoint,
                    api_key=str(cfg["api_key"]),
                )
                return _ok(
                    {
                        "mcp_enabled": bool(summary.get("mcp_enabled", True)),
                        "api_enabled": bool(summary.get("enabled", False)),
                        "api_running": bool(summary.get("running", False)),
                        "http_endpoint": http_endpoint,
                        "stdio_command": exec_cmd,
                        "lan_mcp_urls": [f"{u}/mcp" for u in (summary.get("lan_urls") or [])],
                        "snippets": snippets,
                    }
                )
            except Exception as exc:
                return _err(f"生成 MCP 客户端配置失败: {exc}")

    def resolve_profile_identifier(self, ident: int | str) -> dict[str, Any]:
        """Resolve either a numeric profile ``id`` or string ``code`` (e.g. ``'ACC-001'``)."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._launcher is not None
            raw = str(ident or "").strip()
            if not raw:
                return _err("环境标识不能为空")
            row: dict[str, Any] | None = None
            if raw.isdigit():
                row = self._db.get_profile(int(raw))
            if row is None:
                row = self._db.get_profile_by_code(raw)
            if row is None:
                return _err(f"环境不存在: {raw}")
            running_map = self._launcher.get_running_map()
            return _ok(self._annotate_profile(row, running_map))

    def open_profile_for_api(
        self,
        ident: int | str,
        *,
        cdp: bool = True,
        headless: bool = False,
        start_url: str | None = None,
        auto_sync_timezone: bool = False,
        allow_direct: bool = False,
        restart_for_cdp: bool = False,
    ) -> dict[str, Any]:
        """Launch or attach to a profile via Local HTTP API and return CDP / proxy endpoints."""
        resolved = self.resolve_profile_identifier(ident)
        if not resolved.get("ok"):
            return resolved
        pid_num = int(resolved["data"]["id"])

        is_bare_launch = False
        launch_direct_cli = False
        warmup_port: int | None = None
        warmup_enabled = False
        already_running_before = False
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._xray is not None and self._launcher is not None
            try:
                profile = self._db.get_profile(pid_num)
                if profile is None:
                    return _err(f"环境不存在: id={pid_num}")

                already_running_before = self._launcher.is_running(pid_num)
                warmup_enabled = bool(
                    self._load_network_settings_unlocked().get("proxy_warmup_on_launch", True)
                )

                if profile.get("node_id") is None:
                    if not bool(allow_direct):
                        return _err(
                            f"环境 {profile['code']} 尚未绑定代理节点，禁止直连启动（如需裸启动请传 allow_direct=true）"
                        )
                    is_bare_launch = True
                    launch_direct_cli = True
                else:
                    self._direct_profile_ids.discard(pid_num)
                    if profile.get("local_port") is None:
                        return _err(f"环境 {profile['code']} 未分配本地代理端口，禁止直连启动")

                    gateway_engine = self._get_profile_gateway_engine(profile)
                    if gateway_engine == "mihomo":
                        mihomo_status = self._xray.mihomo_status()
                        if not mihomo_status["running"]:
                            if not mihomo_status["binary_exists"]:
                                return _err(
                                    f"未找到 Mihomo 可执行文件 ({self._xray.mihomo_exe})，已阻止启动浏览器"
                                )
                            self._heal_occupied_bound_ports()
                            self._xray.start(self._collect_gateway_entries())
                            mihomo_status = self._xray.mihomo_status()
                            if not mihomo_status["running"]:
                                return _err(
                                    f"Mihomo 网关启动失败: {mihomo_status.get('last_error') or '未知错误'}"
                                )
                    else:
                        xray_status = self._xray.status()
                        if not xray_status["running"]:
                            if not xray_status["binary_exists"]:
                                return _err(
                                    f"未找到 Xray 可执行文件 ({self._xray.xray_exe})，已阻止启动浏览器"
                                )
                            self._heal_occupied_bound_ports()
                            xray_status = self._xray.start(self._collect_gateway_entries())
                            if not xray_status["running"]:
                                return _err(
                                    f"Xray 网关启动失败: {xray_status.get('last_error') or '未知错误'}"
                                )
                    latest_prof = self._db.get_profile(pid_num) or profile
                    if latest_prof.get("local_port") is not None:
                        warmup_port = int(latest_prof["local_port"])
            except Exception as exc:
                if is_bare_launch:
                    self._direct_profile_ids.discard(pid_num)
                return _err(f"启动浏览器前校验失败: {exc}")

        probe_meta: dict[str, Any] | None = None
        probe_error: str | None = None
        warmup_meta: dict[str, Any] | None = None
        if bool(auto_sync_timezone) and not is_bare_launch:
            probe_resp = self.probe_profile(pid_num, sync_timezone=True)
            if probe_resp.get("ok"):
                probe_meta = probe_resp.get("data")
            else:
                probe_error = str(probe_resp.get("error") or "时区同步失败")
        elif (
            warmup_enabled
            and not is_bare_launch
            and not already_running_before
            and warmup_port is not None
        ):
            warmup_meta = warmup_profile_proxy(warmup_port, timeout=PROXY_WARMUP_MAX_TIMEOUT)

        launcher_ref: BrowserLauncher | None = None
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._launcher is not None
            launcher_ref = self._launcher
            try:
                refreshed = self._db.get_profile(pid_num)
                if refreshed is None:
                    if is_bare_launch:
                        self._direct_profile_ids.discard(pid_num)
                    return _err(f"环境不存在: id={pid_num}")
                raw_res = self._launcher.launch_automation(
                    refreshed,
                    cdp=bool(cdp),
                    headless=bool(headless),
                    start_url=start_url,
                    direct_mode=launch_direct_cli,
                    restart_for_cdp=bool(restart_for_cdp),
                )
                result = dict(raw_res)
                self._db.touch_profile_opened(pid_num)
                result["direct_mode"] = bool(is_bare_launch)
                if warmup_meta is not None:
                    result["warmup_ok"] = bool(warmup_meta["warmup_ok"])
                    result["warmup_ms"] = int(warmup_meta["warmup_ms"])
                    if warmup_meta.get("error"):
                        result["warmup_error"] = warmup_meta["error"]
                if not launch_direct_cli and refreshed.get("local_port") is not None:
                    result["local_proxy"] = f"socks5://127.0.0.1:{int(refreshed['local_port'])}"
                else:
                    result["local_proxy"] = ""
                wd = self._launcher.resolve_webdriver()
                result["webdriver_path"] = str(wd) if wd is not None else ""
                if bool(auto_sync_timezone) and not is_bare_launch:
                    result["probe_synced"] = probe_meta is not None
                    if probe_meta is not None:
                        result["probe"] = probe_meta
                    if probe_error is not None:
                        result["probe_error"] = probe_error
                    if "warmup_ok" not in result:
                        result["warmup_ok"] = probe_meta is not None
                        result["warmup_ms"] = (
                            int(probe_meta.get("latency_ms") or 0)
                            if probe_meta is not None
                            else 0
                        )
            except (FileNotFoundError, ValueError, RuntimeError) as exc:
                if is_bare_launch and pid_num in self._direct_profile_ids:
                    self._direct_profile_ids.discard(pid_num)
                    self._sync_xray()
                return _err(str(exc))
            except Exception as exc:
                if is_bare_launch and pid_num in self._direct_profile_ids:
                    self._direct_profile_ids.discard(pid_num)
                    self._sync_xray()
                return _err(f"启动浏览器失败: {exc}")

        # Query DevTools /json/version outside self._lock so UI stays responsive
        cdp_port = result.get("cdp_port")
        if cdp_port is not None and launcher_ref is not None:
            result["http_endpoint"] = f"http://127.0.0.1:{int(cdp_port)}"
            cdp_meta = launcher_ref.query_cdp_version(int(cdp_port), timeout=5.0)
            result["ws_endpoint"] = cdp_meta.get("ws_endpoint", "")
            if cdp_meta.get("browser_version"):
                result["browser_version"] = cdp_meta["browser_version"]

        return _ok(result)

    # ------------------------------------------------------------------
    # Single-Profile Export / Import / Clipboard Transfer IPC
    # ------------------------------------------------------------------

    def _find_matching_node(self, node_payload: dict[str, Any] | None) -> dict[str, Any] | None:
        """Find an existing proxy node matching an imported portable node payload."""
        if not isinstance(node_payload, dict) or self._db is None:
            return None
        proto = str(node_payload.get("protocol") or "vless").strip().lower()
        host = str(node_payload.get("host") or "").strip().lower()
        try:
            port = int(node_payload.get("port") or 0)
        except (TypeError, ValueError):
            return None
        if not host or port <= 0:
            return None
        raw_uri = str(node_payload.get("raw_uri") or "").strip()
        uuid_val = str(node_payload.get("uuid") or "").strip()
        for existing in self._db.list_nodes():
            e_proto = str(existing.get("protocol") or "vless").strip().lower()
            e_host = str(existing.get("host") or "").strip().lower()
            e_port = int(existing.get("port") or 0)
            if e_proto != proto or e_host != host or e_port != port:
                continue
            if raw_uri and str(existing.get("raw_uri") or "").strip() == raw_uri:
                return existing
            if uuid_val and str(existing.get("uuid") or "").strip() == uuid_val:
                return existing
        return None

    def _has_seed_conflict(self, seed_val: Any) -> bool:
        if seed_val in (None, "") or self._db is None:
            return False
        try:
            target = int(seed_val)
        except (TypeError, ValueError):
            return False
        page = 1
        while True:
            chunk = self._db.list_profiles(page=page, page_size=1000)
            items = chunk.get("items") or []
            for item in items:
                if item.get("fingerprint_seed") is not None and int(item["fingerprint_seed"]) == target:
                    return True
            if not items or page * 1000 >= int(chunk.get("total") or 0):
                break
            page += 1
        return False

    def export_profile_file(
        self,
        profile_id: int,
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Export a single profile to a portable ``.nebula`` / ``.nebula-profile`` / ``.zip`` package."""
        opts = dict(options or {})
        include_node = bool(opts.get("include_node", True))
        include_cookies = bool(opts.get("include_cookies", True))
        include_user_data = bool(opts.get("include_user_data", True))
        password = str(opts.get("password") or "")
        raw_out = str(opts.get("output_path") or "").strip()

        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._launcher is not None
            pid_num = int(profile_id)
            profile = self._db.get_profile(pid_num)
            if profile is None:
                return _err(f"环境不存在: id={pid_num}")
            if (include_cookies or include_user_data) and self._launcher.is_running(pid_num):
                return _err(
                    f"环境 {profile['code']} 正在运行中，请先关闭浏览器窗口后再导出（避免 Cookie / 历史数据库被锁定）"
                )
            node = self._db.get_node(int(profile["node_id"])) if (include_node and profile.get("node_id") is not None) else None
            vault_root = Path(str(self._config["vault_root"])).resolve()
            profile_dir = (vault_root / "profiles" / str(profile["code"])).resolve()
            chrome_bin = resolve_chromium_executable(self._chrome_exe)
            chrome_ready = chrome_bin.is_file()

        if not raw_out:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            out_path = (vault_root / "exports" / f"{profile['code']}_{ts}.nebula").resolve()
        else:
            out_path = Path(raw_out).expanduser().resolve()

        warnings: list[str] = []
        if profile.get("refresh_rate") in (None, ""):
            warnings.append(
                "该环境未设置固定刷新率 (refresh_rate)，跨机迁移到高刷屏时可能出现帧率差异，建议在环境设置中固定为 60 Hz"
            )
        effective_chrome: Path | None = chrome_bin if chrome_ready else None
        if include_cookies and not chrome_ready and profile_dir.is_dir():
            warnings.append("未找到 Chromium 内核，已跳过跨平台 Cookie CDP 导出（其余配置与目录已正常打包）")

        if include_user_data and (profile_dir / "Default" / "Preferences").is_file():
            _sync_profile_locale_prefs(
                profile_dir,
                str(profile.get("lang") or "en-US"),
                platform=str(profile.get("platform") or get_host_os()),
                screen_dims=parse_screen_resolution(profile.get("screen_resolution")),
            )

        try:
            res = export_profile_bundle(
                profile,
                node=node,
                profile_dir=profile_dir,
                output_path=out_path,
                vault_root=vault_root,
                include_node=include_node,
                include_cookies=include_cookies,
                include_user_data=include_user_data,
                password=password,
                chrome_exe=effective_chrome,
            )
            res["warnings"] = warnings
            res["profile_code"] = profile["code"]
            return _ok(res)
        except (ProfileTransferError, OSError, ValueError) as exc:
            return _err(f"导出环境失败: {exc}")
        except Exception as exc:
            return _err(f"导出环境异常: {exc}")

    def copy_profile_clipboard(
        self,
        profile_id: int,
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Encode a single profile (+ optional node/cookies) into a ``NEBULA-PROFILE-V1:...`` capsule."""
        opts = dict(options or {})
        scope = str(opts.get("scope") or "config_node").strip()
        password = str(opts.get("password") or "")
        write_clipboard = bool(opts.get("write_clipboard", True))
        drop_expired_cookies = bool(opts.get("drop_expired_cookies", False))
        core_cookies_only = bool(opts.get("core_cookies_only", False))

        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._launcher is not None
            pid_num = int(profile_id)
            profile = self._db.get_profile(pid_num)
            if profile is None:
                return _err(f"环境不存在: id={pid_num}")
            if scope == "config_node_cookies" and self._launcher.is_running(pid_num):
                return _err(
                    f"环境 {profile['code']} 正在运行中，请先关闭浏览器窗口后再复制含 Cookie 的配置胶囊"
                )
            node = (
                self._db.get_node(int(profile["node_id"]))
                if (scope in ("config_node", "config_node_cookies") and profile.get("node_id") is not None)
                else None
            )
            vault_root = Path(str(self._config["vault_root"])).resolve()
            profile_dir = (vault_root / "profiles" / str(profile["code"])).resolve()
            chrome_bin = resolve_chromium_executable(self._chrome_exe)
            chrome_ready = chrome_bin.is_file()

        cookies: list[dict[str, Any]] = []
        warnings: list[str] = []
        if scope == "config_node_cookies":
            if chrome_ready and profile_dir.is_dir():
                try:
                    cookies = extract_cookies_via_cdp(chrome_bin, profile_dir)
                except (ProfileTransferError, OSError) as exc:
                    return _err(f"提取环境 Cookie 失败: {exc}")
            elif not chrome_ready:
                warnings.append("未找到 Chromium 内核，已仅复制环境配置与节点（不含 Cookie）")

        enc_kwargs: dict[str, Any] = {
            "node": node,
            "cookies": cookies,
            "scope": scope,
            "password": password,
        }
        if _callable_accepts_kwarg(encode_profile_clipboard, "drop_expired_cookies"):
            enc_kwargs["drop_expired_cookies"] = drop_expired_cookies
        if _callable_accepts_kwarg(encode_profile_clipboard, "core_cookies_only"):
            enc_kwargs["core_cookies_only"] = core_cookies_only

        try:
            capsule = encode_profile_clipboard(profile, **enc_kwargs)
        except (ProfileTransferError, ValueError) as exc:
            return _err(f"生成配置胶囊失败: {exc}")

        encoded_cookie_count = len(cookies) if scope == "config_node_cookies" else 0
        if scope == "config_node_cookies" and cookies and (drop_expired_cookies or core_cookies_only):
            try:
                decoded_check = decode_profile_clipboard(capsule, password=password)
                encoded_cookie_count = len(decoded_check.get("cookies") or [])
            except Exception:
                pass

        copied = False
        clipboard_error: str | None = None
        if write_clipboard:
            try:
                _write_os_clipboard(capsule)
                copied = True
            except Exception as exc:
                copied = False
                clipboard_error = str(exc)
                warnings.append(
                    f"写入系统剪贴板失败（{exc}），请点击「再次复制胶囊」或手动复制下方文本"
                )

        large_capsule = len(capsule) >= CLIPBOARD_LARGE_WARNING_CHARS
        if large_capsule:
            warnings.append(
                f"配置胶囊体积较大（{len(capsule):,} 字符），微信/QQ 等聊天软件可能会自动截断，跨聊天工具传输建议改用「导出 .nebula 文件包」"
            )

        return _ok(
            {
                "capsule": capsule,
                "scope": scope,
                "encrypted": bool(password),
                "has_node": node is not None,
                "cookie_count": encoded_cookie_count,
                "length": len(capsule),
                "large_capsule": large_capsule,
                "copied": copied,
                "clipboard_error": clipboard_error,
                "warnings": warnings,
            }
        )

    def inspect_profile_import(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Inspect a ``.nebula`` / ``.nebula-profile`` file or ``NEBULA-PROFILE-V1:...`` clipboard capsule."""
        if not isinstance(payload, dict):
            return _err("导入检测参数必须为对象")
        source_type = str(payload.get("source_type") or "file").strip().lower()
        password = str(payload.get("password") or "")

        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)

        try:
            if source_type == "file":
                file_path = str(payload.get("file_path") or "").strip()
                if not file_path:
                    return _err("请选择或填写要导入的环境包路径")
                info = inspect_profile_bundle(Path(file_path).expanduser(), password=password)
                if info.get("requires_password"):
                    return _ok(
                        {
                            "source_type": "file",
                            "encrypted": True,
                            "requires_password": True,
                            "profile": None,
                            "node": None,
                            "has_node": False,
                            "has_cookies": False,
                            "has_user_data": False,
                            "cookie_count": 0,
                            "user_data_file_count": 0,
                            "seed_conflict": False,
                            "matched_node_id": None,
                            "matched_node_name": None,
                        }
                    )
                prof = info.get("profile") or {}
                node = info.get("node")
                with self._lock:
                    seed_conflict = self._has_seed_conflict(prof.get("fingerprint_seed"))
                    matched_node = self._find_matching_node(node)
                return _ok(
                    {
                        "source_type": "file",
                        "encrypted": bool(info.get("encrypted")),
                        "requires_password": False,
                        "schema_version": info.get("schema_version"),
                        "exported_at": info.get("exported_at"),
                        "source_os": info.get("source_os"),
                        "profile": prof,
                        "node": node,
                        "has_node": bool(info.get("has_node")),
                        "has_cookies": bool(info.get("has_cookies")),
                        "has_user_data": bool(info.get("has_user_data")),
                        "cookie_count": int(info.get("cookie_count") or 0),
                        "user_data_file_count": int(info.get("user_data_file_count") or 0),
                        "seed_conflict": seed_conflict,
                        "matched_node_id": int(matched_node["id"]) if matched_node else None,
                        "matched_node_name": str(matched_node.get("name") or "") if matched_node else None,
                    }
                )

            if source_type == "clipboard":
                text = str(payload.get("clipboard_text") or "").strip()
                if not text:
                    return _err("请粘贴 NEBULA-PROFILE-V1:... 环境配置胶囊")
                try:
                    decoded = decode_profile_clipboard(text, password=password)
                except ProfileTransferAuthError as exc:
                    if not password:
                        return _ok(
                            {
                                "source_type": "clipboard",
                                "encrypted": True,
                                "requires_password": True,
                                "profile": None,
                                "node": None,
                                "has_node": False,
                                "has_cookies": False,
                                "has_user_data": False,
                                "cookie_count": 0,
                                "user_data_file_count": 0,
                                "seed_conflict": False,
                                "matched_node_id": None,
                                "matched_node_name": None,
                            }
                        )
                    return _err(str(exc))

                prof = decoded.get("profile") or {}
                node = decoded.get("node")
                cookies = decoded.get("cookies") or []
                with self._lock:
                    seed_conflict = self._has_seed_conflict(prof.get("fingerprint_seed"))
                    matched_node = self._find_matching_node(node)
                return _ok(
                    {
                        "source_type": "clipboard",
                        "scope": decoded.get("scope"),
                        "encrypted": bool(decoded.get("encrypted")),
                        "requires_password": False,
                        "schema_version": decoded.get("schema_version"),
                        "exported_at": decoded.get("exported_at"),
                        "source_os": decoded.get("source_os"),
                        "profile": prof,
                        "node": node,
                        "has_node": node is not None,
                        "has_cookies": len(cookies) > 0,
                        "has_user_data": False,
                        "cookie_count": len(cookies),
                        "user_data_file_count": 0,
                        "seed_conflict": seed_conflict,
                        "matched_node_id": int(matched_node["id"]) if matched_node else None,
                        "matched_node_name": str(matched_node.get("name") or "") if matched_node else None,
                    }
                )

            return _err(f"不支持的导入来源类型: {source_type!r}")
        except (ProfileTransferError, FileNotFoundError, OSError, ValueError) as exc:
            return _err(str(exc))
        except Exception as exc:
            return _err(f"解析导入包失败: {exc}")

    def import_profile_package(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Import a profile from ``.nebula`` / ``.nebula-profile`` file or clipboard capsule with cross-OS CDP cookies."""
        if not isinstance(payload, dict):
            return _err("导入环境参数必须为对象")

        source_type = str(payload.get("source_type") or "file").strip().lower()
        password = str(payload.get("password") or "")
        seed_mode = str(payload.get("seed_mode") or "auto").strip().lower()
        node_mode = str(payload.get("node_mode") or "dedup").strip().lower()
        restore_cookies = bool(payload.get("restore_cookies", True))
        restore_user_data = bool(payload.get("restore_user_data", True))
        name_override = str(payload.get("name_override") or "").strip()
        notes_override = payload.get("notes_override")
        group_id = _normalize_optional_int(payload.get("group_id"))
        node_group_id = _normalize_optional_int(payload.get("node_group_id"))
        if node_group_id is not None and node_group_id <= 0:
            node_group_id = None

        # Step 1: Parse metadata outside DB write lock
        expected_cookies = 0
        try:
            if source_type == "file":
                file_path = str(payload.get("file_path") or "").strip()
                if not file_path:
                    return _err("请选择要导入的环境包文件")
                inspected = inspect_profile_bundle(Path(file_path).expanduser(), password=password)
                if inspected.get("requires_password"):
                    return _err("该环境导出包已加密，请输入解密密码")
                src_profile = dict(inspected.get("profile") or {})
                src_node = inspected.get("node")
                clipboard_cookies: list[dict[str, Any]] = []
                expected_cookies = int(inspected.get("cookie_count") or 0) if restore_cookies else 0
            elif source_type == "clipboard":
                text = str(payload.get("clipboard_text") or "").strip()
                decoded = decode_profile_clipboard(text, password=password)
                src_profile = dict(decoded.get("profile") or {})
                src_node = decoded.get("node")
                clipboard_cookies = list(decoded.get("cookies") or [])
                expected_cookies = len(clipboard_cookies) if restore_cookies else 0
            else:
                return _err(f"不支持的导入来源类型: {source_type!r}")
        except (ProfileTransferError, FileNotFoundError, OSError, ValueError) as exc:
            return _err(str(exc))

        # Step 2: Allocate new code/port/seed, dedup/create node, insert profile in DB
        warnings: list[str] = []
        node_created = False
        node_reused = False
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._launcher is not None
            try:
                raw_seed = src_profile.get("fingerprint_seed")
                seed_conflict = self._has_seed_conflict(raw_seed)
                if seed_mode == "keep":
                    if seed_conflict:
                        return _err(
                            f"指纹种子 {raw_seed} 与本机现有环境冲突，请改选「重新生成独立指纹种子（克隆身份）」"
                        )
                    eff_seed = int(raw_seed) if raw_seed not in (None, "") else self._db.generate_unique_seed()
                elif seed_mode == "new":
                    eff_seed = self._db.generate_unique_seed()
                else:  # auto
                    if seed_conflict or raw_seed in (None, ""):
                        eff_seed = self._db.generate_unique_seed()
                        if seed_conflict:
                            warnings.append("检测到指纹种子冲突，已自动生成新的独立指纹种子（克隆身份）")
                    else:
                        eff_seed = int(raw_seed)

                bound_node_id: int | None = None
                if isinstance(src_node, dict) and node_mode != "none":
                    matched = self._find_matching_node(src_node) if node_mode in ("dedup", "auto") else None
                    if matched is not None:
                        bound_node_id = int(matched["id"])
                        node_reused = True
                    else:
                        node_payload = dict(src_node)
                        if node_group_id is not None:
                            node_payload["group_id"] = node_group_id
                        created_node = self._db.create_node(node_payload)
                        bound_node_id = int(created_node["id"])
                        node_created = True

                new_code = self._db.generate_next_code()
                used_ports = self._db.get_used_ports()
                new_port = allocate_port(
                    used_ports,
                    start=self._port_start,
                    end=self._port_end,
                )

                prof_name = name_override or str(src_profile.get("name") or new_code).strip() or new_code
                prof_notes = (
                    str(notes_override).strip()
                    if notes_override is not None
                    else str(src_profile.get("notes") or "").strip()
                )

                create_data: dict[str, Any] = {
                    "code": new_code,
                    "name": prof_name,
                    "group_id": group_id,
                    "node_id": bound_node_id,
                    "local_port": new_port,
                    "fingerprint_seed": eff_seed,
                    "browser_brand": src_profile.get("browser_brand") or "chrome",
                    "brand_version": src_profile.get("brand_version") or "",
                    "platform": src_profile.get("platform") or get_host_os(),
                    "cpu_cores": src_profile.get("cpu_cores") or 8,
                    "memory_gb": src_profile.get("memory_gb") or 8,
                    "timezone": src_profile.get("timezone") or "America/Los_Angeles",
                    "lang": src_profile.get("lang") or "en-US",
                    "window_size": src_profile.get("window_size") or "1366,768",
                    "screen_resolution": src_profile.get("screen_resolution") or "auto",
                    "device_scale_factor": src_profile.get("device_scale_factor") or "auto",
                    "color_scheme": src_profile.get("color_scheme") or "auto",
                    "refresh_rate": src_profile.get("refresh_rate"),
                    "disable_canvas_audio_noise": _normalize_bool_int(
                        src_profile.get("disable_canvas_audio_noise"), default=0
                    ),
                    "strict_software_raster": _normalize_bool_int(
                        src_profile.get("strict_software_raster"), default=0
                    ),
                    "notes": prof_notes,
                }
                if create_data.get("refresh_rate") in (None, ""):
                    warnings.append(
                        "导入的旧环境未配置刷新率 (refresh_rate)，建议编辑环境设置为 60 Hz 以确保跨高刷屏一致性"
                    )
                _validate_profile_hardware_fields(create_data)
                created = self._db.create_profile(create_data)
                vault_root = Path(str(self._config["vault_root"])).resolve()
                target_profile_dir = (vault_root / "profiles" / str(created["code"])).resolve()
                chrome_bin = resolve_chromium_executable(self._chrome_exe)
                chrome_ready = chrome_bin.is_file()
            except (sqlite3.IntegrityError, ValueError, RuntimeError) as exc:
                return _err(f"创建导入环境失败: {exc}")

        # Step 3: Extract user_data and re-inject cookies OUTSIDE self._lock
        files_restored = 0
        cookies_restored = 0
        try:
            if source_type == "file":
                ext_res = extract_profile_bundle(
                    Path(str(payload.get("file_path") or "")).expanduser(),
                    target_profile_dir=target_profile_dir,
                    vault_root=vault_root,
                    password=password,
                    restore_cookies=restore_cookies,
                    restore_user_data=restore_user_data,
                    chrome_exe=chrome_bin if chrome_ready else None,
                )
                files_restored = int(ext_res.get("user_data_files_restored") or 0)
                cookies_restored = int(ext_res.get("cookies_restored") or 0)
                if ext_res.get("cookies_skipped_reason"):
                    warnings.append(str(ext_res["cookies_skipped_reason"]))
            elif source_type == "clipboard" and restore_cookies and clipboard_cookies:
                if chrome_ready:
                    inject_kwargs: dict[str, Any] = {}
                    if _callable_accepts_kwarg(inject_cookies_via_cdp, "clean_os_crypt"):
                        inject_kwargs["clean_os_crypt"] = True
                    cookies_restored = inject_cookies_via_cdp(
                        chrome_bin, target_profile_dir, clipboard_cookies, **inject_kwargs
                    )
                else:
                    warnings.append("未找到 Chromium 内核，已跳过剪贴板 Cookie 注入")
            _sync_profile_locale_prefs(
                target_profile_dir,
                str(created.get("lang") or "en-US"),
                platform=str(created.get("platform") or get_host_os()),
                screen_dims=parse_screen_resolution(created.get("screen_resolution")),
            )
        except (ProfileTransferError, OSError) as exc:
            warnings.append(f"环境配置已导入，但数据/Cookie 还原部分异常: {exc}")

        if restore_cookies and expected_cookies > 0:
            if cookies_restored == 0:
                has_cookie_warning = any(
                    ("cookie" in w.lower()) or ("chromium" in w.lower())
                    for w in warnings
                )
                if not has_cookie_warning:
                    warnings.append(
                        f"导入包包含 {expected_cookies} 条 Cookie，但实际还原 0 条，登录态可能未生效（请检查 Chromium 内核或重新导出导入）"
                    )
            elif cookies_restored < expected_cookies:
                warnings.append(
                    f"导入包包含 {expected_cookies} 条 Cookie，实际成功还原 {cookies_restored} 条"
                )

        with self._lock:
            if self._db is not None and self._xray is not None:
                self._sync_xray()
            if self._launcher is not None:
                self._annotate_profile(created, self._launcher.get_running_map())

        return _ok(
            {
                "profile": created,
                "node_created": node_created,
                "node_reused": node_reused,
                "files_restored": files_restored,
                "expected_cookies": expected_cookies,
                "cookies_restored": cookies_restored,
                "warnings": warnings,
            }
        )

    # ------------------------------------------------------------------
    # Offline Realistic Browsing Footprint Generator IPC
    # ------------------------------------------------------------------

    def generate_profile_footprint(
        self,
        profile_id: int,
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Generate offline Chromium 158 History, Bookmarks, Top Sites & Shortcuts for a profile."""
        opts = dict(options or {})
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._launcher is not None
            pid_num = int(profile_id)
            profile = self._db.get_profile(pid_num)
            if profile is None:
                return _err(f"环境不存在: id={pid_num}")
            if self._launcher.is_running(pid_num):
                return _err(
                    f"环境 {profile['code']} 正在运行中，请先关闭该浏览器窗口后再生成浏览痕迹（避免 SQLite 数据库锁冲突）"
                )
            vault_root = Path(str(self._config["vault_root"])).resolve()
            profile_dir = (vault_root / "profiles" / str(profile["code"])).resolve()

        try:
            days = max(1, min(180, int(opts.get("days") or 30)))
            fp_kwargs: dict[str, Any] = {
                "lang": str(opts.get("lang") or profile.get("lang") or "en-US"),
                "timezone": str(opts.get("timezone") or profile.get("timezone") or "America/Los_Angeles"),
                "fingerprint_seed": int(profile.get("fingerprint_seed") or 1),
                "profile_code": str(profile.get("code") or ""),
                "style": str(opts.get("style") or "general"),
                "intensity": str(opts.get("intensity") or "standard"),
                "days": days,
                "include_history": bool(opts.get("include_history", True)),
                "include_bookmarks": bool(opts.get("include_bookmarks", True)),
                "include_shortcuts": bool(opts.get("include_shortcuts", True)),
                "mode": str(opts.get("mode") or "append"),
            }
            if (
                "show_bookmark_bar" in opts
                and opts.get("show_bookmark_bar") is not None
                and _callable_accepts_kwarg(generate_browser_footprint, "show_bookmark_bar")
            ):
                fp_kwargs["show_bookmark_bar"] = bool(opts["show_bookmark_bar"])
            stats = generate_browser_footprint(profile_dir, **fp_kwargs)
            _sync_profile_locale_prefs(
                profile_dir,
                str(profile.get("lang") or "en-US"),
                platform=str(profile.get("platform") or get_host_os()),
                screen_dims=parse_screen_resolution(profile.get("screen_resolution")),
            )
            return _ok(
                {
                    "profile_id": pid_num,
                    "code": str(profile.get("code") or ""),
                    **stats,
                }
            )
        except (ValueError, OSError, sqlite3.Error) as exc:
            return _err(f"生成使用痕迹失败: {exc}")
        except Exception as exc:
            return _err(f"生成使用痕迹异常: {exc}")

    def batch_generate_footprint(
        self,
        profile_ids: list[int],
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Generate browsing footprints for multiple stopped profiles with per-profile uniqueness."""
        ids = [int(pid) for pid in (profile_ids or []) if pid not in (None, "")]
        results: list[dict[str, Any]] = []
        succeeded = 0
        failed = 0
        for pid in ids:
            resp = self.generate_profile_footprint(pid, options)
            if resp.get("ok"):
                succeeded += 1
                results.append({"profile_id": pid, "ok": True, **(resp.get("data") or {})})
            else:
                failed += 1
                results.append(
                    {"profile_id": pid, "ok": False, "error": resp.get("error") or "生成失败"}
                )
        return _ok(
            {
                "total": len(ids),
                "succeeded": succeeded,
                "failed": failed,
                "results": results,
            }
        )

    # ------------------------------------------------------------------
    # Batch Profile Operations IPC (Module 2)
    # ------------------------------------------------------------------

    def _resolve_batch_profile_targets(
        self,
        profile_ids: list[int | str],
    ) -> list[tuple[Any, dict[str, Any] | None, str | None]]:
        """Resolve each profile ID or code inside ``self._lock`` without failing the batch."""
        assert self._db is not None
        targets: list[tuple[Any, dict[str, Any] | None, str | None]] = []
        seen_ids: set[int] = set()
        for raw in profile_ids or []:
            raw_str = str(raw if raw is not None else "").strip()
            if not raw_str:
                continue
            row: dict[str, Any] | None = None
            if raw_str.isdigit():
                row = self._db.get_profile(int(raw_str))
            if row is None:
                row = self._db.get_profile_by_code(raw_str)
            if row is None:
                targets.append((raw, None, f"环境不存在: {raw}"))
                continue
            pid = int(row["id"])
            if pid in seen_ids:
                continue
            seen_ids.add(pid)
            targets.append((pid, row, None))
        return targets

    def batch_open_profiles(
        self,
        profile_ids: list[int | str],
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Batch-open multiple profiles sequentially with configurable interval and fault isolation."""
        opts = dict(options or {})
        raw_interval = opts.get("interval_ms", 300)
        try:
            interval_ms = max(0, min(10000, int(raw_interval)))
        except (TypeError, ValueError):
            interval_ms = 300
        skip_running = bool(opts.get("skip_running", True))
        auto_sync_timezone = bool(opts.get("auto_sync_timezone", opts.get("sync_geo", False)))
        allow_direct = bool(opts.get("allow_direct", False))
        use_cdp = bool(opts.get("cdp", False))
        headless = bool(opts.get("headless", False))
        start_url = opts.get("start_url")

        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            targets = self._resolve_batch_profile_targets(profile_ids)

        if not targets:
            return _ok({"total": 0, "succeeded": 0, "failed": 0, "skipped": 0, "results": []})

        results: list[dict[str, Any]] = []
        succeeded = 0
        failed = 0
        skipped = 0
        launched_count = 0

        for ident, row, resolve_err in targets:
            if row is None:
                failed += 1
                results.append(
                    {
                        "profile_id": ident if isinstance(ident, int) else None,
                        "code": str(ident),
                        "ok": False,
                        "error": resolve_err or "环境不存在",
                        "data": None,
                    }
                )
                continue

            pid = int(row["id"])
            code = str(row.get("code") or pid)
            with self._lock:
                already_running = bool(self._launcher is not None and self._launcher.is_running(pid))
            if already_running and skip_running and not use_cdp:
                succeeded += 1
                skipped += 1
                results.append(
                    {
                        "profile_id": pid,
                        "code": code,
                        "ok": True,
                        "skipped": True,
                        "error": None,
                        "data": {"profile_id": pid, "code": code, "already_running": True},
                    }
                )
                continue

            if launched_count > 0 and interval_ms > 0:
                time.sleep(interval_ms / 1000.0)

            if use_cdp or headless or start_url:
                resp = self.open_profile_for_api(
                    pid,
                    cdp=use_cdp,
                    headless=headless,
                    start_url=start_url,
                    auto_sync_timezone=auto_sync_timezone,
                    allow_direct=allow_direct,
                )
            else:
                resp = self.launch_profile(
                    pid,
                    auto_sync_timezone=auto_sync_timezone,
                    allow_direct=allow_direct,
                )

            launched_count += 1
            if resp.get("ok"):
                succeeded += 1
                results.append(
                    {
                        "profile_id": pid,
                        "code": code,
                        "ok": True,
                        "error": None,
                        "data": resp.get("data"),
                    }
                )
            else:
                failed += 1
                results.append(
                    {
                        "profile_id": pid,
                        "code": code,
                        "ok": False,
                        "error": resp.get("error") or "启动失败",
                        "data": None,
                    }
                )

        return _ok(
            {
                "total": len(results),
                "succeeded": succeeded,
                "failed": failed,
                "skipped": skipped,
                "results": results,
            }
        )

    def batch_close_profiles(self, profile_ids: list[int | str]) -> dict[str, Any]:
        """Gracefully close multiple running profiles with per-item fault isolation."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            targets = self._resolve_batch_profile_targets(profile_ids)

        results: list[dict[str, Any]] = []
        succeeded = 0
        failed = 0
        for ident, row, resolve_err in targets:
            if row is None:
                failed += 1
                results.append(
                    {
                        "profile_id": ident if isinstance(ident, int) else None,
                        "code": str(ident),
                        "ok": False,
                        "error": resolve_err or "环境不存在",
                        "data": None,
                    }
                )
                continue
            pid = int(row["id"])
            code = str(row.get("code") or pid)
            resp = self.stop_profile(pid)
            if resp.get("ok"):
                succeeded += 1
                results.append(
                    {
                        "profile_id": pid,
                        "code": code,
                        "ok": True,
                        "error": None,
                        "data": resp.get("data"),
                    }
                )
            else:
                failed += 1
                results.append(
                    {
                        "profile_id": pid,
                        "code": code,
                        "ok": False,
                        "error": resp.get("error") or "关闭失败",
                        "data": None,
                    }
                )

        return _ok(
            {
                "total": len(results),
                "succeeded": succeeded,
                "failed": failed,
                "results": results,
            }
        )

    def batch_move_profiles_group(
        self,
        profile_ids: list[int | str],
        group_id: int | None,
    ) -> dict[str, Any]:
        """Move selected profiles into ``group_id`` (or ungroup when ``None`` / ``""``)."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            gid = _normalize_optional_int(group_id)
            if gid is not None and gid <= 0:
                gid = None
            if gid is not None:
                existing_groups = {int(g["id"]) for g in self._db.list_groups()}
                if gid not in existing_groups:
                    return _err(f"目标环境分组不存在: id={gid}")

            targets = self._resolve_batch_profile_targets(profile_ids)
            results: list[dict[str, Any]] = []
            succeeded = 0
            failed = 0
            for ident, row, resolve_err in targets:
                if row is None:
                    failed += 1
                    results.append(
                        {
                            "profile_id": ident if isinstance(ident, int) else None,
                            "code": str(ident),
                            "ok": False,
                            "error": resolve_err or "环境不存在",
                            "data": None,
                        }
                    )
                    continue
                pid = int(row["id"])
                code = str(row.get("code") or pid)
                try:
                    updated = self._db.update_profile(pid, {"group_id": gid})
                    succeeded += 1
                    results.append(
                        {
                            "profile_id": pid,
                            "code": code,
                            "ok": True,
                            "error": None,
                            "data": {"group_id": updated.get("group_id")},
                        }
                    )
                except Exception as exc:
                    failed += 1
                    results.append(
                        {
                            "profile_id": pid,
                            "code": code,
                            "ok": False,
                            "error": str(exc),
                            "data": None,
                        }
                    )

            return _ok(
                {
                    "total": len(results),
                    "succeeded": succeeded,
                    "failed": failed,
                    "group_id": gid,
                    "results": results,
                }
            )

    def batch_assign_profiles_node(
        self,
        profile_ids: list[int | str],
        options: dict[str, Any] | None = None,
        *,
        prefer_unused: bool | None = None,
        only_unused: bool | None = None,
    ) -> dict[str, Any]:
        """Batch-assign or unbind proxy nodes across selected profiles.

        Supports:
        - ``mode="clear"`` (or ``clear_node=True``): unbind proxy node
        - ``mode="single"`` (with ``node_id``): bind all profiles to one node
        - ``mode="group_sequential"`` (or ``strategy="sequential"``): round-robin across a node group
        - ``mode="group_random"`` (or ``strategy="random"``): randomized assignment across a node group
        - ``prefer_unused`` (default ``True``): prioritize 0-binding nodes & balance least-bound nodes
        - ``only_unused`` (default ``False``): strictly assign only 0-binding nodes; skip excess profiles
        """
        opts = dict(options or {})
        raw_mode = str(opts.get("mode") or opts.get("strategy") or "").strip().lower()
        clear_node = bool(opts.get("clear_node", False)) or raw_mode == "clear"
        single_node_id = _normalize_optional_int(opts.get("node_id"))
        node_group_id = _normalize_optional_int(opts.get("node_group_id"))
        explicit_node_ids = opts.get("node_ids")

        eff_only_unused = (
            _normalize_bool_int(only_unused, default=0) == 1
            if only_unused is not None
            else _normalize_bool_int(opts.get("only_unused"), default=0) == 1
        )
        eff_prefer_unused = (
            _normalize_bool_int(prefer_unused, default=1) == 1
            if prefer_unused is not None
            else _normalize_bool_int(opts.get("prefer_unused"), default=1) == 1
        )
        if eff_only_unused:
            eff_prefer_unused = True

        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None

            targets = self._resolve_batch_profile_targets(profile_ids)
            if not targets:
                return _ok(
                    {
                        "total": 0,
                        "succeeded": 0,
                        "failed": 0,
                        "skipped_count": 0,
                        "skipped": 0,
                        "skipped_items": [],
                        "prefer_unused": eff_prefer_unused,
                        "only_unused": eff_only_unused,
                        "results": [],
                    }
                )

            # Determine pool of nodes (with bound_profile_count / bound_profiles attached)
            pool: list[dict[str, Any]] = []
            strategy = "single"
            if clear_node:
                strategy = "clear"
            elif raw_mode in ("group_sequential", "sequential", "group_random", "random") or (
                single_node_id is None and (node_group_id is not None or isinstance(explicit_node_ids, list))
            ):
                strategy = "random" if "random" in raw_mode else "sequential"
                if isinstance(explicit_node_ids, list) and explicit_node_ids:
                    all_nodes = {int(n["id"]): n for n in self._db.list_nodes()}
                    for raw_nid in explicit_node_ids:
                        nid = _normalize_optional_int(raw_nid)
                        if nid is not None and nid in all_nodes:
                            pool.append(all_nodes[nid])
                else:
                    all_nodes_list = self._db.list_nodes()
                    if node_group_id is not None and node_group_id > 0:
                        pool = [n for n in all_nodes_list if n.get("group_id") == node_group_id]
                    elif node_group_id == 0:
                        pool = [n for n in all_nodes_list if n.get("group_id") is None]
                    else:
                        pool = list(all_nodes_list)
                if not pool:
                    return _err("所选节点池为空，无法批量分配代理节点")
                if strategy == "random":
                    random.shuffle(pool)
            elif single_node_id is not None:
                node_row = self._db.get_node(single_node_id)
                if node_row is None:
                    return _err(f"代理节点不存在: id={single_node_id}")
                pool = [node_row]
                strategy = "single"
            else:
                return _err("请指定要绑定的节点 (node_id)、节点分组 (node_group_id) 或解绑模式 (clear)")

            # Build dynamic per-node occupancy counts for group strategies
            valid_target_pids = {int(row["id"]) for _, row, _ in targets if row is not None}
            node_counts: dict[int, int] = {}
            if strategy in ("sequential", "random"):
                for n in pool:
                    nid = int(n["id"])
                    bound_list = n.get("bound_profiles") or []
                    if eff_only_unused:
                        # Strictly track actual live bindings so skipped profiles never cause collisions
                        node_counts[nid] = len(bound_list)
                    else:
                        # Exclude profiles about to be reassigned in this batch so final counts are balanced
                        node_counts[nid] = sum(
                            1 for bp in bound_list if int(bp["id"]) not in valid_target_pids
                        )

            used_ports = self._db.get_used_ports()
            results: list[dict[str, Any]] = []
            skipped_items: list[dict[str, Any]] = []
            succeeded = 0
            failed = 0
            pool_idx = 0
            skip_reason = "空闲节点不足，已跳过（严格禁止重复分配）"

            for ident, row, resolve_err in targets:
                if row is None:
                    failed += 1
                    results.append(
                        {
                            "profile_id": ident if isinstance(ident, int) else None,
                            "code": str(ident),
                            "ok": False,
                            "error": resolve_err or "环境不存在",
                            "data": None,
                        }
                    )
                    continue

                pid = int(row["id"])
                code = str(row.get("code") or pid)
                try:
                    if strategy == "clear":
                        self._db.update_profile(pid, {"node_id": None})
                        succeeded += 1
                        results.append(
                            {
                                "profile_id": pid,
                                "code": code,
                                "ok": True,
                                "error": None,
                                "data": {"node_id": None, "node_name": None},
                            }
                        )
                    else:
                        chosen: dict[str, Any] | None = None
                        if strategy in ("sequential", "random") and eff_only_unused:
                            for cand in pool:
                                if node_counts.get(int(cand["id"]), 0) == 0:
                                    chosen = cand
                                    break
                            if chosen is None:
                                skipped_items.append(
                                    {
                                        "profile_id": pid,
                                        "code": code,
                                        "reason": skip_reason,
                                    }
                                )
                                results.append(
                                    {
                                        "profile_id": pid,
                                        "code": code,
                                        "ok": False,
                                        "skipped": True,
                                        "error": skip_reason,
                                        "data": None,
                                    }
                                )
                                continue
                        elif strategy in ("sequential", "random") and eff_prefer_unused:
                            min_cnt = min(node_counts.get(int(cand["id"]), 0) for cand in pool)
                            for cand in pool:
                                if node_counts.get(int(cand["id"]), 0) == min_cnt:
                                    chosen = cand
                                    break
                        else:
                            chosen = pool[pool_idx % len(pool)]
                            pool_idx += 1

                        assert chosen is not None
                        chosen_id = int(chosen["id"])
                        old_node_id = row.get("node_id")
                        update_fields: dict[str, Any] = {"node_id": chosen_id}
                        if not row.get("local_port"):
                            new_port = allocate_port(
                                used_ports,
                                start=self._port_start,
                                end=self._port_end,
                            )
                            used_ports.add(new_port)
                            update_fields["local_port"] = new_port
                        updated = self._db.update_profile(pid, update_fields)

                        if strategy in ("sequential", "random"):
                            if eff_only_unused and old_node_id is not None:
                                old_nid_int = int(old_node_id)
                                if old_nid_int in node_counts and node_counts[old_nid_int] > 0:
                                    node_counts[old_nid_int] -= 1
                            node_counts[chosen_id] = node_counts.get(chosen_id, 0) + 1

                        succeeded += 1
                        results.append(
                            {
                                "profile_id": pid,
                                "code": code,
                                "ok": True,
                                "error": None,
                                "data": {
                                    "node_id": chosen_id,
                                    "node_name": str(chosen.get("name") or ""),
                                    "local_port": updated.get("local_port"),
                                },
                            }
                        )
                except Exception as exc:
                    failed += 1
                    results.append(
                        {
                            "profile_id": pid,
                            "code": code,
                            "ok": False,
                            "error": str(exc),
                            "data": None,
                        }
                    )

            if succeeded > 0:
                try:
                    self._sync_xray()
                except Exception:
                    pass

            return _ok(
                {
                    "total": len(results),
                    "succeeded": succeeded,
                    "failed": failed,
                    "skipped_count": len(skipped_items),
                    "skipped": len(skipped_items),
                    "skipped_items": skipped_items,
                    "strategy": strategy,
                    "prefer_unused": eff_prefer_unused,
                    "only_unused": eff_only_unused,
                    "results": results,
                }
            )

    def batch_probe_profiles(
        self,
        profile_ids: list[int | str],
        sync_timezone: bool = True,
        max_workers: int = 4,
    ) -> dict[str, Any]:
        """Probe selected profiles with bounded concurrency and optionally sync timezone/lang."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            targets = self._resolve_batch_profile_targets(profile_ids)

        if not targets:
            return _ok({"total": 0, "succeeded": 0, "failed": 0, "results": []})

        ordered: list[dict[str, Any] | None] = [None] * len(targets)
        valid_jobs: list[tuple[int, int, str]] = []
        for idx, (ident, row, resolve_err) in enumerate(targets):
            if row is None:
                ordered[idx] = {
                    "profile_id": ident if isinstance(ident, int) else None,
                    "code": str(ident),
                    "ok": False,
                    "error": resolve_err or "环境不存在",
                    "data": None,
                }
            else:
                valid_jobs.append((idx, int(row["id"]), str(row.get("code") or row["id"])))

        if valid_jobs:
            workers = max(1, min(8, int(max_workers or 4), len(valid_jobs)))

            def _run_one(idx: int, pid: int, code: str) -> tuple[int, dict[str, Any]]:
                resp = self.probe_profile(pid, sync_timezone=bool(sync_timezone))
                if resp.get("ok"):
                    return idx, {
                        "profile_id": pid,
                        "code": code,
                        "ok": True,
                        "error": None,
                        "data": resp.get("data"),
                    }
                return idx, {
                    "profile_id": pid,
                    "code": code,
                    "ok": False,
                    "error": resp.get("error") or "测速失败",
                    "data": None,
                }

            with ThreadPoolExecutor(max_workers=workers) as pool:
                futs = [pool.submit(_run_one, idx, pid, code) for idx, pid, code in valid_jobs]
                for fut in as_completed(futs):
                    idx, item = fut.result()
                    ordered[idx] = item

        results = [r for r in ordered if r is not None]
        succeeded = sum(1 for r in results if r["ok"])
        return _ok(
            {
                "total": len(results),
                "succeeded": succeeded,
                "failed": len(results) - succeeded,
                "results": results,
            }
        )

    def batch_export_or_sync_profiles(
        self,
        profile_ids: list[int | str],
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Batch-export selected profiles to ``.nebula`` files OR batch-push to Cloud Sync."""
        opts = dict(options or {})
        mode = str(opts.get("mode") or "export").strip().lower()
        if mode in ("cloud_push", "cloud", "sync"):
            return self.cloud_push_profiles_batch(profile_ids, opts)

        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            targets = self._resolve_batch_profile_targets(profile_ids)
            vault_root = Path(str(self._config["vault_root"])).resolve()

        raw_out_dir = str(opts.get("output_dir") or "").strip()
        if raw_out_dir:
            out_dir = Path(raw_out_dir).expanduser().resolve()
        else:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            out_dir = (vault_root / "exports" / f"batch_{ts}").resolve()
        out_dir.mkdir(parents=True, exist_ok=True)

        results: list[dict[str, Any]] = []
        succeeded = 0
        failed = 0
        for ident, row, resolve_err in targets:
            if row is None:
                failed += 1
                results.append(
                    {
                        "profile_id": ident if isinstance(ident, int) else None,
                        "code": str(ident),
                        "ok": False,
                        "error": resolve_err or "环境不存在",
                        "data": None,
                    }
                )
                continue
            pid = int(row["id"])
            code = str(row.get("code") or f"profile_{pid}")
            safe_code = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in code)
            dest_file = out_dir / f"{safe_code}.nebula"
            item_opts = {
                "output_path": str(dest_file),
                "include_node": bool(opts.get("include_node", True)),
                "include_cookies": bool(opts.get("include_cookies", True)),
                "include_user_data": bool(opts.get("include_user_data", True)),
                "drop_expired_cookies": bool(opts.get("drop_expired_cookies", True)),
                "core_cookies_only": bool(opts.get("core_cookies_only", False)),
                "password": str(opts.get("password") or ""),
            }
            resp = self.export_profile_file(pid, item_opts)
            if resp.get("ok"):
                succeeded += 1
                results.append(
                    {
                        "profile_id": pid,
                        "code": code,
                        "ok": True,
                        "error": None,
                        "data": resp.get("data"),
                    }
                )
            else:
                failed += 1
                results.append(
                    {
                        "profile_id": pid,
                        "code": code,
                        "ok": False,
                        "error": resp.get("error") or "导出失败",
                        "data": None,
                    }
                )

        return _ok(
            {
                "mode": "export",
                "output_dir": out_dir.as_posix(),
                "total": len(results),
                "succeeded": succeeded,
                "failed": failed,
                "results": results,
            }
        )

    def batch_delete_profiles(
        self,
        profile_ids: list[int | str],
        delete_data_dir: bool = False,
    ) -> dict[str, Any]:
        """Batch-stop and delete selected profiles with fault isolation."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            targets = self._resolve_batch_profile_targets(profile_ids)

        results: list[dict[str, Any]] = []
        succeeded = 0
        failed = 0
        for ident, row, resolve_err in targets:
            if row is None:
                failed += 1
                results.append(
                    {
                        "profile_id": ident if isinstance(ident, int) else None,
                        "code": str(ident),
                        "ok": False,
                        "error": resolve_err or "环境不存在",
                        "data": None,
                    }
                )
                continue
            pid = int(row["id"])
            code = str(row.get("code") or pid)
            resp = self.delete_profile(pid, delete_data_dir=bool(delete_data_dir))
            if resp.get("ok"):
                succeeded += 1
                results.append(
                    {
                        "profile_id": pid,
                        "code": code,
                        "ok": True,
                        "error": None,
                        "data": resp.get("data"),
                    }
                )
            else:
                failed += 1
                results.append(
                    {
                        "profile_id": pid,
                        "code": code,
                        "ok": False,
                        "error": resp.get("error") or "删除失败",
                        "data": None,
                    }
                )

        return _ok(
            {
                "total": len(results),
                "succeeded": succeeded,
                "failed": failed,
                "results": results,
            }
        )

    # ------------------------------------------------------------------
    # Cloud Sync (WebDAV / S3) & Encrypted Vault Backup IPC (Module 1)
    # ------------------------------------------------------------------

    def _load_cloud_sync_config(self) -> CloudSyncConfig:
        assert self._db is not None
        raw = self._db.get_setting("cloud_sync_config")
        if not raw:
            return CloudSyncConfig()
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return normalize_cloud_config(parsed)
        except Exception:
            pass
        return CloudSyncConfig()

    def _save_cloud_sync_config_unlocked(self, cfg: CloudSyncConfig) -> None:
        assert self._db is not None
        self._db.set_setting(
            "cloud_sync_config",
            json.dumps(cfg.to_dict(), ensure_ascii=False),
        )

    def _load_cloud_sync_ledger(self) -> dict[str, dict[str, Any]]:
        assert self._db is not None
        raw = self._db.get_setting("cloud_sync_ledger")
        if not raw:
            return {}
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return {str(k): dict(v) for k, v in parsed.items() if isinstance(v, dict)}
        except Exception:
            pass
        return {}

    def _save_cloud_sync_ledger_unlocked(self, ledger: dict[str, dict[str, Any]]) -> None:
        assert self._db is not None
        self._db.set_setting(
            "cloud_sync_ledger",
            json.dumps(ledger, ensure_ascii=False),
        )

    def _resolve_cloud_proxy_url(self, cfg: CloudSyncConfig) -> str | None:
        mode = str(cfg.proxy_mode or "direct").strip().lower()
        if mode == "custom":
            return cfg.custom_proxy_url or None
        if mode == "node":
            if cfg.proxy_node_id is None:
                raise CloudSyncError("已选择「走指定代理节点」，但尚未指定 proxy_node_id")
            if self._db is None:
                raise CloudSyncError("加密卷未挂载，无法解析代理节点端口")
            bound = self._db.list_all_bound_profiles()
            for entry in bound:
                if int(entry.get("node_id") or -1) == int(cfg.proxy_node_id) and entry.get("local_port"):
                    return f"socks5://127.0.0.1:{int(entry['local_port'])}"
            raise CloudSyncError(
                f"代理节点 #{cfg.proxy_node_id} 尚未绑定到任何环境的本地 SOCKS5 端口，请先绑定环境或改用自定义/系统代理"
            )
        return None

    def _compute_profile_local_hash(self, profile: Mapping[str, Any]) -> str:
        """Compute a lightweight deterministic hash of local profile config + user-data timestamps."""
        stable_fields = {
            "code": profile.get("code"),
            "name": profile.get("name"),
            "notes": profile.get("notes"),
            "group_id": profile.get("group_id"),
            "node_id": profile.get("node_id"),
            "platform": profile.get("platform"),
            "browser_brand": profile.get("browser_brand"),
            "brand_version": profile.get("brand_version"),
            "cpu_cores": profile.get("cpu_cores"),
            "memory_gb": profile.get("memory_gb"),
            "timezone": profile.get("timezone"),
            "lang": profile.get("lang"),
            "window_size": profile.get("window_size"),
            "screen_resolution": profile.get("screen_resolution"),
            "device_scale_factor": profile.get("device_scale_factor"),
            "color_scheme": profile.get("color_scheme"),
            "refresh_rate": profile.get("refresh_rate"),
            "fingerprint_seed": profile.get("fingerprint_seed"),
            "disable_canvas_audio_noise": profile.get("disable_canvas_audio_noise"),
            "strict_software_raster": profile.get("strict_software_raster"),
            "updated_at": profile.get("updated_at"),
        }
        user_data_sig: list[tuple[str, int, int]] = []
        vault_root_str = str(self._config.get("vault_root") or "").strip()
        code = str(profile.get("code") or "").strip()
        if vault_root_str and code:
            prof_dir = Path(vault_root_str) / "profiles" / code / "Default"
            for rel_name in ("Preferences", "Bookmarks", "History", "Cookies", "Network/Cookies"):
                cand = prof_dir / rel_name
                try:
                    if cand.is_file():
                        st = cand.stat()
                        user_data_sig.append((rel_name, int(st.st_size), int(st.st_mtime_ns // 1_000_000)))
                except OSError:
                    pass
        payload = json.dumps(
            {"fields": stable_fields, "files": user_data_sig},
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def _sync_cloud_scheduler_from_db(self) -> None:
        if not self._vault_mounted or self._db is None:
            self._cloud_scheduler.stop()
            return
        try:
            cfg = self._load_cloud_sync_config()
            should_run = bool(
                cfg.enabled
                and cfg.auto_backup_enabled
                and cfg.passphrase
                and (cfg.webdav_url if cfg.provider == "webdav" else (cfg.s3_endpoint and cfg.s3_bucket))
            )
            self._cloud_scheduler.configure(
                enabled=should_run,
                interval_hours=int(cfg.auto_backup_interval_hours or 24),
                callback=self._scheduled_cloud_backup_tick,
            )
            if should_run and not self._cloud_scheduler.is_running:
                self._cloud_scheduler.start()
            elif not should_run and self._cloud_scheduler.is_running:
                self._cloud_scheduler.stop()
        except Exception:
            pass

    def _scheduled_cloud_backup_tick(self) -> None:
        with self._lock:
            if not self._vault_mounted or self._db is None:
                return
        resp = self.cloud_backup_vault()
        if not resp.get("ok"):
            raise CloudSyncError(str(resp.get("error") or "定时云端备份失败"))

    def _maybe_schedule_auto_cloud_sync(self, profile_id: int) -> None:
        """Asynchronously push a profile after browser exit when ``auto_sync_on_close`` is enabled."""
        if not self._vault_mounted or self._db is None:
            return
        try:
            cfg = self._load_cloud_sync_config()
        except Exception:
            return
        if not (cfg.enabled and cfg.auto_sync_on_close and cfg.passphrase):
            return
        pid_num = int(profile_id)
        if pid_num in self._cloud_auto_sync_inflight:
            return
        self._cloud_auto_sync_inflight.add(pid_num)

        def _worker() -> None:
            try:
                time.sleep(0.6)
                with self._lock:
                    if not self._vault_mounted or self._db is None or self._launcher is None:
                        return
                    if self._launcher.is_running(pid_num):
                        return
                self.cloud_push_profile(pid_num)
            except Exception:
                pass
            finally:
                with self._lock:
                    self._cloud_auto_sync_inflight.discard(pid_num)

        threading.Thread(
            target=_worker,
            name=f"NebulaAutoSync-{pid_num}",
            daemon=True,
        ).start()

    def get_cloud_sync_config(self) -> dict[str, Any]:
        """Return sanitized Cloud Sync configuration (secrets masked, never plaintext)."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            try:
                cfg = self._load_cloud_sync_config()
                data = sanitize_cloud_config_for_ui(cfg)
                data["scheduler_running"] = bool(self._cloud_scheduler.is_running)
                data["last_auto_backup_utc"] = self._cloud_scheduler.last_run_utc
                data["last_auto_backup_error"] = self._cloud_scheduler.last_error
                return _ok(data)
            except Exception as exc:
                return _err(f"读取云同步配置失败: {exc}")

    def save_cloud_sync_config(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Merge, validate, and persist Cloud Sync settings in encrypted ``vault.db``."""
        if not isinstance(payload, dict):
            return _err("云同步配置参数必须为对象")
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            try:
                existing = self._load_cloud_sync_config()
                merged = merge_cloud_config_update(existing, payload)
                self._save_cloud_sync_config_unlocked(merged)
                self._sync_cloud_scheduler_from_db()
                data = sanitize_cloud_config_for_ui(merged)
                data["scheduler_running"] = bool(self._cloud_scheduler.is_running)
                data["last_auto_backup_utc"] = self._cloud_scheduler.last_run_utc
                data["last_auto_backup_error"] = self._cloud_scheduler.last_error
                return _ok(data)
            except (CloudSyncError, ValueError) as exc:
                return _err(str(exc))
            except Exception as exc:
                return _err(f"保存云同步配置失败: {exc}")

    def test_cloud_sync(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Test WebDAV / S3 connectivity and directory read/write permissions."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            try:
                existing = self._load_cloud_sync_config()
                cfg = merge_cloud_config_update(existing, payload) if isinstance(payload, dict) else existing
                proxy_url = self._resolve_cloud_proxy_url(cfg)
            except (CloudSyncError, ValueError) as exc:
                return _err(str(exc))

        try:
            result = test_cloud_connection(cfg, resolved_proxy_url=proxy_url)
            return _ok(result)
        except (CloudSyncError, ValueError) as exc:
            return _err(str(exc))
        except Exception as exc:
            return _err(f"云存储连接测试失败: {exc}")

    def get_cloud_sync_status(self) -> dict[str, Any]:
        """Compare local profiles against remote cloud metadata and return three-way sync diff."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            try:
                cfg = self._load_cloud_sync_config()
                sanitized = sanitize_cloud_config_for_ui(cfg)
                ledger = self._load_cloud_sync_ledger()
                raw_profiles = self._db.list_profiles(page=1, page_size=2000).get("items") or []
                local_profiles: list[dict[str, Any]] = []
                for prof in raw_profiles:
                    item = dict(prof)
                    item["local_hash"] = self._compute_profile_local_hash(item)
                    local_profiles.append(item)
                proxy_url = self._resolve_cloud_proxy_url(cfg) if cfg.enabled else None
            except (CloudSyncError, ValueError) as exc:
                return _err(str(exc))

        remote_metas: list[dict[str, Any]] = []
        remote_error: str | None = None
        configured = bool(
            (cfg.webdav_url if cfg.provider == "webdav" else (cfg.s3_endpoint and cfg.s3_bucket))
        )
        if configured:
            try:
                remote_metas = list_remote_profiles(cfg, resolved_proxy_url=proxy_url)
            except (CloudSyncError, ValueError) as exc:
                remote_error = str(exc)

        items = compute_sync_diff(local_profiles, remote_metas, ledger)
        counts: dict[str, int] = {
            "total": len(items),
            "synced": 0,
            "local_only": 0,
            "remote_only": 0,
            "local_newer": 0,
            "remote_newer": 0,
            "conflict": 0,
        }
        for row in items:
            st = str(row.get("sync_status") or "")
            if st in counts:
                counts[st] += 1

        return _ok(
            {
                "config": sanitized,
                "configured": configured,
                "remote_error": remote_error,
                "summary": counts,
                "items": items,
            }
        )

    def cloud_sync_status(self) -> dict[str, Any]:
        """Alias of :meth:`get_cloud_sync_status` for MCP / automation callers."""
        return self.get_cloud_sync_status()

    def cloud_push_profile(
        self,
        profile_id: int | str,
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Package a stopped profile into ``.nebula``, E2E encrypt with Sync Passphrase, and upload."""
        opts = dict(options or {})
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._launcher is not None
            resolved = self.resolve_profile_identifier(profile_id)
            if not resolved.get("ok"):
                return resolved
            prof = dict(resolved["data"])
            pid = int(prof["id"])
            code = str(prof["code"])
            name = str(prof.get("name") or code)
            if self._launcher.is_running(pid):
                return _err(f"环境 {code} 正在运行中，请先关闭浏览器再推送到云端以避免数据库锁冲突")
            try:
                cfg = self._load_cloud_sync_config()
                if not cfg.passphrase:
                    return _err("尚未配置云同步加密口令 (Sync Passphrase)，请先在云同步设置中保存加密口令")
                proxy_url = self._resolve_cloud_proxy_url(cfg)
                ledger = self._load_cloud_sync_ledger()
                local_rev = int((ledger.get(code) or {}).get("last_revision") or 0)
                local_hash = self._compute_profile_local_hash(prof)
                vault_root = Path(str(self._config["vault_root"])).resolve()
                profile_dir = (vault_root / "profiles" / code).resolve()
                node_row = self._db.get_node(int(prof["node_id"])) if prof.get("node_id") else None
                chrome_bin = resolve_chromium_executable(self._chrome_exe)
                chrome_ready = chrome_bin.is_file()
            except (CloudSyncError, ValueError) as exc:
                return _err(str(exc))

        tmp_dir = Path(tempfile.mkdtemp(prefix="nebula_cloud_push_"))
        try:
            if bool(opts.get("include_user_data", True)) and (profile_dir / "Default" / "Preferences").is_file():
                _sync_profile_locale_prefs(
                    profile_dir,
                    str(prof.get("lang") or "en-US"),
                    platform=str(prof.get("platform") or get_host_os()),
                    screen_dims=parse_screen_resolution(prof.get("screen_resolution")),
                )
            tmp_bundle = tmp_dir / f"{code}.nebula"
            export_profile_bundle(
                prof,
                node=node_row,
                profile_dir=profile_dir,
                output_path=tmp_bundle,
                vault_root=vault_root,
                include_node=bool(opts.get("include_node", True)),
                include_cookies=bool(opts.get("include_cookies", True)),
                include_user_data=bool(opts.get("include_user_data", True)),
                password="",  # Encrypted below by push_profile_encrypted using NEBENC01 + Sync Passphrase
                chrome_exe=chrome_bin if chrome_ready else None,
            )
            bundle_bytes = tmp_bundle.read_bytes()
            meta = push_profile_encrypted(
                cfg,
                code=code,
                name=name,
                bundle_bytes=bundle_bytes,
                local_revision=local_rev,
                host_os=get_host_os(),
                resolved_proxy_url=proxy_url,
            )
        except (CloudSyncError, ProfileTransferError, OSError, ValueError) as exc:
            return _err(f"云端推送环境 {code} 失败: {exc}")
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

        with self._lock:
            if self._db is not None and self._vault_mounted:
                ledger = self._load_cloud_sync_ledger()
                ledger[code] = {
                    "last_revision": int(meta["revision"]),
                    "last_local_hash": local_hash,
                    "last_remote_sha256": str(meta["sha256"]),
                    "last_synced_at": str(meta["updated_at"]),
                }
                self._save_cloud_sync_ledger_unlocked(ledger)

        return _ok({"profile_id": pid, "code": code, "meta": meta})

    def cloud_push_profiles_batch(
        self,
        profile_ids: list[int | str],
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Batch-push multiple profiles to Cloud Sync with per-item fault isolation."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            targets = self._resolve_batch_profile_targets(profile_ids)

        results: list[dict[str, Any]] = []
        succeeded = 0
        failed = 0
        for ident, row, resolve_err in targets:
            if row is None:
                failed += 1
                results.append(
                    {
                        "profile_id": ident if isinstance(ident, int) else None,
                        "code": str(ident),
                        "ok": False,
                        "error": resolve_err or "环境不存在",
                        "data": None,
                    }
                )
                continue
            pid = int(row["id"])
            code = str(row.get("code") or pid)
            resp = self.cloud_push_profile(pid, options)
            if resp.get("ok"):
                succeeded += 1
                results.append(
                    {
                        "profile_id": pid,
                        "code": code,
                        "ok": True,
                        "error": None,
                        "data": resp.get("data"),
                    }
                )
            else:
                failed += 1
                results.append(
                    {
                        "profile_id": pid,
                        "code": code,
                        "ok": False,
                        "error": resp.get("error") or "推送失败",
                        "data": None,
                    }
                )

        return _ok(
            {
                "mode": "cloud_push",
                "total": len(results),
                "succeeded": succeeded,
                "failed": failed,
                "results": results,
            }
        )

    def cloud_pull_profile(
        self,
        code: str,
        conflict_strategy: str = "overwrite_local",
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Pull & decrypt a profile from Cloud Sync with explicit conflict resolution.

        ``conflict_strategy`` must be one of:
        - ``"overwrite_local"``: update existing local profile in-place (or create with same code if absent)
        - ``"overwrite_remote"``: resolve conflict by pushing local copy to overwrite remote
        - ``"save_as_new"``: import cloud copy as a brand-new local profile with a fresh code/seed
        """
        norm_code = str(code or "").strip()
        if not norm_code:
            return _err("环境编号 code 不能为空")
        strategy = str(conflict_strategy or "overwrite_local").strip().lower()
        if strategy not in ("overwrite_local", "overwrite_remote", "save_as_new"):
            return _err(f"不支持的冲突解决策略: {conflict_strategy!r}")

        if strategy == "overwrite_remote":
            return self.cloud_push_profile(norm_code, options)

        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None and self._launcher is not None
            try:
                cfg = self._load_cloud_sync_config()
                if not cfg.passphrase:
                    return _err("尚未配置云同步加密口令 (Sync Passphrase)")
                proxy_url = self._resolve_cloud_proxy_url(cfg)
            except (CloudSyncError, ValueError) as exc:
                return _err(str(exc))

            existing_local = self._db.get_profile_by_code(norm_code)
            if existing_local is not None and strategy == "overwrite_local":
                if self._launcher.is_running(int(existing_local["id"])):
                    return _err(f"本地环境 {norm_code} 正在运行中，请先关闭后再执行云端覆盖拉取")

        try:
            plaintext_bytes, meta = pull_profile_encrypted(cfg, norm_code, resolved_proxy_url=proxy_url)
        except (CloudSyncError, ValueError) as exc:
            return _err(f"云端拉取环境 {norm_code} 失败: {exc}")

        tmp_dir = Path(tempfile.mkdtemp(prefix="nebula_cloud_pull_"))
        try:
            tmp_bundle = tmp_dir / f"{norm_code}.nebula"
            tmp_bundle.write_bytes(plaintext_bytes)

            if existing_local is None or strategy == "save_as_new":
                import_payload: dict[str, Any] = {
                    "source_type": "file",
                    "file_path": str(tmp_bundle),
                    "seed_mode": "new" if strategy == "save_as_new" else "auto",
                    "node_mode": "dedup",
                    "restore_cookies": True,
                    "restore_user_data": True,
                }
                if strategy == "save_as_new":
                    import_payload["name_override"] = f"{meta.get('name') or norm_code} (云端副本)"
                imp_resp = self.import_profile_package(import_payload)
                if not imp_resp.get("ok"):
                    return imp_resp
                imp_data = dict(imp_resp["data"])
                created_prof = dict(imp_data["profile"])

                # If local copy did not exist, preserve cloud code when possible so diffs align cleanly
                if existing_local is None and str(created_prof.get("code")) != norm_code:
                    with self._lock:
                        if self._db is not None and self._db.get_profile_by_code(norm_code) is None:
                            vault_root = Path(str(self._config["vault_root"])).resolve()
                            old_dir = (vault_root / "profiles" / str(created_prof["code"])).resolve()
                            new_dir = (vault_root / "profiles" / norm_code).resolve()
                            try:
                                if old_dir.exists() and not new_dir.exists():
                                    shutil.move(str(old_dir), str(new_dir))
                                with self._db._lock:  # noqa: SLF001
                                    self._db._conn.execute(  # noqa: SLF001
                                        "UPDATE profiles SET code = ? WHERE id = ?",
                                        (norm_code, int(created_prof["id"])),
                                    )
                                    self._db._conn.commit()  # noqa: SLF001
                                created_prof = self._db.get_profile(int(created_prof["id"])) or created_prof
                                imp_data["profile"] = created_prof
                            except Exception:
                                pass

                with self._lock:
                    if self._db is not None and self._vault_mounted and existing_local is None:
                        ledger = self._load_cloud_sync_ledger()
                        ledger[str(created_prof["code"])] = {
                            "last_revision": int(meta["revision"]),
                            "last_local_hash": self._compute_profile_local_hash(created_prof),
                            "last_remote_sha256": str(meta["sha256"]),
                            "last_synced_at": str(meta["updated_at"]),
                        }
                        self._save_cloud_sync_ledger_unlocked(ledger)
                imp_data["meta"] = meta
                imp_data["strategy"] = strategy
                return _ok(imp_data)

            # In-place overwrite_local for existing local profile
            inspected = inspect_profile_bundle(tmp_bundle, password="")
            src_profile = dict(inspected.get("profile") or {})
            src_node = inspected.get("node")
            warnings: list[str] = []
            pid = int(existing_local["id"])

            with self._lock:
                err = self._require_vault()
                if err:
                    return _err(err)
                assert self._db is not None
                bound_node_id = existing_local.get("node_id")
                if isinstance(src_node, dict):
                    matched = self._find_matching_node(src_node)
                    if matched is not None:
                        bound_node_id = int(matched["id"])
                    else:
                        created_node = self._db.create_node(dict(src_node))
                        bound_node_id = int(created_node["id"])

                update_fields: dict[str, Any] = {
                    "name": str(src_profile.get("name") or existing_local.get("name") or norm_code),
                    "notes": str(src_profile.get("notes") or ""),
                    "node_id": bound_node_id,
                    "browser_brand": src_profile.get("browser_brand") or existing_local.get("browser_brand") or "chrome",
                    "brand_version": src_profile.get("brand_version") or "",
                    "platform": src_profile.get("platform") or existing_local.get("platform") or get_host_os(),
                    "cpu_cores": src_profile.get("cpu_cores") or existing_local.get("cpu_cores") or 8,
                    "memory_gb": src_profile.get("memory_gb") or existing_local.get("memory_gb") or 8,
                    "timezone": src_profile.get("timezone") or existing_local.get("timezone") or "America/Los_Angeles",
                    "lang": src_profile.get("lang") or existing_local.get("lang") or "en-US",
                    "window_size": src_profile.get("window_size") or existing_local.get("window_size") or "1366,768",
                    "screen_resolution": src_profile.get("screen_resolution") or "auto",
                    "device_scale_factor": src_profile.get("device_scale_factor") or "auto",
                    "color_scheme": src_profile.get("color_scheme") or "auto",
                    "refresh_rate": src_profile.get("refresh_rate"),
                    "disable_canvas_audio_noise": _normalize_bool_int(
                        src_profile.get("disable_canvas_audio_noise"), default=0
                    ),
                    "strict_software_raster": _normalize_bool_int(
                        src_profile.get("strict_software_raster"), default=0
                    ),
                }
                _validate_profile_hardware_fields(update_fields)
                updated_prof = self._db.update_profile(pid, update_fields)
                vault_root = Path(str(self._config["vault_root"])).resolve()
                target_profile_dir = (vault_root / "profiles" / norm_code).resolve()
                chrome_bin = resolve_chromium_executable(self._chrome_exe)
                chrome_ready = chrome_bin.is_file()

            ext_res = extract_profile_bundle(
                tmp_bundle,
                target_profile_dir=target_profile_dir,
                vault_root=vault_root,
                password="",
                restore_cookies=True,
                restore_user_data=True,
                chrome_exe=chrome_bin if chrome_ready else None,
            )
            if ext_res.get("cookies_skipped_reason"):
                warnings.append(str(ext_res["cookies_skipped_reason"]))
            _sync_profile_locale_prefs(
                target_profile_dir,
                str(updated_prof.get("lang") or "en-US"),
                platform=str(updated_prof.get("platform") or get_host_os()),
                screen_dims=parse_screen_resolution(updated_prof.get("screen_resolution")),
            )

            with self._lock:
                if self._db is not None and self._xray is not None:
                    self._sync_xray()
                if self._db is not None and self._vault_mounted:
                    fresh = self._db.get_profile(pid) or updated_prof
                    ledger = self._load_cloud_sync_ledger()
                    ledger[norm_code] = {
                        "last_revision": int(meta["revision"]),
                        "last_local_hash": self._compute_profile_local_hash(fresh),
                        "last_remote_sha256": str(meta["sha256"]),
                        "last_synced_at": str(meta["updated_at"]),
                    }
                    self._save_cloud_sync_ledger_unlocked(ledger)
                    updated_prof = fresh

            return _ok(
                {
                    "profile": updated_prof,
                    "strategy": strategy,
                    "meta": meta,
                    "files_restored": int(ext_res.get("user_data_files_restored") or 0),
                    "cookies_restored": int(ext_res.get("cookies_restored") or 0),
                    "warnings": warnings,
                }
            )
        except (CloudSyncError, ProfileTransferError, OSError, ValueError) as exc:
            return _err(f"应用云端环境 {norm_code} 失败: {exc}")
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def cloud_backup_vault(self, retain_count: int | None = None) -> dict[str, Any]:
        """Create local online SQLite + Mod backup, encrypt via ``NEBENC01``, and upload to Cloud."""
        local_resp = self.backup_vault()
        if not local_resp.get("ok"):
            return local_resp
        local_data = dict(local_resp["data"])
        backup_path = Path(str(local_data["backup_path"]))
        mod_backups = [Path(p) for p in (local_data.get("mod_backups") or []) if p]

        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            try:
                cfg = self._load_cloud_sync_config()
                if not cfg.passphrase:
                    return _err("尚未配置云同步加密口令 (Sync Passphrase)，无法加密上传整库备份")
                proxy_url = self._resolve_cloud_proxy_url(cfg)
            except (CloudSyncError, ValueError) as exc:
                return _err(str(exc))

        try:
            upload_res = upload_encrypted_vault_backup(
                cfg,
                backup_path,
                mod_backup_paths=mod_backups,
                retain_count=retain_count,
                resolved_proxy_url=proxy_url,
            )
            return _ok(
                {
                    "local_backup_path": str(backup_path),
                    **upload_res,
                }
            )
        except (CloudSyncError, OSError, ValueError) as exc:
            return _err(f"上传加密整库快照失败: {exc}")

    def list_cloud_backups(self) -> dict[str, Any]:
        """List encrypted vault backups stored in WebDAV / S3."""
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            try:
                cfg = self._load_cloud_sync_config()
                proxy_url = self._resolve_cloud_proxy_url(cfg)
            except (CloudSyncError, ValueError) as exc:
                return _err(str(exc))
        try:
            backups = list_remote_backups(cfg, resolved_proxy_url=proxy_url)
            return _ok(backups)
        except (CloudSyncError, ValueError) as exc:
            return _err(f"获取云端备份列表失败: {exc}")

    def restore_cloud_backup(self, filename_or_key: str) -> dict[str, Any]:
        """Safely download, decrypt, verify, and restore a cloud vault snapshot (pre-backing up local DB first)."""
        target = str(filename_or_key or "").strip()
        if not target:
            return _err("请指定要恢复的云端快照文件名")

        # Pre-backup local vault before touching anything
        pre_backup_resp = self.backup_vault()
        if not pre_backup_resp.get("ok"):
            return _err(f"恢复前自动备份本地数据库失败，已中止恢复: {pre_backup_resp.get('error')}")
        pre_backup_path = str(pre_backup_resp["data"]["backup_path"])

        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            try:
                cfg = self._load_cloud_sync_config()
                if not cfg.passphrase:
                    return _err("尚未配置云同步加密口令 (Sync Passphrase)")
                proxy_url = self._resolve_cloud_proxy_url(cfg)
                vault_root = Path(str(self._config["vault_root"])).resolve()
            except (CloudSyncError, ValueError) as exc:
                return _err(str(exc))

        tmp_dir = Path(tempfile.mkdtemp(prefix="nebula_cloud_restore_"))
        try:
            restored_info = download_and_decrypt_vault_backup(
                cfg,
                target,
                tmp_dir,
                resolved_proxy_url=proxy_url,
            )
            extracted_db = Path(str(restored_info["vault_db_path"]))
            # Verify SQLite integrity before swapping
            chk_conn = sqlite3.connect(str(extracted_db))
            try:
                chk_row = chk_conn.execute("PRAGMA integrity_check").fetchone()
                if not chk_row or str(chk_row[0]).lower() != "ok":
                    return _err(f"云端快照 SQLite 完整性校验失败: {chk_row}")
            finally:
                chk_conn.close()

            with self._lock:
                self._teardown_vault_services(stop_browsers=True)
                live_db = vault_root / "vault.db"
                for suffix in ("-wal", "-shm"):
                    sidecar = vault_root / f"vault.db{suffix}"
                    if sidecar.exists():
                        try:
                            sidecar.unlink()
                        except OSError:
                            pass
                tmp_live = vault_root / f".vault_restore_{os.getpid()}.db"
                shutil.copy2(extracted_db, tmp_live)
                os.replace(tmp_live, live_db)

                # Restore optional mod backup files safely into {vault_root}/mods/
                restored_mods: list[str] = []
                extracted_mods_dir = tmp_dir / "mods"
                if extracted_mods_dir.is_dir():
                    dest_mods_root = (vault_root / "mods").resolve()
                    dest_mods_root.mkdir(parents=True, exist_ok=True)
                    for mf in sorted(extracted_mods_dir.rglob("*")):
                        if not mf.is_file() or mf.is_symlink():
                            continue
                        rel = mf.relative_to(extracted_mods_dir)
                        dest_f = (dest_mods_root / rel).resolve()
                        if not dest_f.is_relative_to(dest_mods_root):
                            continue
                        dest_f.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(mf, dest_f)
                        restored_mods.append(rel.as_posix())

                mounted = self._try_initialize_vault(auto_start_xray=True)
                if not mounted:
                    return _err(f"快照已写入但重新挂载失败: {self._vault_error}")

            return _ok(
                {
                    "restored_from": target,
                    "pre_restore_backup_path": pre_backup_path,
                    "restored_mod_files": restored_mods,
                    "manifest": restored_info.get("manifest"),
                }
            )
        except (CloudSyncError, sqlite3.Error, OSError, ValueError) as exc:
            return _err(f"恢复云端快照失败（本地原库已安全备份于 {pre_backup_path}）: {exc}")
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    # ------------------------------------------------------------------
    # GitHub Mod Store & Per-Mod Toggle IPC (Module 3)
    # ------------------------------------------------------------------

    def _load_mod_store_settings_unlocked(self) -> dict[str, Any]:
        defaults = {
            "mirror_prefix": "",
            "proxy_mode": "system",
            "custom_proxy_url": "",
            "github_token": "",
        }
        if not self._vault_mounted or self._db is None:
            return defaults
        raw = self._db.get_setting("mod_store_settings")
        if not raw:
            return defaults
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return {**defaults, **{k: str(v or "").strip() for k, v in parsed.items() if k in defaults}}
        except Exception:
            pass
        return defaults

    @staticmethod
    def _sanitize_mod_store_settings(cfg: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "mirror_prefix": str(cfg.get("mirror_prefix") or ""),
            "proxy_mode": str(cfg.get("proxy_mode") or "system"),
            "custom_proxy_url": str(cfg.get("custom_proxy_url") or ""),
            "has_github_token": bool(str(cfg.get("github_token") or "").strip()),
            "catalog_url": OFFICIAL_CATALOG_URL,
            "registry_url": OFFICIAL_REGISTRY_URL,
        }

    def _resolve_store_or_updater_proxy(self, cfg: Mapping[str, Any]) -> str | None:
        mode = str(cfg.get("proxy_mode") or "system").strip().lower()
        if mode == "custom":
            return str(cfg.get("custom_proxy_url") or "").strip() or None
        if mode == "direct":
            return None
        # system proxy best-effort detection
        try:
            if __package__ in (None, ""):
                from mod_manager import _detect_os_system_proxy
            else:
                from .mod_manager import _detect_os_system_proxy
            return _detect_os_system_proxy()
        except Exception:
            return None

    def get_mod_store_settings(self) -> dict[str, Any]:
        with self._lock:
            cfg = self._load_mod_store_settings_unlocked()
            return _ok(self._sanitize_mod_store_settings(cfg))

    def save_mod_store_settings(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            return _err("Mod 商城设置参数必须为对象")
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            current = self._load_mod_store_settings_unlocked()
            updated = dict(current)
            for key in ("mirror_prefix", "proxy_mode", "custom_proxy_url"):
                if key in payload and payload[key] is not None:
                    updated[key] = str(payload[key]).strip()
            if payload.get("clear_github_token"):
                updated["github_token"] = ""
            elif "github_token" in payload and payload["github_token"] is not None and str(payload["github_token"]).strip():
                updated["github_token"] = str(payload["github_token"]).strip()
            self._db.set_setting("mod_store_settings", json.dumps(updated, ensure_ascii=False))
            return _ok(self._sanitize_mod_store_settings(updated))

    def list_mod_store_catalog(
        self,
        force_refresh: bool = False,
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Fetch official GitHub Mod Store catalog (with ETag cache & registry fallback) annotated with local mods."""
        opts = dict(options or {})
        with self._lock:
            store = self._get_mod_store_service()
            cfg = self._load_mod_store_settings_unlocked()
            installed_mods = self._mod_manager.list_mods() if self._mod_manager is not None else []
        mirror = str(opts.get("mirror_prefix") if "mirror_prefix" in opts else cfg.get("mirror_prefix") or "").strip()
        proxy_url = str(opts.get("proxy_url") or "").strip() or self._resolve_store_or_updater_proxy(cfg)
        try:
            catalog = store.get_catalog(
                installed_mods=installed_mods,
                mirror_prefix=mirror,
                proxy_url=proxy_url,
                force_refresh=bool(force_refresh),
            )
            return _ok(catalog)
        except (ModStoreError, ValueError) as exc:
            return _err(f"获取 Mod 商城目录失败: {exc}")
        except Exception as exc:
            return _err(f"获取 Mod 商城目录异常: {exc}")

    def inspect_mod_install(
        self,
        source: str,
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Phase 1 of Mod installation: download, verify SHA-256 & manifest, stage, and return permissions preview."""
        opts = dict(options or {})
        with self._lock:
            store = self._get_mod_store_service()
            cfg = self._load_mod_store_settings_unlocked()
        mirror = str(opts.get("mirror_prefix") if "mirror_prefix" in opts else cfg.get("mirror_prefix") or "").strip()
        token = str(opts.get("github_token") if "github_token" in opts else cfg.get("github_token") or "").strip()
        proxy_url = str(opts.get("proxy_url") or "").strip() or self._resolve_store_or_updater_proxy(cfg)
        try:
            preview = store.inspect_source(
                str(source or "").strip(),
                expected_sha256=opts.get("expected_sha256") or opts.get("sha256"),
                is_official=bool(opts.get("is_official", False)),
                github_token=token,
                mirror_prefix=mirror,
                proxy_url=proxy_url,
                mod_id_hint=opts.get("mod_id_hint") or opts.get("mod_id"),
                changelog=str(opts.get("changelog") or ""),
            )
            return _ok(preview)
        except (ModStoreSecurityError, ModStoreError, ValueError) as exc:
            return _err(str(exc))
        except Exception as exc:
            return _err(f"解析 Mod 安装包失败: {exc}")

    def confirm_install_mod(self, inspect_token: str) -> dict[str, Any]:
        """Phase 2 of Mod installation: atomically install staged Mod into writable user directory and hot-reload."""
        with self._lock:
            store = self._get_mod_store_service()
            target_dir = self._resolve_user_mods_dir()
        try:
            installed = store.install_confirmed(
                str(inspect_token or "").strip(),
                target_mods_dir=target_dir,
            )
        except (ModStoreSecurityError, ModStoreError, ValueError) as exc:
            return _err(str(exc))
        except Exception as exc:
            return _err(f"安装 Mod 失败: {exc}")

        with self._lock:
            if self._mod_manager is not None:
                self._mod_manager.set_writable_mods_dir(target_dir)
                mods = self._mod_manager.discover_and_load()
            else:
                mods = []
        return _ok({"installed": installed, "mods": mods})

    def uninstall_user_mod(self, mod_id: str) -> dict[str, Any]:
        """Uninstall a user-installed Mod without touching bundled Mods or Vault Mod runtime data."""
        cleaned_id = str(mod_id or "").strip()
        with self._lock:
            store = self._get_mod_store_service()
            target_dir = self._resolve_user_mods_dir()
            if self._mod_manager is not None:
                found = [m for m in self._mod_manager.list_mods() if m.get("id") == cleaned_id]
                if found and not found[0].get("removable"):
                    return _err(f"Mod '{cleaned_id}' 为内置扩展，无法卸载（可在列表中选择禁用）")
            try:
                removed = store.uninstall_mod(cleaned_id, target_mods_dir=target_dir)
            except (ModStoreSecurityError, ModStoreError, ValueError) as exc:
                return _err(str(exc))

            disabled = self._load_disabled_mod_ids()
            if cleaned_id in disabled:
                disabled.discard(cleaned_id)
                self._save_disabled_mod_ids(disabled)
            if self._mod_manager is not None:
                self._mod_manager.set_disabled_mod_ids(disabled)
                mods = self._mod_manager.discover_and_load()
            else:
                mods = []
            return _ok({"removed": removed, "mods": mods})

    def set_mod_enabled(self, mod_id: str, enabled: bool) -> dict[str, Any]:
        """Enable or disable a Mod persistently in ``vault.db`` and hot-reload immediately."""
        cleaned_id = str(mod_id or "").strip()
        if not cleaned_id:
            return _err("Mod ID 不能为空")
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            disabled = self._load_disabled_mod_ids()
            if bool(enabled):
                disabled.discard(cleaned_id)
            else:
                disabled.add(cleaned_id)
            self._save_disabled_mod_ids(disabled)
            if self._mod_manager is not None:
                self._mod_manager.set_disabled_mod_ids(disabled)
                mods = self._mod_manager.discover_and_load()
            else:
                mods = []
            return _ok({"mod_id": cleaned_id, "enabled": bool(enabled), "mods": mods})

    # ------------------------------------------------------------------
    # GitHub Releases Auto-Updater IPC (Module 4)
    # ------------------------------------------------------------------

    def _load_updater_config_unlocked(self) -> dict[str, Any]:
        defaults = {
            "repo": DEFAULT_UPDATE_REPO,
            "auto_check_on_startup": True,
            "include_prerelease": False,
            "mirror_prefix": "",
            "proxy_mode": "system",
            "custom_proxy_url": "",
            "github_token": "",
            "ignored_version": "",
        }
        if not self._vault_mounted or self._db is None:
            return defaults
        raw = self._db.get_setting("updater_config")
        if not raw:
            return defaults
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                merged = dict(defaults)
                for k in defaults:
                    if k in parsed and parsed[k] is not None:
                        merged[k] = parsed[k]
                merged["auto_check_on_startup"] = bool(merged["auto_check_on_startup"])
                merged["include_prerelease"] = bool(merged["include_prerelease"])
                merged["repo"] = str(merged["repo"] or DEFAULT_UPDATE_REPO).strip() or DEFAULT_UPDATE_REPO
                return merged
        except Exception:
            pass
        return defaults

    @staticmethod
    def _sanitize_updater_config(cfg: Mapping[str, Any]) -> dict[str, Any]:
        host_os, arch = detect_platform_arch()
        return {
            "current_version": APP_VERSION,
            "host_os": host_os,
            "arch": arch,
            "repo": str(cfg.get("repo") or DEFAULT_UPDATE_REPO),
            "auto_check_on_startup": bool(cfg.get("auto_check_on_startup", True)),
            "include_prerelease": bool(cfg.get("include_prerelease", False)),
            "mirror_prefix": str(cfg.get("mirror_prefix") or ""),
            "proxy_mode": str(cfg.get("proxy_mode") or "system"),
            "custom_proxy_url": str(cfg.get("custom_proxy_url") or ""),
            "ignored_version": str(cfg.get("ignored_version") or ""),
            "has_github_token": bool(str(cfg.get("github_token") or "").strip()),
        }

    def get_updater_config(self) -> dict[str, Any]:
        with self._lock:
            cfg = self._load_updater_config_unlocked()
            return _ok(self._sanitize_updater_config(cfg))

    def save_updater_config(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            return _err("自动更新配置参数必须为对象")
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            current = self._load_updater_config_unlocked()
            updated = dict(current)
            for bool_key in ("auto_check_on_startup", "include_prerelease"):
                if bool_key in payload and payload[bool_key] is not None:
                    updated[bool_key] = bool(payload[bool_key])
            for str_key in ("repo", "mirror_prefix", "proxy_mode", "custom_proxy_url", "ignored_version"):
                if str_key in payload and payload[str_key] is not None:
                    updated[str_key] = str(payload[str_key]).strip()
            if not updated.get("repo"):
                updated["repo"] = DEFAULT_UPDATE_REPO
            if payload.get("clear_github_token"):
                updated["github_token"] = ""
            elif "github_token" in payload and payload["github_token"] is not None and str(payload["github_token"]).strip():
                updated["github_token"] = str(payload["github_token"]).strip()
            self._db.set_setting("updater_config", json.dumps(updated, ensure_ascii=False))
            return _ok(self._sanitize_updater_config(updated))

    def check_app_update(
        self,
        force: bool = False,
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Check GitHub Releases for any newer SemVer release (including patch versions)."""
        opts = dict(options or {})
        with self._lock:
            cfg = self._load_updater_config_unlocked()
        repo = str(opts.get("repo") or cfg.get("repo") or DEFAULT_UPDATE_REPO).strip()
        include_pre = bool(opts.get("include_prerelease", cfg.get("include_prerelease", False)))
        mirror = str(opts.get("mirror_prefix") if "mirror_prefix" in opts else cfg.get("mirror_prefix") or "").strip()
        token = str(opts.get("github_token") if "github_token" in opts else cfg.get("github_token") or "").strip()
        ignored = str(cfg.get("ignored_version") or "").strip()
        proxy_url = str(opts.get("proxy_url") or "").strip() or self._resolve_store_or_updater_proxy(cfg)
        try:
            res = self._updater.check_for_updates(
                APP_VERSION,
                repo=repo,
                include_prerelease=include_pre,
                github_token=token,
                mirror_prefix=mirror,
                proxy_url=proxy_url,
                ignored_version=ignored,
                force=bool(force),
            )
            return _ok(res)
        except (UpdaterError, ValueError) as exc:
            return _err(str(exc))
        except Exception as exc:
            return _err(f"检查更新失败: {exc}")

    def start_update_download(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Start background streaming download of the matched release asset with mandatory SHA-256 verification."""
        data = dict(payload or {})
        download_url = str(data.get("download_url") or "").strip()
        filename = str(data.get("filename") or "").strip()
        expected_sha256 = str(data.get("sha256") or data.get("expected_sha256") or "").strip()
        if not download_url or not filename:
            return _err("缺少安装包下载地址或文件名，请先点击「检查更新」")
        if not expected_sha256:
            return _err("缺少官方 SHA-256 校验值，出于安全策略拒绝下载未签名校验的安装包")

        with self._lock:
            cfg = self._load_updater_config_unlocked()
        mirror = str(data.get("mirror_prefix") if "mirror_prefix" in data else cfg.get("mirror_prefix") or "").strip()
        token = str(cfg.get("github_token") or "").strip()
        proxy_url = str(data.get("proxy_url") or "").strip() or self._resolve_store_or_updater_proxy(cfg)
        try:
            status = self._updater.start_download(
                download_url,
                filename,
                expected_sha256=expected_sha256,
                mirror_prefix=mirror,
                proxy_url=proxy_url,
                github_token=token,
            )
            return _ok(status)
        except (UpdateChecksumError, UpdaterError, ValueError) as exc:
            return _err(str(exc))
        except Exception as exc:
            return _err(f"启动更新下载失败: {exc}")

    def get_update_download_status(self) -> dict[str, Any]:
        return _ok(self._updater.get_download_status())

    def cancel_update_download(self) -> dict[str, Any]:
        return _ok(self._updater.cancel_download())

    def apply_app_update(self, silent: bool = False) -> dict[str, Any]:
        """Re-verify SHA-256, gracefully shut down browsers/Xray/DB, and hand off to platform installer."""
        def _before_exit() -> None:
            self.safe_shutdown_all()

        try:
            result = self._updater.apply_downloaded_update(
                on_before_exit=_before_exit,
                host_os=get_host_os(),
                app_dir=self._base_dir,
                silent=bool(silent),
                dry_run=False,
            )
            with self._lock:
                cb = self._exit_callback
            if cb is not None and result.get("action") in ("run_installer", "replace_script"):
                def _close_win() -> None:
                    try:
                        cb()
                    except Exception:
                        pass

                timer = threading.Timer(0.35, _close_win)
                timer.daemon = True
                timer.start()
            return _ok(result)
        except (UpdateChecksumError, UpdaterError, ValueError) as exc:
            return _err(str(exc))
        except Exception as exc:
            return _err(f"应用更新失败: {exc}")

    def ignore_update_version(self, version: str) -> dict[str, Any]:
        """Persist a version string so silent startup update prompts skip it."""
        cleaned = str(version or "").strip()
        with self._lock:
            err = self._require_vault()
            if err:
                return _err(err)
            assert self._db is not None
            current = self._load_updater_config_unlocked()
            current["ignored_version"] = cleaned
            self._db.set_setting("updater_config", json.dumps(current, ensure_ascii=False))
            return _ok({"ignored_version": cleaned})

    def get_clipboard_text(self) -> dict[str, Any]:
        """Read plain Unicode text from the host OS clipboard (for custom input context menu)."""
        try:
            return _ok({"text": _read_os_clipboard()})
        except Exception as exc:
            return _err(f"读取剪贴板失败: {exc}")

    def set_clipboard_text(self, text: str) -> dict[str, Any]:
        """Write plain Unicode text to the host OS clipboard (for custom input context menu)."""
        try:
            _write_os_clipboard("" if text is None else str(text))
            return _ok({"copied": True})
        except Exception as exc:
            return _err(f"写入剪贴板失败: {exc}")

    def exit_app(self) -> dict[str, Any]:
        """Run :meth:`safe_shutdown_all`, then close the PyWebView window cleanly."""
        shutdown_resp = self.safe_shutdown_all()
        with self._lock:
            cb = self._exit_callback

        if cb is not None:
            def _trigger_exit() -> None:
                try:
                    cb()
                except Exception:
                    pass

            timer = threading.Timer(0.15, _trigger_exit)
            timer.daemon = True
            timer.start()

        if shutdown_resp.get("ok"):
            data = dict(shutdown_resp.get("data") or {})
            data["exiting"] = True
            return _ok(data)
        return shutdown_resp


def _win32_clipboard_apis() -> tuple[Any, Any]:
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = wintypes.BOOL
    user32.EmptyClipboard.argtypes = []
    user32.EmptyClipboard.restype = wintypes.BOOL
    user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
    user32.IsClipboardFormatAvailable.restype = wintypes.BOOL
    user32.GetClipboardData.argtypes = [wintypes.UINT]
    user32.GetClipboardData.restype = wintypes.HANDLE
    user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user32.SetClipboardData.restype = wintypes.HANDLE

    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
    kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalFree.restype = wintypes.HGLOBAL
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalUnlock.restype = wintypes.BOOL
    kernel32.GlobalSize.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalSize.restype = ctypes.c_size_t
    return user32, kernel32


def _macos_utf8_env() -> dict[str, str]:
    """Return environment forcing UTF-8 locale for macOS ``pbcopy`` / ``pbpaste``."""
    return {**os.environ, "LANG": "en_US.UTF-8", "LC_CTYPE": "UTF-8"}


def _linux_clipboard_read_cmds(env: Mapping[str, str] | None = None) -> list[list[str]]:
    """Return Linux clipboard read commands prioritized for Wayland vs X11."""
    effective_env = os.environ if env is None else env
    if effective_env.get("WAYLAND_DISPLAY"):
        return [
            ["wl-paste", "--no-newline"],
            ["xclip", "-selection", "clipboard", "-o"],
            ["xsel", "--clipboard", "--output"],
        ]
    return [
        ["xclip", "-selection", "clipboard", "-o"],
        ["xsel", "--clipboard", "--output"],
        ["wl-paste", "--no-newline"],
    ]


def _linux_clipboard_write_cmds(env: Mapping[str, str] | None = None) -> list[list[str]]:
    """Return Linux clipboard write commands prioritized for Wayland vs X11."""
    effective_env = os.environ if env is None else env
    if effective_env.get("WAYLAND_DISPLAY"):
        return [
            ["wl-copy"],
            ["xclip", "-selection", "clipboard", "-i"],
            ["xsel", "--clipboard", "--input"],
        ]
    return [
        ["xclip", "-selection", "clipboard", "-i"],
        ["xsel", "--clipboard", "--input"],
        ["wl-copy"],
    ]


def _read_os_clipboard() -> str:
    if os.name == "nt":
        cf_unicodetext = 13
        user32, kernel32 = _win32_clipboard_apis()
        opened = False
        for _ in range(25):
            if user32.OpenClipboard(None):
                opened = True
                break
            time.sleep(0.02)
        if not opened:
            raise OSError("无法打开系统剪贴板")
        try:
            if not user32.IsClipboardFormatAvailable(cf_unicodetext):
                return ""
            handle = user32.GetClipboardData(cf_unicodetext)
            if not handle:
                return ""
            ptr = kernel32.GlobalLock(handle)
            if not ptr:
                return ""
            try:
                byte_size = int(kernel32.GlobalSize(handle) or 0)
                if byte_size <= 0:
                    return ""
                max_chars = byte_size // 2
                if max_chars <= 0:
                    return ""
                raw_text = ctypes.wstring_at(ptr, max_chars).split("\x00", 1)[0]
                return raw_text.replace("\r\n", "\n")
            finally:
                kernel32.GlobalUnlock(handle)
        finally:
            user32.CloseClipboard()

    if sys.platform == "darwin":
        proc = subprocess.run(
            ["pbpaste"],
            capture_output=True,
            timeout=8,
            check=False,
            env=_macos_utf8_env(),
        )
        if proc.returncode != 0:
            err_detail = (proc.stderr or b"").decode("utf-8", errors="replace").strip()
            raise OSError(
                f"读取 macOS 系统剪贴板失败 (exit={proc.returncode}): {err_detail or 'pbpaste error'}"
            )
        return (proc.stdout or b"").decode("utf-8", errors="replace").replace("\r\n", "\n")

    any_found = False
    saw_empty = False
    errors: list[str] = []
    for cmd in _linux_clipboard_read_cmds(os.environ):
        if not shutil.which(cmd[0]):
            continue
        any_found = True
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=6, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            errors.append(f"{cmd[0]}: {exc}")
            continue
        if proc.returncode == 0:
            return (proc.stdout or b"").decode("utf-8", errors="replace").replace("\r\n", "\n")
        stderr_text = (proc.stderr or b"").decode("utf-8", errors="replace").strip()
        stderr_low = stderr_text.lower()
        if proc.returncode == 1 and (
            not stderr_text
            or "nothing is copied" in stderr_low
            or "no selection" in stderr_low
            or "target string not available" in stderr_low
            or "target utf8_string not available" in stderr_low
        ):
            saw_empty = True
        else:
            errors.append(
                f"{cmd[0]} exit={proc.returncode}" + (f" ({stderr_text})" if stderr_text else "")
            )

    if not any_found:
        raise OSError("未检测到系统剪贴板工具（请安装 wl-clipboard、xclip 或 xsel）")
    if saw_empty:
        return ""
    if errors:
        raise OSError(f"读取 Linux 系统剪贴板失败: {'; '.join(errors)}")
    return ""


def _write_os_clipboard(text: str) -> None:
    if os.name == "nt":
        cf_unicodetext = 13
        gmem_moveable = 0x0002
        user32, kernel32 = _win32_clipboard_apis()
        normalized = text.replace("\r\n", "\n").replace("\n", "\r\n")
        raw = normalized.encode("utf-16-le") + b"\x00\x00"
        hmem = kernel32.GlobalAlloc(gmem_moveable, len(raw))
        if not hmem:
            raise OSError("分配剪贴板内存失败")
        ptr = kernel32.GlobalLock(hmem)
        if not ptr:
            kernel32.GlobalFree(hmem)
            raise OSError("锁定剪贴板内存失败")
        try:
            ctypes.memmove(ptr, raw, len(raw))
        finally:
            kernel32.GlobalUnlock(hmem)

        opened = False
        for _ in range(25):
            if user32.OpenClipboard(None):
                opened = True
                break
            time.sleep(0.02)
        if not opened:
            kernel32.GlobalFree(hmem)
            raise OSError("无法打开系统剪贴板")
        try:
            user32.EmptyClipboard()
            if not user32.SetClipboardData(cf_unicodetext, hmem):
                kernel32.GlobalFree(hmem)
                raise OSError("设置剪贴板内容失败")
        finally:
            user32.CloseClipboard()
        return

    if sys.platform == "darwin":
        subprocess.run(
            ["pbcopy"],
            input=text.encode("utf-8"),
            timeout=8,
            check=True,
            env=_macos_utf8_env(),
        )
        return

    any_found = False
    errors: list[str] = []
    payload = text.encode("utf-8")
    for cmd in _linux_clipboard_write_cmds(os.environ):
        if not shutil.which(cmd[0]):
            continue
        any_found = True
        proc: subprocess.Popen[bytes] | None = None
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if proc.stdin is not None:
                try:
                    proc.stdin.write(payload)
                except BrokenPipeError:
                    pass
                finally:
                    try:
                        proc.stdin.close()
                    except OSError:
                        pass
            proc.wait(timeout=6)
            if proc.returncode == 0:
                return
            errors.append(f"{cmd[0]} exit={proc.returncode}")
        except subprocess.TimeoutExpired as exc:
            if proc is not None:
                try:
                    proc.kill()
                    proc.wait(timeout=1)
                except Exception:
                    pass
            errors.append(f"{cmd[0]}: {exc}")
        except OSError as exc:
            errors.append(f"{cmd[0]}: {exc}")

    if not any_found:
        raise OSError("未检测到系统剪贴板工具（请安装 wl-clipboard、xclip 或 xsel）")
    raise OSError(f"写入 Linux 系统剪贴板失败: {'; '.join(errors)}")


__all__ = [
    "APP_VERSION",
    "CLIPBOARD_LARGE_WARNING_CHARS",
    "ManagerAPI",
    "DEFAULT_CONFIG",
    "CLOUDFLARE_META_URL",
    "IP2LOCATION_IO_URL",
    "IP2LOCATION_DEMO_URL_BASE",
    "PROXY_WARMUP_URL",
    "PROXY_WARMUP_MAX_TIMEOUT",
    "COUNTRY_LANG_MAP",
    "COUNTRY_NAME_MAP",
    "map_country_to_lang",
    "resolve_timezone_from_geo",
    "warmup_profile_proxy",
    "evaluate_ip_quality",
    "get_host_os",
    "get_bundle_root",
    "get_default_config",
    "get_resource_dir",
    "get_app_dir",
]
