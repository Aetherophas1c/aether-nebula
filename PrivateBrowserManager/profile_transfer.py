"""Cross-platform single-profile export, import, and clipboard transfer engine.

Supports portable migration of Chromium profiles across Windows, macOS, and Linux:
- File bundle export/import (``.nebula-profile`` / ``.zip``) with cache exclusion,
  ``Local State`` ``os_crypt`` stripping, and ``Preferences`` host-path sanitization.
- Zero-dependency offline loopback CDP WebSocket transport (strictly ``127.0.0.1``)
  for extracting decrypted cookies on the source OS and re-encrypting them with the
  target OS keystore (DPAPI / Keychain / Secret Service) without any network traffic.
- Compact clipboard transfer format (``NEBULA-PROFILE-V1:<base64url>``) with SHA-256
  integrity verification.
- Optional pure-stdlib authenticated password encryption (``NEBENC01``: PBKDF2-HMAC-SHA256
  200,000 iterations + SHA-256 CTR stream cipher + encrypt-then-MAC HMAC-SHA256).
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Callable
from datetime import datetime, timezone
import gzip
import hashlib
import hmac
import http.client
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any
from urllib.parse import urlsplit
import zipfile
import zlib

try:
    from .browser_launcher import (
        _allocate_loopback_port,
        _ensure_posix_executable,
        get_os_crypt_launch_flags,
        resolve_chromium_executable,
    )
except ImportError:  # pragma: no cover - fallback for direct script execution
    from browser_launcher import (  # type: ignore[no-redef]
        _allocate_loopback_port,
        _ensure_posix_executable,
        get_os_crypt_launch_flags,
        resolve_chromium_executable,
    )


PROFILE_EXPORT_SCHEMA_VERSION: int = 1
CLIPBOARD_PREFIX: str = "NEBULA-PROFILE-V1:"
ENCRYPTED_MAGIC: bytes = b"NEBENC01"
PBKDF2_ITERATIONS: int = 200_000
_SALT_SIZE: int = 16
_NONCE_SIZE: int = 16
_TAG_SIZE: int = 32
_MIN_ENCRYPTED_SIZE: int = len(ENCRYPTED_MAGIC) + _SALT_SIZE + _NONCE_SIZE + _TAG_SIZE
_MAX_CLIPBOARD_DECOMPRESSED_BYTES: int = 32 * 1024 * 1024  # 32 MiB DoS guard
_WS_GUID: str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

ALLOWED_CLIPBOARD_SCOPES: tuple[str, ...] = (
    "config_only",
    "config_node",
    "config_node_cookies",
)

# Directories excluded from portable profile archives (case-insensitive).
# Inside "Service Worker", "CacheStorage" and "ScriptCache" are skipped by name
# while preserving "Service Worker/Database".
SKIP_DIR_NAMES: frozenset[str] = frozenset(
    {
        "cache",
        "code cache",
        "gpucache",
        "grshadercache",
        "shadercache",
        "dawngraphitecache",
        "dawnwebgpucache",
        "cachestorage",
        "crashpad",
        "browsermetrics",
        "component_crx_cache",
        "extensions_crx_cache",
        "optimizationguidepredictionmodels",
        "safe browsing",
        "blob_storage",
        "scriptcache",
        "wasmcache",
    }
)

# Lock files, host-specific generated files, and OS-bound encrypted DBs excluded on export.
SKIP_LOCK_FILE_NAMES: frozenset[str] = frozenset(
    {
        "singletonlock",
        "singletonsocket",
        "singletoncookie",
        "lock",
        "lockfile",
        ".parentlock",
        "runningchromeversion",
        "fonts.conf",
    }
)

SKIP_OS_BOUND_DB_NAMES: frozenset[str] = frozenset(
    {
        "login data",
        "login data-journal",
        "login data-wal",
        "login data-shm",
        "login data for account",
        "login data for account-journal",
        "login data for account-wal",
        "login data for account-shm",
        "web data",
        "web data-journal",
        "web data-wal",
        "web data-shm",
        "account web data",
        "account web data-journal",
        "account web data-wal",
        "account web data-shm",
        "secure preferences",
        "extension cookies",
        "extension cookies-journal",
        "extension cookies-wal",
        "extension cookies-shm",
        "safe browsing cookies",
        "safe browsing cookies-journal",
        "safe browsing cookies-wal",
        "safe browsing cookies-shm",
    }
)

SKIP_COOKIE_DB_NAMES: frozenset[str] = frozenset(
    {
        "cookies",
        "cookies-journal",
        "cookies-wal",
        "cookies-shm",
    }
)

_DB_LOCAL_PROFILE_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "group_id",
        "node_id",
        "local_port",
        "created_at",
        "updated_at",
        "last_opened_at",
    }
)

_DB_LOCAL_NODE_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "subscription_id",
        "relay_node_id",
        "created_at",
        "updated_at",
    }
)

_VALID_SAME_SITE: frozenset[str] = frozenset({"Strict", "Lax", "None"})
_VALID_PRIORITY: frozenset[str] = frozenset({"Low", "Medium", "High"})
_VALID_SOURCE_SCHEME: frozenset[str] = frozenset({"Unset", "NonSecure", "Secure"})


class ProfileTransferError(RuntimeError):
    """Base error raised for profile export, import, or clipboard transfer failures."""


class ProfileTransferAuthError(ProfileTransferError):
    """Raised when a bundle/clipboard payload requires a password or authentication fails."""


class ProfileTransferCDPError(ProfileTransferError):
    """Raised when offline loopback CDP cookie extraction or injection fails."""


class ProfileTransferCDPTimeoutError(ProfileTransferCDPError):
    """Raised when a CDP command times out (e.g., transient NetworkService restart)."""


def _current_os_name() -> str:
    if os.name == "nt":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def detect_host_color_scheme(host_platform: str | None = None) -> str:
    """Detect the current host OS color scheme (``'dark'`` or ``'light'``).

    Used to freeze ``color_scheme == 'auto'`` on cross-OS export / clipboard copy
    so migrating a profile from e.g. dark Windows 11 to light Linux never flips
    ``prefers-color-scheme``.
    """
    plat = (host_platform or sys.platform).lower()
    if plat.startswith("win"):
        try:
            import winreg  # type: ignore[import-not-found]

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
                return "light" if int(val) != 0 else "dark"
        except Exception:
            return "light"

    if plat == "darwin":
        try:
            res = subprocess.run(
                ["defaults", "read", "-g", "AppleInterfaceStyle"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=2.0,
                check=False,
            )
            if res.returncode == 0 and "dark" in (res.stdout or "").strip().lower():
                return "dark"
        except Exception:
            pass
        return "light"

    # Linux: GNOME/XDG gsettings -> GTK settings.ini -> light fallback
    for args in (
        ["gsettings", "get", "org.gnome.desktop.interface", "color-scheme"],
        ["gsettings", "get", "org.gnome.desktop.interface", "gtk-theme"],
    ):
        try:
            res = subprocess.run(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=2.0,
                check=False,
            )
            if res.returncode == 0:
                out = (res.stdout or "").strip().lower()
                if "dark" in out:
                    return "dark"
                if "light" in out:
                    return "light"
        except Exception:
            continue

    for cfg_path in (
        Path.home() / ".config" / "gtk-4.0" / "settings.ini",
        Path.home() / ".config" / "gtk-3.0" / "settings.ini",
    ):
        try:
            if cfg_path.is_file():
                text = cfg_path.read_text(encoding="utf-8", errors="ignore").lower()
                if re.search(r"gtk-application-prefer-dark-theme\s*=\s*(1|true|yes)", text):
                    return "dark"
        except OSError:
            continue
    return "light"


# ---------------------------------------------------------------------------
# Pure-stdlib authenticated password encryption (NEBENC01)
# ---------------------------------------------------------------------------


def is_encrypted_bundle(blob: bytes | bytearray | memoryview) -> bool:
    """Return True if ``blob`` begins with the ``NEBENC01`` authenticated cipher header."""
    if not isinstance(blob, (bytes, bytearray, memoryview)):
        return False
    if len(blob) < len(ENCRYPTED_MAGIC):
        return False
    return bytes(blob[: len(ENCRYPTED_MAGIC)]) == ENCRYPTED_MAGIC


def _derive_keys(password: str, salt: bytes) -> tuple[bytes, bytes]:
    if not isinstance(password, str) or not password:
        raise ProfileTransferAuthError("需要提供密码才能加解密导出数据")
    key_material = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
        dklen=64,
    )
    return key_material[:32], key_material[32:64]


def _ctr_xor_stream(data: bytes, enc_key: bytes, nonce: bytes) -> bytes:
    """Apply SHA-256 CTR-mode keystream XOR to ``data`` in pure stdlib Python."""
    total_len = len(data)
    if total_len == 0:
        return b""

    base_hash = hashlib.sha256(enc_key + nonce)
    out = bytearray()
    chunk_blocks = 4096  # 4096 * 32 = 128 KiB per big-int XOR slice
    counter = 0
    offset = 0

    while offset < total_len:
        remaining = total_len - offset
        needed_blocks = min(chunk_blocks, (remaining + 31) // 32)
        ks_parts: list[bytes] = []
        for _ in range(needed_blocks):
            h = base_hash.copy()
            h.update(struct.pack(">Q", counter))
            ks_parts.append(h.digest())
            counter += 1
        ks = b"".join(ks_parts)
        slice_len = min(remaining, len(ks))
        data_slice = data[offset : offset + slice_len]
        ks_slice = ks[:slice_len]
        xored = int.from_bytes(data_slice, "big") ^ int.from_bytes(ks_slice, "big")
        out.extend(xored.to_bytes(slice_len, "big"))
        offset += slice_len

    return bytes(out)


def encrypt_payload_bytes(plaintext: bytes, password: str) -> bytes:
    """Encrypt ``plaintext`` with ``password`` using ``NEBENC01`` (PBKDF2 + CTR + HMAC-SHA256)."""
    if not isinstance(plaintext, (bytes, bytearray, memoryview)):
        raise TypeError("plaintext 必须为字节串")
    if not isinstance(password, str) or not password:
        raise ValueError("加密密码不能为空")

    raw = bytes(plaintext)
    salt = secrets.token_bytes(_SALT_SIZE)
    nonce = secrets.token_bytes(_NONCE_SIZE)
    enc_key, mac_key = _derive_keys(password, salt)
    ciphertext = _ctr_xor_stream(raw, enc_key, nonce)

    header_and_ct = ENCRYPTED_MAGIC + salt + nonce + ciphertext
    tag = hmac.new(mac_key, header_and_ct, hashlib.sha256).digest()
    return header_and_ct + tag


def decrypt_payload_bytes(blob: bytes, password: str) -> bytes:
    """Verify HMAC-SHA256 in constant time and decrypt an ``NEBENC01`` payload."""
    if not isinstance(blob, (bytes, bytearray, memoryview)):
        raise ProfileTransferError("待解密数据格式不合法")
    raw = bytes(blob)
    if not is_encrypted_bundle(raw):
        raise ProfileTransferError("数据未采用 NEBENC01 加密格式")
    if len(raw) < _MIN_ENCRYPTED_SIZE:
        raise ProfileTransferAuthError("加密数据不完整或已损坏")
    if not isinstance(password, str) or not password:
        raise ProfileTransferAuthError("该配置已加密，请输入正确的解密密码")

    magic_end = len(ENCRYPTED_MAGIC)
    salt_end = magic_end + _SALT_SIZE
    nonce_end = salt_end + _NONCE_SIZE

    salt = raw[magic_end:salt_end]
    nonce = raw[salt_end:nonce_end]
    ciphertext = raw[nonce_end:-_TAG_SIZE]
    tag = raw[-_TAG_SIZE:]

    enc_key, mac_key = _derive_keys(password, salt)
    expected_tag = hmac.new(mac_key, raw[:-_TAG_SIZE], hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ProfileTransferAuthError("解密失败：密码错误，或数据已被篡改/截断")

    return _ctr_xor_stream(ciphertext, enc_key, nonce)


# ---------------------------------------------------------------------------
# Local State & Preferences sanitization + Cache exclusion
# ---------------------------------------------------------------------------


def sanitize_local_state_bytes(raw: bytes) -> bytes:
    """Strip host-bound ``os_crypt`` keys from Chromium ``Local State`` JSON bytes."""
    if not raw:
        return raw
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return raw
    if not isinstance(parsed, dict):
        return raw
    parsed.pop("os_crypt", None)
    return json.dumps(parsed, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def cleanup_profile_os_crypt_state(
    profile_dir: Path,
    *,
    remove_cookies: bool = False,
) -> None:
    """Strip stale/cross-OS ``os_crypt`` keys from ``Local State`` and optionally remove stale Cookie DBs."""
    root = Path(profile_dir)
    local_state = root / "Local State"
    if local_state.is_file():
        try:
            raw = local_state.read_bytes()
            cleaned = sanitize_local_state_bytes(raw)
            if cleaned != raw:
                tmp = local_state.parent / f".Local State.{os.getpid()}.{secrets.token_hex(4)}.tmp"
                try:
                    tmp.write_bytes(cleaned)
                    os.replace(tmp, local_state)
                finally:
                    if tmp.exists():
                        try:
                            tmp.unlink()
                        except OSError:
                            pass
        except OSError:
            pass

    if remove_cookies:
        cookie_filenames = (
            "Cookies",
            "Cookies-journal",
            "Cookies-wal",
            "Cookies-shm",
        )
        for base_dir in (root / "Default", root / "Default" / "Network"):
            if not base_dir.is_dir():
                continue
            for fname in cookie_filenames:
                fpath = base_dir / fname
                try:
                    if fpath.is_file() or fpath.is_symlink():
                        fpath.unlink()
                except OSError:
                    pass


def sanitize_preferences_bytes(raw: bytes) -> bytes:
    """Remove host-specific absolute directory paths from Chromium ``Preferences`` JSON bytes."""
    if not raw:
        return raw
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return raw
    if not isinstance(parsed, dict):
        return raw

    for section, key in (
        ("download", "default_directory"),
        ("savefile", "default_directory"),
        ("selectfile", "last_directory"),
    ):
        sec_obj = parsed.get(section)
        if isinstance(sec_obj, dict) and key in sec_obj:
            sec_obj.pop(key, None)

    return json.dumps(parsed, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _should_skip_relative_path(rel_parts: tuple[str, ...], *, skip_cookie_dbs: bool = True) -> bool:
    """Return True if a relative profile file path should be omitted from portable bundles."""
    if not rel_parts:
        return True
    dir_parts = rel_parts[:-1]
    file_name = rel_parts[-1].lower()

    for d in dir_parts:
        if d.lower() in SKIP_DIR_NAMES:
            return True

    if file_name in SKIP_LOCK_FILE_NAMES:
        return True
    if file_name in SKIP_OS_BOUND_DB_NAMES:
        return True
    if skip_cookie_dbs and file_name in SKIP_COOKIE_DB_NAMES:
        return True
    if file_name.endswith(".tmp") and file_name.startswith("."):
        return True
    return False


def _sanitize_portable_profile(
    profile: dict[str, Any],
    *,
    freeze_color_scheme: bool = True,
    host_color_scheme: str | None = None,
) -> dict[str, Any]:
    if not isinstance(profile, dict):
        raise ProfileTransferError("profile 必须为字典对象")
    cleaned = {k: v for k, v in profile.items() if k not in _DB_LOCAL_PROFILE_KEYS}
    if "strict_software_raster" in cleaned:
        raw_sw = cleaned["strict_software_raster"]
        if isinstance(raw_sw, str):
            stripped = raw_sw.strip().lower()
            cleaned["strict_software_raster"] = (
                1 if stripped and stripped not in ("0", "false", "no", "off") else 0
            )
        else:
            cleaned["strict_software_raster"] = 1 if bool(raw_sw) else 0
    else:
        cleaned["strict_software_raster"] = 0
    if freeze_color_scheme:
        raw_scheme = str(cleaned.get("color_scheme") or "auto").strip().lower()
        if not raw_scheme or raw_scheme == "auto":
            resolved = (
                str(host_color_scheme).strip().lower()
                if host_color_scheme in ("light", "dark")
                else detect_host_color_scheme()
            )
            cleaned["color_scheme"] = resolved if resolved in ("light", "dark") else "light"
    return cleaned


def _sanitize_portable_node(node: dict[str, Any] | None) -> dict[str, Any] | None:
    if node is None:
        return None
    if not isinstance(node, dict):
        raise ProfileTransferError("node 必须为字典对象或 None")
    return {k: v for k, v in node.items() if k not in _DB_LOCAL_NODE_KEYS}


# ---------------------------------------------------------------------------
# Offline loopback RFC 6455 WebSocket CDP transport for portable cookies
# ---------------------------------------------------------------------------


def _assert_loopback_ws_url(ws_url: str, expected_port: int) -> tuple[str, int, str]:
    parsed = urlsplit(ws_url)
    if parsed.scheme != "ws":
        raise ProfileTransferCDPError("CDP 调试地址协议不合法")
    host = (parsed.hostname or "").lower()
    if host not in ("127.0.0.1", "localhost"):
        raise ProfileTransferCDPError(f"安全拦截：拒绝连接非本机 CDP 地址 ({host})")
    port = parsed.port
    if port != int(expected_port):
        raise ProfileTransferCDPError(
            f"安全拦截：CDP 端口不匹配 ({port} != {expected_port})"
        )
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return "127.0.0.1", int(expected_port), path


def _discover_cdp_ws_url(
    cdp_port: int,
    *,
    timeout: float = 15.0,
    proc: subprocess.Popen[Any] | None = None,
) -> str:
    """Poll ``127.0.0.1:{cdp_port}`` until a CDP page (or browser) WebSocket target is ready."""
    deadline = time.monotonic() + max(1.0, float(timeout))
    last_error = "未检测到浏览器调试端口"

    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise ProfileTransferCDPError(
                f"离线 Chromium 进程提前退出 (exit={proc.returncode})"
            )

        for endpoint in ("/json/list", "/json/version"):
            conn: http.client.HTTPConnection | None = None
            try:
                conn = http.client.HTTPConnection("127.0.0.1", int(cdp_port), timeout=2.0)
                conn.request("GET", endpoint)
                resp = conn.getresponse()
                raw = resp.read()
                if resp.status == 200:
                    payload = json.loads(raw.decode("utf-8"))
                    if endpoint == "/json/list" and isinstance(payload, list):
                        for target in payload:
                            if (
                                isinstance(target, dict)
                                and target.get("type") == "page"
                                and isinstance(target.get("webSocketDebuggerUrl"), str)
                                and target["webSocketDebuggerUrl"].strip()
                            ):
                                return target["webSocketDebuggerUrl"].strip()
                    elif endpoint == "/json/version" and isinstance(payload, dict):
                        ws = payload.get("webSocketDebuggerUrl")
                        if isinstance(ws, str) and ws.strip():
                            return ws.strip()
                last_error = f"HTTP {resp.status} ({endpoint})"
            except Exception as exc:
                last_error = str(exc)
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass

        time.sleep(0.2)

    raise ProfileTransferCDPError(f"等待离线浏览器 CDP 调试端口超时 ({last_error})")


class LoopbackTransferCDPClient:
    """Minimal pure-stdlib RFC 6455 WebSocket client restricted strictly to ``127.0.0.1``."""

    def __init__(self, ws_url: str, expected_port: int, *, timeout: float = 15.0) -> None:
        host, port, path = _assert_loopback_ws_url(ws_url, expected_port)
        self._sock = socket.create_connection((host, port), timeout=timeout)
        self._sock.settimeout(timeout)
        self._buf = bytearray()
        self._msg_id = 0
        self._handshake(host, port, path)

    def _recv_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise ProfileTransferCDPError("CDP WebSocket 连接已断开")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _handshake(self, host: str, port: int, path: str) -> None:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        )
        self._sock.sendall(req.encode("ascii"))

        while b"\r\n\r\n" not in self._buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise ProfileTransferCDPError("CDP WebSocket 握手中断")
            self._buf.extend(chunk)

        sep = self._buf.index(b"\r\n\r\n")
        header_bytes = bytes(self._buf[:sep])
        del self._buf[: sep + 4]
        lines = header_bytes.decode("latin-1").split("\r\n")
        if not lines or "101" not in lines[0]:
            raise ProfileTransferCDPError(
                f"CDP WebSocket 握手失败: {lines[0] if lines else '空响应'}"
            )

        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        if headers.get("sec-websocket-accept") != expected_accept:
            raise ProfileTransferCDPError("CDP WebSocket 握手签名校验失败")

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        mask_key = os.urandom(4)
        length = len(payload)
        header = bytearray([0x80 | (opcode & 0x0F)])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + masked)

    def _recv_message(self, timeout: float) -> str:
        self._sock.settimeout(timeout)
        fragments: list[bytes] = []
        while True:
            b1, b2 = self._recv_exact(2)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                (length,) = struct.unpack("!H", self._recv_exact(2))
            elif length == 127:
                (length,) = struct.unpack("!Q", self._recv_exact(8))
            mask_key = self._recv_exact(4) if masked else b""
            payload = self._recv_exact(length)
            if masked:
                payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))

            if opcode == 0x9:  # Ping
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:  # Pong
                continue
            if opcode == 0x8:  # Close
                raise ProfileTransferCDPError("浏览器关闭了 CDP 调试会话")

            fragments.append(payload)
            if fin:
                return b"".join(fragments).decode("utf-8", errors="replace")

    def send(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        self._msg_id += 1
        req_id = self._msg_id
        body = json.dumps(
            {"id": req_id, "method": method, "params": params or {}},
            ensure_ascii=False,
        ).encode("utf-8")
        try:
            self._send_frame(0x1, body)
        except (TimeoutError, socket.timeout) as exc:
            raise ProfileTransferCDPTimeoutError(f"CDP 发送超时: {method}") from exc
        except OSError as exc:
            raise ProfileTransferCDPError(f"CDP 通信异常 ({method}): {exc}") from exc

        deadline = time.monotonic() + max(0.5, float(timeout))
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProfileTransferCDPTimeoutError(f"CDP 调用超时: {method}")
            try:
                raw_msg = self._recv_message(remaining)
            except (TimeoutError, socket.timeout) as exc:
                raise ProfileTransferCDPTimeoutError(f"CDP 调用超时: {method}") from exc
            except OSError as exc:
                raise ProfileTransferCDPError(f"CDP 通信异常 ({method}): {exc}") from exc
            msg = json.loads(raw_msg)
            if msg.get("id") == req_id:
                if "error" in msg:
                    err = msg["error"]
                    raise ProfileTransferCDPError(
                        f"CDP {method} 失败: {err.get('message') if isinstance(err, dict) else err}"
                    )
                result = msg.get("result")
                return result if isinstance(result, dict) else {}

    def close(self) -> None:
        try:
            self._send_frame(0x8, b"")
        except Exception:
            pass
        try:
            self._sock.close()
        except Exception:
            pass

    def __enter__(self) -> LoopbackTransferCDPClient:
        return self

    def __exit__(self, *_args: Any) -> None:
        self.close()


def _build_offline_cdp_launch_args(
    chrome_exe: Path,
    profile_dir: Path,
    cdp_port: int,
) -> list[str]:
    """Assemble strictly offline, zero-outbound-traffic headless Chromium launch args."""
    resolved_exe = resolve_chromium_executable(chrome_exe)
    resolved_profile = Path(profile_dir).resolve()
    port = int(cdp_port)

    args = [
        str(resolved_exe),
        "--headless=new",
        f"--user-data-dir={resolved_profile.as_posix()}",
        "--profile-directory=Default",
        "--remote-debugging-address=127.0.0.1",
        f"--remote-debugging-port={port}",
        f"--remote-allow-origins=http://127.0.0.1:{port}",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
        "--proxy-server=socks5://127.0.0.1:9",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-mode",
        "--disable-gpu",
    ]
    if os.name != "nt" and sys.platform != "darwin":
        args.append("--no-sandbox")
    args.extend(get_os_crypt_launch_flags())
    args.append("about:blank")
    return args


def _launch_offline_cdp_browser(
    chrome_exe: Path,
    profile_dir: Path,
    cdp_port: int,
) -> subprocess.Popen[Any]:
    resolved_exe = resolve_chromium_executable(chrome_exe)
    if not resolved_exe.is_file():
        raise FileNotFoundError(f"未找到 Chromium 可执行文件: {chrome_exe}")
    _ensure_posix_executable(resolved_exe)

    Path(profile_dir).mkdir(parents=True, exist_ok=True)
    args = _build_offline_cdp_launch_args(resolved_exe, profile_dir, cdp_port)
    popen_kwargs: dict[str, Any] = {
        "cwd": str(resolved_exe.parent),
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = _CREATE_NO_WINDOW
    else:
        popen_kwargs["start_new_session"] = True
    return subprocess.Popen(args, **popen_kwargs)


def _terminate_process_gracefully(proc: subprocess.Popen[Any], *, timeout: float = 8.0) -> None:
    """Gracefully terminate headless Chromium and wait so SQLite databases unlock cleanly."""
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
    except OSError:
        pass
    try:
        proc.wait(timeout=max(0.5, float(timeout)))
        return
    except subprocess.TimeoutExpired:
        pass

    if os.name != "nt" and hasattr(os, "killpg"):
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=4.0)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _is_json_serializable(value: Any) -> bool:
    try:
        json.dumps(value)
        return True
    except (TypeError, ValueError):
        return False


def _normalize_cookie_for_export(raw: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    name = raw.get("name")
    domain = raw.get("domain")
    if not isinstance(name, str) or not name.strip():
        return None
    if not isinstance(domain, str) or not domain.strip():
        return None

    value = raw.get("value")
    cookie: dict[str, Any] = {
        "name": name,
        "value": "" if value is None else str(value),
        "domain": domain.strip(),
        "path": str(raw.get("path") or "/"),
        "httpOnly": bool(raw.get("httpOnly", False)),
        "secure": bool(raw.get("secure", False)),
    }

    expires = raw.get("expires")
    if isinstance(expires, (int, float)) and not isinstance(expires, bool):
        cookie["expires"] = float(expires)

    same_site = raw.get("sameSite")
    if isinstance(same_site, str) and same_site in _VALID_SAME_SITE:
        cookie["sameSite"] = same_site

    priority = raw.get("priority")
    if isinstance(priority, str) and priority in _VALID_PRIORITY:
        cookie["priority"] = priority

    source_scheme = raw.get("sourceScheme")
    if isinstance(source_scheme, str) and source_scheme in _VALID_SOURCE_SCHEME:
        cookie["sourceScheme"] = source_scheme

    if "partitionKey" in raw and raw["partitionKey"] is not None:
        pk = raw["partitionKey"]
        if _is_json_serializable(pk):
            cookie["partitionKey"] = pk

    return cookie


def _format_url_host(host: str) -> str:
    cleaned = host.strip().lstrip(".")
    if ":" in cleaned and not cleaned.startswith("["):
        return f"[{cleaned}]"
    return cleaned


def _extract_host_and_port_from_url(raw_url: str) -> str:
    parsed = urlsplit(raw_url)
    hostname = (parsed.hostname or "").strip()
    if not hostname:
        return ""
    formatted = _format_url_host(hostname)
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is not None:
        return f"{formatted}:{port}"
    return formatted


def _is_valid_http_url(raw_url: str) -> bool:
    parsed = urlsplit(raw_url)
    return parsed.scheme.lower() in ("http", "https") and bool(parsed.hostname)


def _normalize_cookie_for_cdp_set(raw: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    name = raw.get("name")
    if not isinstance(name, str) or not name.strip():
        return None

    raw_domain = raw.get("domain")
    domain_str = raw_domain.strip() if isinstance(raw_domain, str) and raw_domain.strip() else ""
    raw_url = raw.get("url")
    url_str = raw_url.strip() if isinstance(raw_url, str) and raw_url.strip() else ""
    if not domain_str and not url_str:
        return None

    value = raw.get("value")
    path = str(raw.get("path") or "/")
    secure = bool(raw.get("secure", False))
    http_only = bool(raw.get("httpOnly", False))

    same_site = raw.get("sameSite")
    valid_same_site = (
        same_site if isinstance(same_site, str) and same_site in _VALID_SAME_SITE else None
    )
    if valid_same_site == "None":
        secure = True

    is_host_prefix = name.startswith("__Host-")
    is_secure_prefix = name.startswith("__Secure-")
    if is_host_prefix:
        secure = True
        path = "/"
    elif is_secure_prefix:
        secure = True

    source_scheme = raw.get("sourceScheme")
    valid_source_scheme = (
        source_scheme
        if isinstance(source_scheme, str) and source_scheme in _VALID_SOURCE_SCHEME
        else None
    )
    if secure and valid_source_scheme == "NonSecure":
        valid_source_scheme = "Secure"

    url_path = path if path.startswith("/") else f"/{path}"
    scheme = (
        "https"
        if (secure or valid_source_scheme == "Secure" or is_secure_prefix or is_host_prefix)
        else "http"
    )

    param: dict[str, Any] = {
        "name": name,
        "value": "" if value is None else str(value),
        "path": path,
        "secure": secure,
        "httpOnly": http_only,
    }

    if is_host_prefix:
        # RFC 6265bis: __Host- cookies MUST be Secure, Path=/, and host-only (NO domain param).
        host = (
            _format_url_host(domain_str)
            if domain_str
            else _extract_host_and_port_from_url(url_str)
        )
        if not host:
            return None
        param["url"] = f"https://{host}/"
    elif domain_str:
        host = _format_url_host(domain_str)
        if not host:
            return None
        if domain_str.startswith("."):
            param["domain"] = domain_str
        # Host-only cookies (no leading dot) MUST omit "domain" so Chromium preserves host-only scope.
        if url_str and _is_valid_http_url(url_str):
            effective_url = url_str
            if secure and effective_url.lower().startswith("http://"):
                effective_url = "https://" + effective_url[7:]
            param["url"] = effective_url
        else:
            param["url"] = f"{scheme}://{host}{url_path}"
    else:
        if not _is_valid_http_url(url_str):
            return None
        effective_url = url_str
        if secure and effective_url.lower().startswith("http://"):
            effective_url = "https://" + effective_url[7:]
        param["url"] = effective_url

    if valid_same_site is not None:
        param["sameSite"] = valid_same_site

    priority = raw.get("priority")
    if isinstance(priority, str) and priority in _VALID_PRIORITY:
        param["priority"] = priority

    if valid_source_scheme is not None:
        param["sourceScheme"] = valid_source_scheme

    expires = raw.get("expires")
    if isinstance(expires, (int, float)) and not isinstance(expires, bool) and expires > 0:
        param["expires"] = float(expires)

    pk = raw.get("partitionKey")
    if isinstance(pk, dict) and isinstance(pk.get("topLevelSite"), str) and pk["topLevelSite"]:
        param["partitionKey"] = {
            "topLevelSite": pk["topLevelSite"],
            "hasCrossSiteAncestor": bool(pk.get("hasCrossSiteAncestor", False)),
        }

    return param


def _build_cookie_fallback_variants(ck: dict[str, Any]) -> list[dict[str, Any]]:
    """Build progressive per-cookie fallback payloads for ``Network.setCookie``."""
    variants: list[dict[str, Any]] = [ck]
    if "partitionKey" in ck:
        variants.append({k: v for k, v in ck.items() if k != "partitionKey"})
    drop_extra = {"partitionKey", "sourceScheme", "priority"}
    if any(k in ck for k in drop_extra):
        minimal = {k: v for k, v in ck.items() if k not in drop_extra}
        if minimal != variants[-1]:
            variants.append(minimal)
    return variants


def _cdp_send_with_timeout_retry(
    client: LoopbackTransferCDPClient,
    method: str,
    params: dict[str, Any] | None = None,
    *,
    timeout: float = 25.0,
    per_attempt_timeout: float = 6.0,
    max_attempts: int = 3,
) -> dict[str, Any]:
    """Send a CDP command with short-timeout retries for cold-start NetworkService restarts.

    On macOS/slow hosts, Chromium's initial ``NetworkService`` can terminate after 15s and
    restart right as DevTools opens, silently dropping an in-flight ``Storage.*`` Mojo
    callback. Retrying after a short timeout recovers immediately on the restarted service
    while non-timeout protocol errors (e.g. invalid cookie fields) fail fast on attempt 1.
    """
    attempts = max(1, int(max_attempts))
    overall_deadline = time.monotonic() + max(1.0, float(timeout))
    last_exc: ProfileTransferCDPTimeoutError | None = None
    for idx in range(attempts):
        remaining = overall_deadline - time.monotonic()
        if remaining <= 0.2:
            break
        is_last = idx == attempts - 1
        attempt_timeout = remaining if is_last else min(float(per_attempt_timeout), remaining)
        try:
            return client.send(method, params, timeout=max(0.5, attempt_timeout))
        except ProfileTransferCDPTimeoutError as exc:
            last_exc = exc
            if is_last:
                raise
            time.sleep(0.3)
    if last_exc is not None:
        raise last_exc
    raise ProfileTransferCDPTimeoutError(f"CDP 调用超时: {method}")


def extract_cookies_via_cdp(
    chrome_exe: Path,
    profile_dir: Path,
    *,
    timeout: float = 35.0,
) -> list[dict[str, Any]]:
    """Launch Chromium offline/headless on ``127.0.0.1`` and export decrypted cookies via CDP."""
    cdp_port = _allocate_loopback_port()
    proc = _launch_offline_cdp_browser(Path(chrome_exe), Path(profile_dir), cdp_port)
    try:
        ws_url = _discover_cdp_ws_url(cdp_port, timeout=timeout, proc=proc)
        with LoopbackTransferCDPClient(ws_url, cdp_port, timeout=timeout) as client:
            raw_cookies: list[Any] = []
            try:
                res = _cdp_send_with_timeout_retry(
                    client, "Storage.getCookies", {}, timeout=timeout
                )
                if isinstance(res.get("cookies"), list):
                    raw_cookies = res["cookies"]
            except ProfileTransferCDPError:
                res = _cdp_send_with_timeout_retry(
                    client, "Network.getAllCookies", {}, timeout=timeout
                )
                if isinstance(res.get("cookies"), list):
                    raw_cookies = res["cookies"]

            browser_closed = False
            try:
                client.send("Browser.close", {}, timeout=3.0)
                browser_closed = True
            except Exception:
                pass

        if browser_closed:
            try:
                proc.wait(timeout=6.0)
            except (subprocess.TimeoutExpired, OSError):
                pass

        exported: list[dict[str, Any]] = []
        for item in raw_cookies:
            normalized = _normalize_cookie_for_export(item)
            if normalized is not None:
                exported.append(normalized)
        return exported
    finally:
        _terminate_process_gracefully(proc, timeout=8.0)


def inject_cookies_via_cdp(
    chrome_exe: Path,
    profile_dir: Path,
    cookies: list[dict[str, Any]],
    *,
    timeout: float = 35.0,
    clean_os_crypt: bool = False,
) -> int:
    """Launch Chromium offline/headless on ``127.0.0.1`` and re-encrypt cookies into target OS."""
    valid_cookies: list[dict[str, Any]] = []
    for item in cookies or []:
        normalized = _normalize_cookie_for_cdp_set(item)
        if normalized is not None:
            valid_cookies.append(normalized)

    if not valid_cookies:
        return 0

    if clean_os_crypt:
        cleanup_profile_os_crypt_state(Path(profile_dir), remove_cookies=True)

    cdp_port = _allocate_loopback_port()
    proc = _launch_offline_cdp_browser(Path(chrome_exe), Path(profile_dir), cdp_port)
    injected_count = 0
    verified_count: int | None = None
    try:
        ws_url = _discover_cdp_ws_url(cdp_port, timeout=timeout, proc=proc)
        browser_closed = False
        with LoopbackTransferCDPClient(ws_url, cdp_port, timeout=timeout) as client:
            # Warm up NetworkService cookie store so a cold-start restart cannot drop setCookies.
            try:
                _cdp_send_with_timeout_retry(
                    client, "Storage.getCookies", {}, timeout=timeout
                )
            except ProfileTransferCDPError:
                pass

            try:
                _cdp_send_with_timeout_retry(
                    client,
                    "Storage.setCookies",
                    {"cookies": valid_cookies},
                    timeout=timeout,
                )
                injected_count = len(valid_cookies)
            except ProfileTransferCDPError:
                for ck in valid_cookies:
                    for variant in _build_cookie_fallback_variants(ck):
                        try:
                            res = client.send("Network.setCookie", variant, timeout=5.0)
                            if res.get("success", True):
                                injected_count += 1
                                break
                        except ProfileTransferCDPError:
                            continue

            time.sleep(0.6)

            try:
                verify_res = _cdp_send_with_timeout_retry(
                    client, "Storage.getCookies", {}, timeout=timeout
                )
                if isinstance(verify_res.get("cookies"), list):
                    verified_count = len(verify_res["cookies"])
            except ProfileTransferCDPError:
                pass

            if verified_count is None or (verified_count == 0 and injected_count > 0):
                try:
                    verify_res = _cdp_send_with_timeout_retry(
                        client, "Network.getAllCookies", {}, timeout=timeout
                    )
                    if isinstance(verify_res.get("cookies"), list):
                        verified_count = len(verify_res["cookies"])
                except ProfileTransferCDPError:
                    pass

            try:
                client.send("Browser.close", {}, timeout=5.0)
                browser_closed = True
            except Exception:
                pass

        if browser_closed:
            try:
                proc.wait(timeout=15.0)
            except (subprocess.TimeoutExpired, OSError):
                pass
        return verified_count if verified_count is not None else injected_count
    finally:
        _terminate_process_gracefully(proc, timeout=8.0)


# ---------------------------------------------------------------------------
# Archive path safety, checksums, and Vault-scoped file bundle Export / Import
# ---------------------------------------------------------------------------


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _compute_tree_checksum(file_hashes: dict[str, str]) -> str:
    h = hashlib.sha256()
    for rel_path in sorted(file_hashes.keys()):
        h.update(rel_path.encode("utf-8"))
        h.update(b"\x00")
        h.update(file_hashes[rel_path].encode("ascii"))
        h.update(b"\n")
    return h.hexdigest()


def _validate_zip_member_path(arcname: str) -> str:
    """Validate a zip archive member path against traversal and unsafe absolute paths."""
    if not isinstance(arcname, str) or not arcname or "\x00" in arcname:
        raise ProfileTransferError(f"导出包包含非法文件路径: {arcname!r}")
    normalized = arcname.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("~"):
        raise ProfileTransferError(f"安全拦截：拒绝绝对路径 ({arcname!r})")
    parts = [p for p in normalized.split("/") if p]
    if not parts:
        raise ProfileTransferError(f"导出包包含空路径: {arcname!r}")
    first = parts[0]
    if ":" in first:
        raise ProfileTransferError(f"安全拦截：拒绝含盘符路径 ({arcname!r})")
    for part in parts:
        if part in (".", ".."):
            raise ProfileTransferError(f"安全拦截：检测到路径穿越 ({arcname!r})")
    return "/".join(parts)


def _read_bundle_bytes(bundle_bytes_or_path: bytes | bytearray | memoryview | str | Path) -> bytes:
    if isinstance(bundle_bytes_or_path, (bytes, bytearray, memoryview)):
        return bytes(bundle_bytes_or_path)
    path = Path(bundle_bytes_or_path)
    if not path.is_file():
        raise FileNotFoundError(f"未找到环境导出包: {path}")
    return path.read_bytes()


def _iter_exportable_profile_files(profile_dir: Path) -> list[tuple[Path, str]]:
    """Collect exportable files from ``profile_dir`` skipping caches, locks, and OS-bound DBs."""
    root = Path(profile_dir)
    if not root.is_dir():
        return []

    collected: list[tuple[Path, str]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        # Prune excluded directories in-place so os.walk never descends into gigabyte caches
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d.lower() not in SKIP_DIR_NAMES
            and not (Path(dirpath) / d).is_symlink()
        )
        cur_dir = Path(dirpath)
        for fname in sorted(filenames):
            fpath = cur_dir / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel = fpath.relative_to(root)
            if _should_skip_relative_path(rel.parts, skip_cookie_dbs=True):
                continue
            collected.append((fpath, rel.as_posix()))

    collected.sort(key=lambda item: item[1])
    return collected


def _transform_profile_file_bytes(rel_posix: str, raw: bytes) -> bytes:
    lower = rel_posix.lower()
    if lower == "local state":
        return sanitize_local_state_bytes(raw)
    if lower == "default/preferences" or lower.endswith("/preferences"):
        return sanitize_preferences_bytes(raw)
    return raw


def export_profile_bundle(
    profile: dict[str, Any],
    *,
    node: dict[str, Any] | None,
    profile_dir: Path,
    output_path: Path,
    vault_root: Path,
    include_node: bool = True,
    include_cookies: bool = True,
    include_user_data: bool = True,
    password: str = "",
    cookies_override: list[dict[str, Any]] | None = None,
    chrome_exe: Path | None = None,
) -> dict[str, Any]:
    """Export a single profile to an atomic portable ``.nebula-profile`` / ``.zip`` bundle."""
    portable_profile = _sanitize_portable_profile(profile)
    portable_node = _sanitize_portable_node(node) if (include_node and node is not None) else None

    exported_cookies: list[dict[str, Any]] = []
    if include_cookies:
        if cookies_override is not None:
            for item in cookies_override:
                norm = _normalize_cookie_for_export(item)
                if norm is not None:
                    exported_cookies.append(norm)
        elif chrome_exe is not None and Path(profile_dir).is_dir():
            exported_cookies = extract_cookies_via_cdp(Path(chrome_exe), Path(profile_dir))

    tmp_base = Path(vault_root) / ".tmp_transfer"
    tmp_base.mkdir(parents=True, exist_ok=True)
    work_dir = Path(tempfile.mkdtemp(prefix="export_", dir=str(tmp_base)))
    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_out_tmp: Path | None = None

    try:
        stage_zip = work_dir / "bundle.zip"
        checksums: dict[str, str] = {}
        file_hashes: dict[str, str] = {}
        user_data_file_count = 0

        with zipfile.ZipFile(stage_zip, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            if include_cookies:
                cookies_bytes = json.dumps(
                    exported_cookies,
                    ensure_ascii=False,
                    separators=(",", ":"),
                ).encode("utf-8")
                checksums["cookies.json"] = _sha256_bytes(cookies_bytes)
                zf.writestr("cookies.json", cookies_bytes)

            if include_user_data and Path(profile_dir).is_dir():
                for src_path, rel_posix in _iter_exportable_profile_files(Path(profile_dir)):
                    try:
                        raw_bytes = src_path.read_bytes()
                    except OSError:
                        # Skip transient locked files gracefully if unreadable
                        continue
                    cleaned_bytes = _transform_profile_file_bytes(rel_posix, raw_bytes)
                    arcname = f"profile_data/{rel_posix}"
                    file_hashes[arcname] = _sha256_bytes(cleaned_bytes)
                    zf.writestr(arcname, cleaned_bytes)
                    user_data_file_count += 1

            if include_user_data:
                checksums["profile_data_tree"] = _compute_tree_checksum(file_hashes)

            manifest: dict[str, Any] = {
                "schema_version": PROFILE_EXPORT_SCHEMA_VERSION,
                "format": "nebula-profile-bundle",
                "exported_at": datetime.now(timezone.utc).isoformat(),
                "source_os": _current_os_name(),
                "profile": portable_profile,
                "node": portable_node,
                "has_node": portable_node is not None,
                "has_cookies": bool(include_cookies),
                "has_user_data": bool(include_user_data and user_data_file_count > 0),
                "cookie_count": len(exported_cookies),
                "user_data_file_count": user_data_file_count,
                "sha256": checksums,
            }
            manifest_bytes = json.dumps(
                manifest,
                ensure_ascii=False,
                indent=2,
            ).encode("utf-8")
            zf.writestr("manifest.json", manifest_bytes)

        final_bytes = stage_zip.read_bytes()
        encrypted = bool(password)
        if encrypted:
            final_bytes = encrypt_payload_bytes(final_bytes, password)

        atomic_out_tmp = out_path.parent / f".{out_path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
        atomic_out_tmp.write_bytes(final_bytes)
        os.replace(atomic_out_tmp, out_path)
        atomic_out_tmp = None

        return {
            "ok": True,
            "output_path": str(out_path),
            "size_bytes": len(final_bytes),
            "encrypted": encrypted,
            "schema_version": PROFILE_EXPORT_SCHEMA_VERSION,
            "has_node": manifest["has_node"],
            "has_cookies": manifest["has_cookies"],
            "has_user_data": manifest["has_user_data"],
            "cookie_count": manifest["cookie_count"],
            "user_data_file_count": user_data_file_count,
            "manifest": manifest,
        }
    finally:
        if atomic_out_tmp is not None and atomic_out_tmp.exists():
            try:
                atomic_out_tmp.unlink()
            except OSError:
                pass
        shutil.rmtree(work_dir, ignore_errors=True)


def _open_and_verify_bundle_zip(
    bundle_bytes_or_path: bytes | bytearray | memoryview | str | Path,
    *,
    password: str = "",
) -> tuple[zipfile.ZipFile, dict[str, Any], bool]:
    """Decrypt (if needed), open, and verify checksums & member paths of a bundle zip."""
    raw = _read_bundle_bytes(bundle_bytes_or_path)
    encrypted = is_encrypted_bundle(raw)
    if encrypted:
        zip_bytes = decrypt_payload_bytes(raw, password)
    else:
        zip_bytes = raw

    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes), mode="r")
    except zipfile.BadZipFile as exc:
        raise ProfileTransferError("导出包不是有效的 ZIP / Nebula 环境文件") from exc

    try:
        names = zf.namelist()
        for name in names:
            if name.endswith("/"):
                trimmed = name.rstrip("/")
                if trimmed:
                    _validate_zip_member_path(trimmed)
            else:
                _validate_zip_member_path(name)

        if "manifest.json" not in names:
            raise ProfileTransferError("导出包缺少 manifest.json 元数据")

        try:
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProfileTransferError("manifest.json 格式损坏") from exc

        if not isinstance(manifest, dict):
            raise ProfileTransferError("manifest.json 顶层结构必须为对象")

        schema_ver = manifest.get("schema_version")
        if schema_ver != PROFILE_EXPORT_SCHEMA_VERSION:
            raise ProfileTransferError(
                f"不支持的导出包版本: {schema_ver!r} (当前支持 v{PROFILE_EXPORT_SCHEMA_VERSION})"
            )

        checksums = manifest.get("sha256")
        if isinstance(checksums, dict):
            if "cookies.json" in checksums:
                if "cookies.json" not in names:
                    raise ProfileTransferError("导出包完整性校验失败：缺少 cookies.json")
                actual_ck_hash = _sha256_bytes(zf.read("cookies.json"))
                if not hmac.compare_digest(actual_ck_hash, str(checksums["cookies.json"])):
                    raise ProfileTransferError("导出包完整性校验失败：cookies.json 哈希不匹配")

            if "profile_data_tree" in checksums:
                file_hashes: dict[str, str] = {}
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    norm_name = _validate_zip_member_path(info.filename)
                    if norm_name.startswith("profile_data/"):
                        file_hashes[norm_name] = _sha256_bytes(zf.read(info.filename))
                actual_tree = _compute_tree_checksum(file_hashes)
                if not hmac.compare_digest(actual_tree, str(checksums["profile_data_tree"])):
                    raise ProfileTransferError("导出包完整性校验失败：profile_data 哈希不匹配")

        return zf, manifest, encrypted
    except Exception:
        zf.close()
        raise


def inspect_profile_bundle(
    bundle_bytes_or_path: bytes | bytearray | memoryview | str | Path,
    *,
    password: str = "",
) -> dict[str, Any]:
    """Inspect and validate a profile bundle; reports ``encrypted=True`` when password is needed."""
    raw = _read_bundle_bytes(bundle_bytes_or_path)
    encrypted = is_encrypted_bundle(raw)
    if encrypted and not password:
        return {
            "valid": True,
            "encrypted": True,
            "requires_password": True,
            "schema_version": None,
            "exported_at": None,
            "source_os": None,
            "profile": None,
            "node": None,
            "has_node": False,
            "has_cookies": False,
            "has_user_data": False,
            "cookie_count": 0,
            "user_data_file_count": 0,
            "manifest": None,
        }

    zf, manifest, was_encrypted = _open_and_verify_bundle_zip(raw, password=password)
    try:
        prof_meta = manifest.get("profile")
        inspect_warnings: list[str] = []
        if isinstance(prof_meta, dict) and prof_meta.get("refresh_rate") in (None, ""):
            inspect_warnings.append(
                "导出包中的环境未设置固定刷新率 (refresh_rate)，跨机迁移至高刷屏时建议设为 60 Hz"
            )
        return {
            "valid": True,
            "encrypted": was_encrypted,
            "requires_password": False,
            "schema_version": int(manifest["schema_version"]),
            "exported_at": manifest.get("exported_at"),
            "source_os": manifest.get("source_os"),
            "profile": prof_meta,
            "node": manifest.get("node"),
            "has_node": bool(manifest.get("has_node")),
            "has_cookies": bool(manifest.get("has_cookies")),
            "has_user_data": bool(manifest.get("has_user_data")),
            "cookie_count": int(manifest.get("cookie_count") or 0),
            "user_data_file_count": int(manifest.get("user_data_file_count") or 0),
            "warnings": inspect_warnings,
            "manifest": manifest,
        }
    finally:
        zf.close()


def extract_profile_bundle(
    bundle_bytes_or_path: bytes | bytearray | memoryview | str | Path,
    *,
    target_profile_dir: Path,
    vault_root: Path,
    password: str = "",
    restore_cookies: bool = True,
    restore_user_data: bool = True,
    chrome_exe: Path | None = None,
    cookie_injector_fn: Callable[[Path, Path, list[dict[str, Any]]], int] | None = None,
) -> dict[str, Any]:
    """Safely extract a portable bundle into ``target_profile_dir`` and inject cookies."""
    zf, manifest, was_encrypted = _open_and_verify_bundle_zip(
        bundle_bytes_or_path, password=password
    )

    tmp_base = Path(vault_root) / ".tmp_transfer"
    tmp_base.mkdir(parents=True, exist_ok=True)
    work_dir = Path(tempfile.mkdtemp(prefix="import_", dir=str(tmp_base)))
    target_dir = Path(target_profile_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    target_root = target_dir.resolve()

    restored_files = 0
    cookies: list[dict[str, Any]] = []
    cookies_restored = 0
    cookies_skipped_reason: str | None = None

    try:
        if restore_user_data:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                norm_name = _validate_zip_member_path(info.filename)
                if not norm_name.startswith("profile_data/"):
                    continue
                rel_posix = norm_name[len("profile_data/") :]
                if not rel_posix:
                    continue
                rel_parts = tuple(p for p in rel_posix.split("/") if p)
                if _should_skip_relative_path(rel_parts, skip_cookie_dbs=True):
                    continue

                dest = (target_root / Path(*rel_parts)).resolve()
                if not dest.is_relative_to(target_root):
                    raise ProfileTransferError(f"安全拦截：解压目标越界 ({info.filename!r})")

                data = zf.read(info.filename)
                data = _transform_profile_file_bytes(rel_posix, data)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
                restored_files += 1

        if "cookies.json" in zf.namelist():
            try:
                loaded_cookies = json.loads(zf.read("cookies.json").decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ProfileTransferError("cookies.json 格式损坏") from exc
            if isinstance(loaded_cookies, list):
                for item in loaded_cookies:
                    norm = _normalize_cookie_for_export(item)
                    if norm is not None:
                        cookies.append(norm)
    finally:
        zf.close()

    try:
        if restore_cookies and cookies:
            cleanup_profile_os_crypt_state(target_dir, remove_cookies=True)
            if cookie_injector_fn is not None:
                exe_arg = Path(chrome_exe) if chrome_exe is not None else Path()
                cookies_restored = int(cookie_injector_fn(exe_arg, target_dir, cookies))
            elif chrome_exe is not None:
                cookies_restored = inject_cookies_via_cdp(Path(chrome_exe), target_dir, cookies)
            else:
                cookies_skipped_reason = "未指定 Chromium 可执行文件路径，已跳过 Cookie 注入"
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

    return {
        "ok": True,
        "encrypted": was_encrypted,
        "schema_version": int(manifest["schema_version"]),
        "profile": manifest.get("profile"),
        "node": manifest.get("node"),
        "has_node": bool(manifest.get("has_node")),
        "user_data_files_restored": restored_files,
        "cookies_in_bundle": len(cookies),
        "cookies_restored": cookies_restored,
        "cookies_skipped_reason": cookies_skipped_reason,
        "target_profile_dir": str(target_dir),
        "manifest": manifest,
    }


# ---------------------------------------------------------------------------
# Clipboard Copy / Paste (NEBULA-PROFILE-V1:<base64url>)
# ---------------------------------------------------------------------------

_ZERO_WIDTH_CHARS_RE = re.compile(r"[\ufeff\u200b\u200c\u200d\u2060]")
_CLIPBOARD_B64_SCAN_RE = re.compile(r"[A-Za-z0-9_=\-\s]*")
_CLIPBOARD_TRUNCATED_MSG = (
    "剪贴板胶囊不完整或已被截断（可能被微信/QQ等聊天软件截断），建议改用 .nebula 文件包导入导出"
)
_CLIPBOARD_ENC_TRUNCATED_MSG = (
    "剪贴板胶囊不完整（可能被微信/QQ等聊天软件截断），建议改用 .nebula 文件包导入导出"
)
_CORE_AUTH_COOKIE_KEYWORDS: tuple[str, ...] = (
    "session",
    "token",
    "auth",
    "sid",
    "jwt",
    "login",
    "csrf",
    "cf_clearance",
    "xsrf",
    "user",
    "account",
    "refresh",
    "access",
    "id_token",
    "oai",
)


def filter_cookies_for_clipboard(
    cookies: list[dict[str, Any]],
    *,
    drop_expired: bool = False,
    core_only: bool = False,
    now_ts: float | None = None,
) -> list[dict[str, Any]]:
    """Filter portable cookie records to shrink clipboard capsules when requested."""
    if not cookies:
        return []
    current_ts = time.time() if now_ts is None else float(now_ts)
    filtered: list[dict[str, Any]] = []
    for ck in cookies:
        if not isinstance(ck, dict):
            continue
        if drop_expired:
            expires = ck.get("expires")
            if (
                isinstance(expires, (int, float))
                and not isinstance(expires, bool)
                and expires > 0
                and float(expires) < current_ts
            ):
                continue
        if core_only:
            name = str(ck.get("name") or "")
            name_lower = name.lower()
            is_core = (
                bool(ck.get("httpOnly"))
                or name.startswith(("__Host-", "__Secure-"))
                or any(kw in name_lower for kw in _CORE_AUTH_COOKIE_KEYWORDS)
            )
            if not is_core:
                continue
        filtered.append(ck)
    return filtered


def encode_profile_clipboard(
    profile: dict[str, Any],
    *,
    node: dict[str, Any] | None = None,
    cookies: list[dict[str, Any]] | None = None,
    scope: str = "config_node",
    password: str = "",
    drop_expired_cookies: bool = False,
    core_cookies_only: bool = False,
) -> str:
    """Serialize profile (+ optional node/cookies) into a ``NEBULA-PROFILE-V1:...`` string."""
    cleaned_scope = str(scope or "").strip()
    if cleaned_scope not in ALLOWED_CLIPBOARD_SCOPES:
        raise ValueError(
            f"不支持的剪贴板分享范围: {scope!r}，允许值: {', '.join(ALLOWED_CLIPBOARD_SCOPES)}"
        )

    portable_profile = _sanitize_portable_profile(profile)
    portable_node = (
        _sanitize_portable_node(node)
        if cleaned_scope in ("config_node", "config_node_cookies") and node is not None
        else None
    )

    portable_cookies: list[dict[str, Any]] = []
    if cleaned_scope == "config_node_cookies" and cookies:
        for item in cookies:
            norm = _normalize_cookie_for_export(item)
            if norm is not None:
                portable_cookies.append(norm)
        if drop_expired_cookies or core_cookies_only:
            portable_cookies = filter_cookies_for_clipboard(
                portable_cookies,
                drop_expired=drop_expired_cookies,
                core_only=core_cookies_only,
            )

    data: dict[str, Any] = {
        "schema_version": PROFILE_EXPORT_SCHEMA_VERSION,
        "scope": cleaned_scope,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "source_os": _current_os_name(),
        "profile": portable_profile,
        "node": portable_node,
        "cookies": portable_cookies,
    }
    canonical = json.dumps(
        data,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    digest = _sha256_bytes(canonical)

    envelope_bytes = json.dumps(
        {"data": data, "sha256": digest},
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")

    payload = gzip.compress(envelope_bytes, compresslevel=9, mtime=0)
    if password:
        payload = encrypt_payload_bytes(payload, password)

    encoded = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    return f"{CLIPBOARD_PREFIX}{encoded}"


def decode_profile_clipboard(
    text: str,
    *,
    password: str = "",
) -> dict[str, Any]:
    """Decode, decrypt (if needed), and SHA-256 verify a ``NEBULA-PROFILE-V1:...`` string."""
    if not isinstance(text, str):
        raise ProfileTransferError("剪贴板内容为空")

    cleaned = _ZERO_WIDTH_CHARS_RE.sub("", text).strip()
    if not cleaned:
        raise ProfileTransferError("剪贴板内容为空")

    if cleaned.startswith("```"):
        first_nl = cleaned.find("\n")
        if first_nl != -1:
            cleaned = cleaned[first_nl + 1 :]
        else:
            cleaned = cleaned[3:]
        if cleaned.rstrip().endswith("```"):
            cleaned = cleaned.rstrip()[:-3]
    cleaned = cleaned.strip().strip("`\"'“”").strip()

    prefix_idx = cleaned.find(CLIPBOARD_PREFIX)
    if prefix_idx < 0:
        raise ProfileTransferError(f"剪贴板内容缺少有效前缀 ({CLIPBOARD_PREFIX})")

    after_prefix = cleaned[prefix_idx + len(CLIPBOARD_PREFIX) :]
    match = _CLIPBOARD_B64_SCAN_RE.match(after_prefix)
    raw_b64_span = match.group(0) if match else ""
    b64_part = "".join(raw_b64_span.split())
    if not b64_part:
        raise ProfileTransferError("剪贴板编码数据为空")

    if "=" in b64_part.rstrip("="):
        raise ProfileTransferError(_CLIPBOARD_TRUNCATED_MSG)
    b64_unpadded = b64_part.rstrip("=")
    if not b64_unpadded:
        raise ProfileTransferError("剪贴板编码数据为空")

    pad_len = (-len(b64_unpadded)) % 4
    try:
        raw = base64.urlsafe_b64decode(b64_unpadded + ("=" * pad_len))
    except (ValueError, binascii.Error) as exc:
        raise ProfileTransferError(_CLIPBOARD_TRUNCATED_MSG) from exc

    encrypted = False
    if raw.startswith(ENCRYPTED_MAGIC):
        if len(raw) < _MIN_ENCRYPTED_SIZE:
            raise ProfileTransferError(_CLIPBOARD_ENC_TRUNCATED_MSG)
        encrypted = True
        gz_bytes = decrypt_payload_bytes(raw, password)
    elif is_encrypted_bundle(raw):
        encrypted = True
        gz_bytes = decrypt_payload_bytes(raw, password)
    else:
        gz_bytes = raw

    try:
        with gzip.GzipFile(fileobj=io.BytesIO(gz_bytes), mode="rb") as gf:
            decompressed = gf.read(_MAX_CLIPBOARD_DECOMPRESSED_BYTES + 1)
    except (EOFError, gzip.BadGzipFile, zlib.error, OSError) as exc:
        raise ProfileTransferError(_CLIPBOARD_TRUNCATED_MSG) from exc

    if len(decompressed) > _MAX_CLIPBOARD_DECOMPRESSED_BYTES:
        raise ProfileTransferError("剪贴板数据超出允许的最大解压体积")

    try:
        envelope = json.loads(decompressed.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProfileTransferError("剪贴板 JSON 数据损坏") from exc

    if not isinstance(envelope, dict) or not isinstance(envelope.get("data"), dict):
        raise ProfileTransferError("剪贴板数据结构无效")

    data = envelope["data"]
    expected_sha = str(envelope.get("sha256") or "")
    canonical = json.dumps(
        data,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    actual_sha = _sha256_bytes(canonical)
    if not expected_sha or not hmac.compare_digest(actual_sha, expected_sha):
        raise ProfileTransferError("剪贴板数据完整性校验失败 (SHA-256 不匹配)")

    schema_ver = data.get("schema_version")
    if schema_ver != PROFILE_EXPORT_SCHEMA_VERSION:
        raise ProfileTransferError(
            f"不支持的剪贴板配置版本: {schema_ver!r} (当前支持 v{PROFILE_EXPORT_SCHEMA_VERSION})"
        )

    scope = str(data.get("scope") or "")
    if scope not in ALLOWED_CLIPBOARD_SCOPES:
        raise ProfileTransferError(f"剪贴板配置包含未知范围: {scope!r}")

    profile = data.get("profile")
    if not isinstance(profile, dict):
        raise ProfileTransferError("剪贴板配置缺少有效的 profile 字段")

    raw_node = data.get("node")
    node = raw_node if isinstance(raw_node, dict) else None
    raw_cookies = data.get("cookies")
    cookies = raw_cookies if isinstance(raw_cookies, list) else []

    return {
        "schema_version": int(schema_ver),
        "scope": scope,
        "encrypted": encrypted,
        "exported_at": data.get("exported_at"),
        "source_os": data.get("source_os"),
        "profile": profile,
        "node": node,
        "cookies": cookies,
    }


__all__ = [
    "ALLOWED_CLIPBOARD_SCOPES",
    "CLIPBOARD_PREFIX",
    "ENCRYPTED_MAGIC",
    "PBKDF2_ITERATIONS",
    "PROFILE_EXPORT_SCHEMA_VERSION",
    "SKIP_COOKIE_DB_NAMES",
    "SKIP_DIR_NAMES",
    "SKIP_LOCK_FILE_NAMES",
    "SKIP_OS_BOUND_DB_NAMES",
    "LoopbackTransferCDPClient",
    "ProfileTransferAuthError",
    "ProfileTransferCDPError",
    "ProfileTransferCDPTimeoutError",
    "ProfileTransferError",
    "cleanup_profile_os_crypt_state",
    "decode_profile_clipboard",
    "decrypt_payload_bytes",
    "detect_host_color_scheme",
    "encode_profile_clipboard",
    "encrypt_payload_bytes",
    "export_profile_bundle",
    "extract_cookies_via_cdp",
    "extract_profile_bundle",
    "filter_cookies_for_clipboard",
    "inject_cookies_via_cdp",
    "inspect_profile_bundle",
    "is_encrypted_bundle",
    "sanitize_local_state_bytes",
    "sanitize_preferences_bytes",
]
