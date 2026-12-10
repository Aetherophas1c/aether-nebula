"""On-demand Local Automation HTTP API, optional Web Remote Console, and MCP HTTP server.

Default state is strictly DISABLED (zero listening ports) and loopback-only
(``127.0.0.1``). When explicitly enabled by the user inside encrypted Vault settings:
- Avoids well-known fingerprinted antidetect ports (e.g. 50325, 54345, 9222).
- Enforces constant-time Bearer / ``X-API-Key`` token authentication (and optional
  PBKDF2-SHA256 password + ``HttpOnly; SameSite=Strict`` session cookie when the
  opt-in Web Remote Console is enabled).
- Emits ZERO ``Access-Control-Allow-*`` or leaky ``Server`` headers so visited
  websites cannot probe or read local API responses from a browser.
- Supports optional IP/CIDR allowlist, per-IP brute-force login lockout, explicit
  RPC method allowlist, REST batch profile operations, and Streamable HTTP MCP at
  ``/mcp``.
"""

from __future__ import annotations

from collections import deque
import hashlib
import hmac
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import mimetypes
import os
from pathlib import Path
import random
import secrets
import socket
import threading
import time
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, unquote, urlparse

if TYPE_CHECKING:
    from .api import ManagerAPI

FORBIDDEN_FINGERPRINTED_PORTS: frozenset[int] = frozenset({9222, 9229, 50325, 54345})
DEFAULT_RANDOM_PORT_MIN: int = 38100
DEFAULT_RANDOM_PORT_MAX: int = 48999
MAX_JSON_BODY_BYTES: int = 4 * 1024 * 1024  # 4 MiB
PBKDF2_ITERATIONS: int = 200_000
SESSION_COOKIE_NAME: str = "nebula_session"
SESSION_TTL_SECONDS: float = 12.0 * 3600.0
MAX_SESSIONS: int = 64

# Brute-force protection defaults for Web Remote Console login
LOGIN_MAX_FAILURES: int = 5
LOGIN_WINDOW_SECONDS: float = 300.0
LOGIN_LOCKOUT_SECONDS: float = 300.0

# Strict allowlist of safe ManagerAPI methods callable over POST /api/v1/rpc
ALLOWED_REMOTE_RPC_METHODS: frozenset[str] = frozenset(
    {
        # System & Vault
        "get_system_status",
        "get_supported_protocols",
        "get_network_settings",
        "update_network_settings",
        "set_vault_root",
        "init_local_vault",
        "retry_vault_mount",
        # Profile Groups
        "list_groups",
        "create_group",
        "update_group",
        "delete_group",
        # Node Groups & Nodes
        "list_node_groups",
        "create_node_group",
        "update_node_group",
        "delete_node_group",
        "batch_update_nodes_group",
        "list_nodes",
        "import_nodes_batch",
        "import_vless_batch",
        "create_manual_node",
        "update_node",
        "delete_node",
        # Subscriptions
        "list_subscriptions",
        "add_subscription",
        "update_subscription",
        "refresh_subscription",
        "refresh_all_subscriptions",
        "delete_subscription",
        # Profiles (single + batch)
        "get_profile",
        "list_profiles",
        "create_profile",
        "update_profile",
        "quick_update_profile_meta",
        "delete_profile",
        "launch_profile",
        "stop_profile",
        "probe_profile",
        "probe_all_profiles",
        "open_ip2location_in_profile",
        "batch_open_profiles",
        "batch_close_profiles",
        "batch_move_profiles_group",
        "batch_assign_profiles_node",
        "batch_probe_profiles",
        "batch_export_or_sync_profiles",
        "batch_delete_profiles",
        # Gateway, Logs, Backup, Shutdown
        "reload_xray",
        "get_access_logs",
        "backup_vault",
        "safe_shutdown_all",
        # Transfer & Footprint (note: native OS file pickers intentionally omitted -> browser fallback)
        "export_profile_file",
        "copy_profile_clipboard",
        "inspect_profile_import",
        "import_profile_package",
        "generate_profile_footprint",
        "batch_generate_footprint",
        # Mods & Mod Store
        "list_mods",
        "reload_mods",
        "get_mod_ui",
        "invoke_mod",
        "get_mod_profile_columns",
        "get_mod_store_settings",
        "save_mod_store_settings",
        "list_mod_store_catalog",
        "inspect_mod_install",
        "confirm_install_mod",
        "uninstall_user_mod",
        "set_mod_enabled",
        # Cloud Sync & Encrypted Backup
        "get_cloud_sync_config",
        "save_cloud_sync_config",
        "test_cloud_sync",
        "get_cloud_sync_status",
        "cloud_push_profile",
        "cloud_push_profiles_batch",
        "cloud_pull_profile",
        "cloud_backup_vault",
        "list_cloud_backups",
        "restore_cloud_backup",
        # App Updater
        "get_updater_config",
        "save_updater_config",
        "check_app_update",
        "start_update_download",
        "get_update_download_status",
        "cancel_update_download",
        "apply_app_update",
        "ignore_update_version",
        # Local API / Remote / MCP Config
        "get_local_api_config",
        "configure_local_api",
        "get_mcp_client_configs",
    }
)

_ALLOWED_STATIC_EXTS: frozenset[str] = frozenset(
    {".css", ".js", ".png", ".svg", ".ico", ".jpg", ".jpeg", ".webp", ".woff", ".woff2", ".ttf", ".json", ".html"}
)


def generate_api_key() -> str:
    """Generate a high-entropy Local API key."""
    return f"neb_{secrets.token_hex(16)}"


def hash_remote_password(password: str, *, iterations: int = PBKDF2_ITERATIONS) -> str:
    """Hash a remote console password using salted PBKDF2-HMAC-SHA256."""
    raw = str(password or "")
    if len(raw) < 6:
        raise ValueError("远程管理密码长度不能少于 6 位")
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        raw.encode("utf-8"),
        bytes.fromhex(salt),
        int(iterations),
    ).hex()
    return f"pbkdf2_sha256${int(iterations)}${salt}${dk}"


def verify_remote_password(password: str, stored_hash: str) -> bool:
    """Verify ``password`` against a stored ``pbkdf2_sha256$...`` hash in constant time."""
    if not password or not stored_hash:
        return False
    parts = str(stored_hash).strip().split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iters = int(parts[1])
        if iters < 10_000 or iters > 5_000_000:
            return False
        salt_bytes = bytes.fromhex(parts[2])
        expected_hex = parts[3].lower()
    except (ValueError, TypeError):
        return False
    actual_hex = hashlib.pbkdf2_hmac(
        "sha256",
        str(password).encode("utf-8"),
        salt_bytes,
        iters,
    ).hex()
    return hmac.compare_digest(actual_hex, expected_hex)


def validate_bind_host(host: Any) -> str:
    """Validate HTTP bind host (default ``127.0.0.1``; allows ``0.0.0.0`` or valid IP)."""
    raw = str(host or "127.0.0.1").strip()
    if not raw or raw.lower() == "localhost":
        return "127.0.0.1"
    try:
        parsed = ipaddress.ip_address(raw)
    except ValueError as exc:
        raise ValueError(f"非法的监听地址 (仅支持 127.0.0.1、0.0.0.0 或具体本机 IP): {raw!r}") from exc
    return str(parsed)


def parse_ip_allowlist(raw: Any) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse comma/newline/semicolon-separated IP or CIDR allowlist entries."""
    if raw is None:
        return []
    if isinstance(raw, (list, tuple, set)):
        tokens = [str(item).strip() for item in raw if str(item).strip()]
    else:
        text = str(raw).replace("\n", ",").replace(";", ",")
        tokens = [tok.strip() for tok in text.split(",") if tok.strip()]
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for tok in tokens:
        try:
            networks.append(ipaddress.ip_network(tok, strict=False))
        except ValueError as exc:
            raise ValueError(f"IP/CIDR 白名单格式错误: {tok!r}") from exc
    return networks


def normalize_ip_allowlist_text(raw: Any) -> str:
    """Validate and canonicalize an IP/CIDR allowlist into a comma-separated string."""
    nets = parse_ip_allowlist(raw)
    return ", ".join(str(net) for net in nets)


def is_ip_allowed(
    client_ip: str,
    allowlist: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    """Check whether ``client_ip`` is allowed (loopback is always allowed)."""
    raw = str(client_ip or "").strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_loopback:
        return True
    if not allowlist:
        return True
    return any(addr in net for net in allowlist)


def detect_lan_ipv4_addresses() -> list[str]:
    """Best-effort detection of non-loopback local IPv4 addresses for UI LAN URL hints."""
    found: list[str] = []
    seen: set[str] = set()

    def _add(ip_str: str) -> None:
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return
        if isinstance(addr, ipaddress.IPv4Address) and not addr.is_loopback and not addr.is_unspecified:
            s = str(addr)
            if s not in seen:
                seen.add(s)
                found.append(s)

    # Probe outbound interface without sending packets
    for target in (("10.255.255.255", 1), ("192.0.2.1", 80)):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect(target)
                _add(sock.getsockname()[0])
        except OSError:
            pass

    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            _add(str(info[4][0]))
    except OSError:
        pass

    return found


def pick_random_local_api_port(
    *,
    avoid_ports: set[int] | None = None,
    start: int = DEFAULT_RANDOM_PORT_MIN,
    end: int = DEFAULT_RANDOM_PORT_MAX,
) -> int:
    """Pick an available loopback TCP port outside fingerprinted port ranges."""
    blocked = set(FORBIDDEN_FINGERPRINTED_PORTS)
    if avoid_ports:
        blocked.update(int(p) for p in avoid_ports)
    candidates = [p for p in range(start, end + 1) if p not in blocked]
    random.shuffle(candidates)
    for port in candidates[:120]:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def validate_local_api_port(port: Any) -> int:
    """Validate user-configured Local API port."""
    try:
        parsed = int(port)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"端口必须是整数: {port!r}") from exc
    if parsed < 1024 or parsed > 65535:
        raise ValueError("Local API 端口必须在 1024 ~ 65535 之间")
    if parsed in FORBIDDEN_FINGERPRINTED_PORTS:
        raise ValueError(
            f"端口 {parsed} 属于常见指纹浏览器特征端口 ({sorted(FORBIDDEN_FINGERPRINTED_PORTS)})，为防网页扫描识别已禁止使用"
        )
    return parsed


def _parse_bool(val: Any, default: bool = False) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    s = str(val).strip().lower()
    if s in ("1", "true", "yes", "on"):
        return True
    if s in ("0", "false", "no", "off", ""):
        return False
    return default


def _default_resource_dir() -> Path:
    import sys

    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(getattr(sys, "_MEIPASS")).resolve()
    return Path(__file__).resolve().parent


class _LoginRateLimiter:
    """Thread-safe per-IP brute-force login limiter with sliding window + lockout."""

    def __init__(
        self,
        *,
        max_failures: int = LOGIN_MAX_FAILURES,
        window_seconds: float = LOGIN_WINDOW_SECONDS,
        lockout_seconds: float = LOGIN_LOCKOUT_SECONDS,
    ) -> None:
        self._max_failures = max(1, int(max_failures))
        self._window = float(window_seconds)
        self._lockout = float(lockout_seconds)
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = {}
        self._locked_until: dict[str, float] = {}

    def check_locked(self, client_ip: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            until = self._locked_until.get(client_ip, 0.0)
            if until > now:
                return True, max(1, int(round(until - now)))
            if client_ip in self._locked_until:
                self._locked_until.pop(client_ip, None)
            return False, 0

    def record_failure(self, client_ip: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            bucket = self._failures.setdefault(client_ip, deque())
            cutoff = now - self._window
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            bucket.append(now)
            if len(bucket) >= self._max_failures:
                self._locked_until[client_ip] = now + self._lockout
                bucket.clear()
                return True, max(1, int(round(self._lockout)))
            return False, 0

    def record_success(self, client_ip: str) -> None:
        with self._lock:
            self._failures.pop(client_ip, None)
            self._locked_until.pop(client_ip, None)

    def clear(self) -> None:
        with self._lock:
            self._failures.clear()
            self._locked_until.clear()


class _SilentThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = os.name != "nt"


class LocalAPIServer:
    """Thread-safe controller for Local HTTP API, optional Web Remote Console, and MCP HTTP."""

    def __init__(
        self,
        api: "ManagerAPI",
        *,
        resource_dir: Path | None = None,
        login_max_failures: int = LOGIN_MAX_FAILURES,
        login_lockout_seconds: float = LOGIN_LOCKOUT_SECONDS,
    ) -> None:
        self._api = api
        self._resource_dir = Path(resource_dir).resolve() if resource_dir is not None else _default_resource_dir()
        self._lock = threading.RLock()
        self._httpd: _SilentThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._host: str = "127.0.0.1"
        self._port: int | None = None
        self._api_key: str = ""
        self._remote_web_enabled: bool = False
        self._remote_password_hash: str = ""
        self._ip_allowlist_raw: str = ""
        self._ip_allowlist_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._mcp_enabled: bool = True
        self._last_error: str | None = None
        self._sessions: dict[str, float] = {}
        self._rate_limiter = _LoginRateLimiter(
            max_failures=login_max_failures,
            lockout_seconds=login_lockout_seconds,
        )
        self._mcp_server: Any = None

    @property
    def running(self) -> bool:
        with self._lock:
            return self._httpd is not None and self._thread is not None and self._thread.is_alive()

    @property
    def host(self) -> str:
        with self._lock:
            return self._host

    @property
    def port(self) -> int | None:
        with self._lock:
            return self._port if self.running else None

    @property
    def last_error(self) -> str | None:
        with self._lock:
            return self._last_error

    def _get_mcp_server(self) -> Any:
        with self._lock:
            if self._mcp_server is None:
                if __package__ in (None, ""):
                    from mcp_server import NebulaMCPServer
                else:
                    from .mcp_server import NebulaMCPServer
                self._mcp_server = NebulaMCPServer(self._api)
            return self._mcp_server

    def update_api_key(self, new_key: str) -> None:
        cleaned = str(new_key or "").strip()
        if len(cleaned) < 12:
            raise ValueError("API Key 长度不能少于 12 位")
        with self._lock:
            self._api_key = cleaned

    def verify_key(self, candidate: str) -> bool:
        with self._lock:
            expected = self._api_key
        if not expected or not candidate:
            return False
        return hmac.compare_digest(expected.encode("utf-8"), candidate.encode("utf-8"))

    def _create_session(self) -> str:
        now = time.monotonic()
        with self._lock:
            self._prune_sessions_unlocked(now)
            if len(self._sessions) >= MAX_SESSIONS:
                oldest = min(self._sessions.items(), key=lambda kv: kv[1])[0]
                self._sessions.pop(oldest, None)
            sid = secrets.token_urlsafe(32)
            self._sessions[sid] = now + SESSION_TTL_SECONDS
            return sid

    def _validate_session(self, sid: str) -> bool:
        token = str(sid or "").strip()
        if not token:
            return False
        now = time.monotonic()
        with self._lock:
            self._prune_sessions_unlocked(now)
            exp = self._sessions.get(token)
            if exp is None or exp <= now:
                self._sessions.pop(token, None)
                return False
            # Sliding expiration
            self._sessions[token] = now + SESSION_TTL_SECONDS
            return True

    def _delete_session(self, sid: str) -> None:
        token = str(sid or "").strip()
        if not token:
            return
        with self._lock:
            self._sessions.pop(token, None)

    def _prune_sessions_unlocked(self, now: float) -> None:
        expired = [k for k, exp in self._sessions.items() if exp <= now]
        for k in expired:
            self._sessions.pop(k, None)

    def _resolve_static_file(self, url_path: str) -> tuple[Path | None, str | None]:
        """Resolve ``/`` or ``/assets/<rel>`` strictly inside ``self._resource_dir``."""
        if url_path in ("/", "/index.html", "/ui/index.html"):
            candidates = (
                self._resource_dir / "ui" / "index.html",
                self._resource_dir / "PrivateBrowserManager" / "ui" / "index.html",
            )
            for cand in candidates:
                resolved = cand.resolve()
                if resolved.is_file():
                    return resolved, "text/html; charset=utf-8"
            return None, None

        if url_path.startswith("/assets/"):
            rel = unquote(url_path[len("/assets/") :])
            if not rel or "\x00" in rel or "\\" in rel or rel.startswith("/"):
                return None, None
            parts = [p for p in rel.split("/") if p]
            if not parts or any(p in (".", "..") for p in parts):
                return None, None
            for base_cand in (
                self._resource_dir / "assets",
                self._resource_dir / "PrivateBrowserManager" / "assets",
            ):
                if not base_cand.is_dir():
                    continue
                root = base_cand.resolve()
                target = (root / Path(*parts)).resolve()
                try:
                    target.relative_to(root)
                except ValueError:
                    return None, None
                if target.is_symlink() or not target.is_file():
                    return None, None
                ext = target.suffix.lower()
                if ext not in _ALLOWED_STATIC_EXTS:
                    return None, None
                ctype, _ = mimetypes.guess_type(target.name)
                if ext == ".js":
                    ctype = "application/javascript; charset=utf-8"
                elif ext == ".css":
                    ctype = "text/css; charset=utf-8"
                elif ext == ".svg":
                    ctype = "image/svg+xml"
                elif not ctype:
                    ctype = "application/octet-stream"
                return target, ctype
        return None, None

    def start(
        self,
        *,
        port: int,
        api_key: str,
        host: str = "127.0.0.1",
        remote_web_enabled: bool = False,
        remote_password_hash: str = "",
        ip_allowlist: str | list[str] = "",
        mcp_enabled: bool = True,
    ) -> dict[str, Any]:
        validated_port = validate_local_api_port(port)
        validated_host = validate_bind_host(host)
        cleaned_key = str(api_key or "").strip()
        if len(cleaned_key) < 12:
            raise ValueError("API Key 长度不能少于 12 位")
        parsed_nets = parse_ip_allowlist(ip_allowlist)
        norm_allowlist = ", ".join(str(n) for n in parsed_nets)
        cleaned_pw_hash = str(remote_password_hash or "").strip()
        new_remote_web = bool(remote_web_enabled)
        new_mcp = bool(mcp_enabled)

        with self._lock:
            pw_changed = cleaned_pw_hash != self._remote_password_hash
            web_disabled = self._remote_web_enabled and not new_remote_web
            if self.running and self._port == validated_port and self._host == validated_host:
                self._api_key = cleaned_key
                self._remote_web_enabled = new_remote_web
                self._remote_password_hash = cleaned_pw_hash
                self._ip_allowlist_raw = norm_allowlist
                self._ip_allowlist_nets = parsed_nets
                self._mcp_enabled = new_mcp
                if pw_changed or web_disabled:
                    self._sessions.clear()
                self._last_error = None
                return self.status()

            self._stop_unlocked()
            self._host = validated_host
            self._api_key = cleaned_key
            self._remote_web_enabled = new_remote_web
            self._remote_password_hash = cleaned_pw_hash
            self._ip_allowlist_raw = norm_allowlist
            self._ip_allowlist_nets = parsed_nets
            self._mcp_enabled = new_mcp
            self._sessions.clear()
            self._rate_limiter.clear()
            parent = self

            class Handler(BaseHTTPRequestHandler):
                server_version = "NebulaLocal"
                sys_version = ""

                def version_string(self) -> str:
                    return "local"

                def log_message(self, format: str, *args: Any) -> None:
                    return

                def _client_ip(self) -> str:
                    addr = self.client_address
                    return str(addr[0]) if addr else ""

                def _send_bytes(
                    self,
                    status_code: int,
                    body: bytes,
                    content_type: str,
                    extra_headers: dict[str, str] | None = None,
                ) -> None:
                    self.send_response(status_code)
                    self.send_header("Content-Type", content_type)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    if extra_headers:
                        for k, v in extra_headers.items():
                            # NEVER emit CORS headers
                            if k.lower().startswith("access-control-"):
                                continue
                            self.send_header(k, v)
                    self.end_headers()
                    if body:
                        self.wfile.write(body)

                def _send_json(
                    self,
                    status_code: int,
                    payload: dict[str, Any],
                    extra_headers: dict[str, str] | None = None,
                ) -> None:
                    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                    self._send_bytes(
                        status_code,
                        body,
                        "application/json; charset=utf-8",
                        extra_headers=extra_headers,
                    )

                def _extract_session_cookie(self) -> str:
                    raw_cookie = self.headers.get("Cookie") or ""
                    if not raw_cookie:
                        return ""
                    jar = SimpleCookie()
                    try:
                        jar.load(raw_cookie)
                    except Exception:
                        return ""
                    morsel = jar.get(SESSION_COOKIE_NAME)
                    return str(morsel.value).strip() if morsel is not None else ""

                def _authenticate_key(self) -> bool:
                    token = ""
                    auth_hdr = (self.headers.get("Authorization") or "").strip()
                    if auth_hdr.lower().startswith("bearer "):
                        token = auth_hdr[7:].strip()
                    if not token:
                        token = (self.headers.get("X-API-Key") or "").strip()
                    return parent.verify_key(token)

                def _authenticate_session(self) -> bool:
                    if not parent._remote_web_enabled:
                        return False
                    sid = self._extract_session_cookie()
                    return parent._validate_session(sid)

                def _authenticate(self, *, allow_session: bool = True) -> bool:
                    if self._authenticate_key():
                        return True
                    if allow_session and self._authenticate_session():
                        return True
                    return False

                def _read_raw_body(self) -> tuple[bytes | None, str | None]:
                    raw_len = (self.headers.get("Content-Length") or "").strip()
                    if not raw_len or raw_len == "0":
                        return b"", None
                    try:
                        length = int(raw_len)
                    except ValueError:
                        return None, "无效的 Content-Length"
                    if length < 0 or length > MAX_JSON_BODY_BYTES:
                        return None, f"请求体超出大小限制 ({MAX_JSON_BODY_BYTES} bytes)"
                    return self.rfile.read(length), None

                def _read_json_body(self) -> tuple[dict[str, Any] | None, str | None]:
                    raw_bytes, err = self._read_raw_body()
                    if err is not None:
                        return None, err
                    assert raw_bytes is not None
                    if not raw_bytes.strip():
                        return {}, None
                    try:
                        parsed = json.loads(raw_bytes.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        return None, f"JSON 解析失败: {exc}"
                    if not isinstance(parsed, dict):
                        return None, "请求体必须是 JSON 对象"
                    return parsed, None

                def _check_ip_allowlist(self) -> bool:
                    with parent._lock:
                        nets = list(parent._ip_allowlist_nets)
                    if not nets:
                        return True
                    if is_ip_allowed(self._client_ip(), nets):
                        return True
                    self._send_json(
                        403,
                        {"ok": False, "data": None, "error": "拒绝访问：客户端 IP 不在允许白名单中"},
                    )
                    return False

                def _handle_mcp(self, method: str) -> None:
                    if method == "OPTIONS" or not self._authenticate(allow_session=False):
                        self._send_json(
                            401,
                            {"ok": False, "data": None, "error": "未授权：MCP 端点需要有效的 Authorization: Bearer <API_KEY> 或 X-API-Key"},
                        )
                        return
                    with parent._lock:
                        mcp_on = parent._mcp_enabled
                    if not mcp_on:
                        self._send_json(
                            404,
                            {"ok": False, "data": None, "error": "MCP HTTP 端点当前未启用"},
                        )
                        return
                    raw_body, body_err = self._read_raw_body()
                    if body_err is not None:
                        self._send_json(400, {"ok": False, "data": None, "error": body_err})
                        return
                    headers_map = {k: v for k, v in self.headers.items()}
                    try:
                        mcp_srv = parent._get_mcp_server()
                        status_code, resp_headers, resp_bytes = mcp_srv.handle_http_request(
                            method,
                            headers_map,
                            raw_body or b"",
                        )
                    except Exception as exc:
                        self._send_json(500, {"ok": False, "data": None, "error": f"MCP 内部错误: {exc}"})
                        return

                    ctype = "application/json; charset=utf-8"
                    filtered_headers: dict[str, str] = {}
                    for hk, hv in (resp_headers or {}).items():
                        low = hk.lower()
                        if low == "content-type":
                            ctype = hv
                        elif low in ("content-length", "cache-control", "x-content-type-options"):
                            continue
                        elif low.startswith("access-control-"):
                            continue
                        else:
                            filtered_headers[hk] = hv
                    self._send_bytes(
                        int(status_code),
                        resp_bytes or b"",
                        ctype,
                        extra_headers=filtered_headers,
                    )

                def _handle_auth_routes(self, method: str, path: str) -> bool:
                    with parent._lock:
                        remote_web_on = parent._remote_web_enabled
                        has_password = bool(parent._remote_password_hash)
                    if not remote_web_on:
                        return False

                    if method == "GET" and path == "/api/v1/auth/status":
                        authed = self._authenticate(allow_session=True)
                        app_ver = ""
                        try:
                            if __package__ in (None, ""):
                                from api import APP_VERSION
                            else:
                                from .api import APP_VERSION
                            app_ver = APP_VERSION
                        except Exception:
                            pass
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "data": {
                                    "remote_web_enabled": True,
                                    "authenticated": authed,
                                    "has_password": has_password,
                                    "app_version": app_ver,
                                },
                                "error": None,
                            },
                        )
                        return True

                    if method == "POST" and path == "/api/v1/auth/login":
                        client_ip = self._client_ip()
                        locked, retry_after = parent._rate_limiter.check_locked(client_ip)
                        if locked:
                            self._send_json(
                                429,
                                {
                                    "ok": False,
                                    "data": {"retry_after": retry_after},
                                    "error": f"登录失败次数过多，该 IP 已被临时锁定，请 {retry_after} 秒后再试",
                                },
                                extra_headers={"Retry-After": str(retry_after)},
                            )
                            return True

                        body, body_err = self._read_json_body()
                        if body_err is not None:
                            self._send_json(400, {"ok": False, "data": None, "error": body_err})
                            return True
                        assert body is not None

                        candidate_pw = str(body.get("password") or "")
                        candidate_key = str(body.get("api_key") or "").strip()
                        authed = False
                        if candidate_key and parent.verify_key(candidate_key):
                            authed = True
                        elif candidate_pw:
                            with parent._lock:
                                pw_hash = parent._remote_password_hash
                            if pw_hash and verify_remote_password(candidate_pw, pw_hash):
                                authed = True
                            elif not pw_hash and parent.verify_key(candidate_pw.strip()):
                                authed = True

                        if not authed:
                            now_locked, lock_sec = parent._rate_limiter.record_failure(client_ip)
                            if now_locked:
                                self._send_json(
                                    429,
                                    {
                                        "ok": False,
                                        "data": {"retry_after": lock_sec},
                                        "error": f"密码或 API Key 错误次数过多，已临时锁定 {lock_sec} 秒",
                                    },
                                    extra_headers={"Retry-After": str(lock_sec)},
                                )
                            else:
                                self._send_json(
                                    401,
                                    {"ok": False, "data": None, "error": "登录密码或 API Key 不正确"},
                                )
                            return True

                        parent._rate_limiter.record_success(client_ip)
                        sid = parent._create_session()
                        cookie_hdr = (
                            f"{SESSION_COOKIE_NAME}={sid}; HttpOnly; SameSite=Strict; Path=/; "
                            f"Max-Age={int(SESSION_TTL_SECONDS)}"
                        )
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "data": {
                                    "authenticated": True,
                                    "expires_in": int(SESSION_TTL_SECONDS),
                                },
                                "error": None,
                            },
                            extra_headers={"Set-Cookie": cookie_hdr},
                        )
                        return True

                    if method == "POST" and path == "/api/v1/auth/logout":
                        sid = self._extract_session_cookie()
                        if sid:
                            parent._delete_session(sid)
                        clear_cookie = f"{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
                        self._send_json(
                            200,
                            {"ok": True, "data": {"authenticated": False}, "error": None},
                            extra_headers={"Set-Cookie": clear_cookie},
                        )
                        return True

                    return False

                def _dispatch(self, method: str) -> None:
                    # Never answer CORS preflight with 2xx or CORS headers
                    if method == "OPTIONS":
                        self._send_json(
                            401,
                            {"ok": False, "data": None, "error": "未授权：禁止跨域预检请求"},
                        )
                        return

                    if not self._check_ip_allowlist():
                        return

                    parsed_url = urlparse(self.path)
                    path = parsed_url.path.rstrip("/") or "/"
                    query = parse_qs(parsed_url.query, keep_blank_values=False)

                    # Streamable HTTP MCP endpoint
                    if path == "/mcp":
                        self._handle_mcp(method)
                        return

                    # Web Remote Console static shell & assets (ONLY when remote_web_enabled=True)
                    with parent._lock:
                        remote_web_on = parent._remote_web_enabled

                    if remote_web_on and method == "GET" and (
                        path in ("/", "/index.html", "/ui/index.html") or path.startswith("/assets/")
                    ):
                        static_path, ctype = parent._resolve_static_file(path)
                        if static_path is None or ctype is None:
                            self._send_json(404, {"ok": False, "data": None, "error": "静态资源不存在"})
                            return
                        try:
                            data = static_path.read_bytes()
                        except OSError as exc:
                            self._send_json(500, {"ok": False, "data": None, "error": f"读取资源失败: {exc}"})
                            return
                        self._send_bytes(
                            200,
                            data,
                            ctype,
                            extra_headers={"X-Frame-Options": "DENY"},
                        )
                        return

                    # Remote Web Console auth routes (login / logout / status)
                    if path.startswith("/api/v1/auth/") and self._handle_auth_routes(method, path):
                        return

                    # Enforce authentication on all remaining routes
                    if not self._authenticate(allow_session=remote_web_on):
                        self._send_json(
                            401,
                            {"ok": False, "data": None, "error": "未授权：请携带有效的 Authorization: Bearer <API_KEY> 或 X-API-Key 请求头"},
                        )
                        return

                    body: dict[str, Any] = {}
                    if method in ("POST", "PUT", "PATCH", "DELETE"):
                        maybe_body, body_err = self._read_json_body()
                        if body_err is not None:
                            self._send_json(400, {"ok": False, "data": None, "error": body_err})
                            return
                        body = maybe_body or {}

                    # Remote RPC gateway (ONLY when remote_web_enabled=True)
                    if method == "POST" and path == "/api/v1/rpc":
                        if not remote_web_on:
                            self._send_json(404, {"ok": False, "data": None, "error": "Web 远程控制台 RPC 未启用"})
                            return
                        status_code, resp = parent._route_rpc(body)
                        self._send_json(status_code, resp)
                        return

                    try:
                        status_code, resp = parent._route_request(method, path, query, body)
                    except Exception as exc:
                        status_code = 500
                        resp = {"ok": False, "data": None, "error": f"内部错误: {exc}"}
                    self._send_json(status_code, resp)

                def do_GET(self) -> None:
                    self._dispatch("GET")

                def do_POST(self) -> None:
                    self._dispatch("POST")

                def do_PUT(self) -> None:
                    self._dispatch("PUT")

                def do_PATCH(self) -> None:
                    self._dispatch("PATCH")

                def do_DELETE(self) -> None:
                    self._dispatch("DELETE")

                def do_OPTIONS(self) -> None:
                    self._dispatch("OPTIONS")

            try:
                httpd = _SilentThreadingHTTPServer((validated_host, validated_port), Handler)
            except OSError as exc:
                self._last_error = f"绑定 {validated_host}:{validated_port} 失败: {exc}"
                raise RuntimeError(self._last_error) from exc

            thread = threading.Thread(
                target=httpd.serve_forever,
                kwargs={"poll_interval": 0.25},
                name=f"NebulaLocalAPI-{validated_port}",
                daemon=True,
            )
            self._httpd = httpd
            self._port = validated_port
            self._thread = thread
            self._last_error = None
            thread.start()
            return self.status()

    def _stop_unlocked(self) -> None:
        httpd = self._httpd
        thread = self._thread
        self._httpd = None
        self._thread = None
        self._port = None
        self._sessions.clear()
        if httpd is not None:
            try:
                httpd.shutdown()
            except Exception:
                pass
            try:
                httpd.server_close()
            except Exception:
                pass
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)

    def stop(self) -> None:
        with self._lock:
            self._stop_unlocked()

    def status(self) -> dict[str, Any]:
        with self._lock:
            is_running = self.running
            port = self._port if is_running else None
            host = self._host or "127.0.0.1"
            display_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
            base_url = f"http://{display_host}:{port}" if port else ""
            lan_urls: list[str] = []
            if port and host != "127.0.0.1":
                if host == "0.0.0.0":
                    for ip in detect_lan_ipv4_addresses():
                        lan_urls.append(f"http://{ip}:{port}")
                else:
                    lan_urls.append(f"http://{host}:{port}")
            return {
                "running": is_running,
                "host": host,
                "port": port,
                "base_url": base_url,
                "remote_web_enabled": bool(self._remote_web_enabled),
                "has_remote_password": bool(self._remote_password_hash),
                "ip_allowlist": self._ip_allowlist_raw,
                "mcp_enabled": bool(self._mcp_enabled),
                "mcp_url": f"{base_url}/mcp" if (base_url and self._mcp_enabled) else "",
                "lan_urls": lan_urls,
                "last_error": self._last_error,
            }

    # ------------------------------------------------------------------
    # Allowlisted Remote RPC Router
    # ------------------------------------------------------------------

    def _route_rpc(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        method_name = str(body.get("method") or "").strip()
        if not method_name:
            return 400, {"ok": False, "data": None, "error": "缺少 RPC method 参数"}
        if method_name.startswith("_") or method_name not in ALLOWED_REMOTE_RPC_METHODS:
            return 403, {
                "ok": False,
                "data": None,
                "error": f"该方法未在远程管理 RPC 白名单中允许调用: {method_name}",
            }
        raw_args = body.get("args")
        if raw_args is None:
            args_list: list[Any] = []
        elif isinstance(raw_args, list):
            if len(raw_args) > 16:
                return 400, {"ok": False, "data": None, "error": "RPC 参数数量超过上限"}
            args_list = raw_args
        else:
            return 400, {"ok": False, "data": None, "error": "RPC args 必须是数组"}

        fn = getattr(self._api, method_name, None)
        if not callable(fn):
            return 404, {"ok": False, "data": None, "error": f"后端方法不存在: {method_name}"}

        try:
            resp = fn(*args_list)
        except TypeError as exc:
            return 400, {"ok": False, "data": None, "error": f"RPC 参数不匹配 ({method_name}): {exc}"}
        except Exception as exc:
            return 500, {"ok": False, "data": None, "error": f"RPC 调用异常 ({method_name}): {exc}"}

        if isinstance(resp, dict) and "ok" in resp:
            return (200 if resp.get("ok") else 400), resp
        return 200, {"ok": True, "data": resp, "error": None}

    # ------------------------------------------------------------------
    # REST Router
    # ------------------------------------------------------------------

    def _route_request(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        body: dict[str, Any],
    ) -> tuple[int, dict[str, Any]]:
        api = self._api

        def _q(name: str, default: str | None = None) -> str | None:
            vals = query.get(name)
            return vals[0] if vals else default

        # 1. Health & System Status
        if method == "GET" and path in ("/api/v1/status", "/api/status"):
            resp = api.get_system_status()
            return (200 if resp.get("ok") else 400), resp

        # 2. Groups
        if path == "/api/v1/groups":
            if method == "GET":
                resp = api.list_groups()
                return (200 if resp.get("ok") else 400), resp
            if method == "POST":
                name = str(body.get("name") or "").strip()
                color = str(body.get("color") or "#3b82f6").strip()
                resp = api.create_group(name, color)
                return (200 if resp.get("ok") else 400), resp

        # 2b. Node Groups
        if path == "/api/v1/node-groups":
            if method == "GET":
                resp = api.list_node_groups()
                return (200 if resp.get("ok") else 400), resp
            if method == "POST":
                name = str(body.get("name") or "").strip()
                color = str(body.get("color") or "#C96442").strip()
                resp = api.create_node_group(name, color)
                return (200 if resp.get("ok") else 400), resp

        # 3. Proxy Nodes (sanitized summary without raw URI secrets)
        if method == "GET" and path == "/api/v1/nodes":
            ng_raw = _q("group_id")
            try:
                ng_id = int(ng_raw) if (ng_raw is not None and ng_raw.strip() != "") else None
            except ValueError:
                return 400, {"ok": False, "data": None, "error": f"无效的 group_id 参数: {ng_raw!r}"}
            search = _q("search", "") or ""
            protocol = _q("protocol", "") or ""
            occupancy = (_q("occupancy", "all") or "all").strip().lower()
            resp = api.list_nodes(
                search=search,
                protocol=protocol,
                group_id=ng_id,
                occupancy=occupancy,
            )
            if not resp.get("ok"):
                return 400, resp
            sanitized = [
                {
                    "id": n.get("id"),
                    "name": n.get("name"),
                    "protocol": n.get("protocol"),
                    "host": n.get("host"),
                    "port": n.get("port"),
                    "group_id": n.get("group_id"),
                    "group_name": n.get("group_name"),
                    "last_ip": n.get("last_ip"),
                    "last_country": n.get("last_country"),
                    "last_city": n.get("last_city"),
                    "last_timezone": n.get("last_timezone"),
                    "last_latency_ms": n.get("last_latency_ms"),
                    "last_asn": n.get("last_asn"),
                    "last_isp": n.get("last_isp"),
                    "last_usage_type": n.get("last_usage_type"),
                    "last_is_proxy": n.get("last_is_proxy"),
                    "last_is_hosting": n.get("last_is_hosting"),
                    "last_cf_colo": n.get("last_cf_colo"),
                    "last_ip_risk": n.get("last_ip_risk"),
                    "bound_profile_count": int(n.get("bound_profile_count") or 0),
                    "bound_profiles": list(n.get("bound_profiles") or []),
                }
                for n in (resp.get("data") or [])
            ]
            return 200, {"ok": True, "data": sanitized, "error": None}

        # 4. Profiles collection & single/batch shortcuts
        if path == "/api/v1/profiles":
            if method == "GET":
                gid_raw = _q("group_id")
                gid = int(gid_raw) if (gid_raw is not None and gid_raw.strip() != "") else None
                search = _q("search", "") or ""
                page = int(_q("page", "1") or "1")
                page_size = int(_q("page_size", "50") or "50")
                resp = api.list_profiles(group_id=gid, search=search, page=page, page_size=page_size)
                return (200 if resp.get("ok") else 400), resp
            if method == "POST":
                raw_count = body.get("count")
                count = 1
                if raw_count is not None and str(raw_count).strip() != "":
                    try:
                        count = int(raw_count)
                    except (TypeError, ValueError):
                        return 400, {"ok": False, "data": None, "error": f"无效的 count 参数: {raw_count!r}"}
                    if count < 1 or count > 200:
                        return 400, {"ok": False, "data": None, "error": "批量创建数量 count 必须在 1 ~ 200 之间"}
                if count > 1:
                    base_payload = {
                        k: v
                        for k, v in body.items()
                        if k not in ("count", "code", "local_port", "fingerprint_seed")
                    }
                    base_name = str(base_payload.get("name") or "").strip()
                    created_items: list[dict[str, Any]] = []
                    for idx in range(1, count + 1):
                        item_payload = dict(base_payload)
                        if base_name:
                            item_payload["name"] = f"{base_name}-{idx}"
                        one = api.create_profile(item_payload)
                        if not one.get("ok"):
                            return 400, {
                                "ok": False,
                                "data": {"created": created_items, "count": len(created_items)},
                                "error": f"第 {idx} 个环境创建失败: {one.get('error')}",
                            }
                        created_items.append(one["data"])
                    return 200, {
                        "ok": True,
                        "data": {"created": created_items, "count": len(created_items)},
                        "error": None,
                    }
                resp = api.create_profile(body)
                return (200 if resp.get("ok") else 400), resp

        if method == "POST" and path == "/api/v1/profiles/open":
            target = body.get("profile_id") if body.get("profile_id") is not None else body.get("code")
            if target is None or str(target).strip() == "":
                return 400, {"ok": False, "data": None, "error": "缺少 profile_id 或 code 参数"}
            resp = api.open_profile_for_api(
                target,
                cdp=_parse_bool(body.get("cdp"), default=True),
                headless=_parse_bool(body.get("headless"), default=False),
                start_url=body.get("start_url"),
                auto_sync_timezone=_parse_bool(body.get("sync_geo", body.get("auto_sync_timezone")), default=False),
                allow_direct=_parse_bool(body.get("allow_direct"), default=False),
                restart_for_cdp=_parse_bool(body.get("restart_for_cdp"), default=False),
            )
            return (200 if resp.get("ok") else 400), resp

        if method == "POST" and path == "/api/v1/profiles/close":
            target = body.get("profile_id") if body.get("profile_id") is not None else body.get("code")
            if target is None or str(target).strip() == "":
                return 400, {"ok": False, "data": None, "error": "缺少 profile_id 或 code 参数"}
            resolved = api.resolve_profile_identifier(target)
            if not resolved.get("ok"):
                return 404, resolved
            resp = api.stop_profile(int(resolved["data"]["id"]))
            return (200 if resp.get("ok") else 400), resp

        # 4b. Batch Profile REST routes
        if method == "POST" and path.startswith("/api/v1/profiles/batch/"):
            batch_action = path[len("/api/v1/profiles/batch/") :].strip("/")
            profile_ids = body.get("profile_ids")
            if not isinstance(profile_ids, list) or not profile_ids:
                return 400, {"ok": False, "data": None, "error": "缺少非空 profile_ids 数组参数"}
            if batch_action == "open":
                opts = {k: v for k, v in body.items() if k != "profile_ids"}
                opts.setdefault("cdp", True)
                resp = api.batch_open_profiles(profile_ids, opts)
                return (200 if resp.get("ok") else 400), resp
            if batch_action == "close":
                resp = api.batch_close_profiles(profile_ids)
                return (200 if resp.get("ok") else 400), resp
            if batch_action == "group":
                resp = api.batch_move_profiles_group(profile_ids, body.get("group_id"))
                return (200 if resp.get("ok") else 400), resp
            if batch_action == "node":
                opts = {k: v for k, v in body.items() if k != "profile_ids"}
                resp = api.batch_assign_profiles_node(profile_ids, opts)
                return (200 if resp.get("ok") else 400), resp
            if batch_action == "probe":
                sync_tz = _parse_bool(body.get("sync_timezone"), default=True)
                max_workers = int(body.get("max_workers") or 4)
                resp = api.batch_probe_profiles(profile_ids, sync_timezone=sync_tz, max_workers=max_workers)
                return (200 if resp.get("ok") else 400), resp
            if batch_action == "delete":
                del_files = _parse_bool(
                    body.get("delete_data_dir", body.get("delete_files")),
                    default=False,
                )
                resp = api.batch_delete_profiles(profile_ids, delete_data_dir=del_files)
                return (200 if resp.get("ok") else 400), resp
            if batch_action == "export":
                opts = {k: v for k, v in body.items() if k != "profile_ids"}
                resp = api.batch_export_or_sync_profiles(profile_ids, opts)
                return (200 if resp.get("ok") else 400), resp
            if batch_action == "footprint":
                opts = {k: v for k, v in body.items() if k != "profile_ids"}
                resp = api.batch_generate_footprint(profile_ids, opts)
                return (200 if resp.get("ok") else 400), resp

        # 5. Single-profile routes: /api/v1/profiles/<id_or_code>[/open|/close|/probe|/footprint]
        prefix = "/api/v1/profiles/"
        if path.startswith(prefix):
            tail = path[len(prefix) :]
            parts = [unquote(seg) for seg in tail.split("/") if seg]
            if len(parts) == 1:
                ident = parts[0]
                resolved = api.resolve_profile_identifier(ident)
                if not resolved.get("ok"):
                    return 404, resolved
                pid = int(resolved["data"]["id"])
                if method == "GET":
                    return 200, resolved
                if method in ("PATCH", "PUT"):
                    resp = api.update_profile(pid, body)
                    return (200 if resp.get("ok") else 400), resp
                if method == "DELETE":
                    raw_del = (
                        body.get("delete_data_dir")
                        if "delete_data_dir" in body
                        else body.get("delete_files")
                        if "delete_files" in body
                        else _q("delete_data_dir")
                        if _q("delete_data_dir") is not None
                        else _q("delete_files")
                    )
                    del_files = _parse_bool(raw_del, default=False)
                    resp = api.delete_profile(pid, delete_data_dir=del_files)
                    return (200 if resp.get("ok") else 400), resp

            elif len(parts) == 2 and method == "POST":
                ident, action = parts
                if action == "open":
                    resp = api.open_profile_for_api(
                        ident,
                        cdp=_parse_bool(body.get("cdp"), default=True),
                        headless=_parse_bool(body.get("headless"), default=False),
                        start_url=body.get("start_url"),
                        auto_sync_timezone=_parse_bool(body.get("sync_geo", body.get("auto_sync_timezone")), default=False),
                        allow_direct=_parse_bool(body.get("allow_direct"), default=False),
                        restart_for_cdp=_parse_bool(body.get("restart_for_cdp"), default=False),
                    )
                    return (200 if resp.get("ok") else 400), resp
                if action == "close":
                    resolved = api.resolve_profile_identifier(ident)
                    if not resolved.get("ok"):
                        return 404, resolved
                    resp = api.stop_profile(int(resolved["data"]["id"]))
                    return (200 if resp.get("ok") else 400), resp
                if action == "probe":
                    resolved = api.resolve_profile_identifier(ident)
                    if not resolved.get("ok"):
                        return 404, resolved
                    sync_tz = _parse_bool(body.get("sync_timezone"), default=True)
                    resp = api.probe_profile(int(resolved["data"]["id"]), sync_timezone=sync_tz)
                    return (200 if resp.get("ok") else 400), resp
                if action == "footprint":
                    resolved = api.resolve_profile_identifier(ident)
                    if not resolved.get("ok"):
                        return 404, resolved
                    resp = api.generate_profile_footprint(int(resolved["data"]["id"]), body)
                    return (200 if resp.get("ok") else 400), resp

        return 404, {"ok": False, "data": None, "error": f"未知接口或方法: {method} {path}"}


__all__ = [
    "ALLOWED_REMOTE_RPC_METHODS",
    "FORBIDDEN_FINGERPRINTED_PORTS",
    "LocalAPIServer",
    "detect_lan_ipv4_addresses",
    "generate_api_key",
    "hash_remote_password",
    "is_ip_allowed",
    "normalize_ip_allowlist_text",
    "parse_ip_allowlist",
    "pick_random_local_api_port",
    "validate_bind_host",
    "validate_local_api_port",
    "verify_remote_password",
]
