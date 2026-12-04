"""Pluggable Mod host system and SDK for Nebula (PrivateBrowserManager).

Discovers Mods under ``{app_dir}/mods/*/mod.json`` (with optional read-only
fallback to bundled resources when running frozen), isolates each Mod under a
dedicated ``nebula_mods.<mod_id>`` module namespace, enforces Vault Gatekeeper
and permission boundaries via :class:`ModContext`, and serves Mod UI assets
directly over PyWebView IPC with ZERO local HTTP servers.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import importlib.util
import json
from pathlib import Path
import re
import sys
import threading
import types
from typing import Any, Callable, Protocol, runtime_checkable
import urllib.request

import httpx


def _detect_os_system_proxy() -> str | None:
    """Detect active OS-level system proxy (Windows WinINET / macOS scutil / env)."""
    try:
        proxies = urllib.request.getproxies()
    except Exception:
        proxies = {}
    if not isinstance(proxies, dict):
        return None
    for key in ("http", "https", "socks", "all"):
        raw = str(proxies.get(key) or "").strip()
        if not raw:
            continue
        if "://" not in raw:
            scheme = "socks5" if key == "socks" else "http"
            return f"{scheme}://{raw}"
        lower = raw.lower()
        if key == "https" and (
            lower.startswith("https://127.0.0.1:") or lower.startswith("https://localhost:")
        ):
            return "http://" + raw[8:]
        if lower.startswith("socks://"):
            return "socks5://" + raw[8:]
        return raw
    return None


MOD_SCHEMA_VERSION = 1
_MOD_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

ALLOWED_PERMISSIONS: frozenset[str] = frozenset(
    {
        "vault_storage",
        "profiles_read",
        "profiles_write",
        "browser_cdp",
        "proxy_http",
    }
)

ALLOWED_MOUNT_POINTS: frozenset[str] = frozenset(
    {
        "topbar",
        "profile_row",
        "toolbar",
        "inline_panel",
    }
)

_ALLOWED_ACTION_STYLES: frozenset[str] = frozenset(
    {"default", "primary", "emerald", "sky", "amber", "danger"}
)


class ModError(Exception):
    """Base error raised by the Mod host or Mod implementations."""


class ModPermissionError(ModError):
    """Raised when a Mod invokes a host capability it did not declare."""


class _ModHttpClient(httpx.Client):
    """``httpx.Client`` wrapper that triggers host cleanup on context exit or close."""

    def __init__(self, *args: Any, on_close: Any = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._on_close_cb = on_close
        self._cleanup_done = False

    def _run_cleanup(self) -> None:
        if not self._cleanup_done:
            self._cleanup_done = True
            if callable(self._on_close_cb):
                self._on_close_cb()

    def close(self) -> None:
        try:
            super().close()
        finally:
            self._run_cleanup()

    def __exit__(self, exc_type: Any = None, exc_value: Any = None, traceback: Any = None) -> None:
        try:
            super().__exit__(exc_type, exc_value, traceback)
        finally:
            self._run_cleanup()


@runtime_checkable
class ModHostAdapter(Protocol):
    """Narrow host interface passed by :class:`ManagerAPI` to :class:`ModManager`."""

    def get_vault_root(self) -> Path | None: ...
    def is_vault_mounted(self) -> bool: ...
    def list_profiles_for_mod(self) -> list[dict[str, Any]]: ...
    def get_profile_for_mod(self, profile_id: int) -> dict[str, Any] | None: ...
    def is_profile_running_for_mod(self, profile_id: int) -> bool: ...
    def ensure_profile_gateway_for_mod(
        self,
        profile_id: int,
        *,
        allow_direct: bool = False,
    ) -> dict[str, Any]: ...
    def release_ephemeral_direct_gateway_for_mod(self, profile_id: int) -> None: ...
    def launch_profile_for_mod(
        self,
        profile_id: int,
        *,
        start_url: str | None = None,
        allow_direct: bool = False,
    ) -> dict[str, Any]: ...
    def launch_profile_with_cdp_for_mod(
        self,
        profile_id: int,
        *,
        start_url: str = "about:blank",
        allow_direct: bool = False,
    ) -> dict[str, Any]: ...
    def stop_profile_for_mod(
        self,
        profile_id: int,
        *,
        keep_direct_gateway: bool = False,
    ) -> dict[str, Any]: ...


def _safe_mod_path(mod_dir: Path, rel_path: str) -> Path:
    """Resolve ``rel_path`` strictly inside ``mod_dir``, rejecting path traversal."""
    cleaned = str(rel_path or "").strip()
    if not cleaned or cleaned.startswith(("/", "\\")) or ":" in cleaned:
        raise ModError(f"Mod 文件路径不合法: {rel_path!r}")
    root = mod_dir.resolve()
    candidate = (root / cleaned).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise ModError(f"Mod 文件路径越界: {rel_path!r}") from exc
    return candidate


def _ensure_namespace_root() -> None:
    if "nebula_mods" not in sys.modules:
        pkg = types.ModuleType("nebula_mods")
        pkg.__path__ = []  # type: ignore[attr-defined]
        sys.modules["nebula_mods"] = pkg


def _evict_mod_modules(mod_id: str) -> None:
    prefix = f"nebula_mods.{mod_id}"
    to_remove = [
        name
        for name in list(sys.modules.keys())
        if name == prefix or name.startswith(f"{prefix}.")
    ]
    for name in to_remove:
        sys.modules.pop(name, None)


class ModContext:
    """Controlled host SDK injected into every Mod's ``create_mod(context)``."""

    def __init__(
        self,
        *,
        mod_id: str,
        mod_dir: Path,
        manifest: dict[str, Any],
        permissions: frozenset[str],
        host: ModHostAdapter,
        app_version: str,
        host_os: str,
    ) -> None:
        self.mod_id = mod_id
        self.mod_dir = mod_dir.resolve()
        self.manifest = dict(manifest)
        self.permissions = permissions
        self._host = host
        self.app_version = app_version
        self.host_os = host_os

    def _require_permission(self, permission: str) -> None:
        if permission not in self.permissions:
            raise ModPermissionError(
                f"Mod '{self.mod_id}' 未在 mod.json 中声明权限 '{permission}'"
            )

    def is_vault_mounted(self) -> bool:
        return self._host.is_vault_mounted()

    def get_data_dir(self) -> Path:
        """Return ``{vault_root}/mods/{mod_id}``, enforcing Vault Gatekeeper."""
        self._require_permission("vault_storage")
        vault_root = self._host.get_vault_root()
        if vault_root is None or not self._host.is_vault_mounted():
            raise ModError("加密卷未挂载，禁止访问 Mod 数据目录")
        data_dir = (vault_root / "mods" / self.mod_id).resolve()
        data_dir.mkdir(parents=True, exist_ok=True)
        return data_dir

    def list_profiles(self) -> list[dict[str, Any]]:
        """Return a read-only snapshot of all Nebula profiles."""
        self._require_permission("profiles_read")
        return self._host.list_profiles_for_mod()

    def get_profile(self, profile_id: int) -> dict[str, Any] | None:
        """Return a single Nebula profile dict by ID, or None."""
        self._require_permission("profiles_read")
        return self._host.get_profile_for_mod(int(profile_id))

    def is_profile_running(self, profile_id: int) -> bool:
        """Return True if the specified profile browser is currently running."""
        self._require_permission("profiles_read")
        return self._host.is_profile_running_for_mod(int(profile_id))

    def update_profile_meta(
        self,
        profile_id: int,
        *,
        name: str | None = None,
        notes: str | None = None,
    ) -> dict[str, Any]:
        """Update a profile's display name and/or notes (requires ``profiles_write``)."""
        self._require_permission("profiles_write")
        updater = getattr(self._host, "update_profile_meta_for_mod", None)
        if not callable(updater):
            raise ModError("当前宿主不支持通过 Mod 修改环境名称或备注")
        return updater(int(profile_id), name=name, notes=notes)

    def ensure_profile_gateway(
        self,
        profile_id: int,
        *,
        allow_direct: bool = False,
    ) -> dict[str, Any]:
        """Verify profile has a proxy node/port (or user-confirmed bare gateway) running."""
        self._require_permission("profiles_read")
        return self._host.ensure_profile_gateway_for_mod(
            int(profile_id),
            allow_direct=bool(allow_direct),
        )

    def launch_profile(
        self,
        profile_id: int,
        *,
        start_url: str | None = None,
        allow_direct: bool = False,
    ) -> dict[str, Any]:
        """Launch a profile cleanly (NO CDP port) with all Nebula anti-leak flags."""
        self._require_permission("browser_cdp")
        return self._host.launch_profile_for_mod(
            int(profile_id),
            start_url=start_url,
            allow_direct=bool(allow_direct),
        )

    def launch_profile_with_cdp(
        self,
        profile_id: int,
        *,
        start_url: str = "about:blank",
        allow_direct: bool = False,
    ) -> dict[str, Any]:
        """Launch a profile with an ephemeral loopback-only CDP port."""
        self._require_permission("browser_cdp")
        return self._host.launch_profile_with_cdp_for_mod(
            int(profile_id),
            start_url=start_url,
            allow_direct=bool(allow_direct),
        )

    def stop_profile(
        self,
        profile_id: int,
        *,
        keep_direct_gateway: bool = False,
    ) -> dict[str, Any]:
        """Gracefully close a running profile browser so Chromium flushes SQLite DBs."""
        self._require_permission("browser_cdp")
        return self._host.stop_profile_for_mod(
            int(profile_id),
            keep_direct_gateway=bool(keep_direct_gateway),
        )

    def create_proxy_http_client(
        self,
        profile_id: int,
        *,
        timeout: float = 15.0,
        follow_redirects: bool = False,
        allow_direct: bool = False,
    ) -> httpx.Client:
        """Return an :class:`httpx.Client` strictly routed through the profile's SOCKS5 port."""
        self._require_permission("proxy_http")
        pid_num = int(profile_id)
        use_direct = bool(allow_direct)
        profile = self._host.ensure_profile_gateway_for_mod(
            pid_num,
            allow_direct=use_direct,
        )
        cleanup_cb = (
            (lambda: self._host.release_ephemeral_direct_gateway_for_mod(pid_num))
            if use_direct
            else None
        )
        try:
            if profile.get("_direct_cli_fallback"):
                sys_proxy = _detect_os_system_proxy()
                return _ModHttpClient(
                    proxy=sys_proxy,
                    timeout=httpx.Timeout(float(timeout)),
                    follow_redirects=follow_redirects,
                    trust_env=False,
                    on_close=cleanup_cb,
                )
            local_port = profile.get("local_port")
            if not local_port:
                raise ModError(f"环境 {profile.get('code') or pid_num} 未分配本地代理端口")
            proxy_url = f"socks5://127.0.0.1:{int(local_port)}"
            return _ModHttpClient(
                proxy=proxy_url,
                timeout=httpx.Timeout(float(timeout)),
                follow_redirects=follow_redirects,
                trust_env=False,
                on_close=cleanup_cb,
            )
        except Exception:
            if cleanup_cb is not None:
                cleanup_cb()
            raise


def _normalize_action_items(raw_items: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_items, list):
        return []
    out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            continue
        action = str(item.get("action") or "").strip()
        label = str(item.get("label") or "").strip()
        if not action or not label:
            continue
        raw_id = str(item.get("id") or f"act_{idx}").strip() or f"act_{idx}"
        if raw_id in seen_ids:
            continue
        seen_ids.add(raw_id)
        style = str(item.get("style") or "default").strip().lower()
        if style not in _ALLOWED_ACTION_STYLES:
            style = "default"
        out.append(
            {
                "id": raw_id,
                "label": label,
                "action": action,
                "style": style,
                "title": str(item.get("title") or label).strip(),
                "confirm": str(item.get("confirm") or "").strip(),
                "refresh_columns": bool(item.get("refresh_columns", True)),
            }
        )
    return out


def _normalize_column_items(raw_items: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_items, list):
        return []
    out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            continue
        col_id = str(item.get("id") or "").strip()
        label = str(item.get("label") or "").strip()
        if not col_id or not label or col_id in seen_ids:
            continue
        seen_ids.add(col_id)
        width = str(item.get("width") or "").strip()
        out.append(
            {
                "id": col_id,
                "label": label,
                "width": width,
                "default_visible": bool(item.get("default_visible", True)),
            }
        )
    return out


@dataclass
class LoadedMod:
    mod_id: str
    mod_dir: Path
    manifest: dict[str, Any]
    permissions: frozenset[str] = field(default_factory=frozenset)
    compatible: bool = True
    enabled: bool = True
    source: str = "bundled"
    removable: bool = False
    instance: Any = None
    context: ModContext | None = None
    load_error: str | None = None

    def to_summary(self) -> dict[str, Any]:
        ui = self.manifest.get("ui") or {}
        mount_points = [
            mp for mp in (ui.get("mount_points") or [])
            if isinstance(mp, str) and mp in ALLOWED_MOUNT_POINTS
        ]
        row_actions = _normalize_action_items(ui.get("profile_row_actions"))
        table_columns = _normalize_column_items(ui.get("profile_table_columns"))
        toolbar_actions = _normalize_action_items(ui.get("toolbar_actions"))
        inline_panel = bool(ui.get("inline_panel", False)) or ("inline_panel" in mount_points)
        return {
            "id": self.mod_id,
            "name": str(self.manifest.get("name") or self.mod_id),
            "version": str(self.manifest.get("version") or "0.0.0"),
            "author": str(self.manifest.get("author") or ""),
            "description": str(self.manifest.get("description") or ""),
            "platforms": list(self.manifest.get("platforms") or ["windows", "macos", "linux"]),
            "permissions": sorted(self.permissions),
            "compatible": self.compatible,
            "enabled": self.enabled,
            "source": self.source,
            "removable": self.removable,
            "loaded": self.enabled and self.instance is not None and self.load_error is None,
            "load_error": self.load_error,
            "has_ui": bool(ui.get("entry")),
            "ui": {
                "mount_points": mount_points,
                "topbar_label": str(ui.get("topbar_label") or self.manifest.get("name") or self.mod_id),
                "profile_row_label": str(ui.get("profile_row_label") or ui.get("topbar_label") or self.mod_id),
                "modal_size": str(ui.get("modal_size") or "lg"),
                "profile_row_actions": row_actions,
                "profile_table_columns": table_columns,
                "toolbar_actions": toolbar_actions,
                "inline_panel": inline_panel,
                "inline_panel_title": str(
                    ui.get("inline_panel_title")
                    or ui.get("topbar_label")
                    or self.manifest.get("name")
                    or self.mod_id
                ),
            },
            "mod_dir": self.mod_dir.as_posix(),
        }


def _validate_manifest(raw: Any, folder_name: str) -> tuple[dict[str, Any], frozenset[str]]:
    if not isinstance(raw, dict):
        raise ModError("mod.json 必须是 JSON 对象")

    schema_version = raw.get("schema_version")
    if schema_version != MOD_SCHEMA_VERSION:
        raise ModError(
            f"不支持的 mod.json schema_version={schema_version!r}（当前支持 {MOD_SCHEMA_VERSION}）"
        )

    mod_id = str(raw.get("id") or "").strip()
    if not _MOD_ID_RE.match(mod_id):
        raise ModError(
            f"非法的 Mod ID {mod_id!r}（仅允许小写字母、数字、下划线和短横线，长度 1-32）"
        )
    if mod_id != folder_name:
        raise ModError(f"Mod 目录名 '{folder_name}' 与 mod.json 中的 id '{mod_id}' 不一致")

    name = str(raw.get("name") or "").strip()
    if not name:
        raise ModError("mod.json 缺少 name 字段")

    raw_perms = raw.get("permissions") or []
    if not isinstance(raw_perms, list):
        raise ModError("mod.json 的 permissions 必须是数组")
    perms: set[str] = set()
    for p in raw_perms:
        perm_str = str(p).strip()
        if perm_str not in ALLOWED_PERMISSIONS:
            raise ModError(f"未知的 Mod 权限声明: {perm_str!r}")
        perms.add(perm_str)

    ui = raw.get("ui")
    if ui is not None and not isinstance(ui, dict):
        raise ModError("mod.json 的 ui 字段必须是对象")

    return raw, frozenset(perms)


class ModManager:
    """Discovers, isolates, and routes lifecycle/action calls for Nebula Mods."""

    def __init__(
        self,
        *,
        search_dirs: list[Path],
        host: ModHostAdapter,
        app_version: str,
        host_os: str,
        writable_mods_dir: Path | None = None,
        disabled_mod_ids: set[str] | frozenset[str] | list[str] | None = None,
    ) -> None:
        self._base_search_dirs = [Path(d).resolve() for d in search_dirs]
        self._writable_mods_dir: Path | None = (
            Path(writable_mods_dir).resolve() if writable_mods_dir is not None else None
        )
        self._search_dirs = self._build_search_dirs()
        self._disabled_mod_ids: set[str] = {
            str(m).strip() for m in (disabled_mod_ids or []) if str(m).strip()
        }
        self._host = host
        self._app_version = app_version
        self._host_os = host_os
        self._lock = threading.RLock()
        self._mods: dict[str, LoadedMod] = {}
        self.discover_and_load()

    def _build_search_dirs(self) -> list[Path]:
        ordered: list[Path] = []
        seen: set[Path] = set()
        if self._writable_mods_dir is not None:
            ordered.append(self._writable_mods_dir)
            seen.add(self._writable_mods_dir)
        for root in self._base_search_dirs:
            if root not in seen:
                ordered.append(root)
                seen.add(root)
        return ordered

    def get_writable_mods_dir(self) -> Path | None:
        with self._lock:
            return self._writable_mods_dir

    def set_writable_mods_dir(self, writable_mods_dir: Path | None) -> None:
        with self._lock:
            self._writable_mods_dir = (
                Path(writable_mods_dir).resolve() if writable_mods_dir is not None else None
            )
            self._search_dirs = self._build_search_dirs()

    def set_disabled_mod_ids(self, disabled_ids: set[str] | frozenset[str] | list[str]) -> None:
        with self._lock:
            self._disabled_mod_ids = {
                str(m).strip() for m in (disabled_ids or []) if str(m).strip()
            }

    def get_disabled_mod_ids(self) -> list[str]:
        with self._lock:
            return sorted(self._disabled_mod_ids)

    def _classify_mod_source(self, mod_dir: Path) -> tuple[str, bool]:
        if self._writable_mods_dir is not None:
            try:
                mod_dir.resolve().relative_to(self._writable_mods_dir.resolve())
                return "user", True
            except ValueError:
                pass
        return "bundled", False

    def _collect_mod_dirs(self) -> list[Path]:
        seen: dict[str, Path] = {}
        for root in self._search_dirs:
            if not root.is_dir():
                continue
            for child in sorted(root.iterdir(), key=lambda p: p.name.lower()):
                if not child.is_dir() or child.name.startswith((".", "_")):
                    continue
                if not (child / "mod.json").is_file():
                    continue
                if child.name not in seen:
                    seen[child.name] = child
        return list(seen.values())

    def _load_backend_module(self, mod_id: str, mod_dir: Path, backend_rel: str) -> Any:
        backend_path = _safe_mod_path(mod_dir, backend_rel)
        if not backend_path.is_file():
            raise ModError(f"未找到 Mod 后端入口文件: {backend_rel}")

        _ensure_namespace_root()
        _evict_mod_modules(mod_id)

        pkg_name = f"nebula_mods.{mod_id}"
        pkg_mod = types.ModuleType(pkg_name)
        pkg_mod.__path__ = [str(mod_dir.resolve())]  # type: ignore[attr-defined]
        pkg_mod.__package__ = pkg_name
        sys.modules[pkg_name] = pkg_mod

        mod_module_name = f"{pkg_name}.backend"
        spec = importlib.util.spec_from_file_location(mod_module_name, backend_path)
        if spec is None or spec.loader is None:
            raise ModError(f"无法为 {backend_rel} 创建模块加载规范")
        module = importlib.util.module_from_spec(spec)
        module.__package__ = pkg_name
        sys.modules[mod_module_name] = module
        spec.loader.exec_module(module)
        return module

    def discover_and_load(self) -> list[dict[str, Any]]:
        """Close existing Mods (if any), re-scan ``mods/``, and load all valid Mods."""
        with self._lock:
            self.on_vault_close()
            for old_id in list(self._mods.keys()):
                _evict_mod_modules(old_id)
            self._mods.clear()

            for mod_dir in self._collect_mod_dirs():
                folder_name = mod_dir.name
                source, removable = self._classify_mod_source(mod_dir)
                manifest_path = mod_dir / "mod.json"
                try:
                    raw_manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
                    manifest, perms = _validate_manifest(raw_manifest, folder_name)
                except Exception as exc:
                    self._mods[folder_name] = LoadedMod(
                        mod_id=folder_name,
                        mod_dir=mod_dir,
                        manifest={"id": folder_name, "name": folder_name},
                        compatible=False,
                        enabled=False,
                        source=source,
                        removable=removable,
                        load_error=f"清单解析失败: {exc}",
                    )
                    continue

                mod_id = str(manifest["id"])
                platforms = [str(p).lower() for p in (manifest.get("platforms") or ["windows", "macos", "linux"])]
                compatible = self._host_os.lower() in platforms
                user_disabled = mod_id in self._disabled_mod_ids
                entry = LoadedMod(
                    mod_id=mod_id,
                    mod_dir=mod_dir,
                    manifest=manifest,
                    permissions=perms,
                    compatible=compatible,
                    enabled=(compatible and not user_disabled),
                    source=source,
                    removable=removable,
                )

                if not compatible:
                    entry.load_error = f"当前平台 ({self._host_os}) 不在支持列表 ({', '.join(platforms)}) 中"
                    self._mods[mod_id] = entry
                    continue

                if user_disabled:
                    self._mods[mod_id] = entry
                    continue

                backend_rel = str(manifest.get("backend") or "backend.py").strip()
                try:
                    module = self._load_backend_module(mod_id, mod_dir, backend_rel)
                    factory: Callable[[ModContext], Any] | None = getattr(module, "create_mod", None)
                    if not callable(factory):
                        raise ModError(f"{backend_rel} 缺少可调用的 create_mod(context) 工厂函数")
                    ctx = ModContext(
                        mod_id=mod_id,
                        mod_dir=mod_dir,
                        manifest=manifest,
                        permissions=perms,
                        host=self._host,
                        app_version=self._app_version,
                        host_os=self._host_os,
                    )
                    instance = factory(ctx)
                    if not callable(getattr(instance, "handle_action", None)):
                        raise ModError("Mod 实例缺少可调用的 handle_action(action, payload) 方法")
                    entry.context = ctx
                    entry.instance = instance
                except Exception as exc:
                    entry.load_error = f"加载后端失败: {exc}"

                self._mods[mod_id] = entry

            if self._host.is_vault_mounted():
                self.on_vault_open()

            return self.list_mods()

    def list_mods(self) -> list[dict[str, Any]]:
        with self._lock:
            return [m.to_summary() for m in self._mods.values()]

    def count_loaded(self) -> int:
        with self._lock:
            return sum(
                1 for m in self._mods.values()
                if m.enabled and m.instance is not None and m.load_error is None
            )

    def get_ui_bundle(self, mod_id: str) -> dict[str, Any]:
        with self._lock:
            entry = self._mods.get(str(mod_id or "").strip())
            if entry is None:
                raise ModError(f"未找到 Mod: {mod_id}")
            if not entry.enabled:
                raise ModError(f"Mod '{mod_id}' 已被禁用，请先在 Mod 管理中启用")
            if entry.load_error is not None:
                raise ModError(f"Mod '{mod_id}' 加载异常: {entry.load_error}")

            ui = entry.manifest.get("ui") or {}
            html_rel = str(ui.get("entry") or "").strip()
            if not html_rel:
                raise ModError(f"Mod '{mod_id}' 未声明前端界面 (ui.entry)")

            html_path = _safe_mod_path(entry.mod_dir, html_rel)
            if not html_path.is_file():
                raise ModError(f"未找到 Mod 前端模板: {html_rel}")
            try:
                html = html_path.read_text(encoding="utf-8-sig")
            except (OSError, UnicodeError) as exc:
                raise ModError(f"读取 Mod 前端模板失败 ({html_rel}): {exc}") from exc

            js = ""
            js_rel = str(ui.get("script") or "").strip()
            if js_rel:
                js_path = _safe_mod_path(entry.mod_dir, js_rel)
                if not js_path.is_file():
                    raise ModError(f"未找到 Mod 前端脚本: {js_rel}")
                try:
                    js = js_path.read_text(encoding="utf-8-sig")
                except (OSError, UnicodeError) as exc:
                    raise ModError(f"读取 Mod 前端脚本失败 ({js_rel}): {exc}") from exc

            css = ""
            css_rel = str(ui.get("style") or "").strip()
            if css_rel:
                css_path = _safe_mod_path(entry.mod_dir, css_rel)
                if not css_path.is_file():
                    raise ModError(f"未找到 Mod 样式文件: {css_rel}")
                try:
                    css = css_path.read_text(encoding="utf-8-sig")
                except (OSError, UnicodeError) as exc:
                    raise ModError(f"读取 Mod 样式文件失败 ({css_rel}): {exc}") from exc

            return {
                "mod_id": entry.mod_id,
                "summary": entry.to_summary(),
                "html": html,
                "js": js,
                "css": css,
            }

    def invoke(self, mod_id: str, action: str, payload: dict[str, Any] | None = None) -> Any:
        with self._lock:
            entry = self._mods.get(str(mod_id or "").strip())
            if entry is None:
                raise ModError(f"未找到 Mod: {mod_id}")
            if not entry.enabled:
                raise ModError(f"Mod '{mod_id}' 已被禁用，请先在 Mod 管理中启用")
            if entry.load_error is not None or entry.instance is None:
                raise ModError(f"Mod '{mod_id}' 未就绪: {entry.load_error or '未加载'}")
            instance = entry.instance

        cleaned_action = str(action or "").strip()
        if not cleaned_action:
            raise ModError("Mod action 不能为空")
        arg_payload = dict(payload) if isinstance(payload, dict) else {}
        return instance.handle_action(cleaned_action, arg_payload)

    def collect_profile_columns(
        self,
        profile_ids: list[int],
    ) -> dict[str, dict[str, dict[str, Any]]]:
        """Collect externalized main-table column cells from every loaded Mod.

        Returns ``{mod_id: {str(profile_id): {col_id: cell_dict}}}``. Per-Mod
        exceptions are isolated so one faulty Mod never breaks the main profile list.
        """
        clean_ids = sorted({int(pid) for pid in (profile_ids or [])})
        if not clean_ids:
            return {}

        targets: list[tuple[str, Any, list[str]]] = []
        with self._lock:
            for entry in self._mods.values():
                if entry.instance is None or entry.load_error is not None:
                    continue
                summary_ui = entry.to_summary().get("ui") or {}
                cols = summary_ui.get("profile_table_columns") or []
                col_ids = [str(c["id"]) for c in cols if isinstance(c, dict) and c.get("id")]
                if col_ids:
                    targets.append((entry.mod_id, entry.instance, col_ids))

        results: dict[str, dict[str, dict[str, Any]]] = {}
        for mod_id, instance, col_ids in targets:
            try:
                getter = getattr(instance, "get_profile_columns", None)
                if callable(getter):
                    raw = getter(list(clean_ids))
                else:
                    raw = instance.handle_action("get_profile_columns", {"profile_ids": list(clean_ids)})
                if not isinstance(raw, dict):
                    continue
                norm_mod: dict[str, dict[str, Any]] = {}
                for raw_pid, raw_cells in raw.items():
                    if not isinstance(raw_cells, dict):
                        continue
                    pid_key = str(raw_pid)
                    clean_cells: dict[str, Any] = {}
                    for cid in col_ids:
                        cell = raw_cells.get(cid)
                        if isinstance(cell, dict):
                            clean_cells[cid] = {
                                "text": str(cell.get("text") or ""),
                                "subtext": str(cell.get("subtext") or ""),
                                "badge": str(cell.get("badge") or ""),
                                "tone": str(cell.get("tone") or "muted"),
                                "title": str(cell.get("title") or ""),
                                **{
                                    k: v
                                    for k, v in cell.items()
                                    if k not in ("text", "subtext", "badge", "tone", "title")
                                },
                            }
                        elif cell is not None:
                            clean_cells[cid] = {
                                "text": str(cell),
                                "subtext": "",
                                "badge": "",
                                "tone": "slate",
                                "title": str(cell),
                            }
                    if clean_cells:
                        norm_mod[pid_key] = clean_cells
                results[mod_id] = norm_mod
            except Exception:
                # Isolate Mod column errors so host profile list always renders cleanly
                results[mod_id] = {}
        return results

    def on_vault_open(self) -> None:
        with self._lock:
            if not self._host.is_vault_mounted():
                return
            for entry in self._mods.values():
                if entry.instance is None or entry.context is None:
                    continue
                hook = getattr(entry.instance, "on_vault_open", None)
                if not callable(hook):
                    continue
                try:
                    data_dir = (
                        entry.context.get_data_dir()
                        if "vault_storage" in entry.permissions
                        else None
                    )
                    hook(data_dir)
                except Exception as exc:
                    entry.load_error = f"Vault 初始化回调失败: {exc}"

    def on_vault_close(self) -> None:
        with self._lock:
            for entry in self._mods.values():
                if entry.instance is None:
                    continue
                hook = getattr(entry.instance, "on_vault_close", None)
                if callable(hook):
                    try:
                        hook()
                    except Exception:
                        pass

    def on_backup(self, backup_dir: Path) -> list[str]:
        backed_up: list[str] = []
        with self._lock:
            for entry in self._mods.values():
                if entry.instance is None:
                    continue
                hook = getattr(entry.instance, "on_backup", None)
                if callable(hook):
                    try:
                        files = hook(backup_dir)
                        if isinstance(files, list):
                            backed_up.extend(str(f) for f in files if f)
                    except Exception:
                        pass
        return backed_up


__all__ = [
    "ALLOWED_MOUNT_POINTS",
    "ALLOWED_PERMISSIONS",
    "LoadedMod",
    "MOD_SCHEMA_VERSION",
    "ModContext",
    "ModError",
    "ModHostAdapter",
    "ModManager",
    "ModPermissionError",
]
