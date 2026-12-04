"""Desktop entry point for PrivateBrowserManager.

Loads ``ui/index.html`` directly via PyWebView with ``http_server=False`` so
ZERO local HTTP management port is ever exposed, attaches graceful shutdown
handlers on window close, and supports all three launch modes:
- ``python -m PrivateBrowserManager.main``
- ``python PrivateBrowserManager/main.py``
- PyInstaller ``--onefile --windowed`` ``PrivateBrowserManager.exe``
"""

from __future__ import annotations

import atexit
import ctypes
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
from typing import Callable


def get_resource_dir() -> Path:
    """Return directory containing bundled read-only resources (``ui/``, ``assets/``)."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(getattr(sys, "_MEIPASS")).resolve()
    return Path(__file__).resolve().parent


def get_bundle_root() -> Path | None:
    """Return enclosing ``*.app`` bundle path when running frozen on macOS, else None."""
    if getattr(sys, "frozen", False) and sys.platform == "darwin":
        exe = Path(sys.executable).resolve()
        # Typical macOS .app layout: <Bundle>.app/Contents/MacOS/<binary>
        if (
            exe.parent.name == "MacOS"
            and exe.parent.parent.name == "Contents"
            and exe.parent.parent.parent.suffix == ".app"
        ):
            return exe.parent.parent.parent
    return None


def get_app_dir() -> Path:
    """Return directory containing external runtime files (``config.local.json``, ``bin/``).

    On Windows and non-bundle builds, this is the directory containing the frozen
    executable (or source package). On macOS ``.app`` bundles, prefers the folder
    next to ``Nebula.app`` when portable ``config.local.json`` or ``bin/`` exists
    there, and otherwise uses ``~/Library/Application Support/Nebula``.
    """
    if getattr(sys, "frozen", False):
        bundle_root = get_bundle_root()
        if bundle_root is not None:
            bundle_parent = bundle_root.parent
            if (bundle_parent / "config.local.json").is_file() or (bundle_parent / "bin").is_dir():
                return bundle_parent.resolve()
            return (Path.home() / "Library" / "Application Support" / "Nebula").resolve()
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def get_webview_gui(platform_name: str | None = None) -> str | None:
    """Select the native PyWebView GUI backend for the current OS."""
    plat = (platform_name or sys.platform).lower()
    if plat == "darwin":
        return "cocoa"
    if plat.startswith("win") or (platform_name is None and os.name == "nt"):
        return "edgechromium"
    return None


def build_profile_file_dialog_types(
    host_platform: str | None = None,
    *,
    mode: str = "open",
) -> tuple[str, ...]:
    """Build PyWebView-safe ``file_types`` filter tuples for profile export/import dialogs.

    - On macOS (``darwin``), returns ``()`` for both open and save dialogs so Cocoa's
      ``NSOpenPanel`` / ``NSSavePanel`` never greys out custom ``.nebula`` /
      ``.nebula-profile`` extensions or passes an empty list to ``setAllowedFileTypes_``.
    - On Windows and Linux, returns strictly ASCII/word filters with zero hyphens in
      extension patterns so ``webview.util.parse_file_type`` never raises ``ValueError``.
    """
    plat = (host_platform or sys.platform).lower()
    if plat.startswith("darwin"):
        return ()
    if mode == "save":
        return ("Nebula Profile (*.nebula;*.zip)", "All files (*.*)")
    return ("All files (*.*)", "Nebula Profile (*.nebula;*.zip)")


def resolve_profile_dialog_directory(
    vault_root: str | Path | None = None,
    *,
    create_exports: bool = False,
) -> str:
    """Resolve an existing initial directory for profile file dialogs.

    Respects the Vault Gatekeeper invariant by NEVER creating a missing ``vault_root``.
    Only creates ``<vault_root>/exports`` when ``create_exports=True`` and
    ``vault_root`` already exists as a directory. Falls back to ``Path.home()``.
    """
    if vault_root is not None:
        raw_root = str(vault_root).strip()
        if raw_root:
            root_path = Path(raw_root)
            if root_path.is_dir():
                exports_dir = root_path / "exports"
                if exports_dir.is_dir():
                    return str(exports_dir.resolve())
                if create_exports:
                    try:
                        exports_dir.mkdir(parents=True, exist_ok=True)
                        if exports_dir.is_dir():
                            return str(exports_dir.resolve())
                    except OSError:
                        pass
                return str(root_path.resolve())
    return str(Path.home())


def patch_macos_pywebview_compat() -> None:
    """Shim legacy ``WebKit.WebUndefined`` removed in macOS 26+ (Tahoe) / PyObjC 13+.

    ``pywebview`` 6.x ``cocoa.py`` checks ``body['params'] is WebKit.WebUndefined.undefined()``
    inside ``JSBridge.userContentController_didReceiveScriptMessage_``. On macOS 26+ with
    ``pyobjc-framework-WebKit >= 12/13``, ``WebUndefined`` no longer exists on ``WebKit``,
    causing every ``window.pywebview.api.*`` call from JS to silently abort before reaching
    ``js_bridge_call`` and leaving the UI stuck on ``正在打开工作区…``.
    """
    if sys.platform != "darwin":
        return

    class _WebUndefinedShim:
        _sentinel = object()

        @classmethod
        def undefined(cls) -> object:
            return cls._sentinel

    class _WebKitCompatProxy:
        def __init__(self, real_mod: object) -> None:
            self._real = real_mod
            self.WebUndefined = _WebUndefinedShim

        def __getattr__(self, name: str) -> object:
            return getattr(self._real, name)

    try:
        from webview.platforms import cocoa as _wv_cocoa  # type: ignore[import-not-found]

        real_wk = getattr(_wv_cocoa, "WebKit", None)
        if real_wk is not None:
            try:
                _ = real_wk.WebUndefined
            except AttributeError:
                _wv_cocoa.WebKit = _WebKitCompatProxy(real_wk)
    except Exception:
        pass


def _strip_macos_bundle_quarantine_async() -> None:
    """Best-effort background removal of ``com.apple.quarantine`` on nested binaries."""
    if sys.platform != "darwin":
        return
    bundle_root = get_bundle_root()
    if bundle_root is None or not bundle_root.exists():
        return

    def _worker() -> None:
        try:
            subprocess.run(
                ["xattr", "-cr", str(bundle_root)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=20.0,
                check=False,
            )
        except Exception:
            pass

    threading.Thread(target=_worker, daemon=True).start()


RESOURCE_DIR = get_resource_dir()
APP_DIR = get_app_dir()
BASE_DIR = APP_DIR

if __package__ in (None, ""):
    _script_dir = Path(__file__).resolve().parent
    if str(_script_dir) not in sys.path:
        sys.path.insert(0, str(_script_dir))
    from api import APP_VERSION, ManagerAPI
else:
    from .api import APP_VERSION, ManagerAPI


WINDOW_TITLE = f"Aether Nebula v{APP_VERSION} — Aetherophasic 隐私防关联环境控制台"

_WEBVIEW2_CLIENT_GUIDS: tuple[str, ...] = (
    "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",  # Evergreen Runtime (Stable)
    "{2CD8A007-E189-409D-A2C8-9AF4EF3C72AA}",  # Beta
    "{0D50BFEC-CD6A-4F9A-964C-C7416E3ACB10}",  # Dev
    "{65C35B14-6C1D-4122-AC46-7148CC9D6497}",  # Canary
)
_MIN_DOTNET_RELEASE: int = 394802  # .NET Framework 4.6.2 (required by pywebview EdgeChromium)
_MIN_WEBVIEW2_VERSION: tuple[int, ...] = (86, 0, 622, 0)
_WEBVIEW2_DOWNLOAD_URL: str = "https://go.microsoft.com/fwlink/p/?LinkId=2124703"


def _parse_dotted_version(raw: str) -> tuple[int, ...]:
    parts: list[int] = []
    for token in str(raw or "").strip().split("."):
        if not token.isdigit():
            break
        parts.append(int(token))
    return tuple(parts)


def _version_at_least(found: str, minimum: tuple[int, ...]) -> bool:
    parsed = _parse_dotted_version(found)
    if not parsed:
        return False
    width = max(len(parsed), len(minimum))
    padded_found = parsed + (0,) * (width - len(parsed))
    padded_min = minimum + (0,) * (width - len(minimum))
    return padded_found >= padded_min


def resolve_bundled_webview2_runtime(
    app_dir: Path | None = None,
    *,
    env: dict[str, str] | os._Environ[str] | None = None,
) -> Path | None:
    """Locate an optional offline Fixed-Version WebView2 Runtime folder on Windows."""
    env_map = os.environ if env is None else env
    raw_override = str(env_map.get("NEBULA_WEBVIEW2_RUNTIME_PATH") or "").strip()
    candidates: list[Path] = []
    if raw_override:
        candidates.append(Path(raw_override))
    base = Path(app_dir) if app_dir is not None else get_app_dir()
    candidates.append(base / "bin" / "WebView2Runtime")
    candidates.append(base / "WebView2Runtime")
    for cand in candidates:
        try:
            if cand.is_dir() and (cand / "msedgewebview2.exe").is_file():
                return cand.resolve()
        except OSError:
            continue
    return None


def _has_windows_gaming_overlay_handler(winreg_mod: object) -> bool:
    """Return True if Windows has an active Xbox Game Bar ``ms-gamingoverlay`` handler."""
    hkey_cu = getattr(winreg_mod, "HKEY_CURRENT_USER", None)
    hkey_cr = getattr(winreg_mod, "HKEY_CLASSES_ROOT", None)
    open_key = getattr(winreg_mod, "OpenKey", None)
    enum_key = getattr(winreg_mod, "EnumKey", None)
    query_val = getattr(winreg_mod, "QueryValueEx", None)
    if not (open_key and query_val):
        return True

    # 1. Check active UWP Xbox Gaming Overlay protocol extension registration
    if hkey_cu is not None and enum_key is not None:
        try:
            with open_key(
                hkey_cu,
                r"Software\Classes\Extensions\ContractId\Windows.Protocol\PackageId",
            ) as pkg_root:
                idx = 0
                while True:
                    try:
                        sub = str(enum_key(pkg_root, idx))
                    except OSError:
                        break
                    if sub.lower().startswith("microsoft.xboxgamingoverlay"):
                        return True
                    idx += 1
        except OSError:
            pass

    # 2. Check direct ms-gamingoverlay protocol command handler under HKCR
    if hkey_cr is not None:
        try:
            with open_key(hkey_cr, r"ms-gamingoverlay\shell\open\command") as cmd_key:
                for val_name in ("", "DelegateExecute"):
                    try:
                        val, _ = query_val(cmd_key, val_name)
                        if isinstance(val, str) and val.strip():
                            return True
                    except OSError:
                        continue
        except OSError:
            pass

    return False


def suppress_win10_missing_gamebar_popup(
    *,
    platform_name: str | None = None,
    winreg_mod: object | None = None,
    env: dict[str, str] | os._Environ[str] | None = None,
) -> bool:
    """Suppress Windows 10 ``ms-gamingoverlay`` popups when Xbox Game Bar is absent.

    On Windows 10 LTSC / debloated builds without ``Microsoft.XboxGamingOverlay``,
    initializing hardware-accelerated WebView2 or Chromium (DXGI / D3D11) triggers
    Windows Game DVR to invoke ``ms-gamingoverlay://`` and show "需要使用新应用以
    打开此 ms-gamingoverlay 链接". Disabling user-scoped ``HKCU`` GameDVR flags
    when no handler exists eliminates the popup for both installer and portable runs
    without requiring administrator privileges or altering browser fingerprints.
    """
    plat = (platform_name or sys.platform).lower()
    if not plat.startswith("win"):
        return False

    env_map = os.environ if env is None else env
    if str(env_map.get("NEBULA_SKIP_GAMEDVR_FIX") or "").strip() == "1":
        return False
    force_fix = str(env_map.get("NEBULA_FORCE_GAMEDVR_FIX") or "").strip() == "1"

    reg = winreg_mod
    if reg is None:
        try:
            import winreg as _winreg  # type: ignore[import-not-found]

            reg = _winreg
        except ImportError:
            return False

    if not force_fix and _has_windows_gaming_overlay_handler(reg):
        return False

    hkey_cu = getattr(reg, "HKEY_CURRENT_USER", None)
    create_key = getattr(reg, "CreateKeyEx", None) or getattr(reg, "CreateKey", None)
    set_value = getattr(reg, "SetValueEx", None)
    reg_dword = getattr(reg, "REG_DWORD", 4)
    if hkey_cu is None or create_key is None or set_value is None:
        return False

    targets: tuple[tuple[str, tuple[tuple[str, int], ...]], ...] = (
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR", (("AppCaptureEnabled", 0),)),
        (r"System\GameConfigStore", (("GameDVR_Enabled", 0),)),
        (
            r"Software\Microsoft\GameBar",
            (("UseNexusForGameBarEnabled", 0), ("ShowStartupPanel", 0)),
        ),
    )

    wrote_any = False
    for subkey, values in targets:
        try:
            with create_key(hkey_cu, subkey) as key:
                for val_name, val_data in values:
                    set_value(key, val_name, 0, reg_dword, int(val_data))
                    wrote_any = True
        except OSError:
            continue
    return wrote_any


def check_windows_webview2_prerequisites(
    app_dir: Path | None = None,
    *,
    platform_name: str | None = None,
    winreg_mod: object | None = None,
    env: dict[str, str] | os._Environ[str] | None = None,
) -> tuple[bool, Path | None, str | None]:
    """Verify .NET Framework 4.6.2+ and Edge WebView2 Runtime on Windows.

    Prevents ``pywebview`` from silently falling back to legacy IE11 (``mshtml``)
    on Windows 10 machines lacking WebView2 Runtime, which would otherwise render
    a broken blank screen. Returns ``(ok, bundled_runtime_dir, error_message)``.
    """
    plat = (platform_name or sys.platform).lower()
    if not plat.startswith("win"):
        return True, None, None

    env_map = os.environ if env is None else env
    bundled_runtime = resolve_bundled_webview2_runtime(app_dir, env=env_map)

    reg = winreg_mod
    if reg is None:
        try:
            import winreg as _winreg  # type: ignore[import-not-found]

            reg = _winreg
        except ImportError:
            return True, bundled_runtime, None

    hkey_lm = getattr(reg, "HKEY_LOCAL_MACHINE", None)
    hkey_cu = getattr(reg, "HKEY_CURRENT_USER", None)
    open_key = getattr(reg, "OpenKey", None)
    query_val = getattr(reg, "QueryValueEx", None)
    if not (open_key and query_val):
        return True, bundled_runtime, None

    # 1. Verify .NET Framework 4.6.2+ (required by pythonnet / pywebview WinForms)
    dotnet_ok = False
    if hkey_lm is not None:
        try:
            with open_key(hkey_lm, r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full") as nk:
                release, _ = query_val(nk, "Release")
                if isinstance(release, int) and release >= _MIN_DOTNET_RELEASE:
                    dotnet_ok = True
        except OSError:
            dotnet_ok = False
    if not dotnet_ok:
        return (
            False,
            bundled_runtime,
            "当前 Windows 10 缺少 .NET Framework 4.6.2 及以上运行库。\n\n"
            "请先安装 Microsoft .NET Framework 4.8 后重新启动 Aether Nebula。",
        )

    if bundled_runtime is not None:
        return True, bundled_runtime, None

    # 2. Verify Microsoft Edge WebView2 Runtime (>= 86.0.622.0) in HKLM/HKCU
    reg_roots: list[tuple[object, str]] = []
    if hkey_lm is not None:
        reg_roots.append((hkey_lm, r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients"))
        reg_roots.append((hkey_lm, r"SOFTWARE\Microsoft\EdgeUpdate\Clients"))
    if hkey_cu is not None:
        reg_roots.append((hkey_cu, r"Software\Microsoft\EdgeUpdate\Clients"))

    for root_key, prefix in reg_roots:
        for guid in _WEBVIEW2_CLIENT_GUIDS:
            try:
                with open_key(root_key, f"{prefix}\\{guid}") as wvk:
                    pv, _ = query_val(wvk, "pv")
                    if isinstance(pv, str) and pv.strip() not in ("", "0.0.0.0"):
                        if _version_at_least(pv, _MIN_WEBVIEW2_VERSION):
                            return True, None, None
            except OSError:
                continue

    return (
        False,
        None,
        "当前 Windows 10 未安装 Microsoft Edge WebView2 运行时，无法启动现代化界面。\n\n"
        "解决方法（二选一）：\n"
        "1. 点击「是」打开微软官方 WebView2 Evergreen 安装器下载页，安装后重启本程序；\n"
        "2. 离线环境（如 Win10 LTSC）可将微软固定版本 WebView2 解压至程序同级 bin\\WebView2Runtime 目录。",
    )


def enable_windows_dpi_awareness() -> None:
    """Enable Per-Monitor DPI Awareness V2 on Windows 10 1703+ (graceful fallback on older builds)."""
    if os.name != "nt":
        return
    try:
        user32 = ctypes.windll.user32
        user32.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
        user32.SetProcessDpiAwarenessContext.restype = ctypes.c_bool
        if user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):  # PER_MONITOR_AWARE_V2
            return
    except Exception:
        pass
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)  # PROCESS_PER_MONITOR_DPI_AWARE
        return
    except Exception:
        pass
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


def _show_windows_prereq_dialog(message: str, *, offer_webview2_download: bool = False) -> None:
    """Display a native Win32 MessageBox for missing Windows 10 runtime prerequisites."""
    if os.name != "nt":
        return
    try:
        user32 = ctypes.windll.user32
        title = f"Aether Nebula v{APP_VERSION} — Windows 运行环境提示"
        if offer_webview2_download:
            # MB_YESNO (0x4) | MB_ICONWARNING (0x30) -> IDYES == 6
            res = user32.MessageBoxW(0, message, title, 0x00000034)
            if res == 6:
                import webbrowser

                webbrowser.open(_WEBVIEW2_DOWNLOAD_URL)
        else:
            # MB_OK (0x0) | MB_ICONERROR (0x10)
            user32.MessageBoxW(0, message, title, 0x00000010)
    except Exception:
        pass


def _stderr_print(message: str) -> None:
    """Safely write diagnostics to stderr (no-op under PyInstaller ``--windowed``)."""
    if sys.stderr is not None:
        try:
            print(message, file=sys.stderr)
        except Exception:
            pass


def _get_windows_desktop_name() -> str | None:
    """Return the current Win32 thread desktop name (e.g. ``'Default'``), or None."""
    if os.name != "nt":
        return None
    try:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        hdesk = user32.GetThreadDesktop(kernel32.GetCurrentThreadId())
        if not hdesk:
            return None
        buf = ctypes.create_unicode_buffer(256)
        needed = ctypes.c_ulong(0)
        if user32.GetUserObjectInformationW(hdesk, 2, buf, ctypes.sizeof(buf), ctypes.byref(needed)):
            return buf.value
    except Exception:
        pass
    return None


def _focus_existing_instance_window() -> None:
    """Bring an already-running Aether Nebula desktop window to the foreground."""
    if os.name == "nt":
        try:
            user32 = ctypes.windll.user32
            hwnd = user32.FindWindowW(None, WINDOW_TITLE)
            if hwnd:
                if user32.IsIconic(hwnd):
                    user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                user32.SetForegroundWindow(hwnd)
        except Exception:
            pass
    elif sys.platform == "darwin":
        try:
            subprocess.run(
                [
                    "osascript",
                    "-e",
                    'tell application "System Events" to set frontmost of every process whose name is "Aether Nebula" to true',
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2.0,
                check=False,
            )
        except Exception:
            pass


def acquire_single_instance_lock(
    lock_name: str = "AetherNebulaControllerSingleton_v1",
) -> tuple[bool, Callable[[], None]]:
    """Acquire an OS-level single-instance lock so two controllers never fight over Xray ports."""
    if os.name == "nt":
        try:
            kernel32 = ctypes.windll.kernel32
            kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
            kernel32.CreateMutexW.restype = ctypes.c_void_p
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            handle = kernel32.CreateMutexW(None, False, f"Local\\{lock_name}")
            if not handle:
                return True, lambda: None
            already_exists = kernel32.GetLastError() == 183  # ERROR_ALREADY_EXISTS
            if already_exists:
                kernel32.CloseHandle(handle)
                _focus_existing_instance_window()
                return False, lambda: None

            released = False

            def _release_win() -> None:
                nonlocal released
                if not released:
                    released = True
                    try:
                        kernel32.CloseHandle(handle)
                    except Exception:
                        pass

            return True, _release_win
        except Exception:
            return True, lambda: None

    # POSIX / macOS flock guard
    try:
        import fcntl

        uid = getattr(os, "getuid", lambda: 0)()
        lock_path = Path(tempfile.gettempdir()) / f"{lock_name}_{uid}.lock"
        fh = open(lock_path, "a+", encoding="utf-8")
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fh.close()
            _focus_existing_instance_window()
            return False, lambda: None

        fh.seek(0)
        fh.truncate()
        fh.write(str(os.getpid()))
        fh.flush()
        released_posix = False

        def _release_posix() -> None:
            nonlocal released_posix
            if not released_posix:
                released_posix = True
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except Exception:
                    pass
                try:
                    fh.close()
                except Exception:
                    pass

        return True, _release_posix
    except Exception:
        return True, lambda: None


def _resolve_index_html(resource_dir: Path) -> Path:
    """Locate ``ui/index.html`` inside ``resource_dir`` (supports PyInstaller layouts)."""
    candidates = (
        resource_dir / "ui" / "index.html",
        resource_dir / "PrivateBrowserManager" / "ui" / "index.html",
    )
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved.is_file():
            return resolved
    raise FileNotFoundError(f"未找到离线前端页面: {candidates[0].resolve()}")


def create_app(
    config_path: str | Path | None = None,
    auto_start_xray: bool = True,
) -> tuple[ManagerAPI, Path]:
    """Initialize :class:`ManagerAPI` and resolve the offline ``ui/index.html`` path."""
    app_dir = get_app_dir()
    resource_dir = get_resource_dir()

    cfg_path = Path(config_path) if config_path is not None else (app_dir / "config.local.json")
    index_html = _resolve_index_html(resource_dir)

    api = ManagerAPI(
        config_path=cfg_path,
        base_dir=app_dir,
        auto_start_xray=auto_start_xray,
    )
    return api, index_html


def _maybe_run_mcp_cli(argv: list[str] | None = None) -> int | None:
    """Dispatch ``Nebula --mcp [...]`` to the stdio MCP server before any GUI init."""
    args = list(sys.argv[1:] if argv is None else argv)
    if "--mcp" not in args:
        return None
    mcp_args = [a for a in args if a != "--mcp"]
    if "--stdio" not in mcp_args:
        mcp_args = ["--stdio", *mcp_args]
    if __package__ in (None, ""):
        import mcp_server as _mcp_mod
    else:
        from . import mcp_server as _mcp_mod
    return int(_mcp_mod.main(mcp_args))


def main(argv: list[str] | None = None) -> int:
    """Launch the PyWebView native desktop window with zero local HTTP ports (or ``--mcp`` CLI)."""
    mcp_rc = _maybe_run_mcp_cli(argv)
    if mcp_rc is not None:
        return mcp_rc

    if os.name == "nt":
        enable_windows_dpi_awareness()
        suppress_win10_missing_gamebar_popup()
        wv2_ok, bundled_wv2_dir, wv2_err = check_windows_webview2_prerequisites(get_app_dir())
        if not wv2_ok and wv2_err:
            _stderr_print(f"[PrivateBrowserManager] {wv2_err}")
            _show_windows_prereq_dialog(
                wv2_err,
                offer_webview2_download=("WebView2" in wv2_err),
            )
            return 1
    else:
        bundled_wv2_dir = None

    try:
        import webview
    except ImportError as exc:
        _stderr_print(
            "缺少依赖 pywebview，请先运行: pip install -r PrivateBrowserManager/requirements.txt"
        )
        raise SystemExit(1) from exc

    if bundled_wv2_dir is not None:
        webview.settings["WEBVIEW2_RUNTIME_PATH"] = str(bundled_wv2_dir)

    gui_backend = get_webview_gui()
    patch_macos_pywebview_compat()
    _strip_macos_bundle_quarantine_async()

    if os.name == "nt":
        desktop_name = _get_windows_desktop_name()
        if desktop_name and desktop_name.lower() != "default":
            _stderr_print(
                f"[PrivateBrowserManager] 警告: 当前进程运行在隔离桌面 ({desktop_name!r}) 而非交互式 'Default' 桌面，"
                "Edge WebView2 可能会因跨桌面窗口句柄隔离返回 0x80070578。"
                "请在正常 Windows 桌面终端中运行 `python -m PrivateBrowserManager.main`。"
            )

    acquired_lock, release_instance_lock = acquire_single_instance_lock()
    if not acquired_lock:
        _stderr_print("[PrivateBrowserManager] 检测到 Aether Nebula 已在运行，已唤醒现有窗口。")
        return 0

    api, index_html = create_app()
    # Provide an explicit per-run writable WebView2 data directory on Windows so
    # pywebview's `tempfile.TemporaryDirectory().name` fallback cannot prematurely delete it.
    wv2_storage_dir: str | None = (
        tempfile.mkdtemp(prefix="pbm_wv2_") if gui_backend == "edgechromium" else None
    )

    shutdown_lock = threading.Lock()
    cleaned_up = False

    def _graceful_cleanup() -> None:
        nonlocal cleaned_up
        with shutdown_lock:
            if cleaned_up:
                return
            cleaned_up = True
        try:
            api.set_exit_callback(None)
        except Exception:
            pass
        try:
            api.safe_shutdown_all()
        except Exception:
            pass
        if wv2_storage_dir:
            shutil.rmtree(wv2_storage_dir, ignore_errors=True)
        release_instance_lock()

    atexit.register(_graceful_cleanup)

    webview.settings["ALLOW_FILE_URLS"] = True

    window = webview.create_window(
        title=WINDOW_TITLE,
        url=index_html.as_uri(),
        js_api=api,
        width=1320,
        height=840,
        min_size=(1024, 680),
        background_color="#eee9e0",
    )

    api.set_exit_callback(window.destroy)

    def _file_dialog(
        mode: str,
        default_filename: str = "",
        initial_dir: str = "",
    ) -> str | None:
        try:
            file_types = build_profile_file_dialog_types(sys.platform, mode=mode)
            raw_initial_dir = str(initial_dir or "").strip()
            if raw_initial_dir and Path(raw_initial_dir).is_dir():
                dialog_dir = str(Path(raw_initial_dir).resolve())
            else:
                vault_root = (
                    api._config.get("vault_root")
                    if getattr(api, "_vault_mounted", False)
                    and isinstance(getattr(api, "_config", None), dict)
                    else None
                )
                dialog_dir = resolve_profile_dialog_directory(
                    vault_root,
                    create_exports=(mode == "save"),
                )
            if hasattr(webview, "FileDialog"):
                dlg_save = webview.FileDialog.SAVE
                dlg_open = webview.FileDialog.OPEN
            else:
                dlg_save = getattr(webview, "SAVE_DIALOG", 30)
                dlg_open = getattr(webview, "OPEN_DIALOG", 10)
            if mode == "save":
                res = window.create_file_dialog(
                    dlg_save,
                    directory=dialog_dir,
                    save_filename=default_filename or "profile.nebula",
                    file_types=file_types,
                )
            else:
                res = window.create_file_dialog(
                    dlg_open,
                    directory=dialog_dir,
                    allow_multiple=False,
                    file_types=file_types,
                )
            if isinstance(res, (list, tuple)):
                return str(res[0]) if res else None
            return str(res) if res else None
        except Exception as exc:
            _stderr_print(f"[PrivateBrowserManager] 文件选择框异常 ({mode}): {exc}")
            raise RuntimeError(f"系统文件选择框异常: {exc}") from exc

    api.set_file_dialog_handler(_file_dialog)

    def _on_closing() -> None:
        _graceful_cleanup()

    window.events.closing += _on_closing

    try:
        # CRITICAL: http_server=False ensures ZERO local HTTP management port is opened.
        webview.start(
            gui=gui_backend,
            http_server=False,
            private_mode=True,
            storage_path=wv2_storage_dir,
            debug=False,
        )
    finally:
        _graceful_cleanup()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
