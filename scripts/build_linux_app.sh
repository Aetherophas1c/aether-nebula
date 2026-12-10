#!/usr/bin/env bash
# ==============================================================================
# Build Aether Nebula Portable Bundle for Linux (x86_64 / arm64)
# Aetherophasic Series
#
# Uses PyInstaller (--onedir) with PyWebView (GTK/WebKit2GTK or Qt backend) and
# zero local HTTP management ports, bundles clean built-in Mods (ai_login),
# optional runtime binaries (xray, mihomo, fingerprint-chromium), and packages
# a clean portable archive:
#   dist/Aether-Nebula-v<ver>-linux-<arch>.tar.gz
#
# Usage:
#   ./scripts/build_linux_app.sh [--arch x64|arm64] [--cores-dir DIR]
#                                [--chromium-dir DIR] [--bundle-binaries]
#                                [--python python3] [--keep-build]
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PKG_DIR="$REPO_ROOT/PrivateBrowserManager"
ENTRY_SCRIPT="$PKG_DIR/main.py"
UI_DIR="$PKG_DIR/ui"
ASSETS_DIR="$PKG_DIR/assets"
MODS_DIR="$PKG_DIR/mods"

APP_BIN_NAME="aether-nebula"
APP_DISPLAY_NAME="Aether Nebula"
PYTHON_BIN="${PYTHON_BIN:-python3}"
ARCH="${ARCH:-}"
CORES_DIR=""
CHROMIUM_DIR=""
BUNDLE_BINARIES=0
KEEP_BUILD=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch) ARCH="${2:-}"; shift 2 ;;
    --cores-dir) CORES_DIR="${2:-}"; shift 2 ;;
    --chromium-dir) CHROMIUM_DIR="${2:-}"; shift 2 ;;
    --python) PYTHON_BIN="${2:-python3}"; shift 2 ;;
    --bundle-binaries) BUNDLE_BINARIES=1; shift ;;
    --keep-build) KEEP_BUILD=1; shift ;;
    -h|--help)
      cat <<'EOF'
Usage: ./scripts/build_linux_app.sh [options]

Options:
  --arch ARCH         Target Linux architecture: x64 or arm64 (default: host uname -m)
  --cores-dir DIR     Explicit arch-isolated proxy cores dir (default: PrivateBrowserManager/bin/cache/linux-<arch>)
  --chromium-dir DIR  Explicit Chromium runtime dir (default: PrivateBrowserManager/bin/cache/linux-<arch>/chromium)
  --python PATH       Python 3 interpreter to use (default: python3)
  --bundle-binaries   Bundle bin/xray, bin/mihomo, and bin/chromium/* next to executable (ELF arch-gated)
  --keep-build        Retain intermediate build_pyinstaller_linux_<arch>/ directory
EOF
      exit 0
      ;;
    *) echo "[ERROR] Unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "[ERROR] This script must be run on Linux (detected: $(uname -s))." >&2
  exit 1
fi

ARCH="${ARCH:-$(uname -m)}"
case "$ARCH" in
  x64|x86_64|amd64) ARCH="x64" ;;
  arm64|aarch64)    ARCH="arm64" ;;
  *) echo "[ERROR] Unsupported Linux target architecture: '$ARCH' (expected x64 or arm64)." >&2; exit 1 ;;
esac

if [[ -z "$CORES_DIR" ]]; then
  CORES_DIR="$PKG_DIR/bin/cache/linux-${ARCH}"
fi
if [[ -z "$CHROMIUM_DIR" ]]; then
  if [[ -x "$PKG_DIR/bin/cache/linux-${ARCH}/chromium/chrome" ]]; then
    CHROMIUM_DIR="$PKG_DIR/bin/cache/linux-${ARCH}/chromium"
  else
    CHROMIUM_DIR="$PKG_DIR/bin/chromium"
  fi
fi

verify_elf_arch() {
  local bin_path="$1"
  local expected_arch="$2"
  local label="${3:-$bin_path}"
  "$PYTHON_BIN" "$SCRIPT_DIR/verify_binary_arch.py" \
    --file "$bin_path" \
    --format elf \
    --arch "$expected_arch" \
    --label "$label"
}

APP_VERSION="$(sed -n 's/^APP_VERSION[[:space:]]*=[[:space:]]*["'\'']\([^"'\'']*\)["'\''].*/\1/p' "$PKG_DIR/api.py" | head -n 1)"
APP_VERSION="${APP_VERSION:-1.5.0}"

BUILD_ROOT="$REPO_ROOT/build_pyinstaller_linux_${ARCH}"
DIST_WORK="$BUILD_ROOT/dist"
WORK_DIR="$BUILD_ROOT/work"
SPEC_DIR="$BUILD_ROOT/spec"
CLEAN_MODS_DIR="$BUILD_ROOT/mods_clean"
FINAL_DIST="$REPO_ROOT/dist"
BUNDLE_DIR_NAME="Aether-Nebula-v${APP_VERSION}-linux-${ARCH}"

cleanup() {
  if (( KEEP_BUILD == 0 )) && [[ -d "$BUILD_ROOT" ]]; then
    rm -rf "$BUILD_ROOT"
  fi
}
trap cleanup EXIT

echo "=================================================================="
echo "[1/4] Checking Python Dependencies & PyInstaller ($APP_DISPLAY_NAME v$APP_VERSION, linux-$ARCH)"
echo "=================================================================="
"$PYTHON_BIN" -c "import webview, httpx, yaml" 2>/dev/null || {
  echo "[INFO] Installing PrivateBrowserManager requirements..."
  "$PYTHON_BIN" -m pip install -r "$PKG_DIR/requirements.txt"
}

if ! "$PYTHON_BIN" -m PyInstaller --version >/dev/null 2>&1; then
  echo "[INFO] Installing PyInstaller..."
  "$PYTHON_BIN" -m pip install --upgrade pyinstaller
fi
echo "  PyInstaller: $("$PYTHON_BIN" -m PyInstaller --version)"

GUI_BACKEND_ARGS=()
if "$PYTHON_BIN" -c "import gi; gi.require_version('Gtk','3.0'); from gi.repository import Gtk" >/dev/null 2>&1; then
  echo "  GUI Backend: GTK / WebKit2GTK (PyGObject gi)"
  GUI_BACKEND_ARGS+=(
    --hidden-import "gi"
    --hidden-import "gi.repository.Gtk"
    --hidden-import "gi.repository.Gdk"
    --hidden-import "gi.repository.GLib"
    --hidden-import "gi.repository.Gio"
    --hidden-import "gi.repository.GObject"
    --hidden-import "gi.repository.WebKit2"
    --hidden-import "cairo"
  )
elif "$PYTHON_BIN" -c "import qtpy; from qtpy import QtCore, QtWidgets, QtWebEngineWidgets" >/dev/null 2>&1; then
  echo "  GUI Backend: Qt / QtWebEngine (qtpy)"
  GUI_BACKEND_ARGS+=(
    --hidden-import "qtpy"
    --collect-all "qtpy"
  )
else
  echo "[ERROR] Neither GTK (PyGObject 'gi') nor Qt ('qtpy' + PyQt6/PySide6 WebEngine) is importable in $PYTHON_BIN!" >&2
  echo "        On Ubuntu/Debian, create a --system-site-packages venv from /usr/bin/python3 with python3-gi + gir1.2-webkit2-4.0 (or 4.1), or install qtpy + PyQt6 + PyQt6-WebEngine." >&2
  exit 1
fi

rm -rf "$BUILD_ROOT"
mkdir -p "$DIST_WORK" "$WORK_DIR" "$SPEC_DIR" "$CLEAN_MODS_DIR" "$FINAL_DIST"

# Stage optional built-in Mods (excluding _template, __pycache__, bytecode, and any runtime DB/logs)
MODS_DATA_ARGS=()
if [[ -d "$MODS_DIR" ]]; then
  "$PYTHON_BIN" - "$MODS_DIR" "$CLEAN_MODS_DIR" <<'PYEOF'
import shutil, sys
from pathlib import Path

src = Path(sys.argv[1])
dst = Path(sys.argv[2])
skip_ext = {".pyc", ".pyo", ".db", ".sqlite", ".sqlite3", ".log"}
count = 0
for p in src.rglob("*"):
    if not p.is_file():
        continue
    rel = p.relative_to(src)
    if rel.parts and rel.parts[0].startswith((".", "_")):
        continue
    if "__pycache__" in p.parts or p.suffix.lower() in skip_ext:
        continue
    target = dst / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(p, target)
    count += 1
print(f"  Staged {count} built-in Mod file(s) for bundling (community Mods install via Mod Store).")
PYEOF
  if [[ -n "$(find "$CLEAN_MODS_DIR" -mindepth 1 -print -quit 2>/dev/null)" ]]; then
    MODS_DATA_ARGS=(--add-data "$CLEAN_MODS_DIR:mods")
  fi
fi

echo ""
echo "=================================================================="
echo "[2/4] Running PyInstaller (--onedir -> $APP_BIN_NAME)"
echo "=================================================================="
"$PYTHON_BIN" -m PyInstaller \
  --onedir \
  --clean \
  --noconfirm \
  --name "$APP_BIN_NAME" \
  --paths "$PKG_DIR" \
  --distpath "$DIST_WORK" \
  --workpath "$WORK_DIR" \
  --specpath "$SPEC_DIR" \
  --add-data "$UI_DIR:ui" \
  --add-data "$ASSETS_DIR:assets" \
  "${MODS_DATA_ARGS[@]}" \
  --collect-all "webview" \
  "${GUI_BACKEND_ARGS[@]}" \
  --hidden-import "socksio" \
  --hidden-import "httpx" \
  --hidden-import "httpcore" \
  --hidden-import "http.client" \
  --hidden-import "sqlite3" \
  --hidden-import "yaml" \
  --hidden-import "api" \
  --hidden-import "db" \
  --hidden-import "proxy_parser" \
  --hidden-import "vless_parser" \
  --hidden-import "xray_manager" \
  --hidden-import "browser_launcher" \
  --hidden-import "mod_manager" \
  --hidden-import "local_api_server" \
  --hidden-import "profile_transfer" \
  --hidden-import "footprint_generator" \
  --hidden-import "cloud_sync" \
  --hidden-import "mod_store" \
  --hidden-import "updater" \
  --hidden-import "mcp_server" \
  --hidden-import "http.server" \
  --exclude-module "matplotlib" \
  --exclude-module "numpy" \
  --exclude-module "scipy" \
  --exclude-module "pandas" \
  --exclude-module "PIL" \
  --exclude-module "IPython" \
  --exclude-module "tkinter" \
  --exclude-module "pytest" \
  --exclude-module "pkg_resources" \
  "$ENTRY_SCRIPT"

BUILT_DIR="$DIST_WORK/$APP_BIN_NAME"
if [[ ! -x "$BUILT_DIR/$APP_BIN_NAME" ]]; then
  echo "[ERROR] Expected PyInstaller output not found: $BUILT_DIR/$APP_BIN_NAME" >&2
  exit 1
fi

echo ""
echo "=================================================================="
echo "[3/4] Staging Portable Linux Bundle (Zero Personal Data)"
echo "=================================================================="
STAGE_DIR="$BUILD_ROOT/$BUNDLE_DIR_NAME"
mkdir -p "$STAGE_DIR"
cp -a "$BUILT_DIR/." "$STAGE_DIR/"
cp -a "$ASSETS_DIR/logo.png" "$STAGE_DIR/nebula.png"

# Clean template config.local.json (Linux defaults)
cat > "$STAGE_DIR/config.local.json" <<'EOF'
{
  "vault_root": "/mnt/NebulaVault",
  "chrome_exe": "bin/chromium/chrome",
  "xray_exe": "bin/xray",
  "mihomo_exe": "bin/mihomo",
  "port_start": 20001,
  "port_end": 29999,
  "ip_check_url": "https://speed.cloudflare.com/meta"
}
EOF

# Desktop launcher template
cat > "$STAGE_DIR/aether-nebula.desktop.in" <<EOF
[Desktop Entry]
Type=Application
Name=${APP_DISPLAY_NAME}
Comment=Aetherophasic Anti-Detect Browser Manager
Exec=@APP_DIR@/${APP_BIN_NAME}
Icon=@APP_DIR@/nebula.png
Terminal=false
Categories=Network;WebBrowser;Security;
EOF

if (( BUNDLE_BINARIES == 1 )); then
  mkdir -p "$STAGE_DIR/bin"
  for bin_name in xray mihomo; do
    if [[ ! -f "$CORES_DIR/$bin_name" ]]; then
      echo "[ERROR] Missing arch-isolated Linux ($ARCH) proxy core: $CORES_DIR/$bin_name" >&2
      echo "        Run './scripts/download_linux_cores.sh --arch $ARCH' first (shared PrivateBrowserManager/bin is intentionally not reused across architectures)." >&2
      exit 1
    fi
    cp -f "$CORES_DIR/$bin_name" "$STAGE_DIR/bin/$bin_name"
    chmod 755 "$STAGE_DIR/bin/$bin_name"
    echo "  [BUNDLED] bin/$bin_name (from $CORES_DIR)"
  done
  if [[ ! -x "$CHROMIUM_DIR/chrome" ]]; then
    echo "[ERROR] Missing required Linux ($ARCH) Chromium binary: $CHROMIUM_DIR/chrome" >&2
    exit 1
  fi
  if [[ ! -f "$CHROMIUM_DIR/chrome_crashpad_handler" ]]; then
    echo "[ERROR] Missing required Linux Chromium runtime helper: $CHROMIUM_DIR/chrome_crashpad_handler" >&2
    exit 1
  fi
  mkdir -p "$STAGE_DIR/bin/chromium"
  cp -a "$CHROMIUM_DIR/." "$STAGE_DIR/bin/chromium/"
  chmod 755 "$STAGE_DIR/bin/chromium/chrome" "$STAGE_DIR/bin/chromium/chrome_crashpad_handler"
  if [[ -f "$STAGE_DIR/bin/chromium/chromedriver" ]]; then
    chmod 755 "$STAGE_DIR/bin/chromium/chromedriver"
  fi
  find "$STAGE_DIR/bin/chromium" -type f -name "*.pdb" -delete
  echo "  [BUNDLED] bin/chromium/chrome (+ chrome_crashpad_handler)"
  if [[ -d "$PKG_DIR/bin/fonts" ]]; then
    mkdir -p "$STAGE_DIR/bin/fonts"
    cp -a "$PKG_DIR/bin/fonts/." "$STAGE_DIR/bin/fonts/"
    echo "  [BUNDLED] bin/fonts/"
  fi
fi

echo ""
echo "=================================================================="
echo "[4/4] Mandatory ELF e_machine Architecture Gate & .tar.gz Packaging ($ARCH)"
echo "=================================================================="
file "$STAGE_DIR/$APP_BIN_NAME" || true
if (( BUNDLE_BINARIES == 1 )); then
  "$PYTHON_BIN" "$SCRIPT_DIR/verify_binary_arch.py" \
    --platform linux \
    --arch "$ARCH" \
    --dir "$STAGE_DIR" \
    --require-cores
else
  verify_elf_arch "$STAGE_DIR/$APP_BIN_NAME" "$ARCH" "$APP_BIN_NAME"
fi
ARCHIVE_PATH="$FINAL_DIST/${BUNDLE_DIR_NAME}.tar.gz"
rm -f "$ARCHIVE_PATH"
tar -C "$BUILD_ROOT" -czf "$ARCHIVE_PATH" "$BUNDLE_DIR_NAME"
echo "[OK] Created Linux portable archive: $ARCHIVE_PATH"
sha256sum "$ARCHIVE_PATH" | tee "${ARCHIVE_PATH}.sha256"
echo ""
echo "[DONE] Linux ($ARCH) build complete!"
