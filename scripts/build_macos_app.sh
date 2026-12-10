#!/usr/bin/env bash
# ==============================================================================
# Build Aether Nebula.app & Optional .dmg Installer for macOS (Apple Silicon / Intel)
# Aetherophasic Series
#
# Uses PyInstaller (--onedir --windowed) with macOS native PyWebView (cocoa /
# WKWebView) and zero local HTTP ports. Automatically generates a multi-size
# .icns icon from assets/logo.png (or installer/nebula.ico) via sips + iconutil,
# and bundles built-in Mods (e.g. ai_login).
#
# Usage:
#   ./scripts/build_macos_app.sh [--arch arm64|x86_64] [--bundle-binaries] [--dmg] [--python python3]
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PKG_DIR="$REPO_ROOT/PrivateBrowserManager"
ENTRY_SCRIPT="$PKG_DIR/main.py"
UI_DIR="$PKG_DIR/ui"
ASSETS_DIR="$PKG_DIR/assets"
MODS_DIR="$PKG_DIR/mods"
LOGO_PNG="$ASSETS_DIR/logo.png"
ICO_PATH="$REPO_ROOT/installer/nebula.ico"

APP_DISPLAY_NAME="Aether Nebula"
APP_BUNDLE_ID="com.aetherophasic.aethernebula"

PYTHON_BIN="${PYTHON_BIN:-python3}"
ARCH="${ARCH:-}"
CORES_DIR=""
BUNDLE_BINARIES=0
CREATE_DMG=0
KEEP_BUILD=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch) ARCH="${2:-}"; shift 2 ;;
    --cores-dir) CORES_DIR="${2:-}"; shift 2 ;;
    --python) PYTHON_BIN="${2:-python3}"; shift 2 ;;
    --bundle-binaries) BUNDLE_BINARIES=1; shift ;;
    --dmg) CREATE_DMG=1; shift ;;
    --keep-build) KEEP_BUILD=1; shift ;;
    -h|--help)
      cat <<'EOF'
Usage: ./scripts/build_macos_app.sh [options]

Options:
  --arch ARCH         Target macOS architecture: arm64 or x86_64 (default: uname -m)
  --python PATH       Python 3 interpreter to use (default: python3)
  --bundle-binaries   Bundle bin/xray, bin/mihomo, and bin/chromium/Chromium.app
                      inside "Aether Nebula.app/Contents/Resources/bin/"
  --dmg               Package into dist/Aether-Nebula-v<ver>-macos-<arch>.dmg
  --keep-build        Retain intermediate build_pyinstaller_macos/ directory
EOF
      exit 0
      ;;
    *) echo "[ERROR] Unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "[ERROR] This script must be run on macOS (detected: $(uname -s))." >&2
  exit 1
fi

export COPYFILE_DISABLE=1
export COPY_EXTENDED_ATTRIBUTES_DISABLE=1

ARCH="${ARCH:-$(uname -m)}"
case "$ARCH" in
  arm64|aarch64) ARCH="arm64" ;;
  x86_64|x64|amd64) ARCH="x86_64" ;;
  *) echo "[ERROR] Unsupported macOS target architecture: '$ARCH' (expected arm64 or x86_64)." >&2; exit 2 ;;
esac

verify_macho_arch() {
  local bin_path="$1"
  local expected_arch="$2"
  local label="${3:-$bin_path}"
  if [[ ! -f "$bin_path" ]]; then
    echo "[ERROR] Architecture gate: missing binary ($label): $bin_path" >&2
    return 1
  fi
  local detected=""
  if command -v lipo >/dev/null 2>&1; then
    detected="$(lipo -archs "$bin_path" 2>/dev/null || true)"
  fi
  if [[ -z "$detected" ]] && command -v file >/dev/null 2>&1; then
    detected="$(file -b "$bin_path" 2>/dev/null || true)"
  fi
  if [[ " $detected " != *" $expected_arch "* ]] && ! echo "$detected" | grep -Eiq "(^|[^a-z0-9_])${expected_arch}([^a-z0-9_]|$)"; then
    echo "[ERROR] Architecture mismatch for $label ($bin_path): expected slice '$expected_arch', found '$detected'." >&2
    return 1
  fi
  echo "  [OK] Arch gate ($expected_arch): $label -> [$detected]"
}
APP_VERSION="$(sed -n 's/^APP_VERSION[[:space:]]*=[[:space:]]*["'\'']\([^"'\'']*\)["'\''].*/\1/p' "$PKG_DIR/api.py" | head -n 1)"
APP_VERSION="${APP_VERSION:-1.5.0}"

if [[ -z "$CORES_DIR" ]]; then
  CORES_DIR="$PKG_DIR/bin/cache/macos-${ARCH}"
fi

BUILD_ROOT="$REPO_ROOT/build_pyinstaller_macos_${ARCH}"
DIST_WORK="$BUILD_ROOT/dist"
WORK_DIR="$BUILD_ROOT/work"
SPEC_DIR="$BUILD_ROOT/spec"
CLEAN_MODS_DIR="$BUILD_ROOT/mods_clean"
ICONSET_DIR="$BUILD_ROOT/nebula.iconset"
ICNS_PATH="$BUILD_ROOT/nebula.icns"
FINAL_DIST="$REPO_ROOT/dist"

cleanup() {
  if (( KEEP_BUILD == 0 )) && [[ -d "$BUILD_ROOT" ]]; then
    rm -rf "$BUILD_ROOT"
  fi
}
trap cleanup EXIT

echo "=================================================================="
echo "[1/5] Checking Python Dependencies, Architecture & PyInstaller ($APP_DISPLAY_NAME v$APP_VERSION, $ARCH)"
echo "=================================================================="
PY_REAL_EXE="$("$PYTHON_BIN" -c 'import os, sys; print(os.path.realpath(sys.executable))')"
if ! verify_macho_arch "$PY_REAL_EXE" "$ARCH" "PYTHON_BIN ($PYTHON_BIN)"; then
  echo "[ERROR] Refusing to build macos-${ARCH} with incompatible Python interpreter ($PY_REAL_EXE)." >&2
  echo "        Use a native $ARCH or universal2 Python interpreter to prevent Rosetta x86_64 mixups." >&2
  exit 1
fi
"$PYTHON_BIN" -c "import webview, httpx, yaml" 2>/dev/null || {
  echo "[INFO] Installing PrivateBrowserManager requirements..."
  "$PYTHON_BIN" -m pip install -r "$PKG_DIR/requirements.txt"
}

if ! "$PYTHON_BIN" -m PyInstaller --version >/dev/null 2>&1; then
  echo "[INFO] Installing PyInstaller..."
  "$PYTHON_BIN" -m pip install --upgrade pyinstaller
fi
echo "  PyInstaller: $("$PYTHON_BIN" -m PyInstaller --version)"

rm -rf "$BUILD_ROOT"
mkdir -p "$DIST_WORK" "$WORK_DIR" "$SPEC_DIR" "$CLEAN_MODS_DIR" "$FINAL_DIST"

# Stage optional built-in Mods (excluding _template, __pycache__, bytecode, and any local DB/logs)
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
echo "[2/5] Generating macOS .icns Application Icon"
echo "=================================================================="
ICON_ARGS=()
ICON_SRC=""
if [[ -f "$LOGO_PNG" ]]; then
  ICON_SRC="$LOGO_PNG"
elif [[ -f "$ICO_PATH" ]]; then
  ICON_SRC="$ICO_PATH"
fi

if [[ -n "$ICON_SRC" ]] && command -v sips >/dev/null 2>&1 && command -v iconutil >/dev/null 2>&1; then
  mkdir -p "$ICONSET_DIR"
  BASE_PNG="$BUILD_ROOT/nebula_base.png"
  if sips -s format png "$ICON_SRC" --out "$BASE_PNG" >/dev/null 2>&1; then
    for sz in 16 32 128 256 512; do
      sips -z "$sz" "$sz" "$BASE_PNG" --out "$ICONSET_DIR/icon_${sz}x${sz}.png" >/dev/null
      dbl=$(( sz * 2 ))
      sips -z "$dbl" "$dbl" "$BASE_PNG" --out "$ICONSET_DIR/icon_${sz}x${sz}@2x.png" >/dev/null
    done
    if iconutil -c icns "$ICONSET_DIR" -o "$ICNS_PATH"; then
      ICON_ARGS=(--icon "$ICNS_PATH")
      echo "[OK] Generated icon from $ICON_SRC -> $ICNS_PATH"
    fi
  fi
fi
if (( ${#ICON_ARGS[@]} == 0 )); then
  echo "[WARN] Could not generate .icns icon; building with default macOS icon."
fi

echo ""
echo "=================================================================="
echo "[3/5] Running PyInstaller (--onedir --windowed -> ${APP_DISPLAY_NAME}.app)"
echo "=================================================================="
"$PYTHON_BIN" -m PyInstaller \
  --onedir \
  --windowed \
  --clean \
  --noconfirm \
  --target-arch "$ARCH" \
  --name "$APP_DISPLAY_NAME" \
  --osx-bundle-identifier "$APP_BUNDLE_ID" \
  ${ICON_ARGS[@]+"${ICON_ARGS[@]}"} \
  --paths "$PKG_DIR" \
  --distpath "$DIST_WORK" \
  --workpath "$WORK_DIR" \
  --specpath "$SPEC_DIR" \
  --add-data "$UI_DIR:ui" \
  --add-data "$ASSETS_DIR:assets" \
  ${MODS_DATA_ARGS[@]+"${MODS_DATA_ARGS[@]}"} \
  --collect-all "webview" \
  --hidden-import "objc" \
  --hidden-import "AppKit" \
  --hidden-import "Foundation" \
  --hidden-import "WebKit" \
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
  --exclude-module "PyQt5" \
  --exclude-module "PyQt6" \
  --exclude-module "PySide2" \
  --exclude-module "PySide6" \
  --exclude-module "pytest" \
  "$ENTRY_SCRIPT"

BUILT_APP="$DIST_WORK/${APP_DISPLAY_NAME}.app"
if [[ ! -d "$BUILT_APP" ]]; then
  echo "[ERROR] Expected PyInstaller bundle not found: $BUILT_APP" >&2
  exit 1
fi

echo ""
echo "=================================================================="
echo "[4/5] Staging Bundle & Ad-Hoc Signing"
echo "=================================================================="
if (( BUNDLE_BINARIES == 1 )); then
  RES_BIN="$BUILT_APP/Contents/Resources/bin"
  mkdir -p "$RES_BIN"
  for bin_name in xray mihomo; do
    if [[ ! -f "$CORES_DIR/$bin_name" ]]; then
      echo "[ERROR] Missing arch-isolated macOS ($ARCH) proxy core: $CORES_DIR/$bin_name" >&2
      echo "        Run './scripts/download_macos_cores.sh --arch $ARCH' first." >&2
      exit 1
    fi
    cp -f "$CORES_DIR/$bin_name" "$RES_BIN/$bin_name"
    chmod 755 "$RES_BIN/$bin_name"
    echo "  [BUNDLED] bin/$bin_name (from $CORES_DIR)"
  done
  if [[ -d "$PKG_DIR/bin/chromium/Chromium.app" ]]; then
    mkdir -p "$RES_BIN/chromium"
    ditto "$PKG_DIR/bin/chromium/Chromium.app" "$RES_BIN/chromium/Chromium.app"
    echo "  [BUNDLED] bin/chromium/Chromium.app"
    if [[ -f "$PKG_DIR/bin/chromium/chromedriver" ]]; then
      cp -f "$PKG_DIR/bin/chromium/chromedriver" "$RES_BIN/chromium/chromedriver"
      chmod 755 "$RES_BIN/chromium/chromedriver"
      echo "  [BUNDLED] bin/chromium/chromedriver"
    fi
  else
    echo "  [WARN] Missing $PKG_DIR/bin/chromium/Chromium.app"
  fi
  if [[ -d "$PKG_DIR/bin/fonts" ]]; then
    mkdir -p "$RES_BIN/fonts"
    ditto "$PKG_DIR/bin/fonts" "$RES_BIN/fonts"
    echo "  [BUNDLED] bin/fonts/"
  fi
fi

# Set accurate CFBundleShortVersionString / CFBundleVersion and purge any AppleDouble ._* files
INFO_PLIST="$BUILT_APP/Contents/Info.plist"
if [[ -f "$INFO_PLIST" ]] && [[ -x "/usr/libexec/PlistBuddy" ]]; then
  /usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $APP_VERSION" "$INFO_PLIST" 2>/dev/null || \
    /usr/libexec/PlistBuddy -c "Add :CFBundleShortVersionString string $APP_VERSION" "$INFO_PLIST"
  /usr/libexec/PlistBuddy -c "Set :CFBundleVersion $APP_VERSION" "$INFO_PLIST" 2>/dev/null || \
    /usr/libexec/PlistBuddy -c "Add :CFBundleVersion string $APP_VERSION" "$INFO_PLIST"
fi
find "$BUILT_APP" -name '._*' -delete 2>/dev/null || true

# Inject TCC usage descriptions into bundled app & Chromium Info.plist (prevents TCC SIGABRT)
for PLIST in "$INFO_PLIST" "$BUILT_APP/Contents/Resources/bin/chromium/Chromium.app/Contents/Info.plist"; do
  if [[ -f "$PLIST" ]] && [[ -x "/usr/libexec/PlistBuddy" ]]; then
    for K in NSBluetoothAlwaysUsageDescription NSBluetoothPeripheralUsageDescription NSCameraUsageDescription NSMicrophoneUsageDescription; do
      /usr/libexec/PlistBuddy -c "Add :$K string This app may access this device feature to support corresponding web APIs." "$PLIST" 2>/dev/null || true
    done
  fi
done

# Ad-hoc sign so Apple Silicon macOS launches cleanly
codesign --force --deep --sign - "$BUILT_APP"
codesign --verify --deep --strict "$BUILT_APP"

OUTPUT_APP="$FINAL_DIST/${APP_DISPLAY_NAME}.app"
rm -rf "$OUTPUT_APP"
ditto "$BUILT_APP" "$OUTPUT_APP"
echo "[OK] Built macOS app bundle: $OUTPUT_APP"

echo ""
echo "=================================================================="
echo "[5/5] Mandatory Architecture Gate & Optional DMG Packaging ($ARCH)"
echo "=================================================================="
APP_MAIN_BIN="$OUTPUT_APP/Contents/MacOS/$APP_DISPLAY_NAME"
file "$APP_MAIN_BIN" || true
verify_macho_arch "$APP_MAIN_BIN" "$ARCH" "Aether Nebula launcher"

if (( BUNDLE_BINARIES == 1 )); then
  RES_OUT_BIN="$OUTPUT_APP/Contents/Resources/bin"
  CHROMIUM_BIN="$RES_OUT_BIN/chromium/Chromium.app/Contents/MacOS/Chromium"
  CHROMIUM_FW="$RES_OUT_BIN/chromium/Chromium.app/Contents/Frameworks/Chromium Framework.framework/Versions/Current/Chromium Framework"
  CHROMEDRIVER_BIN="$RES_OUT_BIN/chromium/chromedriver"
  XRAY_BIN="$RES_OUT_BIN/xray"
  MIHOMO_BIN="$RES_OUT_BIN/mihomo"

  verify_macho_arch "$CHROMIUM_BIN" "$ARCH" "Bundled Chromium"
  if [[ -f "$CHROMIUM_FW" ]]; then
    verify_macho_arch "$CHROMIUM_FW" "$ARCH" "Bundled Chromium Framework"
  fi
  if [[ -f "$CHROMEDRIVER_BIN" ]]; then
    verify_macho_arch "$CHROMEDRIVER_BIN" "$ARCH" "Bundled chromedriver"
  fi
  verify_macho_arch "$XRAY_BIN" "$ARCH" "Bundled xray"
  verify_macho_arch "$MIHOMO_BIN" "$ARCH" "Bundled mihomo"
fi

if (( CREATE_DMG == 1 )); then
  DMG_STAGE="$BUILD_ROOT/dmg_stage"
  mkdir -p "$DMG_STAGE"
  ditto "$OUTPUT_APP" "$DMG_STAGE/${APP_DISPLAY_NAME}.app"
  ln -s /Applications "$DMG_STAGE/Applications"
  cat > "$DMG_STAGE/首次安装说明（若提示无法打开必看）.txt" <<'READMEEOF'
Aether Nebula — macOS 安装与首次打开说明
========================================

1. 将「Aether Nebula.app」拖入「Applications（应用程序）」文件夹。

2. 由于本软件采用本地免苹果开发者证书签名（Ad-hoc），从浏览器 / 微信 / QQ 下载后，
   macOS 会附加隔离标记，直接双击可能提示“无法验证开发者”或卡在系统验证进度条。

   只需打开系统自带「终端 (Terminal)」，复制粘贴以下一行命令并回车（无需密码，1 秒完成）：

   xattr -cr "/Applications/Aether Nebula.app"

   执行后即可正常秒开 Aether Nebula 及内置指纹浏览器内核。
READMEEOF

  DMG_PATH="$FINAL_DIST/Aether-Nebula-v${APP_VERSION}-macos-${ARCH}.dmg"
  rm -f "$DMG_PATH"
  hdiutil create -volname "${APP_DISPLAY_NAME} v${APP_VERSION}" \
    -srcfolder "$DMG_STAGE" \
    -ov -format UDZO \
    "$DMG_PATH"
  echo "[OK] Created DMG installer: $DMG_PATH"
  shasum -a 256 "$DMG_PATH"
fi

echo ""
echo "[DONE] macOS build complete!"
