#!/usr/bin/env bash
# ==============================================================================
# Download & Verify Official Linux Proxy Cores (Xray-core + Mihomo)
# Supports x86_64 (x64/amd64) and aarch64 (arm64).
#
# Installs (architecture-isolated by default to prevent x64/arm64 mixups):
#   PrivateBrowserManager/bin/cache/linux-<arch>/xray    (SHA-256 + ELF e_machine verified)
#   PrivateBrowserManager/bin/cache/linux-<arch>/mihomo  (SHA-256 + ELF e_machine verified)
#
# Usage:
#   ./scripts/download_linux_cores.sh [--arch x64|amd64|arm64] [--out-dir DIR]
#                                     [--xray-version latest|vX.Y.Z]
#                                     [--mihomo-version latest|vX.Y.Z]
#                                     [--skip-mihomo]
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR=""

ARCH=""
XRAY_VERSION="latest"
MIHOMO_VERSION="latest"
SKIP_MIHOMO=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch) ARCH="${2:-}"; shift 2 ;;
    --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
    --xray-version) XRAY_VERSION="${2:-latest}"; shift 2 ;;
    --mihomo-version) MIHOMO_VERSION="${2:-latest}"; shift 2 ;;
    --skip-mihomo) SKIP_MIHOMO=1; shift ;;
    -h|--help)
      echo "Usage: $0 [--arch x64|amd64|arm64] [--out-dir DIR] [--xray-version latest|vX.Y.Z] [--mihomo-version latest|vX.Y.Z] [--skip-mihomo]"
      exit 0
      ;;
    *) echo "[ERROR] Unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$ARCH" ]]; then
  case "$(uname -m)" in
    arm64|aarch64) ARCH="arm64" ;;
    x86_64|amd64)  ARCH="amd64" ;;
    *) echo "[ERROR] Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
  esac
fi

case "$ARCH" in
  arm64|aarch64)
    ARCH="arm64"
    ARCH_TAG="arm64"
    XRAY_ASSET="Xray-linux-arm64-v8a.zip"
    MIHOMO_PREFIX="mihomo-linux-arm64-v"
    ;;
  x64|amd64|x86_64)
    ARCH="amd64"
    ARCH_TAG="x64"
    XRAY_ASSET="Xray-linux-64.zip"
    MIHOMO_PREFIX="mihomo-linux-amd64-v"
    ;;
  *)
    echo "[ERROR] --arch must be 'x64'/'amd64' or 'arm64' (got: $ARCH)" >&2
    exit 2
    ;;
esac

if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="$REPO_ROOT/PrivateBrowserManager/bin/cache/linux-${ARCH_TAG}"
fi

for tool in curl python3 unzip gunzip; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "[ERROR] Required tool not found in PATH: $tool" >&2
    exit 1
  fi
done

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print tolower($1)}'
  else
    shasum -a 256 "$1" | awk '{print tolower($1)}'
  fi
}

mkdir -p "$OUT_DIR"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/nebula_linux_cores.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

# ------------------------------------------------------------------------------
# 1. Xray-core (mandatory SHA-256 verification against official .dgst)
# ------------------------------------------------------------------------------
echo "=================================================================="
echo "[1/2] Downloading Official XTLS/Xray-core (linux-$ARCH, $XRAY_VERSION)"
echo "=================================================================="

if [[ "$XRAY_VERSION" == "latest" ]]; then
  XRAY_API="https://api.github.com/repos/XTLS/Xray-core/releases/latest"
else
  XRAY_API="https://api.github.com/repos/XTLS/Xray-core/releases/tags/$XRAY_VERSION"
fi

CURL_COMMON=(--http1.1 -fsSL --retry 3 --retry-delay 2)
GH_API_HEADERS=(-H "Accept: application/vnd.github+json" -H "User-Agent: Nebula-Linux-Fetcher/1.0")
if [[ -n "${GITHUB_TOKEN:-}" ]]; then
  GH_API_HEADERS+=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
fi

XRAY_META="$TMP_DIR/xray_release.json"
curl "${CURL_COMMON[@]}" "${GH_API_HEADERS[@]}" "$XRAY_API" -o "$XRAY_META"

XRAY_INFO="$(python3 - "$XRAY_META" "$XRAY_ASSET" <<'PYEOF'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
asset_name = sys.argv[2]
dgst_name = asset_name + ".dgst"
assets = {a["name"]: a["browser_download_url"] for a in data.get("assets", [])}
if asset_name not in assets or dgst_name not in assets:
    raise SystemExit(f"Missing {asset_name} or {dgst_name} in release {data.get('tag_name')}")
print(data.get("tag_name", "unknown"), assets[asset_name], assets[dgst_name])
PYEOF
)"
read -r XRAY_TAG XRAY_ZIP_URL XRAY_DGST_URL <<< "$XRAY_INFO"

echo "  Release : $XRAY_TAG"
echo "  Asset   : $XRAY_ASSET"

XRAY_ZIP="$TMP_DIR/$XRAY_ASSET"
XRAY_DGST="$TMP_DIR/${XRAY_ASSET}.dgst"
curl "${CURL_COMMON[@]}" "$XRAY_ZIP_URL" -o "$XRAY_ZIP"
curl "${CURL_COMMON[@]}" "$XRAY_DGST_URL" -o "$XRAY_DGST"

EXPECTED_SHA="$(python3 - "$XRAY_DGST" <<'PYEOF'
import re, sys
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
m = re.search(r'(?im)^\s*SHA2?-?256\s*=\s*([0-9a-f]{64})\s*$', text)
if not m:
    raise SystemExit("Failed to parse SHA2-256 from .dgst")
print(m.group(1).lower())
PYEOF
)"
ACTUAL_SHA="$(sha256_file "$XRAY_ZIP")"

if [[ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]]; then
  echo "[ERROR] Xray SHA-256 mismatch! expected=$EXPECTED_SHA actual=$ACTUAL_SHA" >&2
  exit 1
fi
echo "  SHA-256 : $ACTUAL_SHA (VERIFIED)"

mkdir -p "$TMP_DIR/xray_extract"
unzip -q -o "$XRAY_ZIP" -d "$TMP_DIR/xray_extract"
if [[ ! -f "$TMP_DIR/xray_extract/xray" ]]; then
  echo "[ERROR] Extracted archive does not contain 'xray' binary." >&2
  exit 1
fi

cp -f "$TMP_DIR/xray_extract/xray" "$OUT_DIR/xray"
chmod 755 "$OUT_DIR/xray"
python3 "$SCRIPT_DIR/verify_binary_arch.py" --file "$OUT_DIR/xray" --format elf --arch "$ARCH_TAG" --label "xray"
echo "[OK] Installed & ELF-verified: $OUT_DIR/xray"
file "$OUT_DIR/xray" || true

# ------------------------------------------------------------------------------
# 2. Mihomo (Clash Meta companion core for TUIC/AnyTLS/Hysteria1/SSR/Snell/SSH)
# ------------------------------------------------------------------------------
if (( SKIP_MIHOMO == 0 )); then
  echo ""
  echo "=================================================================="
  echo "[2/2] Downloading Official MetaCubeX/mihomo (linux-$ARCH, $MIHOMO_VERSION)"
  echo "=================================================================="

  if [[ "$MIHOMO_VERSION" == "latest" ]]; then
    MIHOMO_API="https://api.github.com/repos/MetaCubeX/mihomo/releases/latest"
  else
    MIHOMO_API="https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/$MIHOMO_VERSION"
  fi

  MIHOMO_META="$TMP_DIR/mihomo_release.json"
  curl "${CURL_COMMON[@]}" "${GH_API_HEADERS[@]}" "$MIHOMO_API" -o "$MIHOMO_META"

  MIHOMO_INFO="$(python3 - "$MIHOMO_META" "$MIHOMO_PREFIX" <<'PYEOF'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
prefix = sys.argv[2]
candidates = [
    a for a in data.get("assets", [])
    if a["name"].startswith(prefix)
    and a["name"].endswith(".gz")
    and "compatible" not in a["name"]
    and "go120" not in a["name"]
    and "cgo" not in a["name"]
]
if not candidates:
    candidates = [
        a for a in data.get("assets", [])
        if a["name"].startswith(prefix) and a["name"].endswith(".gz")
    ]
if not candidates:
    raise SystemExit(f"No asset starting with '{prefix}' found in {data.get('tag_name')}")
chosen = candidates[0]
digest = (chosen.get("digest") or "").strip()
sha = digest.split("sha256:", 1)[1].lower() if digest.lower().startswith("sha256:") else "NONE"
print(data.get("tag_name", "unknown"), chosen["name"], chosen["browser_download_url"], sha)
PYEOF
)"
  read -r MIHOMO_TAG MIHOMO_NAME MIHOMO_URL MIHOMO_EXPECTED_SHA <<< "$MIHOMO_INFO"

  echo "  Release : $MIHOMO_TAG"
  echo "  Asset   : $MIHOMO_NAME"

  MIHOMO_GZ="$TMP_DIR/$MIHOMO_NAME"
  curl "${CURL_COMMON[@]}" "$MIHOMO_URL" -o "$MIHOMO_GZ"
  MIHOMO_ACTUAL_SHA="$(sha256_file "$MIHOMO_GZ")"

  if [[ "$MIHOMO_EXPECTED_SHA" != "NONE" ]]; then
    if [[ "$MIHOMO_ACTUAL_SHA" != "$MIHOMO_EXPECTED_SHA" ]]; then
      echo "[ERROR] Mihomo SHA-256 mismatch! expected=$MIHOMO_EXPECTED_SHA actual=$MIHOMO_ACTUAL_SHA" >&2
      exit 1
    fi
    echo "  SHA-256 : $MIHOMO_ACTUAL_SHA (VERIFIED)"
  else
    echo "  SHA-256 : $MIHOMO_ACTUAL_SHA (release metadata has no digest field)"
  fi

  gunzip -c "$MIHOMO_GZ" > "$OUT_DIR/mihomo"
  chmod 755 "$OUT_DIR/mihomo"
  python3 "$SCRIPT_DIR/verify_binary_arch.py" --file "$OUT_DIR/mihomo" --format elf --arch "$ARCH_TAG" --label "mihomo"
  echo "[OK] Installed & ELF-verified: $OUT_DIR/mihomo"
  file "$OUT_DIR/mihomo" || true
fi

echo ""
echo "[DONE] Linux ($ARCH) proxy cores ready in: $OUT_DIR"
