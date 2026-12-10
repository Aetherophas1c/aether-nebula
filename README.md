# Aether Nebula

<p align="center">
  <b>English</b> | <a href="README.zh-CN.md">简体中文</a>
</p>

**Aether Nebula** is a cross-platform anti-detect fingerprint browser management console: MIT open-source zero-port native desktop WebView console + dual-engine **Xray / Mihomo** proxy isolation + customized official **Fingerprint-Chromium `158.0.8127.36`** engine + **WebDAV / S3 end-to-end encrypted cloud sync** + **built-in GitHub Mod Store** + **optional remote Web console & dual-mode native MCP Server**.

> **License & Engine Distribution**: The desktop management console, Local API / MCP Server, and Mod ecosystem are open-sourced under the **[MIT License](LICENSE)**. Starting in **`v1.5.0`**, the browser engine is built directly on pristine official Chromium source code with a proprietary customized engine patch set distributed free as prebuilt binaries via GitHub Releases (historical `v1.4.1` MIT patches remain archived at tag [`v1.4.1`](https://github.com/Aetherophas1c/aether-nebula/tree/v1.4.1/chromium-patches/v158); see [`chromium-patches/README.md`](chromium-patches/README.md)). Third-party runtime dependencies (Chromium BSD-3-Clause, Xray MPL-2.0, Mihomo GPL-3.0), bundled open-source fonts, and community Mod dataset licenses are detailed in **[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)**.

---

## Core Features

- **Zero-Port Native Desktop Architecture & 100% Offline UI**: Native PyWebView window (Edge WebView2 / WKWebView / WebKitGTK) communicating over pure IPC (`http_server=False`). Frontend UI and all Mod panels are CI-audited for zero `http(s)://` external requests, featuring Claude Warm Alabaster (Light) and Warm Obsidian (Dark) themes.
- **Cross-Platform & Same-OS Cross-Machine Fingerprint Parity (Official-Base Fingerprint-Chromium `158.0.8127.36`)**: See [`chromium-patches/README.md`](chromium-patches/README.md). Built directly on pristine official Chromium source code (eliminating `ungoogled-chromium` `.qjz9zk` domain substitution and OAuth regressions) with full standard media & web auth support (`proprietary_codecs`, Widevine, HEVC, GSI/FedCM/OAuth). Covers UA / Client Hints, hardware concurrency & 8 GB memory cap, ICU/V8 timezone & native `--lang` isolation, in-graph DSP audio perturbation with decoupled `48 kHz` sample-rate normalization, per-process private font injection with platform-locked generic font mappings (`webkit.webprefs.fonts`), text-bounded Canvas noise, synchronized `ClientRects` offsets, 1:1 WebGL/WebGPU hardware profiles & extension filtering, multi-locale `speechSynthesis` isolation, adaptive half-frame rAF refresh-rate throttling, `navigator.connection` 4G parity, `BatteryManager` Laptop/Desktop GPU self-consistency, and native Blink `window.screen` / `--force-device-scale-factor` alignment. Includes an optional **Strict Cross-Machine Pixel Parity Mode (`strict_software_raster`)** using Microsoft D3D11 WARP on Windows (DirectComposition-compatible, zero black screen) and ANGLE SwiftShader + software compositing on Linux.
- **Xray / Mihomo Dual-Engine Proxy Isolation, Pre-Launch Warmup & IP Quality Inspection**: Every profile binds an exclusive `127.0.0.1` SOCKS5 loopback port with blackhole fallback, TCP keep-alive / `tcpNoDelay`, optional non-blocking pre-launch proxy warmup (`<= 2.5s`), DNS/WebRTC leak protection, multi-source IP quality inspection (Cloudflare `/meta` + IP2Location.io + `ip-api.com`) with automatic report modal, and node occupancy tracking to avoid accidental IP reuse across profiles.
- **Encrypted Vault Gatekeeper & Cross-OS Profile Transfer**: Isolates `vault.db`, browser user-data directories, cookies, and Mod data inside an encrypted workspace; supports `.nebula` encrypted archives and clipboard capsules across Windows / macOS / Linux, preserving generic font mappings and `strict_software_raster` settings while stripping `os_crypt` and restoring cookies offline via CDP.
- **End-to-End Encrypted WebDAV / S3 Cloud Sync & Full Snapshots**: Zero heavy dependencies (Python stdlib + `httpx`) supporting WebDAV (Nextcloud / Jianguoyun / Alist / Synology) and S3-compatible storage (Cloudflare R2 / AWS S3 / MinIO / Aliyun OSS / Tencent COS). All uploads are client-side encrypted with `NEBENC01` (PBKDF2 + CTR + HMAC-SHA256), with 3-way diffing, explicit conflict resolution, and scheduled snapshot rotation.
- **Multi-Select & Floating Batch Operations**: Shift-range selection for staggered batch launch/stop, grouping, round-robin/random proxy assignment, concurrency-capped IP probing & timezone sync, offline Chromium 158 realistic browsing footprint generation, batch export/cloud push, and fault-isolated deletion.
- **Built-in GitHub Mod Store & Hot-Reload Plugin Ecosystem**: Supports the official Mod catalog and arbitrary GitHub repo / Release `.zip` two-stage secure installation (HTTPS-only, SSRF guard, Zip Slip / symlink / Zip Bomb checks, SHA-256 verification, and permission preview before atomic hot-reload). Starting in **`v1.4.1`**, clients ship with **zero built-in Mods** — all community plugins are installed on demand from the Mod Store.
- **Optional Remote Web Console & Dual-Mode Native MCP Server (AI Agent Integration)**: Strictly disabled by default and bound to `127.0.0.1` only. When enabled, provides remote browser management (PBKDF2 password lock, `HttpOnly; SameSite=Strict` session cookies, IP/CIDR allowlist, brute-force lockout) alongside **`stdio`** (`--mcp`) and **`Streamable HTTP`** (`/mcp`) MCP Server modes exposing **27 MCP Tools** (with optional humanized cubic Bézier mouse movement & typing cadence on `browser_click` / `browser_type`) and **4 Resources**.

---

## What's New in `v1.5.0`

- **Pristine Official Chromium `158.0.8127.36` Engine Base (No `ungoogled-chromium`)**: Rebased the custom browser engine directly onto pristine official Chromium source code with standard media codecs & web auth compatibility (`proprietary_codecs`, Widevine, HEVC, zero `.qjz9zk` domain substitution, zero `inox` pref overrides), eliminating `"We couldn't verify your browser"` OAuth failures on sites such as `claude.ai` ("Continue with Google"). Starting in `v1.5.0`, the custom engine evolves as a closed-source core distributed free in GitHub Releases while the console, MCP Server, and Mod ecosystem stay MIT open-source.
- **Network Information & Battery/GPU Hardware Consistency**: Standardizes `navigator.connection` to desktop `4g` (`50`/`100 ms` RTT, `10 Mbps`, `saveData=false`, opt-out via `--disable-spoofing=netinfo`) and aligns `BatteryManager` status with the profile's spoofed Laptop vs. Desktop GPU class (opt-out via `--disable-spoofing=battery`), keeping `lies: 0/54` clean without JS prototype injection.
- **MCP Behavioral Humanization (`humanize: bool = True`)**: `browser_click` and `browser_type` in `mcp_server.py` now dispatch smooth cubic Bézier mouse trajectories with natural pre-click micro-pauses and variable keystroke cadence over CDP.
- **Proxy Transport Tuning & Pre-Launch Channel Warmup**: Enables TCP `tcpNoDelay` & `tcpKeepAliveInterval: 30` on Xray TCP outbounds and adds a configurable non-blocking pre-launch SOCKS5 tunnel warmup (`<= 2.5s` timeout, zero direct-IP leakage) to reduce Cloudflare cold-start latency.
- **Multi-Source IP Quality Probe & Auto-Popup Report**: Profile probing now queries Cloudflare `/meta`, IP2Location.io (free keyless mode + optional masked API key in Settings), and `ip-api.com` strictly through the profile's local SOCKS5 proxy, computing IP type (`residential`/`mobile`/`commercial`/`datacenter`), risk level, and timezone/locale consistency with an automatic detail modal and one-click timezone/locale sync.
- **Node Occupancy Visibility & Duplicate-Avoidance Assignment**: Single-query batched node occupancy (`bound_profile_count` & `bound_profiles`) across UI selectors, batch assignment, node pool management, REST API (`/api/v1/nodes?occupancy=...`), and MCP (`list_nodes`), with `prefer_unused` (default on) / `only_unused` batch assignment, amber occupancy warnings, an auto-pick unused node button, and delete impact confirmation.
- **Native Apple Silicon Packaging & Rosetta Auto-Update Guard**: Enforces `--target-arch` and pre-DMG `lipo -archs` verification across `Aether Nebula`, `Chromium`, `xray`, and `mihomo` so `macos-arm64.dmg` ships 100% native `arm64` binaries; `updater.py` also detects Rosetta 2 via `sysctl.proc_translated` / `hw.optional.arm64` to ensure Apple Silicon Macs never fetch Intel updates.

---

## Prebuilt Downloads (`v1.5.0`)

Visit **[GitHub Releases (`v1.5.0`)](https://github.com/Aetherophas1c/aether-nebula/releases/tag/v1.5.0)** or download directly below (bundled with official-base `Fingerprint-Chromium 158.0.8127.36`, cross-platform metric-compatible open-source fonts, and `Xray` / `Mihomo` cores; zero built-in Mods):

| OS & Architecture | Installer / Portable Direct Link | Size |
| :--- | :--- | ---: |
| **Windows x64 (Installer, Recommended)** | [Aether-Nebula-Setup-1.5.0-x64.exe](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.0/Aether-Nebula-Setup-1.5.0-x64.exe) | 223 MB |
| **Windows x64 (Portable)** | [Aether-Nebula-v1.5.0-win-x64-portable.zip](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.0/Aether-Nebula-v1.5.0-win-x64-portable.zip) | 296 MB |
| **Windows ARM64 (Installer)** | [Aether-Nebula-Setup-1.5.0-arm64.exe](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.0/Aether-Nebula-Setup-1.5.0-arm64.exe) | 212 MB |
| **Windows ARM64 (Portable)** | [Aether-Nebula-v1.5.0-win-arm64-portable.zip](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.0/Aether-Nebula-v1.5.0-win-arm64-portable.zip) | 288 MB |
| **macOS Apple Silicon (`arm64`)** | [Aether-Nebula-v1.5.0-macos-arm64.dmg](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.0/Aether-Nebula-v1.5.0-macos-arm64.dmg) | 278 MB |
| **macOS Intel (`x86_64`)** | [Aether-Nebula-v1.5.0-macos-x86_64.dmg](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.0/Aether-Nebula-v1.5.0-macos-x86_64.dmg) | 296 MB |
| **Linux x64 (Portable)** | [Aether-Nebula-v1.5.0-linux-x64.tar.gz](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.0/Aether-Nebula-v1.5.0-linux-x64.tar.gz) | 390 MB |
| **Linux ARM64 (Portable)** | [Aether-Nebula-v1.5.0-linux-arm64.tar.gz](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.0/Aether-Nebula-v1.5.0-linux-arm64.tar.gz) | 476 MB |
| **Community Mod (`ai_login` v1.1.0 · Author: 余元)** | [nebula-mod-ai_login-v1.1.0.zip](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.0/nebula-mod-ai_login-v1.1.0.zip) | 31 KB |
| **Community Mod (`gpt_reset` v1.2.2 · Author: owlcity)** | [nebula-mod-gpt_reset-v1.2.2.zip](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.0/nebula-mod-gpt_reset-v1.2.2.zip) | 881 KB |
| **SHA-256 Checksums** | [SHA256SUMS.txt](https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.5.0/SHA256SUMS.txt) | 1 KB |

### First-Run Notes

- **Windows**: Run the installer or extract the portable archive and launch `Nebula.exe` (supports `Nebula.exe --mcp` for stdio MCP Server mode). When `strict_software_raster` is enabled, Windows defaults to native Microsoft D3D11 WARP; set `NEBULA_WIN_STRICT_RASTER_BACKEND=swiftshader` if you explicitly need the SwiftShader fallback.
- **macOS**: Drag `Aether Nebula.app` into `/Applications`. On first launch, if Gatekeeper blocks the local ad-hoc signature, run once in Terminal:
  ```bash
  xattr -cr "/Applications/Aether Nebula.app"
  ```
- **Linux**: Extract the `.tar.gz` archive and run `./aether-nebula` (supports `./aether-nebula --mcp`).
- **Verify Integrity**: `sha256sum -c SHA256SUMS.txt --ignore-missing` (Windows PowerShell: `Get-FileHash <filename> -Algorithm SHA256`).

---

## Community Mod Store (`mods/` & `mod-store/`)

Open **Mods → Mod Store** inside the desktop app to inspect permissions, verify SHA-256 checksums, and hot-install with one click:

| Mod | ID | Version | Author | Description | Source |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **AI Quick Login Helper** | `ai_login` | `v1.1.0` | **余元** | Encrypted vault account store for ChatGPT / Grok / Claude / Gemini, proxy liveness check, and one-click cookie injection with externalized table columns & inline workbench | [`mods/ai_login/`](mods/ai_login/) |
| **GPT Assistant** | `gpt_reset` | `v1.2.2` | **owlcity** | ChatGPT session liveness detection, 5-hour / weekly quota & reset-card expiry tracking, one-click reset-card redemption, and timezone-aware temporary-chat keepalive | [`mods/gpt_reset/`](mods/gpt_reset/) |

> Community developers can build new plugins from [`PrivateBrowserManager/mods/_template/`](PrivateBrowserManager/mods/_template/) and open a PR to [`mod-store/submissions/`](mod-store/submissions/README.md).

---

## Repository Structure

```text
.
├── PrivateBrowserManager/          # Desktop manager (Python / PyWebView / 100% offline Alpine.js UI)
│   ├── api.py                      # Workspace, encrypted vault DB, proxy, batch ops & browser orchestration
│   ├── browser_launcher.py         # Cross-platform Chromium launcher & fingerprint flag builder
│   ├── cloud_sync.py               # Zero-heavy-dep WebDAV / S3 (SigV4) E2EE cloud sync & snapshots
│   ├── profile_transfer.py         # Cross-OS .nebula archive & clipboard capsule transfer (NEBENC01)
│   ├── footprint_generator.py      # Offline Chromium 158 realistic history / bookmarks / shortcuts generator
│   ├── local_api_server.py         # Optional local REST API, remote Web console & Streamable HTTP MCP
│   ├── mcp_server.py               # Dual-mode (stdio + Streamable HTTP) native MCP Server (27 Tools / 4 Resources)
│   ├── mod_manager.py              # Pluggable Mod host, isolated namespaces, hot-reload & lifecycle
│   ├── mod_store.py                # GitHub Mod Store catalog fetcher, sandbox checks & atomic installation
│   ├── updater.py                  # GitHub Releases SemVer 2.0.0 auto-updater with mandatory SHA-256 verification
│   ├── main.py                     # Zero-HTTP-port PyWebView entrypoint, single-instance lock & --mcp CLI
│   ├── mods/_template/             # Official Mod scaffold template (zero built-in Mods by default)
│   ├── ui/ & assets/               # 100% offline frontend HTML & CSS (zero external URLs)
│   └── tests/                      # Automated unit, integration & security-audit test suite (438+ pytest cases)
├── chromium-patches/README.md      # Browser engine distribution policy (v1.5.0+ closed core / v1.4.1 MIT archive)
├── mods/                           # Community featured Mod source code (ai_login / gpt_reset)
├── mod-store/                      # Mod Store catalog (catalog.json), categories, JSON Schema & submissions
├── registry/                       # Lightweight legacy-compatible Mod index (registry/mods.json)
├── scripts/                        # Cross-platform packaging scripts (Linux / macOS / Windows), core fetchers & Mod validator
├── installer/                      # Windows Inno Setup 6 script (Nebula.iss) & app icons
├── docs/                           # Mod Development Guide & Local HTTP API / MCP Guide
└── .github/workflows/              # Automated CI (security hygiene audit, Mod validation, pytest) & build workflows
```

---

## Run & Build from Source

### 1. Local Development & Testing (Python 3.10+, 3.12 Recommended)

```bash
git clone https://github.com/Aetherophas1c/aether-nebula.git
cd aether-nebula

python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r PrivateBrowserManager/requirements.txt pytest

# Run the complete offline test & security audit suite (438+ cases)
pytest PrivateBrowserManager/tests -v

# Launch the desktop console (zero HTTP management port)
python -m PrivateBrowserManager.main

# Or run in stdio MCP Server mode
python -m PrivateBrowserManager.main --mcp
```

### 2. Download Proxy Cores & Package Desktop Builds

```bash
# Linux (x64 / arm64)
./scripts/download_linux_cores.sh
./scripts/build_linux_app.sh --bundle-binaries

# macOS (arm64 / x86_64)
./scripts/download_macos_cores.sh
./scripts/build_macos_app.sh --bundle-binaries --dmg
```

```powershell
# Windows (x64 / arm64)
.\scripts\download_windows_cores.ps1 -Arch x64
.\scripts\build_exe.ps1 -Arch x64
.\scripts\build_installer.ps1 -Arch x64
```

### 3. Validate & Package Community Mods

```bash
python3 scripts/package_mods.py \
  --mods-dir mods \
  --validate-registry registry/mods.json \
  --validate-store mod-store/catalog.json \
  --validate-submissions mod-store/submissions \
  --validate-template \
  --output-dir mod-store/packages
```

### 4. Browser Engine (`Fingerprint-Chromium 158.0.8127.36`)

Starting in **`v1.5.0`**, the customized official-base Chromium engine is distributed free as prebuilt binaries inside the GitHub Releases packages above (no local Chromium compilation required). Historical MIT-licensed `v1.4.1` patches remain archived at tag [`v1.4.1`](https://github.com/Aetherophas1c/aether-nebula/tree/v1.4.1/chromium-patches/v158); see [`chromium-patches/README.md`](chromium-patches/README.md).

---

## Documentation & Community

| Document | Description |
| :--- | :--- |
| **[`README.zh-CN.md`](README.zh-CN.md)** | 简体中文说明文档 |
| **[`chromium-patches/README.md`](chromium-patches/README.md)** | Browser engine licensing & v1.4.1 MIT patch archive notice |
| **[`docs/MOD_DEVELOPMENT_GUIDE.md`](docs/MOD_DEVELOPMENT_GUIDE.md)** | Mod Schema v1, `ModContext` permission sandbox & UI slot guide |
| **[`docs/LOCAL_API_GUIDE.md`](docs/LOCAL_API_GUIDE.md)** | Local HTTP API, Remote Web Console & MCP integration guide |
| **[`mod-store/README.md`](mod-store/README.md)** | Mod Store catalog schema & community submission guide |
| **[`CONTRIBUTING.md`](CONTRIBUTING.md)** | Contribution guidelines, security invariants & PR checklist |
| **[`SECURITY.md`](SECURITY.md)** | Security architecture & private vulnerability disclosure |
| **[`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md)** | Third-party dependencies, open-source fonts & Mod licenses |

- **Issues / Bug Reports / Mod Submissions**: Open a [GitHub Issue](https://github.com/Aetherophas1c/aether-nebula/issues) or submit a PR to `mod-store/submissions/`.
- **License**: [MIT License](LICENSE)
