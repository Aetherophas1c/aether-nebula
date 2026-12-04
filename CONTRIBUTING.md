# Contributing to Aether Nebula

Thank you for your interest in contributing to **Aether Nebula**! Whether you are fixing bugs, improving cross-platform Chromium fingerprint patches, hardening proxy isolation, or building community Mods, please review the workflow and security red lines below before opening a Pull Request.

---

## 1. Non-Negotiable Architecture & Security Red Lines

All contributions are audited against the following core invariants (many are enforced automatically by `pytest` and CI):

1. **Zero Local HTTP Management Ports for UI**
   - `PrivateBrowserManager/main.py` MUST keep `webview.start(..., http_server=False)`.
   - Never import `flask`, `fastapi`, `aiohttp`, `uvicorn`, or `http.server` in `main.py`, `api.py`, or any Mod backend.
   - The optional Local HTTP Automation API (`local_api_server.py`) is strictly opt-in, binds exclusively to `127.0.0.1`, and requires constant-time Bearer / `X-API-Key` authentication.
2. **100% Offline Frontend (Zero External URLs)**
   - `PrivateBrowserManager/ui/index.html`, `PrivateBrowserManager/assets/styles.css`, and every Mod's `panel.html` / `panel.css` MUST NOT reference `http://` or `https://` resources (no external CDNs, remote Google Fonts, or hotlinked images).
   - Use local font stacks and inline `1.5px`-stroke SVG icons.
3. **Vault-Only Sensitive Data & Vault Gatekeeper**
   - Never auto-create a missing encrypted Vault mount point (e.g., an unmounted VeraCrypt drive `Z:/` or `/Volumes/NebulaVault`).
   - All persistent Mod data MUST live under `context.get_data_dir()` (`{vault_root}/mods/{mod_id}/`), and every Mod MUST release SQLite/file handles inside `on_vault_close()`.
4. **Zero-Fuzz, LF-Only Chromium Patches**
   - Patches under `chromium-patches/v158/` MUST use **LF** line endings (see `.gitattributes`) and apply cleanly with `patch -p1 --fuzz=0`.
   - Keep patches modular, numbered, and listed in `chromium-patches/v158/series`.
5. **Zero Secrets or Runtime Artifacts in Git**
   - Never commit `vault.db*`, `*.sqlite*`, `config.local.json`, `xray_config.json`, `mihomo_config.yaml`, `*.nebula-profile`, real proxy links/UUIDs, AI session tokens, proprietary fonts, or compiled binaries (`*.exe`, `*.dmg`, `bin/chromium/`, `bin/xray*`, `bin/mihomo*`).

---

## 2. Development Workflow

1. **Fork & Clone** the repository and create a focused branch from `main`:
   ```bash
   git checkout -b feat/short-descriptive-name
   ```
2. **Set Up Python Environment** (Python 3.10+ recommended, 3.12 used in CI):
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate   # Windows: .venv\Scripts\activate
   pip install -r PrivateBrowserManager/requirements.txt
   ```
3. **Keep Changes Scoped & Tested**:
   - Add or update unit tests in `PrivateBrowserManager/tests/` for every behavioral change or bug fix.
   - Follow existing type annotations (`from __future__ import annotations`) and unified `ApiResponse` (`{"ok": bool, "data": ..., "error": ...}`) conventions.
4. **Run Local Verification Before Pushing**:
   ```bash
   # Full unit & static security audit suite
   pytest PrivateBrowserManager/tests -v

   # Validate Mod registry, Mod Store catalog, _template manifest, and Mod packaging
   python3 scripts/package_mods.py --validate-registry registry/mods.json --validate-store mod-store/catalog.json --validate-submissions mod-store/submissions --validate-template --output-dir /tmp/nebula_mods_check
   ```
5. **Open a Pull Request** using `.github/PULL_REQUEST_TEMPLATE.md` and ensure all CI checks pass.

---

## 3. Contributing a Mod (Plugin)

Aether Nebula supports zero-recompile pluggable Mods. Community Mods live under top-level `mods/` and are installed on demand via the built-in Mod Store (the desktop client ships with zero bundled Mods).

1. **Start from the Official Template**:
   ```bash
   cp -r PrivateBrowserManager/mods/_template mods/<your_mod_id>
   ```
   > Directories starting with `_` (such as `_template`) are ignored by `ModManager`. Your Mod folder name MUST match `"id"` in `mod.json` (`^[a-z0-9][a-z0-9_-]{0,31}$`).
2. **Follow the Mod SDK & Design System**:
   - Read [`docs/MOD_DEVELOPMENT_GUIDE.md`](docs/MOD_DEVELOPMENT_GUIDE.md) and [`PrivateBrowserManager/mods/_template/README.md`](PrivateBrowserManager/mods/_template/README.md).
   - Declare only the minimal required `permissions` (`vault_storage`, `profiles_read`, `profiles_write`, `browser_cdp`, `proxy_http`).
   - Route external network requests through `context.create_proxy_http_client(profile_id)` unless the user explicitly confirms bare direct mode.
   - Style `panel.css` exclusively with Warm Alabaster / Warm Obsidian CSS variables (`--bg-surface`, `--bg-subtle`, `--border-hairline`, `--text-primary`, `--accent`, etc.) so Light/Dark themes and Terracotta/Apple Blue accents adapt automatically.
   - Stick to Python standard library + bundled `httpx` / `PyYAML` so your Mod works in frozen builds (`Nebula.exe`, `.app`, Linux portable).
3. **Package & Verify**:
   ```bash
   python3 scripts/package_mods.py --mods-dir mods --mod <your_mod_id> --output-dir mod-store/packages
   ```
   This builds `mod-store/packages/nebula-mod-<id>-v<version>.zip` and `SHA256SUMS.txt` while automatically excluding `__pycache__/`, `*.pyc`, `*.db`, and `*.log`.
4. **Submit to the Mod Store & Community Catalog**:
   - Drop a per-Mod submission manifest at `mod-store/submissions/<your_mod_id>.json` (see [`mod-store/submissions/README.md`](mod-store/submissions/README.md)) and open a Pull Request, or open a **Mod Submission** issue with its verified `sha256` checksum and release `download_url`.

---

## 4. Code of Conduct

Be respectful, constructive, and focused on engineering quality and user privacy. Security issues must be reported privately per [`SECURITY.md`](SECURITY.md).
