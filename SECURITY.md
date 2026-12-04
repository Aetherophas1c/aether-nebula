# Security Policy

Security and privacy isolation are foundational to **Aether Nebula**. We appreciate responsible disclosure from security researchers and community contributors.

---

## Supported Versions

| Version | Security Support Status |
| :--- | :--- |
| `1.4.x` | Supported (active development & security patches) |
| `1.3.x` | Supported (security fixes & maintenance) |
| `< 1.3.0` | Unsupported — please upgrade to `1.4.x` |

---

## Reporting a Vulnerability

**Please do NOT open a public GitHub Issue for security vulnerabilities.**

Instead, report vulnerabilities privately through one of the following channels:

1. **GitHub Private Vulnerability Reporting (Preferred)**:
   - Open the repository's **Security** tab → **Advisories** → **Report a vulnerability**.
2. **Direct Maintainer Contact**:
   - If GitHub Security Advisories are unavailable, contact the organization maintainers privately via the security contact listed on the GitHub Organization profile (`Aetherophas1c`).

### What to Include
- Affected Aether Nebula version, OS / architecture, and Chromium kernel version (if applicable).
- Clear reproduction steps or a minimal proof-of-concept.
- Security impact assessment (e.g., IP/DNS leak, Vault escape, Mod permission bypass, Local API / Remote Console / MCP auth bypass, Cloud Sync crypto weakness, CDP exposure).
- **Important**: Sanitize all logs before sharing. Never send real proxy credentials, VeraCrypt passphrases, Cloud Sync passphrases, `vault.db`, or live session cookies.

### Response Timeline
- **Initial acknowledgment**: within **72 hours**.
- **Triage & severity assessment**: within **7 days**.
- **Coordinated disclosure**: we will work with you to validate a fix and publish an advisory before public details are released.

---

## Security Architecture Summary

Aether Nebula enforces defense-in-depth across six layers:

1. **Encrypted Vault Gatekeeper**
   - All sensitive artifacts (`vault.db`, browser profiles, cookies, generated `xray_config.json` / `mihomo_config.yaml`, and Mod databases under `{vault_root}/mods/{mod_id}/`) reside strictly inside the mounted Vault directory (e.g., a VeraCrypt encrypted volume or isolated local vault).
   - If the Vault is not mounted, the Gatekeeper blocks all read/write operations without silently creating a fallback directory on the host OS disk.
   - `safe_shutdown_all()` terminates managed browsers and proxy cores and closes all DB/Mod file handles cleanly prior to unmounting.
2. **Zero-HTTP-Port Desktop UI & 100% Offline Frontend**
   - The PyWebView console launches with `http_server=False` and `private_mode=True`, communicating purely via native JS-to-Python IPC.
   - Frontend HTML/CSS assets and all Mod HTML/CSS assets are statically audited by CI to guarantee zero external `http://` / `https://` requests.
3. **End-to-End Client-Side Encrypted Cloud Sync & Transfer (`NEBENC01`)**
   - All WebDAV / S3 single-profile `.nebula` packages and full-vault `.nebula-bak` snapshots are encrypted client-side using `NEBENC01` (PBKDF2-HMAC-SHA256 + CTR + HMAC-SHA256) before leaving the host; plaintext cookies, proxy passwords, and SQLite databases are never uploaded.
4. **Opt-In Local API, Remote Web Console & Dual-Mode MCP Server**
   - Disabled by default; defaults strictly to `127.0.0.1` on an ephemeral high port with zero CORS headers.
   - REST & MCP `/mcp` endpoints enforce constant-time `Authorization: Bearer <key>` / `X-API-Key` verification; Remote Web Console uses salted PBKDF2-SHA256 passwords, `HttpOnly; SameSite=Strict` session cookies, per-IP brute-force lockout (`429`), optional IP/CIDR allowlist (`403`), and an explicit `/api/v1/rpc` method allowlist.
5. **Proxy, CDP & Mod Store Isolation**
   - Each profile receives a dedicated local SOCKS5 port (`127.0.0.1:<port>`), blackhole-first proxy fallback, and Chromium `--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1` to prevent DNS leaks.
   - Ephemeral CDP ports bind exclusively to `127.0.0.1` with `--remote-allow-origins=http://127.0.0.1:<port>`.
   - Mod Store installations enforce HTTPS-only / SSRF IP blocking, Zip Slip / symlink / zip-bomb defenses, SHA-256 verification, and a mandatory two-phase inspect-then-confirm workflow before loading code into `installed_mods/`.
6. **Repository Secret Hygiene**
   - CI continuously verifies that no Vault databases, private configs, credentials, personal paths, or compiled binaries are committed to source control.
