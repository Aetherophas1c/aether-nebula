"""Comprehensive offline unit & integration tests for PrivateBrowserManager.mod_store."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import io
import json
from pathlib import Path
import socket
import subprocess
import sys
import threading
from typing import Any
import zipfile

import pytest

from PrivateBrowserManager import mod_store
from PrivateBrowserManager.mod_manager import ModManager
from PrivateBrowserManager.mod_store import (
    INSTALL_META_FILENAME,
    MAX_MOD_ARCHIVE_BYTES,
    ModStoreError,
    ModStoreSecurityError,
    ModStoreService,
    OFFICIAL_CATALOG_URL,
    OFFICIAL_REGISTRY_URL,
    OFFICIAL_STORE_REPO,
    annotate_catalog_with_installed,
    apply_mirror_prefix,
    compare_semver,
    fetch_store_catalog,
    inspect_mod_archive_bytes,
    inspect_mod_source,
    install_inspected_mod,
    parse_github_source,
    parse_semver,
    resolve_mod_download,
    safe_extract_mod_zip,
    uninstall_user_mod,
    validate_https_url,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
REAL_CATALOG_PATH = REPO_ROOT / "mod-store" / "catalog.json"
REAL_REGISTRY_PATH = REPO_ROOT / "registry" / "mods.json"


# ---------------------------------------------------------------------------
# Test helpers: deterministic ZIP builder & local mock HTTP server
# ---------------------------------------------------------------------------


def _sample_manifest(
    mod_id: str = "demo_mod",
    *,
    version: str = "1.0.0",
    name: str = "Demo Mod",
    permissions: list[str] | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "schema_version": 1,
        "id": mod_id,
        "name": name,
        "version": version,
        "author": "TestAuthor",
        "description": "A test Nebula Mod.",
        "min_nebula_version": "1.2.0",
        "platforms": ["windows", "macos", "linux"],
        "backend": "backend.py",
        "permissions": ["profiles_read"] if permissions is None else permissions,
    }
    if extra:
        data.update(extra)
    return data


SAMPLE_BACKEND_PY = """
class DemoMod:
    def __init__(self, ctx):
        self.ctx = ctx

    def handle_action(self, action, payload):
        return {"ok": True, "action": action, "version": self.ctx.manifest.get("version")}

def create_mod(context):
    return DemoMod(context)
""".strip()


def _build_mod_zip(
    *,
    prefix: str = "demo_mod",
    manifest: dict[str, Any] | None = None,
    backend_code: str | None = SAMPLE_BACKEND_PY,
    extra_files: dict[str, bytes | str] | None = None,
    symlinks: dict[str, str] | None = None,
    compress_type: int = zipfile.ZIP_DEFLATED,
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compress_type) as zf:
        def _p(rel: str) -> str:
            return f"{prefix.rstrip('/')}/{rel}" if prefix else rel

        if manifest is not None:
            zf.writestr(_p("mod.json"), json.dumps(manifest, ensure_ascii=False, indent=2))
        if backend_code is not None:
            backend_name = (manifest or {}).get("backend", "backend.py")
            zf.writestr(_p(backend_name), backend_code)
        for path_str, content in (extra_files or {}).items():
            raw = content.encode("utf-8") if isinstance(content, str) else content
            zf.writestr(path_str, raw)
        for link_path, link_target in (symlinks or {}).items():
            info = zipfile.ZipInfo(link_path)
            info.create_system = 3  # Unix
            info.external_attr = (0o120777 << 16)
            zf.writestr(info, link_target)
    return buf.getvalue()


class _LocalMockHTTPServer:
    """Zero-internet local ThreadingHTTPServer with programmable route handler."""

    def __init__(self, handler_fn):
        self._handler_fn = handler_fn
        self.requests: list[dict[str, Any]] = []
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                req_info = {
                    "method": "GET",
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                }
                outer.requests.append(req_info)
                status, headers, body = outer._handler_fn(req_info)
                self.send_response(status)
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                if isinstance(body, str):
                    body_bytes = body.encode("utf-8")
                else:
                    body_bytes = body or b""
                if "content-length" not in {k.lower() for k in (headers or {})}:
                    self.send_header("Content-Length", str(len(body_bytes)))
                self.end_headers()
                if status != 304 and body_bytes:
                    self.wfile.write(body_bytes)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.host, self.port = self._server.server_address
        self.base_url = f"http://{self.host}:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "_LocalMockHTTPServer":
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3)


class _DummyModHost:
    def get_vault_root(self) -> Path | None:
        return None

    def is_vault_mounted(self) -> bool:
        return False

    def list_profiles_for_mod(self) -> list[dict[str, Any]]:
        return []

    def get_profile_for_mod(self, profile_id: int) -> dict[str, Any] | None:
        return None

    def is_profile_running_for_mod(self, profile_id: int) -> bool:
        return False

    def ensure_profile_gateway_for_mod(self, profile_id: int, *, allow_direct: bool = False) -> dict[str, Any]:
        return {}

    def release_ephemeral_direct_gateway_for_mod(self, profile_id: int) -> None:
        return None

    def launch_profile_for_mod(
        self, profile_id: int, *, start_url: str | None = None, allow_direct: bool = False
    ) -> dict[str, Any]:
        return {}

    def launch_profile_with_cdp_for_mod(
        self, profile_id: int, *, start_url: str = "about:blank", allow_direct: bool = False
    ) -> dict[str, Any]:
        return {}

    def stop_profile_for_mod(self, profile_id: int, *, keep_direct_gateway: bool = False) -> dict[str, Any]:
        return {}


# ---------------------------------------------------------------------------
# 1. Constants, Exceptions & Standalone Import Fallback
# ---------------------------------------------------------------------------


def test_constants_and_exception_hierarchy() -> None:
    assert OFFICIAL_STORE_REPO == "Aetherophas1c/aether-nebula"
    assert (
        OFFICIAL_CATALOG_URL
        == "https://raw.githubusercontent.com/Aetherophas1c/aether-nebula/main/mod-store/catalog.json"
    )
    assert (
        OFFICIAL_REGISTRY_URL
        == "https://raw.githubusercontent.com/Aetherophas1c/aether-nebula/main/registry/mods.json"
    )
    assert MAX_MOD_ARCHIVE_BYTES == 50 * 1024 * 1024
    assert issubclass(ModStoreError, RuntimeError)
    assert issubclass(ModStoreSecurityError, ModStoreError)


def test_standalone_module_import_fallback() -> None:
    """Verify mod_store imports cleanly when PrivateBrowserManager/ is on sys.path."""
    pkg_dir = str(REPO_ROOT / "PrivateBrowserManager")
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "import mod_store; assert mod_store.OFFICIAL_STORE_REPO == 'Aetherophas1c/aether-nebula'",
        ],
        cwd=pkg_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


# ---------------------------------------------------------------------------
# 2. SemVer Helpers
# ---------------------------------------------------------------------------


def test_parse_and_compare_semver() -> None:
    assert parse_semver("1.2.3") == (1, 2, 3, "")
    assert parse_semver("v1.2.3") == (1, 2, 3, "")
    assert parse_semver("V2.4") == (2, 4, 0, "")
    assert parse_semver("1.0.0-alpha.1+build.42") == (1, 0, 0, "alpha.1")

    for bad in ("", "abc", "1", "1.2.x", "v", None):
        with pytest.raises(ValueError):
            parse_semver(bad)  # type: ignore[arg-type]

    assert compare_semver("1.0.0", "1.0.0") == 0
    assert compare_semver("1.0.0+build1", "1.0.0+build2") == 0
    assert compare_semver("1.0.0", "1.0.1") == -1
    assert compare_semver("1.2.0", "1.1.9") == 1
    assert compare_semver("2.0.0", "1.99.99") == 1
    assert compare_semver("1.0.0-alpha", "1.0.0") == -1
    assert compare_semver("1.0.0", "1.0.0-rc.1") == 1
    assert compare_semver("1.0.0-alpha", "1.0.0-alpha.1") == -1
    assert compare_semver("1.0.0-alpha.2", "1.0.0-alpha.10") == -1
    assert compare_semver("1.0.0-1", "1.0.0-alpha") == -1
    assert compare_semver("1.0.0-alpha", "1.0.0-beta") == -1


# ---------------------------------------------------------------------------
# 3. Strict SSRF & URL Safety
# ---------------------------------------------------------------------------


def test_validate_https_url_allows_public_https() -> None:
    url = "https://raw.githubusercontent.com/Aetherophas1c/aether-nebula/main/mod-store/catalog.json"
    assert validate_https_url(url, resolver=lambda _h: ["185.199.108.133"]) == url
    assert (
        validate_https_url("https://140.82.121.4/release.zip")
        == "https://140.82.121.4/release.zip"
    )
    assert (
        validate_https_url("https://[2606:4700::1]/mod.zip")
        == "https://[2606:4700::1]/mod.zip"
    )


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "http://github.com/owner/repo",
        "file:///etc/passwd",
        "ftp://example.com/mod.zip",
        "javascript:alert(1)",
        "gopher://example.com/1",
        "https://user:pass@github.com/owner/repo",
        "https://github.com/a\r\nb",
        "https://github.com/a\x00b",
        "https://localhost/mod.zip",
        "https://sub.localhost/mod.zip",
        "https://printer.local/mod.zip",
        "https://service.internal/mod.zip",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://127.0.0.1/mod.zip",
        "https://127.255.0.1/mod.zip",
        "https://127.1/mod.zip",
        "https://2130706433/mod.zip",
        "https://0x7f000001/mod.zip",
        "https://0177.0.0.1/mod.zip",
        "https://10.0.0.1/mod.zip",
        "https://172.16.5.4/mod.zip",
        "https://192.168.1.1/mod.zip",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.1/mod.zip",
        "https://0.0.0.0/mod.zip",
        "https://224.0.0.1/mod.zip",
        "https://240.0.0.1/mod.zip",
        "https://[::1]/mod.zip",
        "https://[::ffff:127.0.0.1]/mod.zip",
        "https://[fc00::1]/mod.zip",
        "https://[fd12:3456::1]/mod.zip",
        "https://[fe80::1]/mod.zip",
        "https://[fe80::1%25eth0]/mod.zip",
    ],
)
def test_validate_https_url_blocks_ssrf_and_unsafe_schemes(bad_url: str) -> None:
    with pytest.raises(ModStoreSecurityError):
        validate_https_url(bad_url)


def test_validate_https_url_blocks_dns_resolved_private_ips(monkeypatch: pytest.MonkeyPatch) -> None:
    # Injectable resolver returning loopback / private / link-local / dual-homed
    for ips in (
        ["127.0.0.1"],
        ["10.20.30.40"],
        ["169.254.169.254"],
        ["::1"],
        ["fc00::5"],
        ["1.1.1.1", "192.168.0.10"],
        [],
    ):
        with pytest.raises(ModStoreSecurityError):
            validate_https_url("https://evil.example/mod.zip", resolver=lambda _h, ips=ips: ips)

    # Resolver raising an exception fails closed
    def _boom(_host: str):
        raise OSError("dns error")

    with pytest.raises(ModStoreSecurityError):
        validate_https_url("https://evil.example/mod.zip", resolver=_boom)

    # Default socket.getaddrinfo path also blocks resolved private IP
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))],
    )
    with pytest.raises(ModStoreSecurityError):
        validate_https_url("https://rebind.example/mod.zip")


def test_validate_https_url_separate_test_flags() -> None:
    # allow_private alone still enforces https://
    assert validate_https_url("https://127.0.0.1:8443/mod.zip", allow_private=True).startswith("https://")
    with pytest.raises(ModStoreSecurityError):
        validate_https_url("http://127.0.0.1:8080/mod.zip", allow_private=True)

    # allow_http_for_tests alone still blocks private IPs
    assert (
        validate_https_url(
            "http://example.com/mod.zip",
            allow_http_for_tests=True,
            resolver=lambda _h: ["93.184.216.34"],
        )
        == "http://example.com/mod.zip"
    )
    with pytest.raises(ModStoreSecurityError):
        validate_https_url("http://127.0.0.1:8080/mod.zip", allow_http_for_tests=True)

    # Both enabled allows local mock HTTP server, but STILL rejects file:// and ftp://
    assert (
        validate_https_url(
            "http://127.0.0.1:8080/mod.zip",
            allow_private=True,
            allow_http_for_tests=True,
        )
        == "http://127.0.0.1:8080/mod.zip"
    )
    with pytest.raises(ModStoreSecurityError):
        validate_https_url("file:///etc/passwd", allow_private=True, allow_http_for_tests=True)


def test_apply_mirror_prefix() -> None:
    pub_resolver = lambda _h: ["140.82.121.4"]
    raw = "https://github.com/owner/repo/releases/latest/download/mod.zip"
    assert apply_mirror_prefix(raw, "", resolver=pub_resolver) == raw
    assert (
        apply_mirror_prefix(raw, "https://ghproxy.net", resolver=pub_resolver)
        == f"https://ghproxy.net/{raw}"
    )
    assert (
        apply_mirror_prefix(raw, "https://ghproxy.net/", resolver=pub_resolver)
        == f"https://ghproxy.net/{raw}"
    )
    # Never double-prefix
    mirrored = f"https://ghproxy.net/{raw}"
    assert apply_mirror_prefix(mirrored, "https://ghproxy.net/", resolver=pub_resolver) == mirrored

    # Unsafe mirror prefix rejected
    with pytest.raises(ModStoreSecurityError):
        apply_mirror_prefix(raw, "http://ghproxy.net/", resolver=pub_resolver)
    with pytest.raises(ModStoreSecurityError):
        apply_mirror_prefix(raw, "https://127.0.0.1/", resolver=pub_resolver)


# ---------------------------------------------------------------------------
# 4. Catalog Fetcher (ETag, Registry Fallback, Offline Cache) & Annotation
# ---------------------------------------------------------------------------


def test_fetch_store_catalog_etag_and_304_cache(tmp_path: Path) -> None:
    real_catalog_text = REAL_CATALOG_PATH.read_text(encoding="utf-8")
    etag_val = '"catalog-v1-etag"'

    def _handler(req: dict[str, Any]):
        if req["path"] == "/catalog.json":
            if req["headers"].get("if-none-match") == etag_val:
                return 304, {"ETag": etag_val}, b""
            return 200, {"Content-Type": "application/json", "ETag": etag_val}, real_catalog_text
        return 404, {}, b"not found"

    cache_path = tmp_path / "catalog_cache.json"
    with _LocalMockHTTPServer(_handler) as srv:
        first = fetch_store_catalog(
            catalog_url=f"{srv.base_url}/catalog.json",
            registry_url=f"{srv.base_url}/registry.json",
            cache_path=cache_path,
            allow_unsafe_urls=True,
        )
        assert first["source"] == "catalog"
        assert first["from_cache"] is False
        assert first["not_modified"] is False
        assert first["etag"] == etag_val
        assert len(first["mods"]) >= 1
        assert first["mods"][0]["id"] == "ai_login"
        assert cache_path.is_file()

        # Second fetch sends If-None-Match and receives 304
        second = fetch_store_catalog(
            catalog_url=f"{srv.base_url}/catalog.json",
            registry_url=f"{srv.base_url}/registry.json",
            cache_path=cache_path,
            allow_unsafe_urls=True,
        )
        assert second["from_cache"] is True
        assert second["not_modified"] is True
        assert second["stale"] is False
        assert second["mods"][0]["id"] == "ai_login"

        # force_refresh omits If-None-Match and receives fresh 200
        third = fetch_store_catalog(
            catalog_url=f"{srv.base_url}/catalog.json",
            registry_url=f"{srv.base_url}/registry.json",
            cache_path=cache_path,
            force_refresh=True,
            allow_unsafe_urls=True,
        )
        assert third["from_cache"] is False
        assert third["not_modified"] is False
        assert "if-none-match" not in srv.requests[-1]["headers"]


def test_fetch_store_catalog_registry_fallback_and_stale_cache(tmp_path: Path) -> None:
    real_registry_text = REAL_REGISTRY_PATH.read_text(encoding="utf-8")
    state = {"catalog_ok": False, "registry_ok": True}

    def _handler(req: dict[str, Any]):
        if req["path"] == "/catalog.json":
            return 503, {}, b"service unavailable"
        if req["path"] == "/registry.json":
            if state["registry_ok"]:
                return 200, {"Content-Type": "application/json"}, real_registry_text
            return 502, {}, b"bad gateway"
        return 404, {}, b""

    cache_path = tmp_path / "cache.json"
    with _LocalMockHTTPServer(_handler) as srv:
        # Primary fails -> falls back cleanly to registry/mods.json
        res = fetch_store_catalog(
            catalog_url=f"{srv.base_url}/catalog.json",
            registry_url=f"{srv.base_url}/registry.json",
            cache_path=cache_path,
            allow_unsafe_urls=True,
        )
        assert res["source"] == "registry"
        assert res["from_cache"] is False
        assert res["mods"][0]["id"] == "ai_login"
        assert res["mods"][0]["source_url"]  # populated from homepage
        assert res["mods"][0]["tagline"]  # derived cleanly from description
        assert res["mods"][0]["verified"] is True

        # Now both fail -> falls back to stale cache
        state["registry_ok"] = False
        stale = fetch_store_catalog(
            catalog_url=f"{srv.base_url}/catalog.json",
            registry_url=f"{srv.base_url}/registry.json",
            cache_path=cache_path,
            allow_unsafe_urls=True,
        )
        assert stale["from_cache"] is True
        assert stale["stale"] is True
        assert stale["mods"][0]["id"] == "ai_login"

        # Both fail with NO cache -> raises ModStoreError
        with pytest.raises(ModStoreError):
            fetch_store_catalog(
                catalog_url=f"{srv.base_url}/catalog.json",
                registry_url=f"{srv.base_url}/registry.json",
                cache_path=tmp_path / "missing_cache.json",
                allow_unsafe_urls=True,
            )


def test_annotate_catalog_with_installed(tmp_path: Path) -> None:
    user_mods_dir = tmp_path / "user_mods"
    bundled_mods_dir = tmp_path / "bundled_mods"
    user_mods_dir.mkdir()
    bundled_mods_dir.mkdir()

    catalog_mods = [
        {"id": "mod_new", "version": "1.0.0", "bundled": False},
        {"id": "mod_user_same", "version": "1.2.0", "bundled": False},
        {"id": "mod_user_old", "version": "2.0.0", "bundled": False},
        {"id": "ai_login", "version": "1.1.0", "bundled": True},
        {"id": "bundled_old", "version": "1.5.0", "bundled": True},
    ]
    installed_mods = [
        {"id": "mod_user_same", "version": "1.2.0", "mod_dir": (user_mods_dir / "mod_user_same").as_posix()},
        {"id": "mod_user_old", "version": "1.0.0", "mod_dir": (user_mods_dir / "mod_user_old").as_posix()},
        {"id": "ai_login", "version": "1.1.0", "mod_dir": (bundled_mods_dir / "ai_login").as_posix()},
        {"id": "bundled_old", "version": "1.0.0", "mod_dir": (bundled_mods_dir / "bundled_old").as_posix()},
    ]

    annotated = annotate_catalog_with_installed(
        catalog_mods, installed_mods, user_mods_dir=user_mods_dir
    )
    by_id = {item["id"]: item for item in annotated}

    # Ensure caller's input dicts were not mutated
    assert "install_status" not in catalog_mods[0]

    assert by_id["mod_new"]["install_status"] == "not_installed"
    assert by_id["mod_new"]["installed_version"] is None
    assert by_id["mod_new"]["can_update"] is False
    assert by_id["mod_new"]["can_uninstall"] is False

    assert by_id["mod_user_same"]["install_status"] == "installed"
    assert by_id["mod_user_same"]["installed_version"] == "1.2.0"
    assert by_id["mod_user_same"]["can_update"] is False
    assert by_id["mod_user_same"]["can_uninstall"] is True

    assert by_id["mod_user_old"]["install_status"] == "update_available"
    assert by_id["mod_user_old"]["installed_version"] == "1.0.0"
    assert by_id["mod_user_old"]["can_update"] is True
    assert by_id["mod_user_old"]["can_uninstall"] is True

    assert by_id["ai_login"]["install_status"] == "bundled"
    assert by_id["ai_login"]["installed_version"] == "1.1.0"
    assert by_id["ai_login"]["can_update"] is False
    assert by_id["ai_login"]["can_uninstall"] is False

    assert by_id["bundled_old"]["install_status"] == "update_available"
    assert by_id["bundled_old"]["installed_version"] == "1.0.0"
    assert by_id["bundled_old"]["can_update"] is True
    assert by_id["bundled_old"]["can_uninstall"] is False


# ---------------------------------------------------------------------------
# 5. GitHub Source Resolver
# ---------------------------------------------------------------------------


def test_parse_github_source_variants() -> None:
    pub_resolver = lambda _h: ["140.82.121.4"]

    p1 = parse_github_source("alice/cool-mod")
    assert p1["kind"] == "github_repo"
    assert p1["owner"] == "alice"
    assert p1["repo"] == "cool-mod"
    assert p1["is_official"] is False

    p_off = parse_github_source(OFFICIAL_STORE_REPO)
    assert p_off["is_official"] is True

    p2 = parse_github_source("https://github.com/alice/cool-mod.git", resolver=pub_resolver)
    assert p2["kind"] == "github_repo"
    assert p2["repo"] == "cool-mod"

    p3 = parse_github_source("https://github.com/alice/cool-mod/tree/dev", resolver=pub_resolver)
    assert p3["kind"] == "github_repo"
    assert p3["ref"] == "dev"

    p3b = parse_github_source(
        "https://github.com/Aetherophas1c/aether-nebula/tree/main/PrivateBrowserManager/mods/ai_login",
        resolver=pub_resolver,
    )
    assert p3b["ref"] == "main"
    assert p3b["mod_id_hint"] == "ai_login"
    assert p3b["is_official"] is True

    p4 = parse_github_source("https://github.com/alice/cool-mod/releases", resolver=pub_resolver)
    assert p4["kind"] == "github_release"
    assert p4["tag"] is None

    p5 = parse_github_source("https://github.com/alice/cool-mod/releases/latest", resolver=pub_resolver)
    assert p5["kind"] == "github_release"
    assert p5["tag"] is None

    p6 = parse_github_source("https://github.com/alice/cool-mod/releases/tag/v1.4.0", resolver=pub_resolver)
    assert p6["kind"] == "github_release"
    assert p6["tag"] == "v1.4.0"

    p7 = parse_github_source(
        "https://github.com/Aetherophas1c/aether-nebula/releases/latest/download/nebula-mod-ai_login-v1.1.0.zip",
        resolver=pub_resolver,
    )
    assert p7["kind"] == "direct_zip"
    assert p7["is_official"] is True

    p8 = parse_github_source("https://cdn.example.com/mods/nebula-mod-demo.zip", resolver=pub_resolver)
    assert p8["kind"] == "direct_zip"
    assert p8["is_official"] is False

    # Unsafe / invalid sources
    with pytest.raises(ModStoreSecurityError):
        parse_github_source("http://github.com/alice/cool-mod")
    with pytest.raises(ModStoreSecurityError):
        parse_github_source("https://127.0.0.1/nebula-mod-evil.zip")
    with pytest.raises(ModStoreSecurityError):
        parse_github_source("file:///tmp/mod.zip")
    with pytest.raises(ModStoreError):
        parse_github_source("https://github.com/alice/cool-mod/issues/1", resolver=pub_resolver)


def test_resolve_mod_download_direct_release_and_zipball_fallback() -> None:
    def _handler(req: dict[str, Any]):
        p = req["path"]
        if p == "/repos/alice/with-asset/releases/latest":
            payload = {
                "tag_name": "v1.2.0",
                "html_url": "https://github.com/alice/with-asset/releases/tag/v1.2.0",
                "body": "Release notes for v1.2.0",
                "assets": [
                    {
                        "name": "SHA256SUMS.txt",
                        "browser_download_url": f"{srv.base_url}/dl/SHA256SUMS.txt",
                    },
                    {
                        "name": "nebula-mod-demo_mod-v1.2.0.zip",
                        "browser_download_url": f"{srv.base_url}/dl/nebula-mod-demo_mod-v1.2.0.zip",
                    },
                ],
            }
            return 200, {"Content-Type": "application/json"}, json.dumps(payload)

        if p == "/repos/alice/single-zip/releases/tags/v2.0.0":
            payload = {
                "tag_name": "v2.0.0",
                "html_url": "https://github.com/alice/single-zip/releases/tag/v2.0.0",
                "assets": [
                    {
                        "name": "custom-package.zip",
                        "browser_download_url": f"{srv.base_url}/dl/custom-package.zip",
                    }
                ],
            }
            return 200, {"Content-Type": "application/json"}, json.dumps(payload)

        if p == "/repos/alice/no-zip-asset/releases/latest":
            payload = {
                "tag_name": "v1.0.0",
                "html_url": "https://github.com/alice/no-zip-asset/releases/tag/v1.0.0",
                "assets": [
                    {"name": "notes.txt", "browser_download_url": f"{srv.base_url}/dl/notes.txt"}
                ],
            }
            return 200, {"Content-Type": "application/json"}, json.dumps(payload)

        if p == "/repos/alice/no-release/releases/latest":
            return 404, {"Content-Type": "application/json"}, json.dumps({"message": "Not Found"})

        return 404, {}, b""

    with _LocalMockHTTPServer(_handler) as srv:
        # 1. Direct .zip URL (no API call)
        direct = resolve_mod_download(
            f"{srv.base_url}/dl/nebula-mod-demo.zip",
            allow_unsafe_urls=True,
        )
        assert direct["kind"] == "direct_zip"
        assert direct["download_url"] == f"{srv.base_url}/dl/nebula-mod-demo.zip"
        assert len(srv.requests) == 0

        # 2. GitHub repo with nebula-mod-*.zip release asset + GitHub token header
        rel = resolve_mod_download(
            "alice/with-asset",
            github_token="ghp_test_secret_token",
            api_base=srv.base_url,
            allow_unsafe_urls=True,
        )
        assert rel["kind"] == "github_release_asset"
        assert rel["download_url"] == f"{srv.base_url}/dl/nebula-mod-demo_mod-v1.2.0.zip"
        assert rel["tag"] == "v1.2.0"
        assert rel["changelog"] == "Release notes for v1.2.0"
        assert srv.requests[-1]["headers"].get("authorization") == "Bearer ghp_test_secret_token"

        # 3. Specific tag with single generic .zip asset
        tagged = resolve_mod_download(
            "https://github.com/alice/single-zip/releases/tag/v2.0.0",
            api_base=srv.base_url,
            allow_unsafe_urls=True,
        )
        assert tagged["kind"] == "github_release_asset"
        assert tagged["download_url"].endswith("/dl/custom-package.zip")

        # 4. Release 200 with no .zip assets -> zipball fallback
        no_zip = resolve_mod_download(
            "alice/no-zip-asset",
            api_base=srv.base_url,
            allow_unsafe_urls=True,
        )
        assert no_zip["kind"] == "github_zipball"
        assert no_zip["download_url"] == f"{srv.base_url}/repos/alice/no-zip-asset/zipball/v1.0.0"

        # 5. 404 (no releases) -> default branch zipball fallback
        no_rel = resolve_mod_download(
            "alice/no-release",
            api_base=srv.base_url,
            allow_unsafe_urls=True,
        )
        assert no_rel["kind"] == "github_zipball"
        assert no_rel["download_url"] == f"{srv.base_url}/repos/alice/no-release/zipball"

        # 6. Branch /tree/<branch> -> branch zipball directly
        branch = resolve_mod_download(
            "https://github.com/alice/no-release/tree/dev",
            api_base=srv.base_url,
            allow_unsafe_urls=True,
        )
        assert branch["kind"] == "github_zipball"
        assert branch["download_url"] == f"{srv.base_url}/repos/alice/no-release/zipball/dev"


# ---------------------------------------------------------------------------
# 6. Safe Archive Inspection & Extraction (Security + Layouts + Manifest)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "evil_path",
    [
        "../escape.py",
        "demo_mod/../../escape.py",
        "demo_mod\\..\\..\\escape.py",
        "/etc/passwd",
        "\\Windows\\System32\\evil.dll",
        "C:\\evil.py",
        "C:evil.py",
    ],
)
def test_archive_rejects_zip_slip(evil_path: str, tmp_path: Path) -> None:
    archive = _build_mod_zip(
        prefix="demo_mod",
        manifest=_sample_manifest(),
        extra_files={evil_path: "pwned"},
    )
    with pytest.raises(ModStoreSecurityError):
        inspect_mod_archive_bytes(archive)
    with pytest.raises(ModStoreSecurityError):
        safe_extract_mod_zip(archive, tmp_path / "out")


def test_archive_rejects_raw_null_byte_filenames(tmp_path: Path) -> None:
    # Direct path validator rejects null bytes
    with pytest.raises(ModStoreSecurityError):
        mod_store._normalize_and_validate_zip_path("demo_mod/null\x00byte.py")

    # Crafted raw ZIP containing a literal 0x00 byte in LFH/CD filename (defeating stdlib ZipInfo truncation)
    base_archive = _build_mod_zip(
        prefix="demo_mod",
        manifest=_sample_manifest(),
        extra_files={"demo_mod/nullXbyte.py": "pwned"},
    )
    raw_null_archive = base_archive.replace(b"nullXbyte.py", b"null\x00byte.py")
    with pytest.raises(ModStoreSecurityError):
        inspect_mod_archive_bytes(raw_null_archive)
    with pytest.raises(ModStoreSecurityError):
        safe_extract_mod_zip(raw_null_archive, tmp_path / "out")


def test_archive_rejects_symlinks(tmp_path: Path) -> None:
    archive = _build_mod_zip(
        prefix="demo_mod",
        manifest=_sample_manifest(),
        symlinks={"demo_mod/evil_link": "/etc/passwd"},
    )
    with pytest.raises(ModStoreSecurityError):
        inspect_mod_archive_bytes(archive)
    with pytest.raises(ModStoreSecurityError):
        safe_extract_mod_zip(archive, tmp_path / "out")


def test_archive_rejects_zip_bomb(tmp_path: Path) -> None:
    # 512 KiB of zeroes compresses to < 1 KiB, exceeding a tight 64 KiB max_bytes budget
    archive = _build_mod_zip(
        prefix="demo_mod",
        manifest=_sample_manifest(),
        extra_files={"demo_mod/bomb.bin": b"\x00" * (512 * 1024)},
    )
    assert len(archive) < 16 * 1024  # tiny compressed archive
    with pytest.raises(ModStoreSecurityError):
        inspect_mod_archive_bytes(archive, max_bytes=64 * 1024)
    with pytest.raises(ModStoreSecurityError):
        safe_extract_mod_zip(archive, tmp_path / "out", max_bytes=64 * 1024)


def test_archive_locates_all_layouts_and_ignores_template(tmp_path: Path) -> None:
    manifest = _sample_manifest("alpha_mod", version="1.3.0")

    # Case A: <mod_id>/mod.json
    zip_a = _build_mod_zip(prefix="alpha_mod", manifest=manifest)
    res_a = inspect_mod_archive_bytes(zip_a)
    assert res_a["id"] == "alpha_mod"
    assert res_a["archive_prefix"] == "alpha_mod"

    # Case B: mod.json at ZIP root
    zip_b = _build_mod_zip(prefix="", manifest=manifest)
    res_b = inspect_mod_archive_bytes(zip_b)
    assert res_b["id"] == "alpha_mod"
    assert res_b["archive_prefix"] == ""

    # Case C1: <repo>-<sha>/mod.json
    zip_c1 = _build_mod_zip(prefix="my-mod-repo-a1b2c3d", manifest=manifest)
    res_c1 = inspect_mod_archive_bytes(zip_c1)
    assert res_c1["id"] == "alpha_mod"
    assert res_c1["archive_prefix"] == "my-mod-repo-a1b2c3d"

    # Case C2: <repo>-<sha>/mods/<mod_id>/mod.json (with _template ignored!)
    zip_c2 = _build_mod_zip(
        prefix="community-repo-deadbeef/mods/alpha_mod",
        manifest=manifest,
        extra_files={
            "community-repo-deadbeef/mods/_template/mod.json": json.dumps(_sample_manifest("template_mod")),
            "community-repo-deadbeef/mods/_template/backend.py": SAMPLE_BACKEND_PY,
        },
    )
    res_c2 = inspect_mod_archive_bytes(zip_c2)
    assert res_c2["id"] == "alpha_mod"
    assert res_c2["archive_prefix"] == "community-repo-deadbeef/mods/alpha_mod"

    # Case C3: <repo>-<sha>/PrivateBrowserManager/mods/<mod_id>/mod.json (with _template ignored!)
    zip_c3 = _build_mod_zip(
        prefix="aether-nebula-123456/PrivateBrowserManager/mods/alpha_mod",
        manifest=manifest,
        extra_files={
            "aether-nebula-123456/PrivateBrowserManager/mods/_template/mod.json": json.dumps(
                _sample_manifest("tpl_sample")
            ),
            "aether-nebula-123456/PrivateBrowserManager/mods/alpha_mod/__pycache__/x.pyc": b"junk",
            "aether-nebula-123456/PrivateBrowserManager/mods/alpha_mod/assets/icon.txt": "svg",
        },
    )
    res_c3 = inspect_mod_archive_bytes(zip_c3)
    assert res_c3["id"] == "alpha_mod"
    dest = tmp_path / "extracted_c3"
    ext = safe_extract_mod_zip(zip_c3, dest)
    assert (dest / "mod.json").is_file()
    assert (dest / "backend.py").is_file()
    assert (dest / "assets" / "icon.txt").read_text(encoding="utf-8") == "svg"
    assert not (dest / "__pycache__").exists()
    assert ext["id"] == "alpha_mod"


def test_archive_multi_mod_disambiguation() -> None:
    m1 = _sample_manifest("mod_one")
    m2 = _sample_manifest("mod_two")
    zip_multi = _build_mod_zip(
        prefix="repo-abc/mods/mod_one",
        manifest=m1,
        extra_files={
            "repo-abc/mods/mod_two/mod.json": json.dumps(m2),
            "repo-abc/mods/mod_two/backend.py": SAMPLE_BACKEND_PY,
        },
    )
    with pytest.raises(ModStoreError, match="mod_one.*mod_two"):
        inspect_mod_archive_bytes(zip_multi)

    picked = inspect_mod_archive_bytes(zip_multi, mod_id_hint="mod_two")
    assert picked["id"] == "mod_two"
    assert picked["archive_prefix"] == "repo-abc/mods/mod_two"


def test_archive_manifest_validation_rejects_invalid_manifests() -> None:
    # Bad schema_version (including bool True!)
    for bad_schema in (2, "1", True, None):
        m = _sample_manifest(extra={"schema_version": bad_schema})
        with pytest.raises(ModStoreError):
            inspect_mod_archive_bytes(_build_mod_zip(manifest=m))

    # Bad Mod ID
    for bad_id in ("BadUpper", "_leading", "../evil", "a" * 33, ""):
        m = _sample_manifest(bad_id)
        with pytest.raises(ModStoreError):
            inspect_mod_archive_bytes(_build_mod_zip(manifest=m))

    # Unknown permission
    m_perm = _sample_manifest(permissions=["profiles_read", "root_shell"])
    with pytest.raises(ModStoreError):
        inspect_mod_archive_bytes(_build_mod_zip(manifest=m_perm))

    # Missing backend file
    m_noback = _sample_manifest()
    with pytest.raises(ModStoreError):
        inspect_mod_archive_bytes(_build_mod_zip(manifest=m_noback, backend_code=None))

    # Invalid version
    m_ver = _sample_manifest(version="not-semver")
    with pytest.raises(ModStoreError):
        inspect_mod_archive_bytes(_build_mod_zip(manifest=m_ver))

    # Missing declared UI file
    m_ui = _sample_manifest(extra={"ui": {"entry": "panel.html"}})
    with pytest.raises(ModStoreError):
        inspect_mod_archive_bytes(_build_mod_zip(manifest=m_ui))


# ---------------------------------------------------------------------------
# 7. Two-phase Inspect -> Install, SHA-256 Enforcement, Uninstall & Service E2E
# ---------------------------------------------------------------------------


def test_inspect_install_upgrade_uninstall_and_modmanager_e2e(tmp_path: Path) -> None:
    zip_v1 = _build_mod_zip(
        prefix="demo_mod",
        manifest=_sample_manifest("demo_mod", version="1.0.0"),
    )
    sha_v1 = hashlib.sha256(zip_v1).hexdigest()

    zip_v2 = _build_mod_zip(
        prefix="demo_mod",
        manifest=_sample_manifest("demo_mod", version="2.0.0"),
    )
    sha_v2 = hashlib.sha256(zip_v2).hexdigest()

    def _handler(req: dict[str, Any]):
        if req["path"] == "/dl/nebula-mod-demo_mod-v1.0.0.zip":
            return 200, {"Content-Type": "application/zip"}, zip_v1
        if req["path"] == "/dl/nebula-mod-demo_mod-v2.0.0.zip":
            return 200, {"Content-Type": "application/zip"}, zip_v2
        if req["path"] == "/redirect-to-file.zip":
            return 302, {"Location": "file:///etc/passwd"}, b""
        return 404, {}, b""

    user_mods_dir = tmp_path / "mods"
    staging_dir = tmp_path / "staging"
    vault_mod_data = tmp_path / "vault" / "mods" / "demo_mod"
    vault_mod_data.mkdir(parents=True)
    (vault_mod_data / "accounts.db").write_text("precious-user-data", encoding="utf-8")

    with _LocalMockHTTPServer(_handler) as srv:
        # 1. SHA-256 mismatch raises ModStoreSecurityError immediately
        with pytest.raises(ModStoreSecurityError):
            inspect_mod_source(
                f"{srv.base_url}/dl/nebula-mod-demo_mod-v1.0.0.zip",
                staging_dir=staging_dir,
                expected_sha256="0" * 64,
                is_official=True,
                allow_unsafe_urls=True,
            )
        assert list(staging_dir.glob("*")) == []  # nothing staged on mismatch

        # 2. Redirect to file:// is blocked even in test mode
        with pytest.raises(ModStoreSecurityError):
            inspect_mod_source(
                f"{srv.base_url}/redirect-to-file.zip",
                staging_dir=staging_dir,
                allow_unsafe_urls=True,
            )

        # 3. Valid inspect with matching SHA-256
        preview = inspect_mod_source(
            f"{srv.base_url}/dl/nebula-mod-demo_mod-v1.0.0.zip",
            staging_dir=staging_dir,
            expected_sha256=sha_v1,
            is_official=True,
            changelog="Initial v1.0.0",
            allow_unsafe_urls=True,
        )
        expected_keys = {
            "inspect_token",
            "id",
            "name",
            "version",
            "author",
            "description",
            "min_nebula_version",
            "platforms",
            "permissions",
            "sha256",
            "expected_sha256",
            "sha256_verified",
            "is_official",
            "source_url",
            "download_url",
            "size_bytes",
            "warnings",
            "changelog",
        }
        assert expected_keys.issubset(preview.keys())
        assert preview["id"] == "demo_mod"
        assert preview["version"] == "1.0.0"
        assert preview["sha256"] == sha_v1
        assert preview["sha256_verified"] is True
        assert preview["is_official"] is True
        assert preview["warnings"] == []
        assert preview["changelog"] == "Initial v1.0.0"

        # 4. Install inspected Mod atomically
        installed = install_inspected_mod(
            preview["inspect_token"],
            user_mods_dir,
            staging_dir=staging_dir,
        )
        assert installed["id"] == "demo_mod"
        assert installed["version"] == "1.0.0"
        assert installed["updated"] is False
        mod_dir = user_mods_dir / "demo_mod"
        assert (mod_dir / "mod.json").is_file()
        assert (mod_dir / "backend.py").is_file()
        meta = json.loads((mod_dir / INSTALL_META_FILENAME).read_text(encoding="utf-8"))
        assert meta["sha256"] == sha_v1
        assert meta["is_official"] is True
        assert meta["source_url"] == f"{srv.base_url}/dl/nebula-mod-demo_mod-v1.0.0.zip"
        assert meta["installed_at"]
        # Staging token consumed (single-use)
        assert list(staging_dir.glob("*")) == []
        with pytest.raises(ModStoreError):
            install_inspected_mod(preview["inspect_token"], user_mods_dir, staging_dir=staging_dir)

        # 5. Verify installed Mod loads & runs cleanly inside real ModManager!
        mgr = ModManager(
            search_dirs=[user_mods_dir],
            host=_DummyModHost(),
            app_version="1.4.0",
            host_os="linux",
        )
        assert mgr.count_loaded() == 1
        assert mgr.invoke("demo_mod", "ping", {})["version"] == "1.0.0"

        # 6. Upgrade v1.0.0 -> v2.0.0 cleanly via atomic swap
        preview_v2 = inspect_mod_source(
            f"{srv.base_url}/dl/nebula-mod-demo_mod-v2.0.0.zip",
            staging_dir=staging_dir,
            expected_sha256=sha_v2,
            is_official=False,
            allow_unsafe_urls=True,
        )
        assert preview_v2["warnings"]  # third-party warning present
        upgraded = install_inspected_mod(
            preview_v2["inspect_token"],
            user_mods_dir,
            staging_dir=staging_dir,
        )
        assert upgraded["updated"] is True
        assert upgraded["version"] == "2.0.0"
        # No leftover staging/backup directories inside user_mods_dir
        assert [p.name for p in user_mods_dir.iterdir()] == ["demo_mod"]
        mgr.discover_and_load()
        assert mgr.invoke("demo_mod", "ping", {})["version"] == "2.0.0"

        # 7. Uninstall removes ONLY user Mod dir, leaving Vault data intact
        removed = uninstall_user_mod("demo_mod", user_mods_dir)
        assert removed["uninstalled"] is True
        assert not mod_dir.exists()
        assert (vault_mod_data / "accounts.db").read_text(encoding="utf-8") == "precious-user-data"


def test_uninstall_user_mod_security_guards(tmp_path: Path) -> None:
    user_mods = tmp_path / "mods"
    outside = tmp_path / "outside_important"
    user_mods.mkdir()
    outside.mkdir()
    (outside / "keep.txt").write_text("do not delete", encoding="utf-8")

    # Symlink escape attempt
    link_mod = user_mods / "evil_link"
    link_mod.symlink_to(outside)
    with pytest.raises(ModStoreSecurityError):
        uninstall_user_mod("evil_link", user_mods)
    assert (outside / "keep.txt").is_file()

    # Invalid / traversal Mod IDs
    for bad_id in ("../outside_important", "_template", "a/b", "BadID", "", "."):
        with pytest.raises(ModStoreSecurityError):
            uninstall_user_mod(bad_id, user_mods)

    # Non-existent / bundled-only mod
    with pytest.raises(ModStoreError):
        uninstall_user_mod("nonexistent_mod", user_mods)


def test_install_detects_staged_zip_tampering(tmp_path: Path) -> None:
    archive = _build_mod_zip(prefix="demo_mod", manifest=_sample_manifest())

    def _handler(req: dict[str, Any]):
        return 200, {"Content-Type": "application/zip"}, archive

    staging_dir = tmp_path / "staging"
    with _LocalMockHTTPServer(_handler) as srv:
        preview = inspect_mod_source(
            f"{srv.base_url}/demo.zip",
            staging_dir=staging_dir,
            allow_unsafe_urls=True,
        )
        token = preview["inspect_token"]
        # Tamper with staged zip on disk before install
        (staging_dir / f"{token}.zip").write_bytes(b"tampered-bytes")
        with pytest.raises(ModStoreSecurityError):
            install_inspected_mod(token, tmp_path / "mods", staging_dir=staging_dir)


def test_mod_store_service_ttl_and_full_workflow(tmp_path: Path) -> None:
    archive = _build_mod_zip(prefix="demo_mod", manifest=_sample_manifest("demo_mod", version="1.1.0"))
    sha = hashlib.sha256(archive).hexdigest()

    fake_now = [1000.0]

    def _clock() -> float:
        return fake_now[0]

    def _handler(req: dict[str, Any]):
        if req["path"] == "/catalog.json":
            catalog = {
                "schema_version": 1,
                "store_name": "Test Store",
                "updated_at": "2026-12-03",
                "mods": [
                    {
                        "id": "demo_mod",
                        "name": "Demo Mod",
                        "version": "1.1.0",
                        "author": "TestAuthor",
                        "description": "Demo",
                        "official": True,
                        "bundled": False,
                        "platforms": ["windows", "macos", "linux"],
                        "permissions": ["profiles_read"],
                        "download_url": f"{srv.base_url}/dl/nebula-mod-demo_mod-v1.1.0.zip",
                        "sha256": sha,
                        "changelog": "v1.1.0 release",
                    }
                ],
            }
            return 200, {"Content-Type": "application/json", "ETag": '"v1"'}, json.dumps(catalog)
        if req["path"] == "/dl/nebula-mod-demo_mod-v1.1.0.zip":
            return 200, {"Content-Type": "application/zip"}, archive
        return 404, {}, b""

    with _LocalMockHTTPServer(_handler) as srv:
        svc = ModStoreService(
            user_mods_dir=tmp_path / "mods",
            catalog_url=f"{srv.base_url}/catalog.json",
            registry_url=f"{srv.base_url}/registry.json",
            api_base=srv.base_url,
            staging_ttl_seconds=60.0,
            allow_unsafe_urls=True,
            clock=_clock,
        )

        # 1. Fetch annotated catalog
        cat = svc.get_catalog(installed_mods=[])
        assert cat["mods"][0]["id"] == "demo_mod"
        assert cat["mods"][0]["install_status"] == "not_installed"

        # 2. Inspect by cached catalog Mod ID -> expires after TTL
        p_expired = svc.inspect_source("demo_mod")
        assert p_expired["sha256_verified"] is True
        assert p_expired["is_official"] is True
        fake_now[0] += 120.0  # advance past 60s TTL
        with pytest.raises(ModStoreError):
            svc.install_confirmed(p_expired["inspect_token"])
        assert list(svc.staging_dir.glob("*")) == []

        # 3. Inspect again and install before TTL
        p_ok = svc.inspect_source("demo_mod")
        installed = svc.install_confirmed(p_ok["inspect_token"])
        assert installed["id"] == "demo_mod"
        assert "demo_mod" in svc.list_installed_meta()

        # 4. Catalog now shows installed & uninstallable
        cat_after = svc.get_catalog(
            installed_mods=[
                {
                    "id": "demo_mod",
                    "version": "1.1.0",
                    "mod_dir": (tmp_path / "mods" / "demo_mod").as_posix(),
                }
            ]
        )
        assert cat_after["mods"][0]["install_status"] == "installed"
        assert cat_after["mods"][0]["can_uninstall"] is True

        # 5. Uninstall via service
        un = svc.uninstall_mod("demo_mod")
        assert un["uninstalled"] is True
        assert svc.list_installed_meta() == {}


def test_cross_origin_redirect_strips_authorization_header(tmp_path: Path) -> None:
    archive = _build_mod_zip(prefix="demo_mod", manifest=_sample_manifest())

    def _cdn_handler(req: dict[str, Any]):
        return 200, {"Content-Type": "application/zip"}, archive

    with _LocalMockHTTPServer(_cdn_handler) as cdn_srv:
        def _api_handler(req: dict[str, Any]):
            if req["path"] == "/repos/alice/private-mod/releases/latest":
                return 404, {}, b""
            if req["path"] == "/repos/alice/private-mod/zipball":
                return 302, {"Location": f"{cdn_srv.base_url}/blob/mod.zip"}, b""
            return 404, {}, b""

        with _LocalMockHTTPServer(_api_handler) as api_srv:
            preview = inspect_mod_source(
                "alice/private-mod",
                staging_dir=tmp_path / "staging",
                github_token="ghp_top_secret",
                api_base=api_srv.base_url,
                allow_unsafe_urls=True,
            )
            assert preview["id"] == "demo_mod"
            # API host received Authorization token
            assert api_srv.requests[-1]["headers"].get("authorization") == "Bearer ghp_top_secret"
            # Cross-origin CDN host MUST NOT receive Authorization token
            assert "authorization" not in cdn_srv.requests[-1]["headers"]

