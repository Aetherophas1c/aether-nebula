"""Offline unit & integration tests for PrivateBrowserManager.updater.

All network tests run exclusively against local loopback (127.0.0.1) mock HTTP
servers — ZERO external internet calls are made.
"""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import threading
import time
from typing import Any
from unittest.mock import patch

import pytest

from PrivateBrowserManager.updater import (
    DEFAULT_CHECK_COOLDOWN_SECONDS,
    DEFAULT_UPDATE_REPO,
    SemVer,
    UpdateChecksumError,
    UpdateManager,
    UpdaterError,
    apply_mirror_prefix,
    build_install_plan,
    compare_semver,
    compute_file_sha256,
    detect_platform_arch,
    is_newer_version,
    match_release_asset,
    parse_semver,
    parse_sha256sums_text,
    resolve_asset_sha256,
    verify_file_sha256,
)


# ----------------------------------------------------------------------
# Local Loopback Mock GitHub Release & Download Server (Zero Internet)
# ----------------------------------------------------------------------


class _LocalMockGitHubServer:
    """In-process loopback HTTP server simulating GitHub Releases, redirects,
    slow streaming downloads, and third-party mirror prefixes."""

    def __init__(self) -> None:
        self.routes: dict[str, dict[str, Any]] = {}
        self.requests_log: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self.slow_chunk_gate = threading.Event()
        self.slow_started = threading.Event()

        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:
                path = self.path
                req_headers = {k.lower(): v for k, v in self.headers.items()}
                with outer._lock:
                    outer.requests_log.append({"path": path, "headers": req_headers})
                    route = outer.routes.get(path)

                if route is None and path.startswith("/mirror/"):
                    # Mirror prefix wraps the full target URL: /mirror/http://127.0.0.1:PORT/downloads/...
                    embedded = path[len("/mirror/") :]
                    if "://" in embedded:
                        idx = embedded.find("/", embedded.find("://") + 3)
                        inner_path = embedded[idx:] if idx != -1 else "/"
                    else:
                        inner_path = embedded
                    with outer._lock:
                        route = outer.routes.get(inner_path)

                if route is None:
                    body = json.dumps({"message": "Not Found"}).encode("utf-8")
                    self.send_response(404)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if route.get("slow_stream"):
                    chunks: list[bytes] = route["chunks"]
                    total = sum(len(c) for c in chunks)
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(total))
                    self.end_headers()
                    try:
                        self.wfile.write(chunks[0])
                        self.wfile.flush()
                        outer.slow_started.set()
                        # Wait until test either releases gate or cancels download
                        for chunk in chunks[1:]:
                            if not outer.slow_chunk_gate.wait(timeout=3.0):
                                break
                            self.wfile.write(chunk)
                            self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        pass
                    return

                status = int(route.get("status", 200))
                extra_headers = route.get("headers") or {}
                if "json" in route:
                    body = json.dumps(route["json"]).encode("utf-8")
                    ctype = "application/json"
                elif "text" in route:
                    body = str(route["text"]).encode("utf-8")
                    ctype = "text/plain; charset=utf-8"
                else:
                    body = bytes(route.get("body", b""))
                    ctype = "application/octet-stream"

                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                for hk, hv in extra_headers.items():
                    self.send_header(hk, hv)
                self.end_headers()
                if body:
                    self.wfile.write(body)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        )
        self._thread.start()

    def set_route(self, path: str, **spec: Any) -> None:
        with self._lock:
            self.routes[path] = spec

    def clear_log(self) -> None:
        with self._lock:
            self.requests_log.clear()

    def get_log(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self.requests_log)

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


@pytest.fixture()
def mock_server() -> _LocalMockGitHubServer:
    srv = _LocalMockGitHubServer()
    try:
        yield srv
    finally:
        srv.slow_chunk_gate.set()
        srv.close()


# ----------------------------------------------------------------------
# 1. Constants & Exception Hierarchy
# ----------------------------------------------------------------------


def test_constants_and_exceptions() -> None:
    assert DEFAULT_UPDATE_REPO == "Aetherophas1c/aether-nebula"
    assert DEFAULT_CHECK_COOLDOWN_SECONDS == 6 * 3600
    assert issubclass(UpdaterError, RuntimeError)
    assert issubclass(UpdateChecksumError, UpdaterError)


# ----------------------------------------------------------------------
# 2. Strict SemVer Parsing & Comparison
# ----------------------------------------------------------------------


def test_semver_parsing_comparison_and_prerelease_precedence() -> None:
    assert parse_semver("v1.4.1") == parse_semver("1.4.1")
    assert parse_semver("V1.4.1") == SemVer(1, 4, 1, ())
    assert str(parse_semver("v1.4.1-rc.1+build.42")) == "1.4.1-rc.1"

    # Build metadata must be ignored for precedence
    assert compare_semver("1.4.1+build.1", "1.4.1+build.99") == 0
    assert compare_semver("v1.4.1", "1.4.1") == 0

    # Patch, minor, major stable upgrades MUST all return True
    assert is_newer_version("1.4.1", "1.4.0") is True
    assert is_newer_version("v1.4.1", "1.4.0") is True
    assert is_newer_version("1.5.0", "1.4.9") is True
    assert is_newer_version("2.0.0", "1.9.9") is True

    # Equal and downgrade must return False
    assert is_newer_version("1.4.0", "1.4.0") is False
    assert is_newer_version("1.4.0", "1.4.1") is False
    assert is_newer_version("1.4.1-rc.1", "1.4.1") is False

    # Pre-release precedence chain per SemVer 2.0.0 §11
    ordered = [
        "1.4.0",
        "1.4.1-1",
        "1.4.1-alpha",
        "1.4.1-alpha.1",
        "1.4.1-alpha.2",
        "1.4.1-alpha.10",
        "1.4.1-beta",
        "1.4.1-rc.1",
        "1.4.1",
        "1.4.2",
        "1.5.0",
        "2.0.0",
    ]
    for i in range(len(ordered) - 1):
        low, high = ordered[i], ordered[i + 1]
        assert compare_semver(low, high) == -1
        assert compare_semver(high, low) == 1
        assert is_newer_version(high, low) is True
        assert is_newer_version(low, high) is False
        assert parse_semver(low) < parse_semver(high)
        assert parse_semver(high) > parse_semver(low)


@pytest.mark.parametrize(
    "bad_version",
    [
        "",
        "   ",
        "1.4",
        "1.4.1.0",
        "vv1.4.1",
        "kernel-158.0.8127.36-v158",
        "v1.4.1-",
        "v1.4.1-rc..1",
        "01.4.0",
        "1.04.0",
        "1.4.0-01",
    ],
)
def test_semver_rejects_invalid_strings(bad_version: str) -> None:
    with pytest.raises(ValueError):
        parse_semver(bad_version)


# ----------------------------------------------------------------------
# 3. Platform Normalization & Release Asset Matching
# ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("plat", "mach", "expected"),
    [
        ("win32", "AMD64", ("windows", "x64")),
        ("win32", "x86_64", ("windows", "x64")),
        ("win32", "ARM64", ("windows", "arm64")),
        ("darwin", "arm64", ("macos", "arm64")),
        ("darwin", "x86_64", ("macos", "x64")),
        ("linux", "x86_64", ("linux", "x64")),
        ("linux", "aarch64", ("linux", "arm64")),
    ],
)
def test_detect_platform_arch_normalization(
    plat: str,
    mach: str,
    expected: tuple[str, str],
) -> None:
    assert detect_platform_arch(platform_name=plat, machine=mach) == expected


def test_detect_platform_arch_rejects_unsupported() -> None:
    with pytest.raises(UpdaterError):
        detect_platform_arch(platform_name="solaris", machine="x86_64")
    with pytest.raises(UpdaterError):
        detect_platform_arch(platform_name="linux", machine="mips64")


def test_detect_platform_arch_macos_rosetta_proc_translated_and_fallback() -> None:
    class _Proc:
        def __init__(self, returncode: int, stdout: str) -> None:
            self.returncode = returncode
            self.stdout = stdout

    # 1. Apple Silicon running x86_64 Python under Rosetta 2 (sysctl.proc_translated == 1) -> arm64
    calls: list[list[str]] = []

    def _fake_rosetta(cmd: list[str], **kwargs: Any) -> _Proc:
        calls.append(list(cmd))
        if cmd[-1] == "sysctl.proc_translated":
            return _Proc(0, "1\n")
        return _Proc(0, "0\n")

    with (
        patch("PrivateBrowserManager.updater.sys.platform", "darwin"),
        patch("PrivateBrowserManager.updater.platform.machine", return_value="x86_64"),
        patch("PrivateBrowserManager.updater.subprocess.run", side_effect=_fake_rosetta),
    ):
        assert detect_platform_arch() == ("macos", "arm64")
    assert calls == [["sysctl", "-n", "sysctl.proc_translated"]]

    # 2. Fallback to hw.optional.arm64 == 1 when proc_translated returns 0/error -> arm64
    calls.clear()

    def _fake_hw_arm64(cmd: list[str], **kwargs: Any) -> _Proc:
        calls.append(list(cmd))
        if cmd[-1] == "sysctl.proc_translated":
            return _Proc(1, "")
        if cmd[-1] == "hw.optional.arm64":
            return _Proc(0, "1\n")
        return _Proc(1, "")

    with (
        patch("PrivateBrowserManager.updater.sys.platform", "darwin"),
        patch("PrivateBrowserManager.updater.platform.machine", return_value="x86_64"),
        patch("PrivateBrowserManager.updater.subprocess.run", side_effect=_fake_hw_arm64),
    ):
        assert detect_platform_arch() == ("macos", "arm64")
    assert calls == [
        ["sysctl", "-n", "sysctl.proc_translated"],
        ["sysctl", "-n", "hw.optional.arm64"],
    ]

    # 3. Genuine Intel Mac (both sysctls return 0 or fail) -> x64
    with (
        patch("PrivateBrowserManager.updater.sys.platform", "darwin"),
        patch("PrivateBrowserManager.updater.platform.machine", return_value="x86_64"),
        patch("PrivateBrowserManager.updater.subprocess.run", return_value=_Proc(0, "0\n")),
    ):
        assert detect_platform_arch() == ("macos", "x64")

    # 4. sysctl absent / raises OSError -> gracefully stays x64
    with (
        patch("PrivateBrowserManager.updater.sys.platform", "darwin"),
        patch("PrivateBrowserManager.updater.platform.machine", return_value="x86_64"),
        patch("PrivateBrowserManager.updater.subprocess.run", side_effect=FileNotFoundError("sysctl")),
    ):
        assert detect_platform_arch() == ("macos", "x64")

    # 5. Native arm64 macOS or non-macOS x86_64 NEVER invokes sysctl
    with (
        patch("PrivateBrowserManager.updater.sys.platform", "darwin"),
        patch("PrivateBrowserManager.updater.platform.machine", return_value="arm64"),
        patch("PrivateBrowserManager.updater.subprocess.run") as mock_run,
    ):
        assert detect_platform_arch() == ("macos", "arm64")
        mock_run.assert_not_called()

    with (
        patch("PrivateBrowserManager.updater.sys.platform", "linux"),
        patch("PrivateBrowserManager.updater.platform.machine", return_value="x86_64"),
        patch("PrivateBrowserManager.updater.subprocess.run") as mock_run,
    ):
        assert detect_platform_arch() == ("linux", "x64")
        mock_run.assert_not_called()


def _mk_asset(name: str, digest: str | None = None) -> dict[str, Any]:
    item: dict[str, Any] = {
        "name": name,
        "size": 1024,
        "browser_download_url": f"https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.1/{name}",
    }
    if digest is not None:
        item["digest"] = digest
    return item


def test_match_release_asset_windows_priorities_and_ignores() -> None:
    ignored_noise = [
        _mk_asset("SHA256SUMS.txt"),
        _mk_asset("Aether-Nebula-Setup-1.4.1-x64.exe.sha256"),
        _mk_asset("nebula-mod-ai_login-1.4.1-win-x64.zip"),
        _mk_asset("fingerprint-chromium-158.0.8127.36-win-x64-portable.zip"),
        _mk_asset("Nebula.exe"),
        _mk_asset("Aether-Nebula-v1.4.1-macos-arm64.dmg"),
        _mk_asset("Aether-Nebula-v1.4.1-linux-x64.tar.gz"),
    ]

    # Windows x64: Setup-x64.exe > archless Setup.exe > portable zip
    full_win = ignored_noise + [
        _mk_asset("Aether-Nebula-v1.4.1-win-x64-portable.zip"),
        _mk_asset("Aether-Nebula-Setup-1.4.1-arm64.exe"),
        _mk_asset("Aether-Nebula-Setup-1.4.1.exe"),
        _mk_asset("Aether-Nebula-Setup-1.4.1-x64.exe"),
    ]
    assert match_release_asset(full_win, "windows", "x64")["name"] == "Aether-Nebula-Setup-1.4.1-x64.exe"

    # Windows x64 accepts archless Setup-<ver>.exe when no -x64.exe exists
    legacy_x64 = ignored_noise + [
        _mk_asset("Aether-Nebula-v1.4.1-win-x64-portable.zip"),
        _mk_asset("Aether-Nebula-Setup-1.4.1-arm64.exe"),
        _mk_asset("Aether-Nebula-Setup-1.4.1.exe"),
    ]
    assert match_release_asset(legacy_x64, "windows", "x64")["name"] == "Aether-Nebula-Setup-1.4.1.exe"

    # Windows x64 falls back to portable zip if only arm64 Setup exists
    zip_only_x64 = ignored_noise + [
        _mk_asset("Aether-Nebula-Setup-1.4.1-arm64.exe"),
        _mk_asset("Aether-Nebula-v1.4.1-win-x64-portable.zip"),
    ]
    assert match_release_asset(zip_only_x64, "windows", "x64")["name"] == "Aether-Nebula-v1.4.1-win-x64-portable.zip"

    # Windows arm64 MUST NOT match archless Setup.exe or x64 Setup.exe
    assert match_release_asset(full_win, "windows", "arm64")["name"] == "Aether-Nebula-Setup-1.4.1-arm64.exe"
    arm64_fallback = ignored_noise + [
        _mk_asset("Aether-Nebula-Setup-1.4.1.exe"),
        _mk_asset("Aether-Nebula-Setup-1.4.1-x64.exe"),
        _mk_asset("Aether-Nebula-v1.4.1-win-arm64-portable.zip"),
    ]
    assert (
        match_release_asset(arm64_fallback, "windows", "arm64")["name"]
        == "Aether-Nebula-v1.4.1-win-arm64-portable.zip"
    )
    assert match_release_asset(ignored_noise, "windows", "x64") is None


def test_match_release_asset_macos_and_linux() -> None:
    assets = [
        _mk_asset("SHA256SUMS.txt"),
        _mk_asset("nebula-mod-example-1.0.0.zip"),
        _mk_asset("Aether-Nebula-v1.4.1-macos-arm64.dmg"),
        _mk_asset("Aether-Nebula-v1.4.1-macos-x86_64.dmg"),
        _mk_asset("Aether-Nebula-v1.4.1-linux-x64.AppImage"),
        _mk_asset("Aether-Nebula-v1.4.1-linux-x64.tar.gz"),
        _mk_asset("Aether-Nebula-v1.4.1-linux-aarch64.tar.gz"),
        _mk_asset("Aether-Nebula-v1.4.1-linux-arm64.AppImage"),
    ]

    assert match_release_asset(assets, "macos", "arm64")["name"] == "Aether-Nebula-v1.4.1-macos-arm64.dmg"
    assert match_release_asset(assets, "macos", "x64")["name"] == "Aether-Nebula-v1.4.1-macos-x86_64.dmg"
    assert match_release_asset(assets, "linux", "x64")["name"] == "Aether-Nebula-v1.4.1-linux-x64.tar.gz"
    assert match_release_asset(assets, "linux", "arm64")["name"] == "Aether-Nebula-v1.4.1-linux-aarch64.tar.gz"

    # macOS x64 also accepts macos-x64.dmg
    mac_x64_alt = [_mk_asset("Aether-Nebula-v1.4.1-macos-x64.dmg")]
    assert match_release_asset(mac_x64_alt, "macos", "x64")["name"] == "Aether-Nebula-v1.4.1-macos-x64.dmg"
    assert match_release_asset(mac_x64_alt, "macos", "arm64") is None

    # Linux x64 accepts x86_64 tar.gz and falls back to AppImage when tar.gz absent
    linux_x86_64 = [_mk_asset("Aether-Nebula-v1.4.1-linux-x86_64.tar.gz")]
    assert match_release_asset(linux_x86_64, "linux", "x64")["name"] == "Aether-Nebula-v1.4.1-linux-x86_64.tar.gz"

    linux_appimage_only = [
        _mk_asset("Aether-Nebula-v1.4.1-linux-x64.tar.gz.sha256"),
        _mk_asset("Aether-Nebula-v1.4.1-linux-x64.AppImage"),
        _mk_asset("Aether-Nebula-v1.4.1-linux-arm64.AppImage"),
    ]
    assert match_release_asset(linux_appimage_only, "linux", "x64")["name"] == "Aether-Nebula-v1.4.1-linux-x64.AppImage"
    assert (
        match_release_asset(linux_appimage_only, "linux", "arm64")["name"]
        == "Aether-Nebula-v1.4.1-linux-arm64.AppImage"
    )


# ----------------------------------------------------------------------
# 4. Checksum Parsing, Resolution & Enforcement
# ----------------------------------------------------------------------


def test_parse_sha256sums_text_formats() -> None:
    h1 = "a" * 64
    h2 = "B" * 64
    h3 = "c" * 64
    text = "\n".join(
        [
            "# Generated by GitHub Actions",
            f"{h1}  Aether-Nebula-Setup-1.4.1-x64.exe",
            f"{h2} *./dist/Aether-Nebula-v1.4.1-macos-arm64.dmg",
            f"SHA256 (Aether-Nebula-v1.4.1-linux-x64.tar.gz) = {h3}",
            "not-a-valid-line",
        ]
    )
    parsed = parse_sha256sums_text(text)
    assert parsed["Aether-Nebula-Setup-1.4.1-x64.exe"] == h1
    assert parsed["Aether-Nebula-v1.4.1-macos-arm64.dmg"] == h2.lower()
    assert parsed["dist/Aether-Nebula-v1.4.1-macos-arm64.dmg"] == h2.lower()
    assert parsed["Aether-Nebula-v1.4.1-linux-x64.tar.gz"] == h3


def test_resolve_asset_sha256_priority_and_mirror_token_isolation(
    mock_server: _LocalMockGitHubServer,
) -> None:
    digest_api = "1" * 64
    digest_sidecar = "2" * 64
    digest_sums = "3" * 64

    asset_name = "Aether-Nebula-v1.4.1-linux-x64.tar.gz"
    mock_server.set_route(
        f"/dl/{asset_name}.sha256",
        text=f"{digest_sidecar}  {asset_name}\n",
    )
    mock_server.set_route(
        "/dl/SHA256SUMS.txt",
        text=f"{digest_sums} *{asset_name}\n",
    )

    sidecar_asset = {
        "name": f"{asset_name}.sha256",
        "browser_download_url": f"{mock_server.base_url}/dl/{asset_name}.sha256",
    }
    sums_asset = {
        "name": "SHA256SUMS.txt",
        "browser_download_url": f"{mock_server.base_url}/dl/SHA256SUMS.txt",
    }

    # Priority 1: GitHub API asset["digest"] requires ZERO HTTP calls
    asset_with_digest = {
        "name": asset_name,
        "digest": f"sha256:{digest_api}",
        "browser_download_url": f"{mock_server.base_url}/dl/{asset_name}",
    }
    assert resolve_asset_sha256(asset_with_digest, [asset_with_digest, sidecar_asset, sums_asset]) == digest_api
    assert mock_server.get_log() == []

    # Priority 2: Dedicated <asset>.sha256 sidecar (routed via mirror WITHOUT leaking token)
    asset_no_digest = {
        "name": asset_name,
        "browser_download_url": f"{mock_server.base_url}/dl/{asset_name}",
    }
    resolved_sidecar = resolve_asset_sha256(
        asset_no_digest,
        [asset_no_digest, sidecar_asset, sums_asset],
        mirror_prefix=f"{mock_server.base_url}/mirror/",
        github_token="ghp_secret_should_not_leak",
    )
    assert resolved_sidecar == digest_sidecar
    log = mock_server.get_log()
    assert len(log) == 1
    assert log[0]["path"].startswith("/mirror/")
    assert "authorization" not in log[0]["headers"]

    # Priority 3: SHA256SUMS.txt fallback (with * binary marker)
    mock_server.clear_log()
    resolved_sums = resolve_asset_sha256(
        asset_no_digest,
        [asset_no_digest, sums_asset],
    )
    assert resolved_sums == digest_sums


def test_verify_file_sha256_passes_and_deletes_corrupted_file_on_mismatch(tmp_path: Path) -> None:
    good_file = tmp_path / "good.bin"
    payload = b"aether-nebula-verified-binary-payload"
    good_file.write_bytes(payload)
    expected = hashlib.sha256(payload).hexdigest()

    assert compute_file_sha256(good_file) == expected
    assert verify_file_sha256(good_file, f"sha256:{expected.upper()}") == expected
    assert good_file.is_file()

    bad_file = tmp_path / "corrupted.bin"
    bad_file.write_bytes(b"tampered-bytes")
    assert bad_file.is_file()
    with pytest.raises(UpdateChecksumError):
        verify_file_sha256(bad_file, expected)
    # Corrupted file MUST be immediately deleted
    assert not bad_file.exists()


# ----------------------------------------------------------------------
# 5. UpdateManager.check_for_updates (Cooldown, Prerelease, Ignored, Proxy)
# ----------------------------------------------------------------------


def test_check_for_updates_latest_cooldown_force_and_ignored(
    mock_server: _LocalMockGitHubServer,
) -> None:
    payload_bytes = b"fake-linux-tarball-v1.4.1"
    payload_sha = hashlib.sha256(payload_bytes).hexdigest()

    mock_server.set_route(
        f"/repos/{DEFAULT_UPDATE_REPO}/releases/latest",
        json={
            "tag_name": "v1.4.1",
            "name": "Aether Nebula v1.4.1",
            "body": "Patch fixes & updater.",
            "html_url": "https://github.com/Aetherophas1c/aether-nebula/releases/tag/v1.4.1",
            "published_at": "2026-12-01T10:00:00Z",
            "draft": False,
            "prerelease": False,
            "assets": [
                {
                    "name": "Aether-Nebula-v1.4.1-linux-x64.tar.gz",
                    "size": len(payload_bytes),
                    "browser_download_url": f"{mock_server.base_url}/dl/Aether-Nebula-v1.4.1-linux-x64.tar.gz",
                    "digest": f"sha256:{payload_sha}",
                },
                {
                    "name": "SHA256SUMS.txt",
                    "size": 120,
                    "browser_download_url": f"{mock_server.base_url}/dl/SHA256SUMS.txt",
                },
            ],
        },
    )

    now = [1000.0]
    mgr = UpdateManager(cooldown_seconds=DEFAULT_CHECK_COOLDOWN_SECONDS, clock=lambda: now[0])

    # First check hits mock API
    res1 = mgr.check_for_updates(
        "1.4.0",
        api_base=mock_server.base_url,
        github_token="ghp_test_token_123",
        host_os="linux",
        arch="x64",
    )
    assert res1["from_cache"] is False
    assert res1["current_version"] == "1.4.0"
    assert res1["latest_version"] == "1.4.1"
    assert res1["has_update"] is True
    assert res1["ignored"] is False
    assert res1["prerelease"] is False
    assert res1["release_name"] == "Aether Nebula v1.4.1"
    assert res1["release_notes"] == "Patch fixes & updater."
    assert res1["asset"] is not None
    assert res1["asset"]["name"] == "Aether-Nebula-v1.4.1-linux-x64.tar.gz"
    assert res1["asset"]["sha256"] == payload_sha
    assert res1["checked_at"].endswith("Z")

    log = mock_server.get_log()
    assert len(log) == 1
    assert log[0]["headers"].get("authorization") == "Bearer ghp_test_token_123"

    # Second check within cooldown returns cached result without HTTP call
    now[0] += 600.0
    res2 = mgr.check_for_updates(
        "1.4.0",
        api_base=mock_server.base_url,
        ignored_version="v1.4.1",
        force=False,
        host_os="linux",
        arch="x64",
    )
    assert res2["from_cache"] is True
    assert res2["has_update"] is True
    assert res2["ignored"] is True
    assert len(mock_server.get_log()) == 1

    # force=True bypasses cooldown
    res3 = mgr.check_for_updates(
        "1.4.0",
        api_base=mock_server.base_url,
        force=True,
        host_os="linux",
        arch="x64",
    )
    assert res3["from_cache"] is False
    assert len(mock_server.get_log()) == 2

    # Advancing clock beyond cooldown triggers a fresh HTTP request
    now[0] += DEFAULT_CHECK_COOLDOWN_SECONDS + 1.0
    res4 = mgr.check_for_updates(
        "1.4.1",
        api_base=mock_server.base_url,
        force=False,
        host_os="linux",
        arch="x64",
    )
    assert res4["from_cache"] is False
    assert res4["has_update"] is False
    assert res4["ignored"] is False
    assert len(mock_server.get_log()) == 3


def test_check_for_updates_prerelease_skips_drafts_and_non_semver_fallback(
    mock_server: _LocalMockGitHubServer,
) -> None:
    mock_server.set_route(
        f"/repos/{DEFAULT_UPDATE_REPO}/releases?per_page=10",
        json=[
            {
                "tag_name": "v9.9.9",
                "draft": True,
                "prerelease": False,
                "assets": [],
            },
            {
                "tag_name": "kernel-158.0.8127.36-v158",
                "draft": False,
                "prerelease": False,
                "assets": [],
            },
            {
                "tag_name": "v1.4.2-rc.1",
                "name": "v1.4.2 RC1",
                "body": "Release candidate",
                "html_url": "https://example.local/rc1",
                "published_at": "2026-12-02T00:00:00Z",
                "draft": False,
                "prerelease": True,
                "assets": [
                    {
                        "name": "Aether-Nebula-Setup-1.4.2-rc.1-x64.exe",
                        "size": 500,
                        "browser_download_url": f"{mock_server.base_url}/dl/setup.exe",
                        "digest": "sha256:" + ("a" * 64),
                    }
                ],
            },
            {
                "tag_name": "v1.4.1",
                "name": "v1.4.1 Stable",
                "body": "Stable",
                "html_url": "https://example.local/1.4.1",
                "published_at": "2026-12-01T00:00:00Z",
                "draft": False,
                "prerelease": False,
                "assets": [
                    {
                        "name": "Aether-Nebula-Setup-1.4.1-x64.exe",
                        "size": 450,
                        "browser_download_url": f"{mock_server.base_url}/dl/setup-141.exe",
                        "digest": "sha256:" + ("b" * 64),
                    }
                ],
            },
        ],
    )
    # Simulate /releases/latest returning non-SemVer kernel release tag
    mock_server.set_route(
        f"/repos/{DEFAULT_UPDATE_REPO}/releases/latest",
        json={
            "tag_name": "kernel-158.0.8127.36-v158",
            "draft": False,
            "prerelease": False,
            "assets": [],
        },
    )

    mgr = UpdateManager()

    # Pre-release mode picks v1.4.2-rc.1 (ignoring draft v9.9.9 and kernel tag)
    pre_res = mgr.check_for_updates(
        "1.4.1",
        include_prerelease=True,
        api_base=mock_server.base_url,
        host_os="windows",
        arch="x64",
    )
    assert pre_res["latest_version"] == "1.4.2-rc.1"
    assert pre_res["has_update"] is True
    assert pre_res["prerelease"] is True
    assert pre_res["asset"]["name"] == "Aether-Nebula-Setup-1.4.2-rc.1-x64.exe"

    # Stable mode falls back from non-SemVer /releases/latest to highest stable SemVer v1.4.1
    stable_res = mgr.check_for_updates(
        "1.4.0",
        include_prerelease=False,
        api_base=mock_server.base_url,
        host_os="windows",
        arch="x64",
    )
    assert stable_res["latest_version"] == "1.4.1"
    assert stable_res["has_update"] is True
    assert stable_res["prerelease"] is False
    assert stable_res["asset"]["name"] == "Aether-Nebula-Setup-1.4.1-x64.exe"


def test_check_for_updates_proxy_routing_and_rate_limit_error(
    mock_server: _LocalMockGitHubServer,
) -> None:
    # Local HTTP proxy stub proving proxy_url actually intercepts requests to .invalid host
    proxied_targets: list[str] = []

    class ProxyHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:
            proxied_targets.append(self.path)
            body = json.dumps(
                {
                    "tag_name": "v1.4.5",
                    "name": "v1.4.5 via proxy",
                    "body": "",
                    "html_url": "https://example.invalid/v1.4.5",
                    "published_at": "2026-12-03T00:00:00Z",
                    "draft": False,
                    "prerelease": False,
                    "assets": [],
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    proxy_srv = ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
    proxy_port = proxy_srv.server_address[1]
    t = threading.Thread(
        target=proxy_srv.serve_forever,
        kwargs={"poll_interval": 0.02},
        daemon=True,
    )
    t.start()
    try:
        mgr = UpdateManager()
        res = mgr.check_for_updates(
            "1.4.0",
            api_base="http://mock-github.invalid",
            proxy_url=f"http://127.0.0.1:{proxy_port}",
            host_os="linux",
            arch="x64",
        )
        assert res["latest_version"] == "1.4.5"
        assert res["has_update"] is True
        assert any("mock-github.invalid/repos/Aetherophas1c/aether-nebula/releases/latest" in u for u in proxied_targets)
    finally:
        proxy_srv.shutdown()
        proxy_srv.server_close()

    # HTTP 403 rate limit raises UpdaterError
    mock_server.set_route(
        f"/repos/{DEFAULT_UPDATE_REPO}/releases/latest",
        status=403,
        headers={"X-RateLimit-Remaining": "0"},
        json={"message": "API rate limit exceeded"},
    )
    mgr2 = UpdateManager()
    with pytest.raises(UpdaterError, match="rate limit"):
        mgr2.check_for_updates("1.4.0", api_base=mock_server.base_url, host_os="linux", arch="x64")


# ----------------------------------------------------------------------
# 6. Streaming Download, Redirect, Checksum Failure & Cancellation
# ----------------------------------------------------------------------


def test_streaming_download_redirect_and_sha256_verified(
    mock_server: _LocalMockGitHubServer,
    tmp_path: Path,
) -> None:
    payload = (b"NEBULA-UPDATE-CHUNK-" * 10000) + b"TAIL"
    expected_sha = hashlib.sha256(payload).hexdigest()

    # Simulate GitHub's 302 redirect to release storage
    mock_server.set_route(
        "/dl/redirect/Aether-Nebula-v1.4.1-linux-x64.tar.gz",
        status=302,
        headers={"Location": f"{mock_server.base_url}/cdn/Aether-Nebula-v1.4.1-linux-x64.tar.gz"},
    )
    mock_server.set_route(
        "/cdn/Aether-Nebula-v1.4.1-linux-x64.tar.gz",
        body=payload,
    )

    mgr = UpdateManager(default_download_dir=tmp_path)
    init_status = mgr.start_download(
        f"{mock_server.base_url}/dl/redirect/Aether-Nebula-v1.4.1-linux-x64.tar.gz",
        "Aether-Nebula-v1.4.1-linux-x64.tar.gz",
        expected_sha256=expected_sha,
        download_dir=tmp_path,
    )
    assert init_status["state"] == "downloading"
    assert init_status["filename"] == "Aether-Nebula-v1.4.1-linux-x64.tar.gz"

    final_status = mgr.wait_for_download(timeout=10.0)
    assert final_status["state"] == "ready"
    assert final_status["downloaded_bytes"] == len(payload)
    assert final_status["total_bytes"] == len(payload)
    assert final_status["percent"] == 100.0
    assert final_status["speed_bps"] > 0.0
    assert final_status["sha256"] == expected_sha
    assert final_status["expected_sha256"] == expected_sha
    assert final_status["error"] is None

    final_file = Path(final_status["file_path"])
    assert final_file.is_file()
    assert final_file.read_bytes() == payload
    assert not (tmp_path / "Aether-Nebula-v1.4.1-linux-x64.tar.gz.part").exists()


def test_download_checksum_mismatch_deletes_file_and_never_ready(
    mock_server: _LocalMockGitHubServer,
    tmp_path: Path,
) -> None:
    payload = b"corrupted-installer-bytes"
    wrong_sha = "f" * 64

    mock_server.set_route("/dl/bad.exe", body=payload)

    mgr = UpdateManager(default_download_dir=tmp_path)
    mgr.start_download(
        f"{mock_server.base_url}/dl/bad.exe",
        "Aether-Nebula-Setup-1.4.1-x64.exe",
        expected_sha256=wrong_sha,
        download_dir=tmp_path,
    )
    status = mgr.wait_for_download(timeout=10.0)

    assert status["state"] == "error"
    assert status["file_path"] == ""
    assert status["error"] and "mismatch" in status["error"].lower()
    assert not (tmp_path / "Aether-Nebula-Setup-1.4.1-x64.exe").exists()
    assert not (tmp_path / "Aether-Nebula-Setup-1.4.1-x64.exe.part").exists()

    # apply_downloaded_update MUST refuse to run
    with pytest.raises(UpdaterError):
        mgr.apply_downloaded_update(dry_run=True)


def test_download_cancel_aborts_cleanly_and_deletes_part_file(
    mock_server: _LocalMockGitHubServer,
    tmp_path: Path,
) -> None:
    mock_server.set_route(
        "/dl/slow.tar.gz",
        slow_stream=True,
        chunks=[b"A" * 32768, b"B" * 32768, b"C" * 32768],
    )

    mgr = UpdateManager(default_download_dir=tmp_path)
    mgr.start_download(
        f"{mock_server.base_url}/dl/slow.tar.gz",
        "slow.tar.gz",
        download_dir=tmp_path,
    )
    assert mock_server.slow_started.wait(timeout=5.0)

    # Attempting a concurrent download while active must be rejected
    with pytest.raises(UpdaterError, match="already in progress"):
        mgr.start_download(
            f"{mock_server.base_url}/dl/slow.tar.gz",
            "other.tar.gz",
            download_dir=tmp_path,
        )

    t0 = time.monotonic()
    cancelled_status = mgr.cancel_download(timeout=5.0)
    elapsed_cancel = time.monotonic() - t0
    assert elapsed_cancel < 1.5, f"cancel_download took too long ({elapsed_cancel:.2f}s)"
    assert cancelled_status["state"] == "cancelled"
    assert cancelled_status["file_path"] == ""
    assert cancelled_status["error"] is None
    assert not (tmp_path / "slow.tar.gz.part").exists()
    assert not (tmp_path / "slow.tar.gz").exists()


def test_download_rejects_path_traversal_and_mirror_prefix_idempotent(
    mock_server: _LocalMockGitHubServer,
    tmp_path: Path,
) -> None:
    mgr = UpdateManager(default_download_dir=tmp_path)
    for bad_name in ("", "..", "../evil.exe", "sub/file.exe", r"sub\file.exe"):
        with pytest.raises(UpdaterError):
            mgr.start_download(f"{mock_server.base_url}/dl/x", bad_name, download_dir=tmp_path)

    raw_url = "https://github.com/Aetherophas1c/aether-nebula/releases/download/v1.4.1/a.exe"
    mirrored = apply_mirror_prefix(raw_url, "https://mirror.example")
    assert mirrored == f"https://mirror.example/{raw_url}"
    # Idempotent: applying the same mirror prefix twice never double-prefixes
    assert apply_mirror_prefix(mirrored, "https://mirror.example/") == mirrored

    # Mirror download does not leak github_token
    body = b"mirrored-bytes"
    sha = hashlib.sha256(body).hexdigest()
    mock_server.set_route("/dl/mirror-test.bin", body=body)
    mock_server.clear_log()
    mgr.start_download(
        f"{mock_server.base_url}/dl/mirror-test.bin",
        "mirror-test.bin",
        expected_sha256=sha,
        download_dir=tmp_path,
        mirror_prefix=f"{mock_server.base_url}/mirror/",
        github_token="ghp_top_secret",
    )
    st = mgr.wait_for_download(timeout=10.0)
    assert st["state"] == "ready"
    req = mock_server.get_log()[-1]
    assert req["path"].startswith("/mirror/")
    assert "authorization" not in req["headers"]


# ----------------------------------------------------------------------
# 7. Platform Install Plans & apply_downloaded_update
# ----------------------------------------------------------------------


def test_build_install_plan_windows_macos_and_linux(tmp_path: Path) -> None:
    # Windows Setup.exe (interactive vs /SILENT)
    win_exe = tmp_path / "Aether-Nebula-Setup-1.4.1-x64.exe"
    win_interactive = build_install_plan(win_exe, host_os="windows", silent=False)
    assert win_interactive["action"] == "run_installer"
    assert win_interactive["cmd"] == [str(win_exe)]
    assert win_interactive["requires_app_exit"] is True

    win_silent = build_install_plan(win_exe, host_os="windows", silent=True)
    assert win_silent["cmd"] == [str(win_exe), "/SILENT"]

    # Windows portable .zip
    win_zip = tmp_path / "Aether-Nebula-v1.4.1-win-x64-portable.zip"
    win_zip_plan = build_install_plan(win_zip, host_os="windows")
    assert win_zip_plan["action"] == "open_folder"
    assert win_zip_plan["cmd"][0] == "explorer.exe"

    # macOS .dmg
    mac_dmg = tmp_path / "Aether-Nebula-v1.4.1-macos-arm64.dmg"
    mac_plan = build_install_plan(mac_dmg, host_os="macos")
    assert mac_plan["action"] == "open_dmg"
    assert mac_plan["cmd"] == ["open", str(mac_dmg)]
    assert "Applications" in mac_plan["instructions"]

    # Linux writable app_dir -> helper script
    writable_app = tmp_path / "app writable"
    writable_app.mkdir()
    linux_tar = tmp_path / "Aether-Nebula-v1.4.1-linux-x64.tar.gz"
    linux_plan = build_install_plan(
        linux_tar,
        host_os="linux",
        app_dir=writable_app,
        current_pid=42424,
    )
    assert linux_plan["action"] == "run_linux_helper"
    assert linux_plan["writable"] is True
    assert linux_plan["script_path"] is not None
    assert linux_plan["cmd"] == ["/bin/sh", linux_plan["script_path"]]
    script_text = linux_plan["script_content"]
    assert isinstance(script_text, str)
    assert "PARENT_PID=42424" in script_text
    assert 'kill -0 "$PARENT_PID"' in script_text
    assert "tar -xzf" in script_text
    assert "config.local.json" in script_text
    # Pure helper must NOT create the script file on disk
    assert not Path(linux_plan["script_path"]).exists()

    # Linux read-only app_dir -> open_folder fallback
    ro_app = tmp_path / "ro_app"
    ro_app.mkdir()
    os.chmod(ro_app, stat.S_IRUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    try:
        ro_plan = build_install_plan(linux_tar, host_os="linux", app_dir=ro_app)
        assert ro_plan["action"] == "open_folder"
        assert ro_plan["writable"] is False
        assert ro_plan["script_path"] is None
        assert ro_plan["script_content"] is None
        assert ro_plan["cmd"] == ["xdg-open", str(linux_tar.parent)]
    finally:
        os.chmod(ro_app, 0o755)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell execution test")
def test_linux_helper_script_end_to_end_replaces_and_preserves_config(tmp_path: Path) -> None:
    app_dir = tmp_path / "nebula app dir"
    app_dir.mkdir()
    user_cfg = {"vault_root": "/mnt/CustomVault", "port_start": 21000}
    (app_dir / "config.local.json").write_text(json.dumps(user_cfg), encoding="utf-8")
    (app_dir / "aether-nebula").write_text("#!/bin/sh\necho old\n", encoding="utf-8")
    os.chmod(app_dir / "aether-nebula", 0o755)

    relaunch_marker = tmp_path / "relaunched.txt"
    tar_path = tmp_path / "Aether-Nebula-v1.4.1-linux-x64.tar.gz"
    new_exec_content = f"#!/bin/sh\necho v1.4.1 > '{relaunch_marker}'\n".encode("utf-8")
    template_cfg = json.dumps({"vault_root": "/mnt/NebulaVault"}).encode("utf-8")

    with tarfile.open(tar_path, "w:gz") as tf:
        for rel_name, data, mode in (
            ("Aether-Nebula-v1.4.1-linux-x64/aether-nebula", new_exec_content, 0o755),
            ("Aether-Nebula-v1.4.1-linux-x64/config.local.json", template_cfg, 0o644),
            ("Aether-Nebula-v1.4.1-linux-x64/version.txt", b"1.4.1\n", 0o644),
        ):
            info = tarfile.TarInfo(name=rel_name)
            info.size = len(data)
            info.mode = mode
            tf.addfile(info, io.BytesIO(data))

    # Spawn a brief dummy parent process so the helper script genuinely waits for PID exit
    dummy_proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.2)"])
    plan = build_install_plan(
        tar_path,
        host_os="linux",
        app_dir=app_dir,
        current_pid=dummy_proc.pid,
    )
    script_file = Path(plan["script_path"])
    script_file.write_text(plan["script_content"], encoding="utf-8")
    os.chmod(script_file, 0o700)

    helper_proc = subprocess.Popen(plan["cmd"])
    dummy_proc.wait(timeout=5.0)
    assert helper_proc.wait(timeout=10.0) == 0

    # Wait briefly for detached relaunched binary to write marker
    deadline = time.monotonic() + 5.0
    while not relaunch_marker.is_file() and time.monotonic() < deadline:
        time.sleep(0.05)

    assert relaunch_marker.read_text(encoding="utf-8").strip() == "v1.4.1"
    assert (app_dir / "version.txt").read_text(encoding="utf-8").strip() == "1.4.1"
    # Existing user config.local.json MUST be preserved untouched
    assert json.loads((app_dir / "config.local.json").read_text(encoding="utf-8")) == user_cfg
    # Helper script self-deletes
    assert not script_file.exists()


def test_apply_downloaded_update_re_verifies_sha256_and_runs_before_exit(
    mock_server: _LocalMockGitHubServer,
    tmp_path: Path,
) -> None:
    payload = b"valid-windows-setup-installer"
    sha = hashlib.sha256(payload).hexdigest()
    mock_server.set_route("/dl/setup.exe", body=payload)

    mgr = UpdateManager(default_download_dir=tmp_path)

    # Not ready yet -> raises UpdaterError
    with pytest.raises(UpdaterError):
        mgr.apply_downloaded_update(dry_run=True)

    mgr.start_download(
        f"{mock_server.base_url}/dl/setup.exe",
        "Aether-Nebula-Setup-1.4.1-x64.exe",
        expected_sha256=sha,
        download_dir=tmp_path,
    )
    st = mgr.wait_for_download(timeout=10.0)
    assert st["state"] == "ready"

    # Dry run verifies SHA-256, invokes on_before_exit, skips subprocess execution
    cleanup_calls: list[str] = []
    res = mgr.apply_downloaded_update(
        on_before_exit=lambda: cleanup_calls.append("closed_browsers_xray_db"),
        host_os="windows",
        silent=True,
        dry_run=True,
    )
    assert res["applied"] is True
    assert res["dry_run"] is True
    assert res["launched"] is False
    assert res["before_exit_called"] is True
    assert res["verified_sha256"] == sha
    assert res["plan"]["cmd"] == [st["file_path"], "/SILENT"]
    assert cleanup_calls == ["closed_browsers_xray_db"]

    # Tamper with the downloaded file on disk before apply -> MUST fail checksum,
    # delete tampered file, and NOT invoke on_before_exit!
    installer_path = Path(st["file_path"])
    installer_path.write_bytes(b"TAMPERED-AFTER-DOWNLOAD")
    cleanup_calls.clear()

    with pytest.raises(UpdateChecksumError):
        mgr.apply_downloaded_update(
            on_before_exit=lambda: cleanup_calls.append("should_not_run"),
            host_os="windows",
            dry_run=True,
        )
    assert cleanup_calls == []
    assert not installer_path.exists()
    assert mgr.get_download_status()["state"] == "error"
