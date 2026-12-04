"""Comprehensive tests for cross-platform profile transfer (bundle, clipboard, CDP)."""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import socket
import struct
import sys
import threading
from typing import Any
import zipfile

import pytest

from PrivateBrowserManager.browser_launcher import BrowserLauncher
from PrivateBrowserManager.profile_transfer import (
    CLIPBOARD_PREFIX,
    ENCRYPTED_MAGIC,
    PROFILE_EXPORT_SCHEMA_VERSION,
    SKIP_OS_BOUND_DB_NAMES,
    LoopbackTransferCDPClient,
    ProfileTransferAuthError,
    ProfileTransferCDPError,
    ProfileTransferError,
    _MIN_ENCRYPTED_SIZE,
    _assert_loopback_ws_url,
    _build_offline_cdp_launch_args,
    _normalize_cookie_for_cdp_set,
    cleanup_profile_os_crypt_state,
    decode_profile_clipboard,
    decrypt_payload_bytes,
    encode_profile_clipboard,
    encrypt_payload_bytes,
    export_profile_bundle,
    extract_cookies_via_cdp,
    extract_profile_bundle,
    filter_cookies_for_clipboard,
    inject_cookies_via_cdp,
    inspect_profile_bundle,
    is_encrypted_bundle,
    sanitize_local_state_bytes,
    sanitize_preferences_bytes,
)


def _sample_profile() -> dict[str, Any]:
    return {
        "id": 42,
        "group_id": 7,
        "node_id": 99,
        "local_port": 31042,
        "code": "US-001",
        "name": "US Shop Account",
        "fingerprint_seed": 123456789,
        "browser_brand": "chrome",
        "brand_version": "",
        "platform": "windows",
        "cpu_cores": 8,
        "memory_gb": 16,
        "timezone": "America/Los_Angeles",
        "lang": "en-US",
        "window_size": "1366,768",
        "refresh_rate": 60,
        "disable_canvas_audio_noise": 0,
        "notes": "Cross-OS test profile",
    }


def _sample_node() -> dict[str, Any]:
    return {
        "id": 99,
        "subscription_id": 5,
        "relay_node_id": None,
        "name": "US-LA-01",
        "raw_uri": "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality#US-LA-01",
        "protocol": "vless",
        "host": "1.2.3.4",
        "port": 443,
        "uuid": "11111111-1111-1111-1111-111111111111",
        "flow": "xtls-rprx-vision",
        "sni": "www.microsoft.com",
        "public_key": "pub_key_example",
        "short_id": "abcd1234",
        "spider_x": "/",
        "fingerprint": "chrome",
        "network": "tcp",
        "security": "reality",
        "extra_json": "{}",
        "chain_socks_json": None,
    }


def _sample_cookies() -> list[dict[str, Any]]:
    return [
        {
            "name": "session_id",
            "value": "tok_abc123",
            "domain": ".example.com",
            "path": "/",
            "expires": 1893456000.0,
            "httpOnly": True,
            "secure": True,
            "sameSite": "Lax",
            "priority": "High",
            "sourceScheme": "Secure",
        },
        {
            "name": "prefs",
            "value": "dark=1",
            "domain": "app.example.com",
            "path": "/dashboard",
            "expires": -1,
            "httpOnly": False,
            "secure": False,
            "sameSite": "None",
        },
    ]


def _populate_mock_chromium_profile(profile_dir: Path) -> None:
    """Create a realistic Chromium user-data-dir containing both keep & skip files."""
    default = profile_dir / "Default"
    default.mkdir(parents=True, exist_ok=True)

    # Local State with host-bound os_crypt
    (profile_dir / "Local State").write_text(
        json.dumps(
            {
                "intl": {"app_locale": "en-US"},
                "os_crypt": {"encrypted_key": "RFBBUEk_FAKE_DPAPI_KEY"},
                "profile": {"info_cache": {"Default": {"name": "Person 1"}}},
            }
        ),
        encoding="utf-8",
    )

    # Preferences with both portable keys and host-specific absolute paths
    (default / "Preferences").write_text(
        json.dumps(
            {
                "intl": {"accept_languages": "en-US,en", "selected_languages": "en-US,en"},
                "bookmark_bar": {"show_on_all_tabs": True},
                "custom_links": {
                    "initialized": True,
                    "list": [{"isMostVisited": False, "title": "Google", "url": "https://www.google.com/"}],
                },
                "download": {"default_directory": "C:\\Users\\Alice\\Downloads"},
                "savefile": {"default_directory": "/Users/alice/Desktop"},
                "selectfile": {"last_directory": "/home/alice/Documents"},
            }
        ),
        encoding="utf-8",
    )

    # Portable user data files to KEEP
    (default / "Bookmarks").write_text('{"version":1,"roots":{}}', encoding="utf-8")
    (default / "History").write_bytes(b"SQLite format 3\x00dummy-history")
    (default / "Top Sites").write_bytes(b"SQLite format 3\x00dummy-topsites")
    (default / "Favicons").write_bytes(b"SQLite format 3\x00dummy-favicons")
    (default / "Visited Links").write_bytes(b"visited-links-bin")
    (default / "Local Storage" / "leveldb").mkdir(parents=True, exist_ok=True)
    (default / "Local Storage" / "leveldb" / "000003.log").write_bytes(b"ls-data")
    (default / "IndexedDB" / "https_example.com_0.indexeddb.leveldb").mkdir(parents=True, exist_ok=True)
    (default / "IndexedDB" / "https_example.com_0.indexeddb.leveldb" / "000001.ldb").write_bytes(b"idb-data")
    (default / "Session Storage").mkdir(parents=True, exist_ok=True)
    (default / "Session Storage" / "CURRENT").write_text("MANIFEST-000001\n", encoding="utf-8")
    (default / "Sessions").mkdir(parents=True, exist_ok=True)
    (default / "Sessions" / "Session_1").write_bytes(b"session-tabs")
    (default / "Service Worker" / "Database").mkdir(parents=True, exist_ok=True)
    (default / "Service Worker" / "Database" / "000001.ldb").write_bytes(b"sw-db-keep")

    # Caches, locks, and OS-bound encrypted DBs to SKIP
    for cache_rel in (
        "Default/Cache/Cache_Data/data_0",
        "Default/Code Cache/js/index",
        "Default/GPUCache/data_0",
        "Default/GrShaderCache/shader",
        "Default/ShaderCache/shader",
        "Default/DawnGraphiteCache/chunk",
        "Default/DawnWebGPUCache/chunk",
        "Default/Service Worker/CacheStorage/entry",
        "Default/Service Worker/ScriptCache/script",
        "Default/blob_storage/blob1",
        "Default/WasmCache/mod",
        "Crashpad/reports/dump.dmp",
        "BrowserMetrics/metrics.pma",
        "component_crx_cache/ext.crx",
        "extensions_crx_cache/ext.crx",
        "OptimizationGuidePredictionModels/model.tflite",
        "Safe Browsing/list.pb",
    ):
        p = profile_dir / cache_rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"X" * 128)

    for skip_file in (
        "SingletonLock",
        "SingletonSocket",
        "SingletonCookie",
        "fonts.conf",
        "Default/LOCK",
        "Default/lockfile",
        "Default/Network/Cookies",
        "Default/Network/Cookies-journal",
        "Default/Login Data",
        "Default/Login Data For Account",
        "Default/Web Data",
    ):
        p = profile_dir / skip_file
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"SKIP-ME")


# ---------------------------------------------------------------------------
# 1. Pure-stdlib authenticated encryption tests
# ---------------------------------------------------------------------------


class TestAuthenticatedEncryption:
    def test_encrypt_decrypt_roundtrip_various_sizes(self) -> None:
        for payload in (b"", b"hello nebula", b"A" * 17, b"\x00\xff" * 200_000):
            blob = encrypt_payload_bytes(payload, "StrongPass!2026")
            assert is_encrypted_bundle(blob)
            assert blob.startswith(ENCRYPTED_MAGIC)
            assert decrypt_payload_bytes(blob, "StrongPass!2026") == payload

    def test_random_salt_and_nonce_produce_distinct_ciphertexts(self) -> None:
        pt = b"identical plaintext payload"
        b1 = encrypt_payload_bytes(pt, "same-pass")
        b2 = encrypt_payload_bytes(pt, "same-pass")
        assert b1 != b2
        assert decrypt_payload_bytes(b1, "same-pass") == pt
        assert decrypt_payload_bytes(b2, "same-pass") == pt

    def test_wrong_or_missing_password_rejected(self) -> None:
        blob = encrypt_payload_bytes(b"secret", "correct-pw")
        with pytest.raises(ProfileTransferAuthError):
            decrypt_payload_bytes(blob, "wrong-pw")
        with pytest.raises(ProfileTransferAuthError):
            decrypt_payload_bytes(blob, "")
        with pytest.raises(ValueError):
            encrypt_payload_bytes(b"secret", "")

    def test_tamper_detection_ciphertext_and_tag_and_nonce(self) -> None:
        blob = bytearray(encrypt_payload_bytes(b"sensitive cookies json", "pw-123"))

        # Flip 1 bit in ciphertext
        tampered_ct = bytearray(blob)
        tampered_ct[45] ^= 0x01
        with pytest.raises(ProfileTransferAuthError):
            decrypt_payload_bytes(bytes(tampered_ct), "pw-123")

        # Flip 1 bit in HMAC tag
        tampered_tag = bytearray(blob)
        tampered_tag[-1] ^= 0x80
        with pytest.raises(ProfileTransferAuthError):
            decrypt_payload_bytes(bytes(tampered_tag), "pw-123")

        # Flip 1 bit in nonce
        tampered_nonce = bytearray(blob)
        tampered_nonce[25] ^= 0x04
        with pytest.raises(ProfileTransferAuthError):
            decrypt_payload_bytes(bytes(tampered_nonce), "pw-123")

        assert not is_encrypted_bundle(b"PK\x03\x04not-encrypted")


# ---------------------------------------------------------------------------
# 2. Sanitization tests
# ---------------------------------------------------------------------------


class TestSanitizers:
    def test_sanitize_local_state_strips_os_crypt_only(self) -> None:
        raw = json.dumps(
            {
                "intl": {"app_locale": "ja-JP"},
                "os_crypt": {"encrypted_key": "BASE64_HOST_KEY"},
                "browser": {"enabled_labs_experiments": []},
            }
        ).encode("utf-8")
        cleaned = json.loads(sanitize_local_state_bytes(raw).decode("utf-8"))
        assert "os_crypt" not in cleaned
        assert cleaned["intl"]["app_locale"] == "ja-JP"
        assert "browser" in cleaned

    def test_sanitize_local_state_handles_invalid_json(self) -> None:
        raw = b"not-json{"
        assert sanitize_local_state_bytes(raw) == raw

    def test_sanitize_preferences_strips_host_dirs_preserves_portable(self) -> None:
        raw = json.dumps(
            {
                "intl": {"accept_languages": "en-US,en", "selected_languages": "en-US,en"},
                "bookmark_bar": {"show_on_all_tabs": True},
                "custom_links": {"initialized": True, "list": []},
                "download": {"default_directory": "C:\\Users\\Bob\\Downloads", "prompt_for_download": False},
                "savefile": {"default_directory": "/Users/bob/Desktop"},
                "selectfile": {"last_directory": "/home/bob"},
            }
        ).encode("utf-8")
        cleaned = json.loads(sanitize_preferences_bytes(raw).decode("utf-8"))
        assert "default_directory" not in cleaned["download"]
        assert cleaned["download"]["prompt_for_download"] is False
        assert "default_directory" not in cleaned["savefile"]
        assert "last_directory" not in cleaned["selectfile"]
        assert cleaned["intl"]["accept_languages"] == "en-US,en"
        assert cleaned["bookmark_bar"]["show_on_all_tabs"] is True
        assert cleaned["custom_links"]["initialized"] is True


# ---------------------------------------------------------------------------
# 3. Offline loopback CDP WebSocket transport tests
# ---------------------------------------------------------------------------


class _MockCDPWebSocketServer:
    """Minimal pure-stdlib RFC 6455 mock server on 127.0.0.1 for CDP client tests."""

    def __init__(self, handler) -> None:
        self._handler = handler
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(5)
        self.port = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    @property
    def ws_url(self) -> str:
        return f"ws://127.0.0.1:{self.port}/devtools/page/TEST1"

    def _serve(self) -> None:
        self._sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _recv_exact(self, conn: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise EOFError()
            buf.extend(chunk)
        return bytes(buf)

    def _send_server_frame(self, conn: socket.socket, opcode: int, payload: bytes) -> None:
        header = bytearray([0x80 | (opcode & 0x0F)])
        length = len(payload)
        if length < 126:
            header.append(length)
        elif length < 65536:
            header.append(126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(127)
            header.extend(struct.pack("!Q", length))
        conn.sendall(bytes(header) + payload)

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            req = b""
            while b"\r\n\r\n" not in req:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                req += chunk
            lines = req.decode("latin-1").split("\r\n")
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            ws_key = headers["sec-websocket-key"]
            accept = base64.b64encode(
                hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
            ).decode("ascii")
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            conn.sendall(resp.encode("ascii"))

            while not self._stop.is_set():
                b1, b2 = self._recv_exact(conn, 2)
                opcode = b1 & 0x0F
                masked = bool(b2 & 0x80)
                length = b2 & 0x7F
                if length == 126:
                    (length,) = struct.unpack("!H", self._recv_exact(conn, 2))
                elif length == 127:
                    (length,) = struct.unpack("!Q", self._recv_exact(conn, 8))
                mask = self._recv_exact(conn, 4) if masked else b""
                payload = self._recv_exact(conn, length)
                if masked:
                    payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
                if opcode == 0x8:
                    return
                if opcode == 0xA:
                    continue
                msg = json.loads(payload.decode("utf-8"))
                # Exercise Ping handling once
                self._send_server_frame(conn, 0x9, b"ping-check")
                reply = self._handler(msg)
                self._send_server_frame(conn, 0x1, json.dumps(reply).encode("utf-8"))
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except Exception:
            pass


class TestOfflineCDPTransport:
    def test_loopback_ws_url_enforcement(self) -> None:
        assert _assert_loopback_ws_url("ws://127.0.0.1:9222/devtools/page/1", 9222) == (
            "127.0.0.1",
            9222,
            "/devtools/page/1",
        )
        with pytest.raises(ProfileTransferCDPError):
            _assert_loopback_ws_url("wss://127.0.0.1:9222/devtools/page/1", 9222)
        with pytest.raises(ProfileTransferCDPError):
            _assert_loopback_ws_url("ws://192.168.1.50:9222/devtools/page/1", 9222)
        with pytest.raises(ProfileTransferCDPError):
            _assert_loopback_ws_url("ws://127.0.0.1:9999/devtools/page/1", 9222)

    def test_offline_launch_args_enforce_zero_outbound_traffic(self, tmp_path: Path) -> None:
        fake_chrome = tmp_path / "chrome"
        profile_dir = tmp_path / "prof"
        args = _build_offline_cdp_launch_args(fake_chrome, profile_dir, 41234)
        assert "--headless=new" in args
        assert "--remote-debugging-address=127.0.0.1" in args
        assert "--remote-debugging-port=41234" in args
        assert "--remote-allow-origins=http://127.0.0.1:41234" in args
        assert "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1" in args
        assert "--proxy-server=socks5://127.0.0.1:9" in args
        assert "--profile-directory=Default" in args
        assert args[-1] == "about:blank"

    def test_rfc6455_loopback_client_roundtrip_and_error(self) -> None:
        def handler(msg: dict[str, Any]) -> dict[str, Any]:
            if msg["method"] == "Storage.getCookies":
                return {"id": msg["id"], "result": {"cookies": _sample_cookies()}}
            return {"id": msg["id"], "error": {"code": -32601, "message": "Method not found"}}

        srv = _MockCDPWebSocketServer(handler)
        try:
            with LoopbackTransferCDPClient(srv.ws_url, srv.port, timeout=5.0) as client:
                res = client.send("Storage.getCookies")
                assert len(res["cookies"]) == 2
                with pytest.raises(ProfileTransferCDPError, match="Method not found"):
                    client.send("Unknown.method")
        finally:
            srv.close()

    def test_extract_cookies_via_cdp_with_fallback(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        calls: list[str] = []
        terminated = {"count": 0}

        class DummyProc:
            pid = 99999
            returncode = 0

            def poll(self):
                return None

            def terminate(self):
                terminated["count"] += 1

            def wait(self, timeout=None):
                return 0

        def handler(msg: dict[str, Any]) -> dict[str, Any]:
            calls.append(msg["method"])
            if msg["method"] == "Storage.getCookies":
                return {"id": msg["id"], "error": {"code": -32601, "message": "not supported"}}
            if msg["method"] == "Network.getAllCookies":
                return {
                    "id": msg["id"],
                    "result": {
                        "cookies": [
                            *_sample_cookies(),
                            {"name": "", "value": "bad", "domain": ".example.com"},
                        ]
                    },
                }
            return {"id": msg["id"], "result": {}}

        srv = _MockCDPWebSocketServer(handler)
        try:
            monkeypatch.setattr("PrivateBrowserManager.profile_transfer._allocate_loopback_port", lambda: srv.port)
            monkeypatch.setattr(
                "PrivateBrowserManager.profile_transfer._launch_offline_cdp_browser",
                lambda exe, prof, port: DummyProc(),
            )
            monkeypatch.setattr(
                "PrivateBrowserManager.profile_transfer._discover_cdp_ws_url",
                lambda port, timeout=15.0, proc=None: srv.ws_url,
            )
            cookies = extract_cookies_via_cdp(tmp_path / "chrome", tmp_path / "prof")
            assert len(cookies) == 2
            assert cookies[0]["name"] == "session_id"
            assert "Storage.getCookies" in calls
            assert "Network.getAllCookies" in calls
            assert terminated["count"] >= 1
        finally:
            srv.close()

    def test_inject_cookies_via_cdp_primary_and_empty_shortcircuit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Empty list should return 0 without launching browser
        assert inject_cookies_via_cdp(tmp_path / "nonexistent_chrome", tmp_path / "prof", []) == 0

        received_cookies: list[dict[str, Any]] = []

        class DummyProc:
            pid = 99998
            returncode = 0

            def poll(self):
                return None

            def terminate(self):
                pass

            def wait(self, timeout=None):
                return 0

        def handler(msg: dict[str, Any]) -> dict[str, Any]:
            if msg["method"] == "Storage.setCookies":
                received_cookies.extend(msg["params"]["cookies"])
                return {"id": msg["id"], "result": {}}
            return {"id": msg["id"], "result": {}}

        srv = _MockCDPWebSocketServer(handler)
        try:
            monkeypatch.setattr("PrivateBrowserManager.profile_transfer._allocate_loopback_port", lambda: srv.port)
            monkeypatch.setattr(
                "PrivateBrowserManager.profile_transfer._launch_offline_cdp_browser",
                lambda exe, prof, port: DummyProc(),
            )
            monkeypatch.setattr(
                "PrivateBrowserManager.profile_transfer._discover_cdp_ws_url",
                lambda port, timeout=15.0, proc=None: srv.ws_url,
            )
            count = inject_cookies_via_cdp(tmp_path / "chrome", tmp_path / "prof", _sample_cookies())
            assert count == 2
            assert len(received_cookies) == 2
            # Persistent cookie retains expires > 0
            assert received_cookies[0]["expires"] == 1893456000.0
            # Session cookie (expires == -1) omits expires; SameSite=None forces secure=True
            assert "expires" not in received_cookies[1]
            assert received_cookies[1]["sameSite"] == "None"
            assert received_cookies[1]["secure"] is True
        finally:
            srv.close()


# ---------------------------------------------------------------------------
# 4. File bundle Export / Inspect / Extract tests
# ---------------------------------------------------------------------------


class TestBundleExportImport:
    def test_full_unencrypted_export_inspect_extract_roundtrip(self, tmp_path: Path) -> None:
        vault = tmp_path / "vault"
        src_profile = vault / "profiles" / "US-001"
        _populate_mock_chromium_profile(src_profile)
        bundle_path = tmp_path / "US-001.nebula-profile"

        export_res = export_profile_bundle(
            _sample_profile(),
            node=_sample_node(),
            profile_dir=src_profile,
            output_path=bundle_path,
            vault_root=vault,
            include_node=True,
            include_cookies=True,
            include_user_data=True,
            cookies_override=_sample_cookies(),
        )

        assert export_res["ok"] is True
        assert export_res["encrypted"] is False
        assert export_res["cookie_count"] == 2
        assert export_res["has_node"] is True
        assert export_res["has_user_data"] is True
        assert bundle_path.is_file()

        # Vault temp staging dir must be completely cleaned up
        tmp_transfer_dir = vault / ".tmp_transfer"
        assert not any(tmp_transfer_dir.iterdir())

        # Verify excluded caches/locks/OS-DBs are NOT in the zip
        with zipfile.ZipFile(bundle_path, "r") as zf:
            names = set(zf.namelist())
            assert "manifest.json" in names
            assert "cookies.json" in names
            assert "profile_data/Local State" in names
            assert "profile_data/Default/Bookmarks" in names
            assert "profile_data/Default/History" in names
            assert "profile_data/Default/Top Sites" in names
            assert "profile_data/Default/Preferences" in names
            assert "profile_data/Default/Local Storage/leveldb/000003.log" in names
            assert "profile_data/Default/IndexedDB/https_example.com_0.indexeddb.leveldb/000001.ldb" in names
            assert "profile_data/Default/Service Worker/Database/000001.ldb" in names

            # Must be excluded!
            for forbidden in (
                "Cache_Data",
                "Code Cache",
                "GPUCache",
                "GrShaderCache",
                "ShaderCache",
                "DawnGraphiteCache",
                "DawnWebGPUCache",
                "CacheStorage",
                "ScriptCache",
                "Crashpad",
                "BrowserMetrics",
                "Safe Browsing",
                "blob_storage",
                "WasmCache",
                "SingletonLock",
                "SingletonSocket",
                "fonts.conf",
                "Default/LOCK",
                "Default/Network/Cookies",
                "Login Data",
                "Web Data",
            ):
                assert not any(forbidden in n for n in names), f"Unexpected excluded file in bundle: {forbidden}"

            # Verify Local State had os_crypt stripped inside archive
            ls_data = json.loads(zf.read("profile_data/Local State").decode("utf-8"))
            assert "os_crypt" not in ls_data
            assert ls_data["intl"]["app_locale"] == "en-US"

            # Verify Preferences had host directories stripped
            pref_data = json.loads(zf.read("profile_data/Default/Preferences").decode("utf-8"))
            assert "default_directory" not in pref_data.get("download", {})
            assert pref_data["intl"]["accept_languages"] == "en-US,en"

        # Inspect bundle
        inspected = inspect_profile_bundle(bundle_path)
        assert inspected["valid"] is True
        assert inspected["encrypted"] is False
        assert inspected["requires_password"] is False
        assert inspected["schema_version"] == PROFILE_EXPORT_SCHEMA_VERSION
        assert inspected["profile"]["name"] == "US Shop Account"
        assert "id" not in inspected["profile"]
        assert "local_port" not in inspected["profile"]
        assert inspected["node"]["host"] == "1.2.3.4"
        assert inspected["cookie_count"] == 2

        # Extract into a clean target profile dir with mock cookie injector
        target_profile = vault / "profiles" / "US-002-IMPORTED"
        injected_payload: list[dict[str, Any]] = []

        def fake_injector(_exe: Path, prof_dir: Path, cookies: list[dict[str, Any]]) -> int:
            assert prof_dir == target_profile
            injected_payload.extend(cookies)
            return len(cookies)

        extract_res = extract_profile_bundle(
            bundle_path,
            target_profile_dir=target_profile,
            vault_root=vault,
            restore_cookies=True,
            restore_user_data=True,
            cookie_injector_fn=fake_injector,
        )
        assert extract_res["ok"] is True
        assert extract_res["cookies_restored"] == 2
        assert len(injected_payload) == 2
        assert (target_profile / "Default" / "Bookmarks").is_file()
        assert (target_profile / "Default" / "History").is_file()
        assert (target_profile / "Default" / "Service Worker" / "Database" / "000001.ldb").is_file()
        restored_ls = json.loads((target_profile / "Local State").read_text(encoding="utf-8"))
        assert "os_crypt" not in restored_ls

    def test_encrypted_bundle_export_inspect_extract(self, tmp_path: Path) -> None:
        vault = tmp_path / "vault"
        src_profile = vault / "profiles" / "ENC-1"
        _populate_mock_chromium_profile(src_profile)
        bundle_path = tmp_path / "ENC-1.nebula-profile"

        export_res = export_profile_bundle(
            _sample_profile(),
            node=_sample_node(),
            profile_dir=src_profile,
            output_path=bundle_path,
            vault_root=vault,
            password="VaultPassword#99",
            cookies_override=_sample_cookies(),
        )
        assert export_res["encrypted"] is True
        assert is_encrypted_bundle(bundle_path.read_bytes())

        # Inspect without password flags encrypted + requires_password
        probe = inspect_profile_bundle(bundle_path)
        assert probe["encrypted"] is True
        assert probe["requires_password"] is True
        assert probe["manifest"] is None

        # Wrong password fails cleanly
        with pytest.raises(ProfileTransferAuthError):
            inspect_profile_bundle(bundle_path, password="wrong")
        with pytest.raises(ProfileTransferAuthError):
            extract_profile_bundle(
                bundle_path,
                target_profile_dir=vault / "profiles" / "ENC-TARGET",
                vault_root=vault,
                password="wrong",
            )

        # Correct password succeeds
        inspected = inspect_profile_bundle(bundle_path, password="VaultPassword#99")
        assert inspected["encrypted"] is True
        assert inspected["requires_password"] is False
        assert inspected["cookie_count"] == 2

        res = extract_profile_bundle(
            bundle_path,
            target_profile_dir=vault / "profiles" / "ENC-TARGET",
            vault_root=vault,
            password="VaultPassword#99",
            restore_cookies=False,
        )
        assert res["ok"] is True
        assert res["cookies_restored"] == 0
        assert (vault / "profiles" / "ENC-TARGET" / "Default" / "Bookmarks").is_file()

    def test_rejects_zip_path_traversal_and_checksum_tampering(self, tmp_path: Path) -> None:
        vault = tmp_path / "vault"

        # 1. Craft malicious zip containing path traversal
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(
                "manifest.json",
                json.dumps({"schema_version": 1, "profile": {"name": "evil"}, "sha256": {}}),
            )
            zf.writestr("profile_data/../../escape.txt", b"pwned")

        with pytest.raises(ProfileTransferError, match="路径穿越"):
            extract_profile_bundle(
                buf.getvalue(),
                target_profile_dir=vault / "profiles" / "SAFE",
                vault_root=vault,
            )

        # 2. Craft malicious zip with absolute path
        buf_abs = io.BytesIO()
        with zipfile.ZipFile(buf_abs, "w") as zf:
            zf.writestr(
                "manifest.json",
                json.dumps({"schema_version": 1, "profile": {"name": "evil"}, "sha256": {}}),
            )
            zf.writestr("/etc/passwd", b"root:x:0:0")

        with pytest.raises(ProfileTransferError, match="绝对路径"):
            inspect_profile_bundle(buf_abs.getvalue())

        # 3. Tamper with cookies.json inside an otherwise valid bundle
        src_profile = vault / "profiles" / "TAMPER-SRC"
        _populate_mock_chromium_profile(src_profile)
        bundle_path = tmp_path / "valid.zip"
        export_profile_bundle(
            _sample_profile(),
            node=None,
            profile_dir=src_profile,
            output_path=bundle_path,
            vault_root=vault,
            include_node=False,
            cookies_override=_sample_cookies(),
        )
        tampered_buf = io.BytesIO()
        with zipfile.ZipFile(bundle_path, "r") as zin, zipfile.ZipFile(tampered_buf, "w") as zout:
            for item in zin.infolist():
                if item.filename == "cookies.json":
                    zout.writestr(item, b'[{"name":"evil","value":"1","domain":".evil.com"}]')
                else:
                    zout.writestr(item, zin.read(item.filename))

        with pytest.raises(ProfileTransferError, match="哈希不匹配"):
            inspect_profile_bundle(tampered_buf.getvalue())

    def test_extract_strips_os_crypt_even_from_handcrafted_bundle(self, tmp_path: Path) -> None:
        vault = tmp_path / "vault"
        buf = io.BytesIO()
        raw_ls = json.dumps({"os_crypt": {"encrypted_key": "BAD"}, "intl": {"app_locale": "de-DE"}}).encode("utf-8")
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("profile_data/Local State", raw_ls)
            zf.writestr(
                "manifest.json",
                json.dumps(
                    {
                        "schema_version": 1,
                        "profile": {"name": "Handcrafted"},
                        "has_user_data": True,
                        "sha256": {},
                    }
                ),
            )

        target = vault / "profiles" / "HAND"
        extract_profile_bundle(buf.getvalue(), target_profile_dir=target, vault_root=vault)
        restored = json.loads((target / "Local State").read_text(encoding="utf-8"))
        assert "os_crypt" not in restored
        assert restored["intl"]["app_locale"] == "de-DE"


# ---------------------------------------------------------------------------
# 5. Clipboard transfer tests
# ---------------------------------------------------------------------------


class TestClipboardTransfer:
    def test_clipboard_scopes_and_roundtrip(self) -> None:
        prof = _sample_profile()
        node = _sample_node()
        cookies = _sample_cookies()

        # config_only
        s1 = encode_profile_clipboard(prof, node=node, cookies=cookies, scope="config_only")
        assert s1.startswith(CLIPBOARD_PREFIX)
        d1 = decode_profile_clipboard(s1)
        assert d1["scope"] == "config_only"
        assert d1["schema_version"] == PROFILE_EXPORT_SCHEMA_VERSION
        assert d1["profile"]["fingerprint_seed"] == 123456789
        assert d1["node"] is None
        assert d1["cookies"] == []

        # config_node
        s2 = encode_profile_clipboard(prof, node=node, cookies=cookies, scope="config_node")
        d2 = decode_profile_clipboard(s2)
        assert d2["scope"] == "config_node"
        assert d2["node"]["host"] == "1.2.3.4"
        assert d2["cookies"] == []

        # config_node_cookies (with wrapped newlines as pasted from chat)
        s3 = encode_profile_clipboard(prof, node=node, cookies=cookies, scope="config_node_cookies")
        wrapped = "  \n" + s3[:40] + "\n" + s3[40:80] + " \r\n" + s3[80:] + "\n"
        d3 = decode_profile_clipboard(wrapped)
        assert d3["scope"] == "config_node_cookies"
        assert d3["node"]["protocol"] == "vless"
        assert len(d3["cookies"]) == 2
        assert d3["cookies"][0]["name"] == "session_id"

    def test_clipboard_encrypted_roundtrip_and_auth_errors(self) -> None:
        text = encode_profile_clipboard(
            _sample_profile(),
            node=_sample_node(),
            cookies=_sample_cookies(),
            scope="config_node_cookies",
            password="ClipPassword!88",
        )
        with pytest.raises(ProfileTransferAuthError):
            decode_profile_clipboard(text)
        with pytest.raises(ProfileTransferAuthError):
            decode_profile_clipboard(text, password="bad")

        decoded = decode_profile_clipboard(text, password="ClipPassword!88")
        assert decoded["encrypted"] is True
        assert decoded["profile"]["name"] == "US Shop Account"
        assert len(decoded["cookies"]) == 2

    def test_clipboard_rejects_bad_prefix_and_tampered_sha256(self) -> None:
        with pytest.raises(ProfileTransferError, match="前缀"):
            decode_profile_clipboard("INVALID-PREFIX:abc123")

        with pytest.raises(ValueError):
            encode_profile_clipboard(_sample_profile(), scope="unknown_scope")

        # Craft payload with mismatched SHA-256 checksum
        bad_env = {
            "data": {
                "schema_version": 1,
                "scope": "config_only",
                "profile": {"name": "tampered"},
                "node": None,
                "cookies": [],
            },
            "sha256": "0" * 64,
        }
        gz = gzip.compress(json.dumps(bad_env).encode("utf-8"))
        tampered = CLIPBOARD_PREFIX + base64.urlsafe_b64encode(gz).decode("ascii").rstrip("=")
        with pytest.raises(ProfileTransferError, match="SHA-256"):
            decode_profile_clipboard(tampered)

    def test_clipboard_decode_cleans_bom_zwsp_fences_quotes_and_prose(self) -> None:
        capsule = encode_profile_clipboard(
            _sample_profile(),
            node=_sample_node(),
            cookies=_sample_cookies(),
            scope="config_node_cookies",
        )
        # 1. UTF-8 BOM + zero-width characters embedded inside payload
        mid = len(CLIPBOARD_PREFIX) + 12
        noisy = "\ufeff\u200b" + capsule[:mid] + "\u200c\u200d\u2060" + capsule[mid:] + "\u200b"
        d1 = decode_profile_clipboard(noisy)
        assert d1["profile"]["name"] == "US Shop Account"
        assert len(d1["cookies"]) == 2

        # 2. Markdown code fences with language tag
        fenced = f"```text\n{capsule[:40]}\n{capsule[40:]}\n```"
        d2 = decode_profile_clipboard(fenced)
        assert d2["profile"]["fingerprint_seed"] == 123456789

        # 3. Curly quotes and inline backticks
        quoted = f"“{capsule}”"
        assert decode_profile_clipboard(quoted)["scope"] == "config_node_cookies"
        ticked = f"`{capsule}`"
        assert decode_profile_clipboard(ticked)["scope"] == "config_node_cookies"

        # 4. Surrounded by chat prose with wrapped base64 lines
        prose = f"请导入这个环境：\n{capsule[:35]}\n{capsule[35:75]}\n{capsule[75:]}\n谢谢老板！"
        d4 = decode_profile_clipboard(prose)
        assert d4["profile"]["code"] == "US-001"
        assert len(d4["cookies"]) == 2

    def test_clipboard_truncated_plain_and_encrypted_raise_transfer_error_not_auth_error(
        self,
    ) -> None:
        # 1. Truncated plain capsule (gzip EOF / corrupted)
        plain = encode_profile_clipboard(
            _sample_profile(),
            node=_sample_node(),
            cookies=_sample_cookies(),
            scope="config_node_cookies",
        )
        truncated_plain = plain[: len(CLIPBOARD_PREFIX) + 28]
        with pytest.raises(ProfileTransferError, match="截断") as exc_plain:
            decode_profile_clipboard(truncated_plain)
        assert not isinstance(exc_plain.value, ProfileTransferAuthError)

        # 2. Truncated base64 length (len % 4 == 1)
        with pytest.raises(ProfileTransferError, match="截断") as exc_b64:
            decode_profile_clipboard(CLIPBOARD_PREFIX + "ABCDE")
        assert not isinstance(exc_b64.value, ProfileTransferAuthError)

        # 3. Truncated encrypted capsule (< _MIN_ENCRYPTED_SIZE bytes after base64 decode)
        short_enc = ENCRYPTED_MAGIC + b"X" * 12
        assert len(short_enc) < _MIN_ENCRYPTED_SIZE
        truncated_enc_str = CLIPBOARD_PREFIX + base64.urlsafe_b64encode(short_enc).decode(
            "ascii"
        ).rstrip("=")
        with pytest.raises(ProfileTransferError, match="截断") as exc_enc:
            decode_profile_clipboard(truncated_enc_str)
        assert not isinstance(exc_enc.value, ProfileTransferAuthError)

    def test_filter_cookies_for_clipboard_and_encode_options(self) -> None:
        now = 1_750_000_000.0
        cookies = [
            {
                "name": "expired_session",
                "value": "old",
                "domain": ".example.com",
                "path": "/",
                "expires": now - 60,
                "httpOnly": True,
                "secure": True,
            },
            {
                "name": "__Host-next-auth.csrf-token",
                "value": "csrf123",
                "domain": "chatgpt.com",
                "path": "/",
                "expires": now + 3600,
                "httpOnly": False,
                "secure": True,
            },
            {
                "name": "analytics_ga",
                "value": "GA1.2.3",
                "domain": ".example.com",
                "path": "/",
                "expires": now + 3600,
                "httpOnly": False,
                "secure": False,
            },
            {
                "name": "session_live",
                "value": "live",
                "domain": ".example.com",
                "path": "/",
                "expires": -1,
                "httpOnly": False,
                "secure": False,
            },
            {
                "name": "cf_clearance",
                "value": "cf_val",
                "domain": ".chatgpt.com",
                "path": "/",
                "expires": now + 7200,
                "httpOnly": True,
                "secure": True,
            },
            {
                "name": "theme_pref",
                "value": "dark",
                "domain": "example.com",
                "path": "/",
                "httpOnly": False,
                "secure": False,
            },
        ]

        no_expired = filter_cookies_for_clipboard(cookies, drop_expired=True, now_ts=now)
        assert [c["name"] for c in no_expired] == [
            "__Host-next-auth.csrf-token",
            "analytics_ga",
            "session_live",
            "cf_clearance",
            "theme_pref",
        ]

        core_only = filter_cookies_for_clipboard(cookies, core_only=True, now_ts=now)
        assert [c["name"] for c in core_only] == [
            "expired_session",
            "__Host-next-auth.csrf-token",
            "session_live",
            "cf_clearance",
        ]

        both = filter_cookies_for_clipboard(
            cookies, drop_expired=True, core_only=True, now_ts=now
        )
        assert [c["name"] for c in both] == [
            "__Host-next-auth.csrf-token",
            "session_live",
            "cf_clearance",
        ]

        # Integration with encode_profile_clipboard
        future_cookies = [
            {
                "name": "old_tok",
                "value": "1",
                "domain": ".example.com",
                "path": "/",
                "expires": 100.0,
                "httpOnly": True,
                "secure": True,
            },
            {
                "name": "oai_did",
                "value": "2",
                "domain": ".chatgpt.com",
                "path": "/",
                "expires": 4_102_444_800.0,
                "httpOnly": False,
                "secure": True,
            },
            {
                "name": "promo_banner",
                "value": "hidden",
                "domain": ".example.com",
                "path": "/",
                "expires": 4_102_444_800.0,
                "httpOnly": False,
                "secure": False,
            },
        ]
        encoded_filtered = encode_profile_clipboard(
            _sample_profile(),
            cookies=future_cookies,
            scope="config_node_cookies",
            drop_expired_cookies=True,
            core_cookies_only=True,
        )
        decoded_filtered = decode_profile_clipboard(encoded_filtered)
        assert [c["name"] for c in decoded_filtered["cookies"]] == ["oai_did"]


# ---------------------------------------------------------------------------
# 6. Unified OSCrypt, Cookie Normalization, Cleanup & Injection Verification
# ---------------------------------------------------------------------------


class TestOSCryptAndCDPCookieHardening:
    def test_offline_cdp_launch_args_match_browser_launcher_os_crypt_flags(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        chrome = tmp_path / "chrome"
        prof = tmp_path / "prof"
        launcher = BrowserLauncher(chrome, tmp_path / "vault")
        sample_prof = _sample_profile()

        # macOS default -> --use-mock-keychain
        monkeypatch.setattr(sys, "platform", "darwin")
        monkeypatch.delenv("NEBULA_MACOS_SYSTEM_KEYCHAIN", raising=False)
        cdp_mac = _build_offline_cdp_launch_args(chrome, prof, 41234)
        gui_mac = launcher.build_launch_args(sample_prof)
        assert "--use-mock-keychain" in cdp_mac
        assert "--use-mock-keychain" in gui_mac
        assert "--password-store=basic" not in cdp_mac

        # macOS opt-out
        monkeypatch.setenv("NEBULA_MACOS_SYSTEM_KEYCHAIN", "1")
        assert "--use-mock-keychain" not in _build_offline_cdp_launch_args(chrome, prof, 41234)

        # Linux default -> --password-store=basic
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.delenv("NEBULA_LINUX_SYSTEM_KEYRING", raising=False)
        cdp_linux = _build_offline_cdp_launch_args(chrome, prof, 41234)
        gui_linux = launcher.build_launch_args(sample_prof)
        assert "--password-store=basic" in cdp_linux
        assert "--password-store=basic" in gui_linux
        assert "--use-mock-keychain" not in cdp_linux

        # Linux opt-out
        monkeypatch.setenv("NEBULA_LINUX_SYSTEM_KEYRING", "1")
        assert "--password-store=basic" not in _build_offline_cdp_launch_args(chrome, prof, 41234)

        # Windows -> neither flag
        monkeypatch.setattr(sys, "platform", "win32")
        cdp_win = _build_offline_cdp_launch_args(chrome, prof, 41234)
        assert "--use-mock-keychain" not in cdp_win
        assert "--password-store=basic" not in cdp_win

    def test_skip_os_bound_db_names_expanded(self) -> None:
        for expected in (
            "secure preferences",
            "account web data-wal",
            "account web data-shm",
            "extension cookies",
            "extension cookies-journal",
            "extension cookies-wal",
            "extension cookies-shm",
            "safe browsing cookies",
            "safe browsing cookies-journal",
            "safe browsing cookies-wal",
            "safe browsing cookies-shm",
        ):
            assert expected in SKIP_OS_BOUND_DB_NAMES

    def test_normalize_cookie_for_cdp_set_host_secure_and_domain_rules(self) -> None:
        # 1. __Host- prefix cookie: Secure=True, Path=/, https url, NO domain key
        host_ck = _normalize_cookie_for_cdp_set(
            {
                "name": "__Host-next-auth.csrf-token",
                "value": "csrf-val",
                "domain": "chatgpt.com",
                "path": "/api/auth",
                "secure": False,
                "httpOnly": True,
                "sourceScheme": "NonSecure",
            }
        )
        assert host_ck is not None
        assert host_ck["url"] == "https://chatgpt.com/"
        assert host_ck["secure"] is True
        assert host_ck["path"] == "/"
        assert host_ck["sourceScheme"] == "Secure"
        assert "domain" not in host_ck

        # __Host- with IPv6 host
        host_v6 = _normalize_cookie_for_cdp_set(
            {"name": "__Host-v6", "value": "1", "domain": "2001:db8::1"}
        )
        assert host_v6 is not None
        assert host_v6["url"] == "https://[2001:db8::1]/"
        assert "domain" not in host_v6

        # 2. __Secure- host-only cookie (no leading dot): Secure=True, NO domain key
        sec_host = _normalize_cookie_for_cdp_set(
            {
                "name": "__Secure-next-auth.session-token",
                "value": "sess-val",
                "domain": "chatgpt.com",
                "path": "/",
                "secure": False,
            }
        )
        assert sec_host is not None
        assert sec_host["url"] == "https://chatgpt.com/"
        assert sec_host["secure"] is True
        assert "domain" not in sec_host

        # 3. Regular host-only cookie (no leading dot): url set, NO domain key
        reg_http = _normalize_cookie_for_cdp_set(
            {
                "name": "sid",
                "value": "abc",
                "domain": "example.com",
                "path": "/app",
                "secure": False,
            }
        )
        assert reg_http is not None
        assert reg_http["url"] == "http://example.com/app"
        assert reg_http["secure"] is False
        assert "domain" not in reg_http

        # Host-only cookie with SameSite=None forces secure=True and https url
        reg_none = _normalize_cookie_for_cdp_set(
            {
                "name": "cross",
                "value": "1",
                "domain": "example.com",
                "path": "/x",
                "secure": False,
                "sameSite": "None",
            }
        )
        assert reg_none is not None
        assert reg_none["secure"] is True
        assert reg_none["url"] == "https://example.com/x"
        assert "domain" not in reg_none

        # 4. Domain cookie (leading dot): preserves domain AND sets url
        dom_ck = _normalize_cookie_for_cdp_set(
            {
                "name": "auth",
                "value": "xyz",
                "domain": ".example.com",
                "path": "/panel",
                "secure": True,
            }
        )
        assert dom_ck is not None
        assert dom_ck["domain"] == ".example.com"
        assert dom_ck["url"] == "https://example.com/panel"

    def test_cleanup_profile_os_crypt_state_strips_key_and_removes_cookie_dbs(
        self, tmp_path: Path
    ) -> None:
        prof = tmp_path / "prof"
        (prof / "Default" / "Network").mkdir(parents=True, exist_ok=True)
        (prof / "Local State").write_text(
            json.dumps({"os_crypt": {"encrypted_key": "OLD"}, "intl": {"app_locale": "en-US"}}),
            encoding="utf-8",
        )
        cookie_files = [
            prof / "Default" / "Cookies",
            prof / "Default" / "Cookies-journal",
            prof / "Default" / "Cookies-wal",
            prof / "Default" / "Cookies-shm",
            prof / "Default" / "Network" / "Cookies",
            prof / "Default" / "Network" / "Cookies-journal",
            prof / "Default" / "Network" / "Cookies-wal",
            prof / "Default" / "Network" / "Cookies-shm",
        ]
        for cf in cookie_files:
            cf.write_bytes(b"stale-db")
        keep_file = prof / "Default" / "Bookmarks"
        keep_file.write_text("{}", encoding="utf-8")

        cleanup_profile_os_crypt_state(prof, remove_cookies=True)
        ls = json.loads((prof / "Local State").read_text(encoding="utf-8"))
        assert "os_crypt" not in ls
        assert ls["intl"]["app_locale"] == "en-US"
        for cf in cookie_files:
            assert not cf.exists()
        assert keep_file.is_file()

    def test_inject_cookies_post_verification_and_progressive_fallback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        attempts: list[dict[str, Any]] = []
        stored: list[dict[str, Any]] = []

        class DummyProc:
            pid = 99991
            returncode = 0

            def poll(self):
                return 0

            def terminate(self):
                pass

            def wait(self, timeout=None):
                return 0

        def handler(msg: dict[str, Any]) -> dict[str, Any]:
            method = msg["method"]
            if method == "Storage.setCookies":
                # Force fallback to per-cookie Network.setCookie
                return {"id": msg["id"], "error": {"code": -32000, "message": "batch rejected"}}
            if method == "Network.setCookie":
                params = msg["params"]
                attempts.append(params)
                # Reject payloads containing partitionKey or sourceScheme/priority so step 3 wins
                if "partitionKey" in params or "sourceScheme" in params or "priority" in params:
                    return {"id": msg["id"], "error": {"code": -32602, "message": "unsupported field"}}
                stored.append(params)
                return {"id": msg["id"], "result": {"success": True}}
            if method == "Storage.getCookies":
                return {"id": msg["id"], "result": {"cookies": stored}}
            return {"id": msg["id"], "result": {}}

        srv = _MockCDPWebSocketServer(handler)
        try:
            monkeypatch.setattr("PrivateBrowserManager.profile_transfer._allocate_loopback_port", lambda: srv.port)
            monkeypatch.setattr(
                "PrivateBrowserManager.profile_transfer._launch_offline_cdp_browser",
                lambda exe, prof, port: DummyProc(),
            )
            monkeypatch.setattr(
                "PrivateBrowserManager.profile_transfer._discover_cdp_ws_url",
                lambda port, timeout=15.0, proc=None: srv.ws_url,
            )
            monkeypatch.setattr("PrivateBrowserManager.profile_transfer.time.sleep", lambda _s: None)

            prof = tmp_path / "prof"
            (prof / "Default" / "Network").mkdir(parents=True, exist_ok=True)
            (prof / "Local State").write_text(
                json.dumps({"os_crypt": {"encrypted_key": "STALE"}}), encoding="utf-8"
            )
            (prof / "Default" / "Network" / "Cookies").write_bytes(b"old")

            test_cookie = {
                "name": "__Host-next-auth.csrf-token",
                "value": "tok1",
                "domain": "chatgpt.com",
                "path": "/",
                "secure": True,
                "httpOnly": True,
                "priority": "High",
                "sourceScheme": "Secure",
                "partitionKey": {"topLevelSite": "https://chatgpt.com", "hasCrossSiteAncestor": False},
            }
            count = inject_cookies_via_cdp(
                tmp_path / "chrome", prof, [test_cookie], clean_os_crypt=True
            )
            assert count == 1
            # Clean OS crypt ran before injection
            assert "os_crypt" not in json.loads((prof / "Local State").read_text(encoding="utf-8"))
            assert not (prof / "Default" / "Network" / "Cookies").exists()
            # Progressive fallback took 3 attempts: full -> drop partitionKey -> drop sourceScheme & priority
            assert len(attempts) == 3
            assert "partitionKey" in attempts[0]
            assert "partitionKey" not in attempts[1] and "priority" in attempts[1]
            assert "partitionKey" not in attempts[2]
            assert "priority" not in attempts[2]
            assert "sourceScheme" not in attempts[2]
            assert "domain" not in attempts[2]
            assert attempts[2]["url"] == "https://chatgpt.com/"
        finally:
            srv.close()

    def test_inject_cookies_returns_zero_when_post_verification_finds_zero_persisted(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class DummyProc:
            pid = 99992
            returncode = 0

            def poll(self):
                return 0

            def terminate(self):
                pass

            def wait(self, timeout=None):
                return 0

        def handler(msg: dict[str, Any]) -> dict[str, Any]:
            if msg["method"] == "Storage.setCookies":
                return {"id": msg["id"], "result": {}}
            if msg["method"] in ("Storage.getCookies", "Network.getAllCookies"):
                return {"id": msg["id"], "result": {"cookies": []}}
            return {"id": msg["id"], "result": {}}

        srv = _MockCDPWebSocketServer(handler)
        try:
            monkeypatch.setattr("PrivateBrowserManager.profile_transfer._allocate_loopback_port", lambda: srv.port)
            monkeypatch.setattr(
                "PrivateBrowserManager.profile_transfer._launch_offline_cdp_browser",
                lambda exe, prof, port: DummyProc(),
            )
            monkeypatch.setattr(
                "PrivateBrowserManager.profile_transfer._discover_cdp_ws_url",
                lambda port, timeout=15.0, proc=None: srv.ws_url,
            )
            monkeypatch.setattr("PrivateBrowserManager.profile_transfer.time.sleep", lambda _s: None)

            count = inject_cookies_via_cdp(tmp_path / "chrome", tmp_path / "prof", _sample_cookies())
            assert count == 0
        finally:
            srv.close()

    def test_cdp_client_timeout_raises_cdp_timeout_error_and_retries_recover(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from PrivateBrowserManager.profile_transfer import (
            ProfileTransferCDPTimeoutError,
            extract_cookies_via_cdp,
        )

        # Simulate NetworkService restart dropping the 1st Storage.getCookies reply
        # (server omits reply on attempt 1, then replies normally on attempt 2).
        get_calls = 0
        stored: list[dict[str, Any]] = []

        class DummyProc:
            pid = 99993
            returncode = 0

            def poll(self):
                return 0

            def terminate(self):
                pass

            def wait(self, timeout=None):
                return 0

        class SilentFirstGetServer(_MockCDPWebSocketServer):
            def _serve(self) -> None:
                try:
                    self._sock.settimeout(5.0)
                    conn, _ = self._sock.accept()
                except OSError:
                    return
                with conn:
                    conn.settimeout(5.0)
                    buf = b""
                    while b"\r\n\r\n" not in buf:
                        chunk = conn.recv(4096)
                        if not chunk:
                            return
                        buf += chunk
                    header_text = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1")
                    key = ""
                    for line in header_text.split("\r\n"):
                        if line.lower().startswith("sec-websocket-key:"):
                            key = line.split(":", 1)[1].strip()
                    accept = base64.b64encode(
                        hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
                    ).decode()
                    conn.sendall(
                        (
                            "HTTP/1.1 101 Switching Protocols\r\n"
                            "Upgrade: websocket\r\n"
                            "Connection: Upgrade\r\n"
                            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                        ).encode("ascii")
                    )
                    rem = bytearray(buf.split(b"\r\n\r\n", 1)[1])

                    def recv_exact(n: int) -> bytes:
                        while len(rem) < n:
                            c = conn.recv(4096)
                            if not c:
                                raise EOFError
                            rem.extend(c)
                        out = bytes(rem[:n])
                        del rem[:n]
                        return out

                    while True:
                        try:
                            b1, b2 = recv_exact(2)
                            op = b1 & 0x0F
                            if op == 0x8:
                                return
                            masked = bool(b2 & 0x80)
                            ln = b2 & 0x7F
                            if ln == 126:
                                (ln,) = struct.unpack("!H", recv_exact(2))
                            elif ln == 127:
                                (ln,) = struct.unpack("!Q", recv_exact(8))
                            mk = recv_exact(4) if masked else b""
                            pl = recv_exact(ln)
                            if masked:
                                pl = bytes(b ^ mk[i & 3] for i, b in enumerate(pl))
                            req = json.loads(pl.decode("utf-8"))
                            resp = self._handler(req)
                            if resp is None:
                                # Intentionally drop response to trigger client socket timeout
                                continue
                            data = json.dumps(resp).encode("utf-8")
                            hdr = bytearray([0x81])
                            if len(data) < 126:
                                hdr.append(len(data))
                            elif len(data) < 65536:
                                hdr.append(126)
                                hdr.extend(struct.pack("!H", len(data)))
                            else:
                                hdr.append(127)
                                hdr.extend(struct.pack("!Q", len(data)))
                            conn.sendall(bytes(hdr) + data)
                        except Exception:
                            return

        def handler(msg: dict[str, Any]) -> dict[str, Any] | None:
            nonlocal get_calls
            if msg["method"] == "Storage.getCookies":
                get_calls += 1
                if get_calls == 1:
                    return None  # Dropped by transient NetworkService restart
                return {"id": msg["id"], "result": {"cookies": stored}}
            if msg["method"] == "Storage.setCookies":
                for ck in msg["params"].get("cookies", []):
                    rec = dict(ck)
                    if not rec.get("domain") and rec.get("url"):
                        from urllib.parse import urlsplit as _us
                        rec["domain"] = _us(rec["url"]).hostname or ""
                    stored.append(rec)
                return {"id": msg["id"], "result": {}}
            return {"id": msg["id"], "result": {}}

        # 1. Direct client.send() converts socket timeout into ProfileTransferCDPTimeoutError
        srv_timeout = SilentFirstGetServer(lambda _m: None)
        try:
            with LoopbackTransferCDPClient(srv_timeout.ws_url, srv_timeout.port, timeout=2.0) as cli:
                with pytest.raises(ProfileTransferCDPTimeoutError):
                    cli.send("Storage.getCookies", {}, timeout=0.5)
        finally:
            srv_timeout.close()

        # 2. inject_cookies_via_cdp recovers automatically after 1st warmup timeout
        srv_inject = SilentFirstGetServer(handler)
        try:
            monkeypatch.setattr("PrivateBrowserManager.profile_transfer._allocate_loopback_port", lambda: srv_inject.port)
            monkeypatch.setattr(
                "PrivateBrowserManager.profile_transfer._launch_offline_cdp_browser",
                lambda exe, prof, port: DummyProc(),
            )
            monkeypatch.setattr(
                "PrivateBrowserManager.profile_transfer._discover_cdp_ws_url",
                lambda port, timeout=15.0, proc=None: srv_inject.ws_url,
            )
            monkeypatch.setattr("PrivateBrowserManager.profile_transfer.time.sleep", lambda _s: None)
            orig_retry = __import__(
                "PrivateBrowserManager.profile_transfer", fromlist=["_cdp_send_with_timeout_retry"]
            )._cdp_send_with_timeout_retry
            monkeypatch.setattr(
                "PrivateBrowserManager.profile_transfer._cdp_send_with_timeout_retry",
                lambda client, method, params=None, **kw: orig_retry(
                    client, method, params, timeout=4.0, per_attempt_timeout=0.5, max_attempts=3
                ),
            )
            restored = inject_cookies_via_cdp(
                tmp_path / "chrome", tmp_path / "prof", _sample_cookies(), timeout=4.0
            )
            assert restored == 2
            assert get_calls >= 3  # 1st timed out + 2nd warmup OK + 3rd post-verify OK
        finally:
            srv_inject.close()

        # 3. extract_cookies_via_cdp also recovers automatically after 1st timeout
        get_calls = 0
        srv_extract = SilentFirstGetServer(handler)
        try:
            monkeypatch.setattr("PrivateBrowserManager.profile_transfer._allocate_loopback_port", lambda: srv_extract.port)
            monkeypatch.setattr(
                "PrivateBrowserManager.profile_transfer._discover_cdp_ws_url",
                lambda port, timeout=15.0, proc=None: srv_extract.ws_url,
            )
            extracted = extract_cookies_via_cdp(tmp_path / "chrome", tmp_path / "prof", timeout=4.0)
            assert len(extracted) == 2
            assert get_calls == 2
        finally:
            srv_extract.close()
