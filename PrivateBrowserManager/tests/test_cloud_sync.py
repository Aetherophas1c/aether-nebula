"""Comprehensive offline unit & integration tests for PrivateBrowserManager.cloud_sync.

All network tests run exclusively against in-process localhost HTTP mock servers
(``127.0.0.1:0``) or ``httpx.MockTransport`` with zero external internet access.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
from datetime import datetime, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import threading
import time
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlsplit
from xml.sax.saxutils import escape as xml_escape
import zipfile

import httpx
import pytest

from PrivateBrowserManager.cloud_sync import (
    CLOUD_SYNC_SCHEMA_VERSION,
    CloudAutoBackupScheduler,
    CloudSyncAuthError,
    CloudSyncConfig,
    CloudSyncConflictError,
    CloudSyncError,
    S3CompatClient,
    WebDAVClient,
    compute_sync_diff,
    create_storage_client,
    download_and_decrypt_vault_backup,
    list_remote_backups,
    list_remote_profiles,
    merge_cloud_config_update,
    normalize_cloud_config,
    normalize_prefix,
    pull_profile_encrypted,
    push_profile_encrypted,
    sanitize_cloud_config_for_ui,
    sign_aws_v4_request,
    test_cloud_connection,
    upload_encrypted_vault_backup,
)
from PrivateBrowserManager.profile_transfer import encrypt_payload_bytes, is_encrypted_bundle


# ---------------------------------------------------------------------------
# Local Mock WebDAV Server (Basic + Digest Auth, Multi-Namespace XML)
# ---------------------------------------------------------------------------


class _MockWebDAVStore:
    def __init__(
        self,
        *,
        base_prefix: str = "/dav",
        username: str = "alice",
        password: str = "s3cr3t-dav",
        auth_mode: str = "basic",  # "basic" | "digest" | "none"
        xml_style: str = "D",  # "D" | "d" | "default"
    ) -> None:
        self.base_prefix = base_prefix.rstrip("/")
        self.username = username
        self.password = password
        self.auth_mode = auth_mode
        self.xml_style = xml_style
        self.realm = "AetherMockDAV"
        self.nonce = "7f9a8b6c5d4e3f2a1b0c"
        self.opaque = "opaque123456"
        self.lock = threading.Lock()
        self.dirs: set[str] = {""}
        self.files: dict[str, dict[str, Any]] = {}
        self.request_log: list[tuple[str, str, int]] = []


def _parse_digest_header(header_val: str) -> dict[str, str]:
    params: dict[str, str] = {}
    body = header_val[len("Digest ") :] if header_val.lower().startswith("digest ") else header_val
    for match in re.finditer(r'([a-zA-Z0-9_-]+)=(?:"([^"]*)"|([^,\s]*))', body):
        key = match.group(1).lower()
        val = match.group(2) if match.group(2) is not None else match.group(3)
        params[key] = val
    return params


def _verify_digest_auth(
    *,
    method: str,
    header_val: str,
    expected_user: str,
    expected_pass: str,
    expected_realm: str,
    expected_nonce: str,
) -> bool:
    if not header_val or not header_val.lower().startswith("digest "):
        return False
    p = _parse_digest_header(header_val)
    if p.get("username") != expected_user or p.get("realm") != expected_realm:
        return False
    if p.get("nonce") != expected_nonce:
        return False
    uri = p.get("uri", "")
    ha1 = hashlib.md5(f"{expected_user}:{expected_realm}:{expected_pass}".encode("utf-8")).hexdigest()
    ha2 = hashlib.md5(f"{method.upper()}:{uri}".encode("utf-8")).hexdigest()
    qop = p.get("qop", "")
    if qop:
        nc = p.get("nc", "")
        cnonce = p.get("cnonce", "")
        expected = hashlib.md5(f"{ha1}:{expected_nonce}:{nc}:{cnonce}:{qop}:{ha2}".encode("utf-8")).hexdigest()
    else:
        expected = hashlib.md5(f"{ha1}:{expected_nonce}:{ha2}".encode("utf-8")).hexdigest()
    return hmac.compare_digest(p.get("response", "").lower(), expected.lower())


class _MockWebDAVServer:
    def __init__(self, store: _MockWebDAVStore) -> None:
        self.store = store
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._make_handler())
        self.port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}{store.base_prefix}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        store = self.store

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def _read_body(self) -> bytes:
                length = int(self.headers.get("Content-Length") or "0")
                return self.rfile.read(length) if length > 0 else b""

            def _send(self, code: int, body: bytes = b"", headers: Mapping[str, str] | None = None) -> None:
                store.request_log.append((self.command, self.path, code))
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                if body and self.command != "HEAD":
                    self.wfile.write(body)

            def _check_auth(self) -> bool:
                if store.auth_mode == "none":
                    return True
                auth = self.headers.get("Authorization") or ""
                if store.auth_mode == "basic":
                    expected = "Basic " + base64.b64encode(
                        f"{store.username}:{store.password}".encode("utf-8")
                    ).decode("ascii")
                    if hmac.compare_digest(auth, expected):
                        return True
                    self._send(401, b"Unauthorized", {"WWW-Authenticate": f'Basic realm="{store.realm}"'})
                    return False

                if store.auth_mode == "digest":
                    if _verify_digest_auth(
                        method=self.command,
                        header_val=auth,
                        expected_user=store.username,
                        expected_pass=store.password,
                        expected_realm=store.realm,
                        expected_nonce=store.nonce,
                    ):
                        return True
                    challenge = (
                        f'Digest realm="{store.realm}", '
                        f'nonce="{store.nonce}", '
                        f'qop="auth", '
                        f'algorithm=MD5, '
                        f'opaque="{store.opaque}"'
                    )
                    self._send(401, b"Digest Required", {"WWW-Authenticate": challenge})
                    return False
                return False

            def _rel_path(self) -> str | None:
                raw_path = unquote(urlsplit(self.path).path)
                prefix = store.base_prefix
                if prefix:
                    if raw_path == prefix or raw_path == prefix + "/":
                        return ""
                    if not raw_path.startswith(prefix + "/"):
                        return None
                    return raw_path[len(prefix) + 1 :].strip("/")
                return raw_path.strip("/")

            def do_MKCOL(self) -> None:
                self._read_body()
                if not self._check_auth():
                    return
                rel = self._rel_path()
                if rel is None:
                    self._send(404)
                    return
                with store.lock:
                    if rel in store.dirs or rel in store.files:
                        self._send(405)
                        return
                    parent = rel.rsplit("/", 1)[0] if "/" in rel else ""
                    if parent not in store.dirs:
                        self._send(409)
                        return
                    store.dirs.add(rel)
                self._send(201)

            def do_PUT(self) -> None:
                body = self._read_body()
                if not self._check_auth():
                    return
                rel = self._rel_path()
                if rel is None or not rel:
                    self._send(400)
                    return
                with store.lock:
                    parent = rel.rsplit("/", 1)[0] if "/" in rel else ""
                    if parent not in store.dirs:
                        self._send(409)
                        return
                    etag = hashlib.md5(body).hexdigest()
                    store.files[rel] = {
                        "data": body,
                        "etag": f'"{etag}"',
                        "content_type": self.headers.get("Content-Type", "application/octet-stream"),
                        "last_modified": "Thu, 03 Dec 2026 10:00:00 GMT",
                    }
                self._send(201, b"", {"ETag": f'"{etag}"'})

            def do_GET(self) -> None:
                self._read_body()
                if not self._check_auth():
                    return
                rel = self._rel_path()
                if rel is None:
                    self._send(404)
                    return
                with store.lock:
                    entry = store.files.get(rel)
                if entry is None:
                    self._send(404)
                    return
                self._send(
                    200,
                    entry["data"],
                    {
                        "Content-Type": entry["content_type"],
                        "ETag": entry["etag"],
                        "Last-Modified": entry["last_modified"],
                    },
                )

            def do_HEAD(self) -> None:
                self._read_body()
                if not self._check_auth():
                    return
                rel = self._rel_path()
                if rel is None:
                    self._send(404)
                    return
                with store.lock:
                    entry = store.files.get(rel)
                if entry is None:
                    self._send(404)
                    return
                store.request_log.append((self.command, self.path, 200))
                self.send_response(200)
                self.send_header("Content-Length", str(len(entry["data"])))
                self.send_header("Content-Type", entry["content_type"])
                self.send_header("ETag", entry["etag"])
                self.send_header("Last-Modified", entry["last_modified"])
                self.end_headers()

            def do_DELETE(self) -> None:
                self._read_body()
                if not self._check_auth():
                    return
                rel = self._rel_path()
                if rel is None or not rel:
                    self._send(404)
                    return
                with store.lock:
                    if rel in store.files:
                        del store.files[rel]
                        self._send(204)
                        return
                    if rel in store.dirs:
                        store.dirs.discard(rel)
                        self._send(204)
                        return
                self._send(404)

            def do_PROPFIND(self) -> None:
                self._read_body()
                if not self._check_auth():
                    return
                rel = self._rel_path()
                if rel is None:
                    self._send(404)
                    return
                depth = self.headers.get("Depth", "1").strip()
                with store.lock:
                    is_dir = rel in store.dirs
                    is_file = rel in store.files
                    if not is_dir and not is_file:
                        self._send(404)
                        return

                    items: list[tuple[str, bool, dict[str, Any] | None]] = []
                    if is_dir:
                        items.append((rel, True, None))
                        if depth != "0":
                            prefix = f"{rel}/" if rel else ""
                            for d in sorted(store.dirs):
                                if not d or d == rel:
                                    continue
                                if d.startswith(prefix):
                                    rem = d[len(prefix) :]
                                    if "/" not in rem:
                                        items.append((d, True, None))
                            for f, meta in sorted(store.files.items()):
                                if f.startswith(prefix):
                                    rem = f[len(prefix) :]
                                    if "/" not in rem:
                                        items.append((f, False, meta))
                    else:
                        items.append((rel, False, store.files[rel]))

                xml_payload = self._render_multistatus(items)
                self._send(207, xml_payload, {"Content-Type": "application/xml; charset=utf-8"})

            def _render_multistatus(self, items: list[tuple[str, bool, dict[str, Any] | None]]) -> bytes:
                style = store.xml_style
                if style == "default":
                    ns = 'xmlns="DAV:"'
                    p = ""
                else:
                    ns = f'xmlns:{style}="DAV:"'
                    p = f"{style}:"

                parts = [f'<?xml version="1.0" encoding="utf-8"?><{p}multistatus {ns}>']
                for item_rel, is_dir, meta in items:
                    encoded_rel = "/".join(quote(seg, safe="-_.~") for seg in item_rel.split("/")) if item_rel else ""
                    href = f"{store.base_prefix}/{encoded_rel}" if encoded_rel else f"{store.base_prefix}/"
                    if is_dir and not href.endswith("/"):
                        href += "/"
                    parts.append(f"<{p}response><{p}href>{xml_escape(href)}</{p}href>")
                    parts.append(f"<{p}propstat><{p}prop>")
                    if is_dir:
                        parts.append(f"<{p}resourcetype><{p}collection/></{p}resourcetype>")
                    else:
                        assert meta is not None
                        parts.append(f"<{p}resourcetype/>")
                        parts.append(f"<{p}getcontentlength>{len(meta['data'])}</{p}getcontentlength>")
                        parts.append(f"<{p}getetag>{xml_escape(meta['etag'])}</{p}getetag>")
                        parts.append(f"<{p}getlastmodified>{xml_escape(meta['last_modified'])}</{p}getlastmodified>")
                        parts.append(f"<{p}getcontenttype>{xml_escape(meta['content_type'])}</{p}getcontenttype>")
                    parts.append(f"</{p}prop><{p}status>HTTP/1.1 200 OK</{p}status></{p}propstat>")
                    # Include a 404 propstat block (like Nextcloud / SabreDAV) to verify parser ignores it
                    parts.append(
                        f"<{p}propstat><{p}prop><{p}quota-used-bytes/></{p}prop>"
                        f"<{p}status>HTTP/1.1 404 Not Found</{p}status></{p}propstat>"
                    )
                    parts.append(f"</{p}response>")
                parts.append(f"</{p}multistatus>")
                return "".join(parts).encode("utf-8")

        return Handler

    def __enter__(self) -> _MockWebDAVServer:
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


# ---------------------------------------------------------------------------
# Local Mock S3 Server with Real Server-Side AWS Signature V4 Verification
# ---------------------------------------------------------------------------


class _MockS3Store:
    def __init__(
        self,
        *,
        bucket: str = "nebula-test-bucket",
        access_key_id: str = "AKIAEXAMPLE123456",
        secret_access_key: str = "SecretKey/Example+987654321",
        region: str = "us-east-1",
        expected_session_token: str = "",
        page_size: int = 1000,
    ) -> None:
        self.bucket = bucket
        self.access_key_id = access_key_id
        self.secret_access_key = secret_access_key
        self.region = region
        self.expected_session_token = expected_session_token
        self.page_size = page_size
        self.lock = threading.Lock()
        self.objects: dict[str, dict[str, Any]] = {}
        self.request_log: list[tuple[str, str, int]] = []


def _verify_s3_sigv4(
    *,
    method: str,
    full_url: str,
    headers: Mapping[str, str],
    payload: bytes,
    store: _MockS3Store,
) -> tuple[bool, str, str]:
    lower_headers = {k.lower(): v for k, v in headers.items()}
    auth = lower_headers.get("authorization", "")
    amz_date = lower_headers.get("x-amz-date", "")
    if not auth.startswith("AWS4-HMAC-SHA256 ") or not amz_date:
        return False, "AccessDenied", "Missing SigV4 authorization headers"

    if store.expected_session_token:
        if lower_headers.get("x-amz-security-token", "") != store.expected_session_token:
            return False, "InvalidToken", "Session token mismatch"

    m = re.match(
        r"^AWS4-HMAC-SHA256\s+Credential=([^/]+)/([^,]+),\s*SignedHeaders=([^,]+),\s*Signature=([0-9a-f]{64})$",
        auth.strip(),
    )
    if not m:
        return False, "AuthorizationHeaderMalformed", "Malformed Authorization header"

    key_id, scope, signed_header_names_str, provided_sig = m.groups()
    if key_id != store.access_key_id:
        return False, "InvalidAccessKeyId", "Access key ID does not exist"

    expected_scope = f"{amz_date[:8]}/{store.region}/s3/aws4_request"
    if scope != expected_scope:
        return False, "AuthorizationHeaderMalformed", f"Credential scope mismatch: {scope}"

    signed_names = [h.strip().lower() for h in signed_header_names_str.split(";") if h.strip()]
    headers_to_sign = {name: lower_headers.get(name, "") for name in signed_names}
    recomputed = sign_aws_v4_request(
        method=method,
        url=full_url,
        access_key_id=store.access_key_id,
        secret_access_key=store.secret_access_key,
        region=store.region,
        service="s3",
        headers=headers_to_sign,
        payload=payload,
        session_token=headers_to_sign.get("x-amz-security-token", ""),
        amz_datetime=amz_date,
    )
    expected_auth = recomputed["Authorization"]
    if not hmac.compare_digest(auth.strip(), expected_auth):
        return False, "SignatureDoesNotMatch", "Request signature does not match"
    return True, "", ""


class _MockS3Server:
    def __init__(self, store: _MockS3Store) -> None:
        self.store = store
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._make_handler())
        self.port = self._server.server_address[1]
        self.endpoint = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        store = self.store
        server_ref = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def _read_body(self) -> bytes:
                length = int(self.headers.get("Content-Length") or "0")
                return self.rfile.read(length) if length > 0 else b""

            def _send(self, code: int, body: bytes = b"", headers: Mapping[str, str] | None = None) -> None:
                store.request_log.append((self.command, self.path, code))
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                if body and self.command != "HEAD":
                    self.wfile.write(body)

            def _send_s3_error(self, status: int, code: str, message: str) -> None:
                xml = (
                    f'<?xml version="1.0" encoding="UTF-8"?>'
                    f"<Error><Code>{xml_escape(code)}</Code><Message>{xml_escape(message)}</Message></Error>"
                ).encode("utf-8")
                self._send(status, xml, {"Content-Type": "application/xml"})

            def _verify_and_extract_bucket_key(self, body: bytes) -> tuple[str, str] | None:
                host = self.headers.get("Host") or f"127.0.0.1:{server_ref.port}"
                full_url = f"http://{host}{self.path}"
                ok, err_code, err_msg = _verify_s3_sigv4(
                    method=self.command,
                    full_url=full_url,
                    headers=dict(self.headers.items()),
                    payload=body,
                    store=store,
                )
                if not ok:
                    self._send_s3_error(403, err_code, err_msg)
                    return None

                parsed = urlsplit(self.path)
                path = parsed.path.lstrip("/")
                if "/" in path:
                    bucket_enc, key_enc = path.split("/", 1)
                    bucket = unquote(bucket_enc)
                    key = "/".join(unquote(seg) for seg in key_enc.split("/")) if key_enc else ""
                else:
                    bucket = unquote(path)
                    key = ""
                if bucket != store.bucket:
                    self._send_s3_error(404, "NoSuchBucket", f"Bucket not found: {bucket}")
                    return None
                return bucket, key

            def do_GET(self) -> None:
                body = self._read_body()
                extracted = self._verify_and_extract_bucket_key(body)
                if extracted is None:
                    return
                _, key = extracted
                parsed = urlsplit(self.path)
                qs = parse_qs(parsed.query, keep_blank_values=True)

                if not key and qs.get("list-type") == ["2"]:
                    prefix = (qs.get("prefix") or [""])[0]
                    token = (qs.get("continuation-token") or [""])[0]
                    start_idx = int(token) if token.isdigit() else 0

                    with store.lock:
                        matching = [
                            (k, meta) for k, meta in sorted(store.objects.items()) if k.startswith(prefix)
                        ]
                    page = matching[start_idx : start_idx + store.page_size]
                    has_more = (start_idx + store.page_size) < len(matching)
                    next_token = str(start_idx + store.page_size) if has_more else ""

                    parts = [
                        '<?xml version="1.0" encoding="UTF-8"?>',
                        '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">',
                        f"<Name>{xml_escape(store.bucket)}</Name>",
                        f"<Prefix>{xml_escape(prefix)}</Prefix>",
                        f"<KeyCount>{len(page)}</KeyCount>",
                        f"<IsTruncated>{'true' if has_more else 'false'}</IsTruncated>",
                    ]
                    if next_token:
                        parts.append(f"<NextContinuationToken>{xml_escape(next_token)}</NextContinuationToken>")
                    for obj_key, meta in page:
                        parts.append("<Contents>")
                        parts.append(f"<Key>{xml_escape(obj_key)}</Key>")
                        parts.append(f"<LastModified>{xml_escape(meta['last_modified'])}</LastModified>")
                        parts.append(f"<ETag>{xml_escape(meta['etag'])}</ETag>")
                        parts.append(f"<Size>{len(meta['data'])}</Size>")
                        parts.append("<StorageClass>STANDARD</StorageClass>")
                        parts.append("</Contents>")
                    parts.append("</ListBucketResult>")
                    self._send(200, "".join(parts).encode("utf-8"), {"Content-Type": "application/xml"})
                    return

                with store.lock:
                    obj = store.objects.get(key)
                if obj is None:
                    self._send_s3_error(404, "NoSuchKey", f"Key not found: {key}")
                    return
                self._send(
                    200,
                    obj["data"],
                    {
                        "Content-Type": obj["content_type"],
                        "ETag": obj["etag"],
                        "Last-Modified": obj["last_modified"],
                    },
                )

            def do_HEAD(self) -> None:
                body = self._read_body()
                extracted = self._verify_and_extract_bucket_key(body)
                if extracted is None:
                    return
                _, key = extracted
                with store.lock:
                    obj = store.objects.get(key)
                if obj is None:
                    store.request_log.append((self.command, self.path, 404))
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                store.request_log.append((self.command, self.path, 200))
                self.send_response(200)
                self.send_header("Content-Length", str(len(obj["data"])))
                self.send_header("Content-Type", obj["content_type"])
                self.send_header("ETag", obj["etag"])
                self.send_header("Last-Modified", obj["last_modified"])
                self.end_headers()

            def do_PUT(self) -> None:
                body = self._read_body()
                extracted = self._verify_and_extract_bucket_key(body)
                if extracted is None:
                    return
                _, key = extracted
                etag = f'"{hashlib.md5(body).hexdigest()}"'
                with store.lock:
                    store.objects[key] = {
                        "data": body,
                        "etag": etag,
                        "content_type": self.headers.get("Content-Type", "application/octet-stream"),
                        "last_modified": "2026-12-03T10:00:00.000Z",
                    }
                self._send(200, b"", {"ETag": etag})

            def do_DELETE(self) -> None:
                body = self._read_body()
                extracted = self._verify_and_extract_bucket_key(body)
                if extracted is None:
                    return
                _, key = extracted
                with store.lock:
                    existed = key in store.objects
                    store.objects.pop(key, None)
                if existed:
                    self._send(204)
                else:
                    self._send_s3_error(404, "NoSuchKey", f"Key not found: {key}")

        return Handler

    def __enter__(self) -> _MockS3Server:
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


# ---------------------------------------------------------------------------
# 1. Config Normalization, Sanitization, Merging & Factory Tests
# ---------------------------------------------------------------------------


class TestCloudSyncConfig:
    def test_defaults_and_normalization(self) -> None:
        cfg = normalize_cloud_config(None)
        assert isinstance(cfg, CloudSyncConfig)
        assert cfg.enabled is False
        assert cfg.provider == "webdav"
        assert cfg.prefix == "aether-nebula"
        assert cfg.s3_region == "auto"
        assert cfg.s3_addressing_style == "path"
        assert cfg.proxy_mode == "direct"
        assert cfg.proxy_node_id is None
        assert cfg.auto_backup_interval_hours == 24
        assert cfg.backup_retain_count == 10

        custom = normalize_cloud_config(
            {
                "enabled": "true",
                "provider": "S3",
                "prefix": " /team\\prod//vault/ ",
                "verify_tls": "false",
                "s3_endpoint": "https://r2.example.com/",
                "s3_addressing_style": "VIRTUAL",
                "proxy_mode": "node",
                "proxy_node_id": "42",
                "auto_backup_interval_hours": 0,
                "backup_retain_count": -5,
            }
        )
        assert custom.enabled is True
        assert custom.provider == "s3"
        assert custom.prefix == "team/prod/vault"
        assert custom.verify_tls is False
        assert custom.s3_endpoint == "https://r2.example.com"
        assert custom.s3_addressing_style == "virtual"
        assert custom.proxy_mode == "node"
        assert custom.proxy_node_id == 42
        assert custom.auto_backup_interval_hours == 1
        assert custom.backup_retain_count == 1

    def test_prefix_normalization_and_traversal_rejection(self) -> None:
        assert normalize_prefix("///foo/bar///") == "foo/bar"
        assert normalize_prefix("") == ""
        assert normalize_prefix("/") == ""
        with pytest.raises(CloudSyncError):
            normalize_prefix("aether/../secret")

    def test_invalid_enum_values_rejected(self) -> None:
        with pytest.raises(CloudSyncError):
            normalize_cloud_config({"provider": "ftp"})
        with pytest.raises(CloudSyncError):
            normalize_cloud_config({"s3_addressing_style": "legacy"})
        with pytest.raises(CloudSyncError):
            normalize_cloud_config({"proxy_mode": "tor"})

    def test_sanitize_cloud_config_for_ui_strips_all_secrets(self) -> None:
        cfg = CloudSyncConfig(
            enabled=True,
            provider="s3",
            passphrase="ultra-secret-passphrase",
            webdav_url="https://dav.example.com/dav",
            webdav_username="alice",
            webdav_password="dav-secret-password",
            s3_endpoint="https://s3.example.com",
            s3_bucket="vault",
            s3_access_key_id="AKIA123",
            s3_secret_access_key="s3-super-secret-key",
            s3_session_token="sts-temp-token",
        )
        sanitized = sanitize_cloud_config_for_ui(cfg)
        dumped = json.dumps(sanitized)

        for secret_val in ("ultra-secret-passphrase", "dav-secret-password", "s3-super-secret-key", "sts-temp-token"):
            assert secret_val not in dumped
        for secret_key in ("webdav_password", "s3_secret_access_key", "passphrase", "s3_session_token"):
            assert not sanitized.get(secret_key)

        assert sanitized["has_webdav_password"] is True
        assert sanitized["has_s3_secret_key"] is True
        assert sanitized["has_passphrase"] is True
        assert sanitized["has_s3_session_token"] is True
        assert sanitized["s3_access_key_id"] == "AKIA123"

        empty_ui = sanitize_cloud_config_for_ui({})
        assert empty_ui["has_webdav_password"] is False
        assert empty_ui["has_s3_secret_key"] is False
        assert empty_ui["has_passphrase"] is False
        assert empty_ui["has_s3_session_token"] is False

    def test_merge_cloud_config_update_preserves_and_clears_secrets(self) -> None:
        existing = CloudSyncConfig(
            enabled=True,
            provider="webdav",
            prefix="my-vault",
            passphrase="orig-pass",
            webdav_url="https://dav.example.com",
            webdav_username="alice",
            webdav_password="orig-dav-pwd",
            s3_secret_access_key="orig-s3-secret",
            s3_session_token="orig-sts",
        )

        # Round-tripping sanitized UI dict or empty strings must preserve all secrets
        ui_roundtrip = sanitize_cloud_config_for_ui(existing)
        ui_roundtrip["prefix"] = "updated-prefix"
        ui_roundtrip["webdav_password"] = ""
        ui_roundtrip["passphrase"] = None  # type: ignore[assignment]
        merged1 = merge_cloud_config_update(existing, ui_roundtrip)
        assert merged1.prefix == "updated-prefix"
        assert merged1.webdav_password == "orig-dav-pwd"
        assert merged1.passphrase == "orig-pass"
        assert merged1.s3_secret_access_key == "orig-s3-secret"
        assert merged1.s3_session_token == "orig-sts"

        # Explicit update replaces specified secret while keeping others
        merged2 = merge_cloud_config_update(
            merged1,
            {
                "passphrase": "new-pass",
                "clear_webdav_password": True,
                "clear_s3_secret_key": True,
                "clear_s3_session_token": True,
            },
        )
        assert merged2.passphrase == "new-pass"
        assert merged2.webdav_password == ""
        assert merged2.s3_secret_access_key == ""
        assert merged2.s3_session_token == ""

        # Explicit clear_passphrase
        merged3 = merge_cloud_config_update(merged2, {"clear_passphrase": True})
        assert merged3.passphrase == ""

    def test_create_storage_client_proxy_modes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        base_dav = {"provider": "webdav", "webdav_url": "http://127.0.0.1:9999/dav"}

        with create_storage_client({**base_dav, "proxy_mode": "direct"}) as c_direct:
            assert isinstance(c_direct, WebDAVClient)
            assert c_direct._client._trust_env is False

        # Clean environment: system mode delegates directly to httpx trust_env=True
        for var in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "FTP_PROXY", "ftp_proxy"):
            monkeypatch.delenv(var, raising=False)
        with create_storage_client({**base_dav, "proxy_mode": "system"}) as c_sys:
            assert c_sys._client._trust_env is True

        # Linux/GNOME desktop environment exporting ALL_PROXY=socks://... must normalize cleanly
        monkeypatch.setenv("ALL_PROXY", "socks://127.0.0.1:10808/")
        monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:10808/")
        with create_storage_client({**base_dav, "proxy_mode": "system"}) as c_sys_socks:
            assert isinstance(c_sys_socks, WebDAVClient)
            assert len(c_sys_socks._client._mounts) >= 1

        with create_storage_client(
            {**base_dav, "proxy_mode": "custom", "proxy_url": "http://127.0.0.1:7890"}
        ) as c_custom:
            assert c_custom._client._trust_env is False

        with create_storage_client(
            {**base_dav, "proxy_mode": "custom", "proxy_url": "socks://127.0.0.1:10808"}
        ) as c_custom_socks:
            assert c_custom_socks._client._trust_env is False

        with pytest.raises(CloudSyncError):
            create_storage_client({**base_dav, "proxy_mode": "custom", "proxy_url": ""})

        # Fail closed when proxy_mode="node" has no resolved_proxy_url
        with pytest.raises(CloudSyncError):
            create_storage_client({**base_dav, "proxy_mode": "node"})

        with create_storage_client(
            {**base_dav, "proxy_mode": "node", "proxy_node_id": 7},
            resolved_proxy_url="http://127.0.0.1:10809",
        ) as c_node:
            assert c_node._client._trust_env is False

    def test_direct_script_import_fallback(self) -> None:
        """Verify cloud_sync.py imports cleanly as a top-level module (PyInstaller style)."""
        pkg_dir = Path(__file__).resolve().parents[1]
        code = (
            "import cloud_sync; "
            "assert hasattr(cloud_sync, 'WebDAVClient'); "
            "assert hasattr(cloud_sync, 'S3CompatClient'); "
            "assert hasattr(cloud_sync, 'sign_aws_v4_request')"
        )
        res = subprocess.run(
            [sys.executable, "-c", code],
            cwd=str(pkg_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, res.stderr


# ---------------------------------------------------------------------------
# 2. Pure-Stdlib AWS Signature V4 Tests (Including Official AWS Test Vectors)
# ---------------------------------------------------------------------------


class TestAWSSignatureV4:
    def test_official_aws_s3_get_object_vector(self) -> None:
        """Verify exact byte-for-byte match against AWS S3 SigV4 GET Object reference vector."""
        signed = sign_aws_v4_request(
            method="GET",
            url="https://examplebucket.s3.amazonaws.com/test.txt",
            access_key_id="AKIAIOSFODNN7EXAMPLE",
            secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            region="us-east-1",
            service="s3",
            headers={"Range": "bytes=0-9"},
            payload=b"",
            amz_datetime="20130524T000000Z",
        )
        assert (
            signed["X-Amz-Content-Sha256"]
            == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )
        assert signed["X-Amz-Date"] == "20130524T000000Z"
        assert signed["Host"] == "examplebucket.s3.amazonaws.com"
        assert signed["Authorization"] == (
            "AWS4-HMAC-SHA256 "
            "Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "
            "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, "
            "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        )

    def test_official_aws_s3_put_object_vector(self) -> None:
        """Verify exact match against AWS S3 SigV4 PUT Object reference vector."""
        signed = sign_aws_v4_request(
            method="PUT",
            url="https://examplebucket.s3.amazonaws.com/test$file.text",
            access_key_id="AKIAIOSFODNN7EXAMPLE",
            secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            region="us-east-1",
            service="s3",
            headers={
                "Date": "Fri, 24 May 2013 00:00:00 GMT",
                "x-amz-storage-class": "REDUCED_REDUNDANCY",
            },
            payload=b"Welcome to Amazon S3.",
            amz_datetime=datetime(2013, 5, 24, 0, 0, 0, tzinfo=timezone.utc),
        )
        assert (
            signed["X-Amz-Content-Sha256"]
            == "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
        )
        assert signed["Authorization"] == (
            "AWS4-HMAC-SHA256 "
            "Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "
            "SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class, "
            "Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
        )

    def test_official_aws_s3_list_bucket_query_sorting_vector(self) -> None:
        """Verify canonical query string sorting against AWS S3 ListBucket reference vector."""
        signed = sign_aws_v4_request(
            method="GET",
            url="https://examplebucket.s3.amazonaws.com?max-keys=2&prefix=J",
            access_key_id="AKIAIOSFODNN7EXAMPLE",
            secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            region="us-east-1",
            service="s3",
            payload=b"",
            amz_datetime="20130524T000000Z",
        )
        assert signed["Authorization"] == (
            "AWS4-HMAC-SHA256 "
            "Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "
            "SignedHeaders=host;x-amz-content-sha256;x-amz-date, "
            "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
        )

    def test_session_token_and_non_default_port(self) -> None:
        signed = sign_aws_v4_request(
            method="GET",
            url="http://127.0.0.1:9000/my-bucket/a%20b/file.nebula?list-type=2",
            access_key_id="AKIA123",
            secret_access_key="SECRET456",
            region="auto",
            session_token="STS_TOKEN_ABC",
            amz_datetime="20261203T090000Z",
        )
        assert signed["Host"] == "127.0.0.1:9000"
        assert signed["X-Amz-Security-Token"] == "STS_TOKEN_ABC"
        assert "x-amz-security-token" in signed["Authorization"]
        assert "Credential=AKIA123/20261203/auto/s3/aws4_request" in signed["Authorization"]


# ---------------------------------------------------------------------------
# 3. WebDAVClient Tests (Basic Auth, Digest Fallback, XML Namespaces)
# ---------------------------------------------------------------------------


class TestWebDAVClient:
    @pytest.mark.parametrize("xml_style", ["D", "d", "default"])
    def test_basic_auth_crud_and_xml_namespaces(self, xml_style: str) -> None:
        store = _MockWebDAVStore(auth_mode="basic", xml_style=xml_style)
        with _MockWebDAVServer(store) as srv:
            with WebDAVClient(srv.base_url, username="alice", password="s3cr3t-dav") as client:
                assert client.auth_mode == "basic"
                client.mkcol("aether-nebula/profiles")
                # Idempotent MKCOL (ignores 405)
                client.mkcol("aether-nebula/profiles")

                # Auto-create nested collection via PUT on 409
                client.put_bytes("aether-nebula/deep/nested/hello world.txt", b"payload-123", "text/plain")
                client.put_bytes("aether-nebula/profiles/p1.nebula", b"blob-data")

                meta = client.head("aether-nebula/profiles/p1.nebula")
                assert meta is not None
                assert meta["size"] == len(b"blob-data")
                assert meta["etag"]
                assert client.head("aether-nebula/profiles/missing.nebula") is None

                assert client.get_bytes("aether-nebula/deep/nested/hello world.txt") == b"payload-123"
                assert client.get_bytes("aether-nebula/profiles/p1.nebula") == b"blob-data"

                # PROPFIND depth=1 includes collection + children
                prop_entries = client.propfind("aether-nebula/profiles", depth="1")
                assert any(e["is_dir"] and e["path"] == "aether-nebula/profiles" for e in prop_entries)
                assert any(not e["is_dir"] and e["name"] == "p1.nebula" for e in prop_entries)

                # list_files returns ONLY files inside prefix
                listed = client.list_files("aether-nebula/profiles")
                assert len(listed) == 1
                assert listed[0]["key"] == "aether-nebula/profiles/p1.nebula"
                assert listed[0]["size"] == len(b"blob-data")

                # Missing collection returns [] cleanly
                assert client.list_files("nonexistent/folder") == []

                assert client.delete("aether-nebula/profiles/p1.nebula") is True
                assert client.delete("aether-nebula/profiles/p1.nebula") is False

    def test_digest_auth_automatic_fallback(self) -> None:
        store = _MockWebDAVStore(auth_mode="digest", xml_style="d")
        with _MockWebDAVServer(store) as srv:
            with WebDAVClient(srv.base_url, username="alice", password="s3cr3t-dav") as client:
                assert client.auth_mode == "basic"
                client.mkcol("aether-nebula/profiles")
                assert client.auth_mode == "digest"

                client.put_bytes("aether-nebula/profiles/digest.bin", b"digest-ok")
                assert client.get_bytes("aether-nebula/profiles/digest.bin") == b"digest-ok"
                files = client.list_files("aether-nebula/profiles")
                assert [f["name"] for f in files] == ["digest.bin"]
                assert client.delete("aether-nebula/profiles/digest.bin") is True

    def test_auth_failure_raises_cloud_sync_auth_error(self) -> None:
        for mode in ("basic", "digest"):
            store = _MockWebDAVStore(auth_mode=mode)
            with _MockWebDAVServer(store) as srv:
                with WebDAVClient(srv.base_url, username="alice", password="wrong-password") as client:
                    with pytest.raises(CloudSyncAuthError):
                        client.list_files("")


# ---------------------------------------------------------------------------
# 4. S3CompatClient Tests (Path Style, Virtual Style, Pagination, Auth)
# ---------------------------------------------------------------------------


class TestS3CompatClient:
    def test_path_style_crud_and_paginated_list_objects_v2(self) -> None:
        store = _MockS3Store(page_size=2, expected_session_token="TOKEN_XYZ")
        with _MockS3Server(store) as srv:
            with S3CompatClient(
                endpoint=srv.endpoint,
                bucket=store.bucket,
                access_key_id=store.access_key_id,
                secret_access_key=store.secret_access_key,
                region=store.region,
                addressing_style="path",
                session_token="TOKEN_XYZ",
            ) as client:
                for idx in range(5):
                    client.put_object(f"aether-nebula/items/obj_{idx}.bin", f"data-{idx}".encode("utf-8"))

                # ListObjectsV2 must paginate through 3 pages (2 + 2 + 1 = 5)
                listed = client.list_objects_v2(prefix="aether-nebula/items/")
                assert [item["key"] for item in listed] == [
                    f"aether-nebula/items/obj_{idx}.bin" for idx in range(5)
                ]
                assert all(item["size"] == 6 for item in listed)

                # Unified adapter methods
                assert len(client.list_files("aether-nebula/items")) == 5
                meta = client.head("aether-nebula/items/obj_2.bin")
                assert meta is not None and meta["size"] == 6
                assert client.head("aether-nebula/items/missing.bin") is None
                assert client.get_bytes("aether-nebula/items/obj_2.bin") == b"data-2"
                assert client.delete("aether-nebula/items/obj_2.bin") is True
                assert client.delete("aether-nebula/items/obj_2.bin") is False

    def test_virtual_hosted_style_url_and_sigv4_verification(self) -> None:
        """Verify virtual-hosted style URL (https://<bucket>.<host>/<key>) and SigV4 end-to-end."""
        store = _MockS3Store(bucket="vault-prod", region="ap-southeast-1")
        seen_urls: list[str] = []
        seen_hosts: list[str] = []

        def _transport_handler(request: httpx.Request) -> httpx.Response:
            seen_urls.append(str(request.url))
            seen_hosts.append(request.headers.get("host", ""))
            payload = request.content or b""
            ok, err_code, err_msg = _verify_s3_sigv4(
                method=request.method,
                full_url=str(request.url),
                headers=dict(request.headers.items()),
                payload=payload,
                store=store,
            )
            if not ok:
                xml = f"<Error><Code>{err_code}</Code><Message>{err_msg}</Message></Error>"
                return httpx.Response(403, content=xml.encode("utf-8"))

            key = unquote(request.url.path.lstrip("/"))
            if request.method == "PUT":
                store.objects[key] = {
                    "data": payload,
                    "etag": f'"{hashlib.md5(payload).hexdigest()}"',
                    "content_type": request.headers.get("content-type", "application/octet-stream"),
                    "last_modified": "2026-12-03T10:00:00.000Z",
                }
                return httpx.Response(200)
            if request.method == "GET" and request.url.params.get("list-type") == "2":
                prefix = request.url.params.get("prefix", "")
                items = "".join(
                    f"<Contents><Key>{xml_escape(k)}</Key><Size>{len(v['data'])}</Size>"
                    f"<ETag>{xml_escape(v['etag'])}</ETag><LastModified>{v['last_modified']}</LastModified></Contents>"
                    for k, v in sorted(store.objects.items())
                    if k.startswith(prefix)
                )
                xml = (
                    f'<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                    f"<IsTruncated>false</IsTruncated>{items}</ListBucketResult>"
                )
                return httpx.Response(200, content=xml.encode("utf-8"))
            if request.method == "GET":
                obj = store.objects.get(key)
                if obj is None:
                    return httpx.Response(404)
                return httpx.Response(200, content=obj["data"])
            if request.method == "HEAD":
                obj = store.objects.get(key)
                if obj is None:
                    return httpx.Response(404)
                return httpx.Response(200, headers={"Content-Length": str(len(obj["data"])), "ETag": obj["etag"]})
            if request.method == "DELETE":
                existed = store.objects.pop(key, None) is not None
                return httpx.Response(204 if existed else 404)
            return httpx.Response(405)

        with S3CompatClient(
            endpoint="https://s3.ap-southeast-1.example.com",
            bucket="vault-prod",
            access_key_id=store.access_key_id,
            secret_access_key=store.secret_access_key,
            region="ap-southeast-1",
            addressing_style="virtual",
            transport=httpx.MockTransport(_transport_handler),
        ) as client:
            assert (
                client.build_url("aether-nebula/profiles/p1.nebula")
                == "https://vault-prod.s3.ap-southeast-1.example.com/aether-nebula/profiles/p1.nebula"
            )
            client.put_bytes("aether-nebula/profiles/p1.nebula", b"virtual-host-bytes")
            assert client.get_bytes("aether-nebula/profiles/p1.nebula") == b"virtual-host-bytes"
            assert len(client.list_files("aether-nebula/profiles")) == 1
            assert client.delete("aether-nebula/profiles/p1.nebula") is True

        assert all(h == "vault-prod.s3.ap-southeast-1.example.com" for h in seen_hosts)
        assert any(
            u == "https://vault-prod.s3.ap-southeast-1.example.com/aether-nebula/profiles/p1.nebula"
            for u in seen_urls
        )

    def test_s3_bad_signature_raises_auth_error(self) -> None:
        store = _MockS3Store()
        with _MockS3Server(store) as srv:
            with S3CompatClient(
                endpoint=srv.endpoint,
                bucket=store.bucket,
                access_key_id=store.access_key_id,
                secret_access_key="WRONG-SECRET-KEY",
                region=store.region,
            ) as client:
                with pytest.raises(CloudSyncAuthError):
                    client.list_objects_v2()


# ---------------------------------------------------------------------------
# 5. E2E Encrypted Profile Sync & Connection Probe (Both WebDAV & S3)
# ---------------------------------------------------------------------------


def _make_backend(provider: str):
    if provider == "webdav":
        store = _MockWebDAVStore(auth_mode="basic")
        server = _MockWebDAVServer(store)
        return server, store, lambda srv: CloudSyncConfig(
            enabled=True,
            provider="webdav",
            prefix="aether-nebula",
            passphrase="MyStrongE2EPassphrase!2026",
            webdav_url=srv.base_url,
            webdav_username="alice",
            webdav_password="s3cr3t-dav",
        )
    store = _MockS3Store()
    server = _MockS3Server(store)
    return server, store, lambda srv: CloudSyncConfig(
        enabled=True,
        provider="s3",
        prefix="aether-nebula",
        passphrase="MyStrongE2EPassphrase!2026",
        s3_endpoint=srv.endpoint,
        s3_region=store.region,
        s3_bucket=store.bucket,
        s3_access_key_id=store.access_key_id,
        s3_secret_access_key=store.secret_access_key,
        s3_addressing_style="path",
    )


class TestEncryptedProfileSync:
    @pytest.mark.parametrize("provider", ["webdav", "s3"])
    def test_connection_probe_and_e2e_push_pull_roundtrip(self, provider: str) -> None:
        server, store, cfg_factory = _make_backend(provider)
        with server as srv:
            cfg = cfg_factory(srv)

            # Connection probe on empty backend
            probe = test_cloud_connection(cfg)
            assert probe["ok"] is True
            assert probe["provider"] == provider
            assert probe["latency_ms"] >= 0
            assert probe["remote_profiles_count"] == 0
            assert probe["remote_backups_count"] == 0

            # Verify probe file was deleted
            remote_keys = (
                list(store.files.keys()) if provider == "webdav" else list(store.objects.keys())
            )
            assert not any(".aether_probe_" in k for k in remote_keys)

            # Empty passphrase must be rejected before touching cloud
            no_pass_cfg = merge_cloud_config_update(cfg, {"clear_passphrase": True})
            with pytest.raises(CloudSyncAuthError):
                push_profile_encrypted(
                    no_pass_cfg,
                    code="prof-01",
                    name="Alpha",
                    bundle_bytes=b"SECRET-COOKIE-PLAINTEXT-VALUE",
                )

            plaintext_bundle = b"PK\x03\x04FAKE-ZIP-SENSITIVE-COOKIE-SESSION-TOKEN-99999"
            meta1 = push_profile_encrypted(
                cfg,
                code="prof-01",
                name="Alpha Profile",
                bundle_bytes=plaintext_bundle,
                local_revision=0,
                host_os="linux",
            )
            assert meta1["schema_version"] == CLOUD_SYNC_SCHEMA_VERSION
            assert meta1["code"] == "prof-01"
            assert meta1["name"] == "Alpha Profile"
            assert meta1["revision"] == 1
            assert meta1["sha256"] == hashlib.sha256(plaintext_bundle).hexdigest()
            assert meta1["host_os"] == "linux"
            assert meta1["size_bytes"] > len(plaintext_bundle)

            # Verify cloud NEVER stores plaintext bundle or passphrase
            blob_key = "aether-nebula/profiles/prof-01.nebula"
            meta_key = "aether-nebula/profiles/prof-01.meta.json"
            raw_remote_blob = (
                store.files[blob_key]["data"] if provider == "webdav" else store.objects[blob_key]["data"]
            )
            raw_remote_meta = (
                store.files[meta_key]["data"] if provider == "webdav" else store.objects[meta_key]["data"]
            )
            assert is_encrypted_bundle(raw_remote_blob) is True
            assert b"SENSITIVE-COOKIE-SESSION-TOKEN" not in raw_remote_blob
            assert b"MyStrongE2EPassphrase" not in raw_remote_meta
            parsed_remote_meta = json.loads(raw_remote_meta.decode("utf-8"))
            assert set(parsed_remote_meta.keys()) == {
                "schema_version",
                "code",
                "name",
                "updated_at",
                "revision",
                "sha256",
                "host_os",
                "size_bytes",
            }

            # Second push bumps revision = max(local_revision, remote_revision) + 1
            meta2 = push_profile_encrypted(
                cfg,
                code="prof-01",
                name="Alpha Profile v2",
                bundle_bytes=plaintext_bundle + b"-v2",
                local_revision=3,
                host_os="macos",
            )
            assert meta2["revision"] == 4

            # List remote profiles
            listed = list_remote_profiles(cfg)
            assert len(listed) == 1
            assert listed[0]["code"] == "prof-01"
            assert listed[0]["revision"] == 4

            # Connection probe reflects profile count
            probe2 = test_cloud_connection(cfg)
            assert probe2["remote_profiles_count"] == 1

            # Pull & decrypt succeeds and verifies SHA-256
            pulled_bytes, pulled_meta = pull_profile_encrypted(cfg, "prof-01")
            assert pulled_bytes == plaintext_bundle + b"-v2"
            assert pulled_meta["revision"] == 4

            # Wrong passphrase -> CloudSyncAuthError
            wrong_pass_cfg = merge_cloud_config_update(cfg, {"passphrase": "WrongPassphrase!"})
            with pytest.raises(CloudSyncAuthError):
                pull_profile_encrypted(wrong_pass_cfg, "prof-01")

    def test_pull_detects_tampered_ciphertext_and_sha256_mismatch(self) -> None:
        server, store, cfg_factory = _make_backend("s3")
        with server as srv:
            cfg = cfg_factory(srv)
            push_profile_encrypted(
                cfg,
                code="tamper-test",
                name="Tamper",
                bundle_bytes=b"integrity-protected-payload",
            )

            # 1. Tamper meta sha256 -> CloudSyncError
            meta_key = "aether-nebula/profiles/tamper-test.meta.json"
            orig_meta_raw = store.objects[meta_key]["data"]
            bad_meta = json.loads(orig_meta_raw.decode("utf-8"))
            bad_meta["sha256"] = "0" * 64
            store.objects[meta_key]["data"] = json.dumps(bad_meta).encode("utf-8")
            with pytest.raises(CloudSyncError, match="SHA-256"):
                pull_profile_encrypted(cfg, "tamper-test")

            # Restore meta and tamper a single byte of ciphertext -> CloudSyncAuthError (HMAC fails)
            store.objects[meta_key]["data"] = orig_meta_raw
            blob_key = "aether-nebula/profiles/tamper-test.nebula"
            blob = bytearray(store.objects[blob_key]["data"])
            blob[-1] ^= 0xFF
            store.objects[blob_key]["data"] = bytes(blob)
            with pytest.raises(CloudSyncAuthError):
                pull_profile_encrypted(cfg, "tamper-test")

            # Replace blob with unencrypted plaintext -> CloudSyncError
            store.objects[blob_key]["data"] = b"UNENCRYPTED-PLAINTEXT"
            with pytest.raises(CloudSyncError, match="NEBENC01"):
                pull_profile_encrypted(cfg, "tamper-test")


# ---------------------------------------------------------------------------
# 6. Three-Way Sync Diff Calculation Tests
# ---------------------------------------------------------------------------


class TestComputeSyncDiff:
    def test_all_six_sync_statuses(self) -> None:
        local_profiles = [
            {"id": 1, "code": "p_synced", "name": "Synced", "local_hash": "aaa", "updated_at": "2026-12-01T10:00:00Z"},
            {"id": 2, "code": "p_local_only", "name": "LocalOnly", "local_hash": "bbb"},
            {"id": 3, "code": "p_local_newer", "name": "LocalNewer", "local_hash": "ccc_new"},
            {"id": 4, "code": "p_remote_newer", "name": "RemoteNewer", "local_hash": "ddd"},
            {"id": 5, "code": "p_conflict_both", "name": "ConflictBoth", "local_hash": "eee_local"},
            {"id": 6, "code": "p_conflict_no_ledger", "name": "NoLedger", "local_hash": "fff_local"},
            {"id": 7, "code": "p_converged", "name": "Converged", "local_hash": "ggg_same"},
        ]
        remote_metas = [
            {"code": "p_synced", "name": "Synced", "revision": 2, "sha256": "r_aaa", "updated_at": "2026-12-01T10:00:00Z"},
            {"code": "p_remote_only", "name": "RemoteOnly", "revision": 1, "sha256": "r_only"},
            {"code": "p_local_newer", "name": "LocalNewer", "revision": 3, "sha256": "r_ccc"},
            {"code": "p_remote_newer", "name": "RemoteNewer", "revision": 5, "sha256": "r_ddd_v5"},
            {"code": "p_conflict_both", "name": "ConflictBoth", "revision": 8, "sha256": "r_eee_remote"},
            {"code": "p_conflict_no_ledger", "name": "NoLedger", "revision": 1, "sha256": "r_fff_remote"},
            {"code": "p_converged", "name": "Converged", "revision": 4, "sha256": "ggg_same"},
        ]
        sync_ledger = {
            "p_synced": {
                "last_revision": 2,
                "last_local_hash": "aaa",
                "last_remote_sha256": "r_aaa",
                "last_synced_at": "2026-12-01T10:00:00Z",
            },
            "p_local_newer": {
                "last_revision": 3,
                "last_local_hash": "ccc_old",
                "last_remote_sha256": "r_ccc",
                "last_synced_at": "2026-12-01T10:00:00Z",
            },
            "p_remote_newer": {
                "last_revision": 4,
                "last_local_hash": "ddd",
                "last_remote_sha256": "r_ddd_v4",
                "last_synced_at": "2026-12-01T10:00:00Z",
            },
            "p_conflict_both": {
                "last_revision": 7,
                "last_local_hash": "eee_base",
                "last_remote_sha256": "r_eee_base",
                "last_synced_at": "2026-12-01T10:00:00Z",
            },
        }

        diff = compute_sync_diff(local_profiles, remote_metas, sync_ledger)
        by_code = {item["code"]: item for item in diff}

        assert by_code["p_synced"]["sync_status"] == "synced"
        assert by_code["p_local_only"]["sync_status"] == "local_only"
        assert by_code["p_remote_only"]["sync_status"] == "remote_only"
        assert by_code["p_local_newer"]["sync_status"] == "local_newer"
        assert by_code["p_remote_newer"]["sync_status"] == "remote_newer"
        assert by_code["p_conflict_both"]["sync_status"] == "conflict"
        assert by_code["p_conflict_no_ledger"]["sync_status"] == "conflict"
        assert by_code["p_converged"]["sync_status"] == "synced"

    def test_timestamp_fallback_when_local_hash_absent(self) -> None:
        diff = compute_sync_diff(
            local_profiles=[{"code": "p_ts", "name": "TS", "updated_at": "2026-12-03 12:00:00"}],
            remote_metas=[{"code": "p_ts", "name": "TS", "revision": 2, "sha256": "abc"}],
            sync_ledger={
                "p_ts": {
                    "last_revision": 2,
                    "last_local_hash": "",
                    "last_remote_sha256": "abc",
                    "last_synced_at": "2026-12-03T11:00:00Z",
                }
            },
        )
        assert diff[0]["sync_status"] == "local_newer"


# ---------------------------------------------------------------------------
# 7. Encrypted Vault Backup, Retention Pruning & Zip-Slip Defense
# ---------------------------------------------------------------------------


def _create_sample_sqlite(path: Path, tag: str) -> None:
    conn = sqlite3.connect(str(path))
    try:
        conn.execute("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT)")
        conn.execute("INSERT INTO kv (k, v) VALUES (?, ?)", ("tag", tag))
        conn.commit()
    finally:
        conn.close()


class TestVaultBackupAndRestore:
    @pytest.mark.parametrize("provider", ["webdav", "s3"])
    def test_upload_prune_list_and_restore_backup(self, provider: str, tmp_path: Path) -> None:
        vault_src = tmp_path / "vault_snapshot.db"
        _create_sample_sqlite(vault_src, "snapshot-v4")
        mod_file_a = tmp_path / "ai_login_state.json"
        mod_file_a.write_text('{"accounts": 3}', encoding="utf-8")
        mod_dir = tmp_path / "mod_extra"
        mod_dir.mkdir()
        (mod_dir / "cache.db").write_bytes(b"mod-binary-data")

        server, store, cfg_factory = _make_backend(provider)
        with server as srv:
            cfg = cfg_factory(srv)

            # Upload 4 timestamped backups with retain_count=2
            res1 = upload_encrypted_vault_backup(cfg, vault_src, timestamp="20260101_000001", retain_count=2)
            res2 = upload_encrypted_vault_backup(cfg, vault_src, timestamp="20260101_000002", retain_count=2)
            res3 = upload_encrypted_vault_backup(cfg, vault_src, timestamp="20260101_000003", retain_count=2)
            res4 = upload_encrypted_vault_backup(
                cfg,
                vault_src,
                mod_backup_paths=[mod_file_a, mod_dir],
                timestamp="20260101_000004",
                retain_count=2,
            )

            assert res1["pruned"] == []
            assert res2["pruned"] == []
            assert res3["pruned"] == ["vault_backup_20260101_000001.nebula-bak"]
            assert res4["pruned"] == ["vault_backup_20260101_000002.nebula-bak"]
            assert res4["filename"] == "vault_backup_20260101_000004.nebula-bak"
            assert res4["remote_key"] == "aether-nebula/backups/vault_backup_20260101_000004.nebula-bak"
            assert len(res4["sha256"]) == 64

            # Verify remote blob is encrypted NEBENC01 (no plaintext SQLite header!)
            raw_remote = (
                store.files[res4["remote_key"]]["data"]
                if provider == "webdav"
                else store.objects[res4["remote_key"]]["data"]
            )
            assert is_encrypted_bundle(raw_remote) is True
            assert b"SQLite format 3" not in raw_remote

            # List backups -> only newest 2 remain, sorted newest-first
            backups = list_remote_backups(cfg)
            assert [b["filename"] for b in backups] == [
                "vault_backup_20260101_000004.nebula-bak",
                "vault_backup_20260101_000003.nebula-bak",
            ]

            # Restore by bare filename
            restore_dir_1 = tmp_path / "restore_by_name"
            restored1 = download_and_decrypt_vault_backup(
                cfg,
                "vault_backup_20260101_000004.nebula-bak",
                restore_dir_1,
            )
            assert restored1["vault_db_path"].is_file()
            assert restored1["vault_db_path"].read_bytes() == vault_src.read_bytes()
            assert len(restored1["mod_files"]) == 2
            assert restored1["manifest"]["timestamp"] == "20260101_000004"

            # Verify restored SQLite DB is readable and intact
            conn = sqlite3.connect(str(restored1["vault_db_path"]))
            try:
                val = conn.execute("SELECT v FROM kv WHERE k = 'tag'").fetchone()[0]
                assert val == "snapshot-v4"
            finally:
                conn.close()

            # Restore by full remote_key
            restore_dir_2 = tmp_path / "restore_by_key"
            restored2 = download_and_decrypt_vault_backup(cfg, res4["remote_key"], restore_dir_2)
            assert restored2["vault_db_path"].read_bytes() == vault_src.read_bytes()

            # Wrong passphrase fails with CloudSyncAuthError
            bad_cfg = merge_cloud_config_update(cfg, {"passphrase": "wrong-backup-pass"})
            with pytest.raises(CloudSyncAuthError):
                download_and_decrypt_vault_backup(bad_cfg, res4["filename"], tmp_path / "restore_bad")

    @pytest.mark.parametrize(
        "malicious_member",
        [
            "../evil.txt",
            "mods/../../escape.txt",
            "/etc/passwd",
            "C:\\Windows\\evil.dll",
            "mods\\..\\escape.txt",
            "unauthorized_top_level.txt",
        ],
    )
    def test_download_rejects_zip_slip_and_disallowed_paths(
        self,
        malicious_member: str,
        tmp_path: Path,
    ) -> None:
        server, store, cfg_factory = _make_backend("s3")
        with server as srv:
            cfg = cfg_factory(srv)
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("vault.db", b"fake-db")
                zf.writestr(malicious_member, b"pwned")
            encrypted = encrypt_payload_bytes(buf.getvalue(), cfg.passphrase)

            key = "aether-nebula/backups/vault_backup_20260101_999999.nebula-bak"
            store.objects[key] = {
                "data": encrypted,
                "etag": '"abc"',
                "content_type": "application/octet-stream",
                "last_modified": "2026-12-03T10:00:00.000Z",
            }

            dest = tmp_path / "safe_dest"
            with pytest.raises(CloudSyncError):
                download_and_decrypt_vault_backup(cfg, key, dest)
            assert not (tmp_path / "evil.txt").exists()
            assert not (tmp_path / "escape.txt").exists()

    def test_download_rejects_symlink_member_in_zip(self, tmp_path: Path) -> None:
        server, store, cfg_factory = _make_backend("s3")
        with server as srv:
            cfg = cfg_factory(srv)
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("vault.db", b"fake-db")
                sym = zipfile.ZipInfo("mods/link_to_secret")
                sym.external_attr = (0o120777 << 16)
                zf.writestr(sym, "/etc/passwd")
            encrypted = encrypt_payload_bytes(buf.getvalue(), cfg.passphrase)
            key = "aether-nebula/backups/vault_backup_20260101_888888.nebula-bak"
            store.objects[key] = {
                "data": encrypted,
                "etag": '"sym"',
                "content_type": "application/octet-stream",
                "last_modified": "2026-12-03T10:00:00.000Z",
            }
            with pytest.raises(CloudSyncError, match="符号链接"):
                download_and_decrypt_vault_backup(cfg, key, tmp_path / "sym_dest")


# ---------------------------------------------------------------------------
# 8. CloudAutoBackupScheduler Tests
# ---------------------------------------------------------------------------


class TestCloudAutoBackupScheduler:
    def test_scheduler_periodic_execution_reconfigure_and_error_resilience(self) -> None:
        events: list[float] = []
        done_event = threading.Event()
        fail_first = {"flag": True}

        def _callback() -> None:
            events.append(time.monotonic())
            if fail_first["flag"]:
                fail_first["flag"] = False
                raise RuntimeError("transient network hiccup")
            if len(events) >= 3:
                done_event.set()

        sched = CloudAutoBackupScheduler(check_interval_seconds=0.01)
        try:
            # Disabled initially: should not fire
            sched.configure(enabled=False, interval_hours=0.00002, callback=_callback)
            sched.start()
            assert sched.is_running is True
            time.sleep(0.08)
            assert len(events) == 0

            # Enable with ~54ms interval (0.000015 hours)
            sched.configure(enabled=True, interval_hours=0.000015, callback=_callback)
            assert done_event.wait(timeout=3.0), f"Scheduler only fired {len(events)} times"
            assert sched.run_count >= 2
            assert sched.last_error is None  # cleared after subsequent success
            assert sched.last_run_utc is not None

            # Disable again and ensure callbacks pause cleanly
            sched.configure(enabled=False, interval_hours=0.000015)
            time.sleep(0.05)
            count_after_disable = len(events)
            time.sleep(0.12)
            assert len(events) == count_after_disable
        finally:
            sched.stop(timeout=2.0)

        assert sched.is_running is False
        # Verify exception hierarchy
        assert issubclass(CloudSyncAuthError, CloudSyncError)
        assert issubclass(CloudSyncConflictError, CloudSyncError)
        assert issubclass(CloudSyncError, RuntimeError)
