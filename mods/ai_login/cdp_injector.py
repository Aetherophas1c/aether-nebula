"""Zero-dependency loopback Chrome DevTools Protocol (CDP) cookie injector.

Strictly restricts all HTTP discovery and WebSocket connections to ``127.0.0.1``
on the exact ephemeral ``cdp_port`` assigned by :class:`BrowserLauncher`.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import socket
import struct
import time
from typing import Any
from urllib.parse import urlsplit

from .parsers import PlatformInjectionSpec, classify_probe_response


_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class CDPInjectionError(RuntimeError):
    """Raised when CDP discovery, WebSocket transport, or cookie injection fails."""


def _assert_loopback_ws_url(ws_url: str, expected_port: int) -> tuple[str, int, str]:
    parsed = urlsplit(ws_url)
    if parsed.scheme != "ws":
        raise CDPInjectionError("CDP 调试地址协议不合法")
    host = (parsed.hostname or "").lower()
    if host not in ("127.0.0.1", "localhost"):
        raise CDPInjectionError(f"安全拦截：拒绝连接非本机 CDP 地址 ({host})")
    port = parsed.port
    if port != int(expected_port):
        raise CDPInjectionError(f"安全拦截：CDP 端口不匹配 ({port} != {expected_port})")
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return "127.0.0.1", int(expected_port), path


def discover_page_ws_url(cdp_port: int, *, timeout: float = 12.0) -> str:
    """Poll ``127.0.0.1:{cdp_port}/json/list`` until a Page target is ready."""
    deadline = time.monotonic() + max(1.0, float(timeout))
    last_error = "未检测到浏览器调试端口"
    while time.monotonic() < deadline:
        conn: http.client.HTTPConnection | None = None
        try:
            conn = http.client.HTTPConnection("127.0.0.1", int(cdp_port), timeout=2.0)
            conn.request("GET", "/json/list")
            resp = conn.getresponse()
            raw = resp.read()
            if resp.status == 200:
                targets = json.loads(raw.decode("utf-8"))
                if isinstance(targets, list):
                    for target in targets:
                        if (
                            isinstance(target, dict)
                            and target.get("type") == "page"
                            and isinstance(target.get("webSocketDebuggerUrl"), str)
                            and target["webSocketDebuggerUrl"].strip()
                        ):
                            return target["webSocketDebuggerUrl"].strip()
            last_error = f"HTTP {resp.status}"
        except Exception as exc:
            last_error = str(exc)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        time.sleep(0.25)
    raise CDPInjectionError(f"等待浏览器 CDP 页面目标超时 ({last_error})")


class LoopbackCDPClient:
    """Minimal RFC 6455 WebSocket client restricted to ``127.0.0.1``."""

    def __init__(self, ws_url: str, expected_port: int, *, timeout: float = 15.0) -> None:
        host, port, path = _assert_loopback_ws_url(ws_url, expected_port)
        self._sock = socket.create_connection((host, port), timeout=timeout)
        self._sock.settimeout(timeout)
        self._buf = bytearray()
        self._msg_id = 0
        self._events: list[dict[str, Any]] = []
        self._handshake(host, port, path)

    def _recv_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise CDPInjectionError("CDP WebSocket 连接已断开")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _handshake(self, host: str, port: int, path: str) -> None:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        )
        self._sock.sendall(req.encode("ascii"))

        while b"\r\n\r\n" not in self._buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise CDPInjectionError("CDP WebSocket 握手中断")
            self._buf.extend(chunk)

        sep = self._buf.index(b"\r\n\r\n")
        header_bytes = bytes(self._buf[:sep])
        del self._buf[: sep + 4]
        lines = header_bytes.decode("latin-1").split("\r\n")
        if not lines or "101" not in lines[0]:
            raise CDPInjectionError(f"CDP WebSocket 握手失败: {lines[0] if lines else '空响应'}")

        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        if headers.get("sec-websocket-accept") != expected_accept:
            raise CDPInjectionError("CDP WebSocket 握手签名校验失败")

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        mask_key = os.urandom(4)
        length = len(payload)
        header = bytearray([0x80 | (opcode & 0x0F)])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + masked)

    def _recv_message(self, timeout: float) -> str:
        self._sock.settimeout(timeout)
        fragments: list[bytes] = []
        while True:
            b1, b2 = self._recv_exact(2)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                (length,) = struct.unpack("!H", self._recv_exact(2))
            elif length == 127:
                (length,) = struct.unpack("!Q", self._recv_exact(8))
            mask_key = self._recv_exact(4) if masked else b""
            payload = self._recv_exact(length)
            if masked:
                payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))

            if opcode == 0x9:  # Ping
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:  # Pong
                continue
            if opcode == 0x8:  # Close
                raise CDPInjectionError("浏览器关闭了 CDP 调试会话")

            fragments.append(payload)
            if fin:
                return b"".join(fragments).decode("utf-8", errors="replace")

    def send(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        self._msg_id += 1
        req_id = self._msg_id
        body = json.dumps({"id": req_id, "method": method, "params": params or {}}).encode("utf-8")
        self._send_frame(0x1, body)

        deadline = time.monotonic() + max(0.5, float(timeout))
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CDPInjectionError(f"CDP 调用超时: {method}")
            msg = json.loads(self._recv_message(remaining))
            if msg.get("id") == req_id:
                if "error" in msg:
                    err = msg["error"]
                    raise CDPInjectionError(
                        f"CDP {method} 失败: {err.get('message') if isinstance(err, dict) else err}"
                    )
                return msg.get("result") or {}
            if "method" in msg:
                self._events.append(msg)

    def wait_for_event(self, event_name: str, *, timeout: float = 15.0) -> dict[str, Any] | None:
        for idx, ev in enumerate(self._events):
            if ev.get("method") == event_name:
                return self._events.pop(idx)

        deadline = time.monotonic() + max(0.5, float(timeout))
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            try:
                msg = json.loads(self._recv_message(remaining))
            except (socket.timeout, TimeoutError):
                return None
            if msg.get("method") == event_name:
                return msg
            if "method" in msg:
                self._events.append(msg)

    def close(self) -> None:
        try:
            self._send_frame(0x8, b"")
        except Exception:
            pass
        try:
            self._sock.close()
        except Exception:
            pass

    def __enter__(self) -> "LoopbackCDPClient":
        return self

    def __exit__(self, *_args: Any) -> None:
        self.close()


def inject_cookies_and_verify(
    cdp_port: int,
    spec: PlatformInjectionSpec,
    *,
    verify_in_page: bool = True,
    page_timeout: float = 20.0,
) -> dict[str, Any]:
    """Clear stale session cookies, inject ``spec.cookies``, navigate, and optionally probe."""
    ws_url = discover_page_ws_url(cdp_port, timeout=12.0)
    with LoopbackCDPClient(ws_url, cdp_port, timeout=page_timeout) as client:
        client.send("Network.enable")
        client.send("Page.enable")

        # 1. Clear stale session cookies / chunks before writing fresh ones
        for name in spec.delete_cookie_names:
            try:
                client.send(
                    "Network.deleteCookies",
                    {"name": name, "url": spec.cookie_url, "domain": spec.domain},
                    timeout=5.0,
                )
            except CDPInjectionError:
                pass

        # 2. Write new cookies into the persistent Chromium profile
        client.send("Network.setCookies", {"cookies": spec.cookies}, timeout=10.0)

        # 3. Navigate to platform start URL
        client.send("Page.navigate", {"url": spec.start_url}, timeout=15.0)
        client.wait_for_event("Page.loadEventFired", timeout=min(page_timeout, 15.0))

        probe_result: dict[str, Any] = {
            "ok": True,
            "status": "unchecked",
            "message": "Cookie 已注入并已打开目标页面（未执行页面内探测）",
        }
        if verify_in_page:
            try:
                eval_res = client.send(
                    "Runtime.evaluate",
                    {
                        "expression": spec.probe_expression,
                        "awaitPromise": True,
                        "returnByValue": True,
                    },
                    timeout=min(page_timeout, 15.0),
                )
                val = (eval_res.get("result") or {}).get("value")
                if isinstance(val, dict):
                    probe_result = classify_probe_response(
                        spec.platform,
                        int(val.get("status") or 0),
                        str(val.get("text") or ""),
                    )
                else:
                    probe_result = {
                        "ok": False,
                        "status": "unchecked",
                        "message": "Cookie 已写入，页面探测未返回有效结构（请直接在窗口中查看）",
                    }
            except Exception as exc:
                probe_result = {
                    "ok": False,
                    "status": "unchecked",
                    "message": f"Cookie 已写入，页面内探测超时或被拦截（{exc}）",
                }

        return {
            "injected_cookies": len(spec.cookies),
            "start_url": spec.start_url,
            "probe": probe_result,
        }
