"""Loopback-only Chrome DevTools Protocol client built on the standard library.

Nebula's frozen runtime ships no websocket or browser-automation packages (see the
Mod guide, section 4.3), so this module implements the small RFC 6455 client the
ChatGPT operations need. Connections are restricted to ``127.0.0.1`` on the exact
CDP port Nebula assigned to the profile.
"""

from __future__ import annotations

import base64
import collections
import hashlib
import http.client
import json
import os
import socket
import struct
import time
from typing import Any, Callable
from urllib.parse import urlsplit

LOOPBACK = "127.0.0.1"
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class CDPError(RuntimeError):
    """Raised for CDP discovery, transport, or protocol failures."""


def _http_json(port: int, path: str, *, method: str = "GET", timeout: float = 3.0) -> Any:
    conn = http.client.HTTPConnection(LOOPBACK, int(port), timeout=timeout)
    try:
        conn.request(method, path)
        resp = conn.getresponse()
        raw = resp.read()
        if resp.status != 200:
            raise CDPError(f"CDP HTTP {method} {path} -> {resp.status}")
        return json.loads(raw.decode("utf-8"))
    finally:
        conn.close()


def is_alive(port: int | None) -> bool:
    if not port:
        return False
    try:
        _http_json(int(port), "/json/version", timeout=1.5)
        return True
    except (OSError, ValueError, CDPError):
        return False


def wait_page_target(port: int, *, prefer_host: str = "", timeout: float = 20.0) -> dict[str, Any]:
    """Poll ``/json/list`` until a normal page target exists; prefer one on ``prefer_host``."""
    deadline = time.monotonic() + max(1.0, timeout)
    last_error = "no page target yet"
    while time.monotonic() < deadline:
        try:
            targets = _http_json(port, "/json/list")
            pages = [
                t
                for t in targets
                if isinstance(t, dict)
                and t.get("type") == "page"
                and str(t.get("webSocketDebuggerUrl") or "").strip()
                and not str(t.get("url") or "").startswith(("devtools://", "chrome-extension://"))
            ]
            if pages:
                preferred = [t for t in pages if prefer_host and prefer_host in str(t.get("url") or "")]
                return (preferred or pages)[0]
        except (OSError, ValueError, CDPError) as exc:
            last_error = str(exc)
        time.sleep(0.3)
    raise CDPError(f"等待浏览器页面就绪超时（{last_error}）")


def _mask(payload: bytes, key: bytes) -> bytes:
    if not payload:
        return b""
    n = len(payload)
    stream = (key * (n // 4 + 1))[:n]
    return (int.from_bytes(payload, "big") ^ int.from_bytes(stream, "big")).to_bytes(n, "big")


class CDPSession:
    """Minimal CDP websocket session bound to a single target."""

    def __init__(self, ws_url: str, port: int, *, timeout: float = 20.0) -> None:
        parsed = urlsplit(ws_url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "ws" or host not in (LOOPBACK, "localhost") or parsed.port != int(port):
            raise CDPError("安全拦截：只允许连接本机 Nebula 分配的 CDP 调试端口")
        path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        self._sock = socket.create_connection((LOOPBACK, int(port)), timeout=timeout)
        self._buf = bytearray()
        self._next_id = 0
        self._events: collections.deque[dict[str, Any]] = collections.deque(maxlen=4000)
        try:
            self._handshake(int(port), path)
        except BaseException:
            self._sock.close()
            raise

    # -- transport -------------------------------------------------------

    def _recv_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._sock.recv(max(65536, n - len(self._buf)))
            if not chunk:
                raise CDPError("CDP 连接已断开")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _handshake(self, port: int, path: str) -> None:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        accept = base64.b64encode(hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()).decode("ascii")
        self._sock.sendall(
            (
                f"GET {path} HTTP/1.1\r\nHost: {LOOPBACK}:{port}\r\nUpgrade: websocket\r\n"
                f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            ).encode("ascii")
        )
        while b"\r\n\r\n" not in self._buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise CDPError("CDP 握手中断")
            self._buf.extend(chunk)
        sep = self._buf.index(b"\r\n\r\n")
        lines = bytes(self._buf[:sep]).decode("latin-1").split("\r\n")
        del self._buf[: sep + 4]
        if not lines or " 101 " not in f"{lines[0]} ":
            raise CDPError(f"CDP 握手失败: {lines[0] if lines else 'empty response'}")
        headers = {k.strip().lower(): v.strip() for k, _, v in (ln.partition(":") for ln in lines[1:])}
        if headers.get("sec-websocket-accept") != accept:
            raise CDPError("CDP 握手签名校验失败")

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        key = os.urandom(4)
        n = len(payload)
        header = bytearray([0x80 | opcode])
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", n))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", n))
        self._sock.sendall(bytes(header) + key + _mask(payload, key))

    def _recv_message(self, timeout: float) -> dict[str, Any]:
        deadline = time.monotonic() + max(0.05, timeout)
        parts: list[bytes] = []
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("CDP frame receive timed out")
            self._sock.settimeout(max(0.05, remaining))
            b1, b2 = self._recv_exact(2)
            opcode = b1 & 0x0F
            length = b2 & 0x7F
            if length == 126:
                (length,) = struct.unpack("!H", self._recv_exact(2))
            elif length == 127:
                (length,) = struct.unpack("!Q", self._recv_exact(8))
            key = self._recv_exact(4) if b2 & 0x80 else b""
            payload = self._recv_exact(length)
            if key:
                payload = _mask(payload, key)
            if opcode == 0x9:
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            if opcode == 0x8:
                raise CDPError("浏览器关闭了 CDP 会话")
            parts.append(payload)
            if b1 & 0x80:
                raw_text = b"".join(parts).decode("utf-8", errors="replace")
                try:
                    msg = json.loads(raw_text)
                except ValueError as exc:
                    raise CDPError(f"CDP 返回了无效 JSON: {exc}") from exc
                if not isinstance(msg, dict):
                    raise CDPError("CDP 返回了非对象 JSON 消息")
                return msg

    # -- protocol --------------------------------------------------------

    def send(self, method: str, params: dict[str, Any] | None = None, *, timeout: float = 20.0) -> dict[str, Any]:
        self._next_id += 1
        msg_id = self._next_id
        self._send_frame(0x1, json.dumps({"id": msg_id, "method": method, "params": params or {}}).encode("utf-8"))
        deadline = time.monotonic() + max(0.5, timeout)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CDPError(f"CDP 调用超时: {method}")
            try:
                msg = self._recv_message(remaining)
            except (socket.timeout, TimeoutError):
                continue
            if msg.get("id") == msg_id:
                if "error" in msg:
                    err = msg["error"]
                    raise CDPError(f"CDP {method} 失败: {err.get('message') if isinstance(err, dict) else err}")
                return msg.get("result") or {}
            if "method" in msg:
                self._events.append(msg)

    def wait_event(self, predicate: Callable[[dict[str, Any]], bool], *, timeout: float) -> dict[str, Any] | None:
        """Return (and consume) the first buffered or incoming event matching ``predicate``."""
        for ev in list(self._events):
            if predicate(ev):
                self._events.remove(ev)
                return ev
        deadline = time.monotonic() + max(0.05, timeout)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            try:
                msg = self._recv_message(remaining)
            except (socket.timeout, TimeoutError):
                return None
            if "method" not in msg:
                continue
            if predicate(msg):
                return msg
            self._events.append(msg)

    def pump(self, duration: float) -> None:
        """Buffer incoming events for ``duration`` seconds."""
        self.wait_event(lambda _ev: False, timeout=duration)

    def drain_events(self, method_prefix: str = "") -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        keep: collections.deque[dict[str, Any]] = collections.deque(maxlen=self._events.maxlen)
        for ev in self._events:
            if str(ev.get("method", "")).startswith(method_prefix):
                out.append(ev)
            else:
                keep.append(ev)
        self._events = keep
        return out

    def close(self) -> None:
        try:
            self._send_frame(0x8, b"")
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass

    def __enter__(self) -> "CDPSession":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()
