"""ChatGPT session, usage, and reset-card operations over a Nebula profile's CDP port.

Reads call ChatGPT's own backend endpoints from inside the page (in an isolated
world), so cookies, Cloudflare clearance, and the access token stay inside the
browser; only the summarized results come back. The reset clicks the same
"Use reset" -> "Confirm" buttons a person uses, letting the site's own client
perform the redemption. The outcome is read from the redeem response and
cross-checked against the credits endpoint.
"""

from __future__ import annotations

import base64
import json
import random
import re
import time
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlsplit

from .cdp import CDPError, CDPSession, wait_page_target

CHATGPT_HOST = "chatgpt.com"
CHATGPT_HOME = "https://chatgpt.com/"
USAGE_URL = "https://chatgpt.com/settings/usage?tab=overview"
TEMP_CHAT_URL = "https://chatgpt.com/?temporary-chat=true"

FIVE_HOUR_SECONDS = 5 * 3600
WEEK_SECONDS = 7 * 86400

# Codes returned by the redeem endpoint; mirrors codex.rateLimitResetModal.* in the web client.
REJECT_MESSAGES = {
    "nothing_to_reset": "ChatGPT 拒绝重置：当前用量无需重置（周额度可能还没用到允许重置的程度）",
    "no_credit": "ChatGPT 拒绝重置：没有可用的重置卡",
    "already_redeemed": "ChatGPT 拒绝重置：这张重置卡已经用过了",
}

Progress = Callable[[str], None]


class ChatGPTError(RuntimeError):
    def __init__(self, message: str, status: str = "error") -> None:
        super().__init__(message)
        self.status = status


# ---------------------------------------------------------------------------
# Time helpers
# ---------------------------------------------------------------------------

_FRACTION_RE = re.compile(r"\.(\d+)")


def parse_iso(value: Any) -> float | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    # Older Pythons only accept 3 or 6 fractional digits.
    text = _FRACTION_RE.sub(lambda m: "." + (m.group(1) + "000000")[:6], text, count=1)
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def iso_utc(ts: Any) -> str | None:
    if ts is None or ts == "":
        return None
    if isinstance(ts, str):
        parsed = parse_iso(ts)
        if parsed is not None:
            ts = parsed
        else:
            try:
                ts = float(ts)
            except (TypeError, ValueError):
                return None
    try:
        return datetime.fromtimestamp(float(ts), timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    except (OSError, OverflowError, ValueError, TypeError):
        return None


def fmt_local(ts: float | None) -> str:
    if ts is None:
        return "-"
    try:
        return datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M")
    except (OSError, OverflowError, ValueError, TypeError):
        return "-"


def fmt_duration(seconds: float) -> str:
    total = max(0, int(seconds))
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    if days:
        return f"{days}天{hours}小时"
    if hours:
        return f"{hours}小时{minutes}分"
    return f"{minutes}分"


# ---------------------------------------------------------------------------
# Pure data shaping (unit-tested)
# ---------------------------------------------------------------------------


def classify_session(raw: dict[str, Any] | None, *, now: float | None = None) -> dict[str, Any]:
    """Turn the in-page probe of ``/api/auth/session`` (+ ``/backend-api/me``) into a verdict."""
    now = time.time() if now is None else now
    raw = raw or {}
    out: dict[str, Any] = {
        "valid": False,
        "status": "service_error",
        "message": "",
        "email": raw.get("email"),
        "plan_type": raw.get("planType"),
        "account_structure": raw.get("structure"),
        "session_expires": raw.get("expires"),
        "access_token_expires": iso_utc(raw.get("tokenExp")) if raw.get("tokenExp") else None,
        "checked_at": iso_utc(now),
    }
    code = int(raw.get("httpStatus") or 0)
    me = int(raw.get("meStatus") or 0)
    if raw.get("fetchError"):
        out.update(status="network_error", message=f"请求 ChatGPT 会话接口失败：{raw['fetchError']}（检查代理节点）")
    elif code == 429:
        out.update(status="rate_limited", message="ChatGPT 会话接口限流 (HTTP 429)，稍后再试")
    elif code == 403 or (code and not raw.get("isJson") and code < 500):
        out.update(status="challenge", message=f"被 Cloudflare 拦截 (HTTP {code})，请在浏览器窗口里完成人机验证")
    elif code >= 500 or not raw.get("isJson"):
        out.update(status="service_error", message=f"ChatGPT 会话接口异常 (HTTP {code or '-'})")
    elif raw.get("error"):
        out.update(status="expired", message=f"会话已过期（{raw['error']}），需要重新登录")
    elif not raw.get("hasAccessToken"):
        out.update(status="expired", message="未登录或会话已过期，需要重新登录")
    elif me == 401:
        out.update(status="expired", message="访问令牌已失效 (HTTP 401)，需要重新登录")
    elif me == 403:
        detail = f"：{raw['meDetail']}" if raw.get("meDetail") else ""
        out.update(status="deactivated", message=f"账号被限制或停用 (HTTP 403{detail})")
    else:
        exp = parse_iso(raw.get("expires"))
        tail = f"，会话有效期至 {fmt_local(exp)}" if exp else ""
        out.update(valid=True, status="valid", message=f"会话有效（{raw.get('email') or '未知邮箱'}）{tail}")
    return out


def _window_label(seconds: int) -> str:
    if seconds == FIVE_HOUR_SECONDS:
        return "5 小时额度"
    if seconds == WEEK_SECONDS:
        return "每周额度"
    if seconds and seconds % 86400 == 0:
        return f"{seconds // 86400} 天额度"
    return f"{seconds / 3600:g} 小时额度"


def _window(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    seconds = int(raw.get("limit_window_seconds") or 0)
    used = float(raw.get("used_percent") or 0)
    kind = "five_hour" if seconds == FIVE_HOUR_SECONDS else "weekly" if seconds == WEEK_SECONDS else "other"
    return {
        "kind": kind,
        "label": _window_label(seconds),
        "window_seconds": seconds,
        "used_percent": round(used, 1),
        "left_percent": round(max(0.0, 100.0 - used), 1),
        "reset_at": iso_utc(raw.get("reset_at")) if raw.get("reset_at") else None,
    }


def summarize_usage(
    usage: dict[str, Any] | None,
    credits: dict[str, Any] | None,
    *,
    now: float | None = None,
) -> dict[str, Any]:
    """Shape ``/wham/usage`` + ``/wham/rate-limit-reset-credits`` into limits and cards."""
    now = time.time() if now is None else now
    usage = usage or {}
    credits = credits or {}
    rate = usage.get("rate_limit") or {}
    windows = [w for w in (_window(rate.get("primary_window")), _window(rate.get("secondary_window"))) if w]

    cards: list[dict[str, Any]] = []
    ui_index = 0
    for item in credits.get("credits") or []:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status") or "")
        expires_ts = parse_iso(item.get("expires_at"))
        card = {
            "id": item.get("id"),
            "title": str(item.get("title") or "").strip(),
            "status": status,
            "reset_type": item.get("reset_type"),
            "supported": item.get("is_supported_by_plan"),
            "granted_at": item.get("granted_at"),
            "expires_at": item.get("expires_at"),
            "usable": status == "available"
            and item.get("is_supported_by_plan") is not False
            and (expires_ts is None or expires_ts > now),
            # The usage page lists available cards in API order; this is the row index there.
            "ui_index": ui_index if status == "available" else None,
        }
        if status == "available":
            ui_index += 1
        cards.append(card)
    cards.sort(key=lambda c: parse_iso(c["expires_at"]) or float("inf"))
    usable = [c for c in cards if c["usable"]]
    summary_counts = usage.get("rate_limit_reset_credits") or {}
    available_count = credits.get("available_count", summary_counts.get("available_count"))
    return {
        "email": usage.get("email"),
        "plan_type": usage.get("plan_type"),
        "allowed": rate.get("allowed"),
        "limit_reached": rate.get("limit_reached"),
        "windows": windows,
        "reset_cards": {
            "available_count": available_count if available_count is not None else len(usable),
            "usable_count": len(usable),
            "ui_rows": ui_index,
            "cards": cards,
            "next_card_id": usable[0]["id"] if usable else None,
        },
        "read_at": iso_utc(now),
    }


def pick_card(summary: dict[str, Any]) -> dict[str, Any] | None:
    """Nearest-expiring card that can still be used."""
    cards = (summary.get("reset_cards") or {}).get("cards") or []
    usable = [c for c in cards if c.get("usable")]
    return usable[0] if usable else None


def window_by_kind(summary: dict[str, Any] | None, kind: str) -> dict[str, Any] | None:
    for w in (summary or {}).get("windows") or []:
        if w.get("kind") == kind:
            return w
    return None


def redeem_outcome(
    redeem: dict[str, Any] | None,
    card: dict[str, Any],
    before: dict[str, Any],
    after: dict[str, Any] | None,
) -> dict[str, Any]:
    """Combine the captured redeem response with the post-click credits state."""
    data = (redeem or {}).get("json")
    code = data.get("code") if isinstance(data, dict) else None
    after_cards = ((after or {}).get("reset_cards") or {}).get("cards") or []
    after_card = next((c for c in after_cards if c.get("id") == card.get("id")), None)
    consumed = after is not None and (after_card is None or after_card.get("status") != "available")
    expires = fmt_local(parse_iso(card.get("expires_at")))
    remaining = ((after or before).get("reset_cards") or {}).get("usable_count")
    http = {k: (redeem or {}).get(k) for k in ("method", "path", "status", "failed")} if redeem else None

    if code == "reset" or (code is None and consumed):
        ok, status = True, "reset"
        message = f"重置成功：已使用 {expires} 到期的重置卡，还剩 {remaining} 张"
        weekly = window_by_kind(after, "weekly")
        if weekly is not None:
            message += f"；每周额度现在剩 {weekly['left_percent']:g}%"
    elif code in REJECT_MESSAGES:
        ok, status = False, "rejected"
        message = REJECT_MESSAGES[code] + ("" if consumed else "，重置卡没有被消耗")
    elif code:
        ok, status = False, "rejected"
        message = f"ChatGPT 拒绝重置（code={code}）" + ("" if consumed else "，重置卡没有被消耗")
    elif redeem and redeem.get("failed"):
        ok, status = False, "network_error"
        message = f"重置请求网络失败：{redeem['failed']}"
    elif redeem and redeem.get("status") and int(redeem["status"]) >= 400:
        ok, status = False, "rejected"
        message = f"重置请求被拒绝 (HTTP {redeem['status']})，重置卡没有被消耗"
    else:
        ok, status = False, "unknown"
        message = "点击确认后没有捕获到重置结果，重置卡状态未变化，请打开用量页确认"
    return {
        "ok": ok,
        "status": status,
        "code": code,
        "consumed": consumed,
        "message": message,
        "card": card,
        "http": http,
        "before": {"windows": before.get("windows"), "usable_count": (before.get("reset_cards") or {}).get("usable_count")},
    }


# ---------------------------------------------------------------------------
# In-page scripts (evaluated in an isolated world)
# ---------------------------------------------------------------------------

_JS_HELPERS = r"""
const __session = async () => {
  const r = await fetch('/api/auth/session', {credentials: 'include', cache: 'no-store'});
  const text = await r.text();
  let json = null;
  try { json = JSON.parse(text); } catch (e) {}
  return {status: r.status, json: json && typeof json === 'object' ? json : null};
};
const __headers = (s) => {
  const h = {'Authorization': 'Bearer ' + s.accessToken, 'oai-language': navigator.language || 'en-US'};
  if (s.account && s.account.id) h['chatgpt-account-id'] = s.account.id;
  const m = document.cookie.match(/(?:^|;\s*)oai-did=([^;]+)/);
  if (m) h['oai-device-id'] = decodeURIComponent(m[1]);
  return h;
};
const __get = async (path, h) => {
  try {
    const r = await fetch(path, {headers: h, credentials: 'include', cache: 'no-store'});
    const text = await r.text();
    let json = null;
    try { json = JSON.parse(text); } catch (e) {}
    return {status: r.status, json};
  } catch (e) {
    return {status: 0, error: String(e)};
  }
};
"""

_SESSION_JS = (
    "(async () => {"
    + _JS_HELPERS
    + r"""
  let s;
  try { s = await __session(); } catch (e) { return {fetchError: String(e)}; }
  const j = s.json;
  const out = {httpStatus: s.status, isJson: !!j};
  if (!j) return out;
  out.hasAccessToken = typeof j.accessToken === 'string' && j.accessToken.length > 0;
  out.error = j.error || null;
  out.expires = j.expires || null;
  out.email = (j.user && j.user.email) || null;
  out.planType = (j.account && j.account.planType) || null;
  out.structure = (j.account && j.account.structure) || null;
  if (out.hasAccessToken) {
    try {
      const rawPart = (j.accessToken.split('.')[1] || '').replace(/-/g, '+').replace(/_/g, '/');
      const padded = rawPart + '='.repeat((4 - (rawPart.length % 4)) % 4);
      out.tokenExp = JSON.parse(atob(padded)).exp || null;
    } catch (e) {}
    const me = await __get('/backend-api/me', __headers(j));
    out.meStatus = me.status;
    if (me.status !== 200 && me.json) {
      const d = me.json.detail;
      out.meDetail = typeof d === 'string' ? d : (d && (d.message || d.code)) || null;
    }
  }
  return out;
})()"""
)

_USAGE_JS = (
    "(async () => {"
    + _JS_HELPERS
    + r"""
  const s = await __session();
  if (!s.json || !s.json.accessToken) return {auth: false, status: s.status};
  const h = __headers(s.json);
  const [usage, credits] = await Promise.all([
    __get('/backend-api/wham/usage', h),
    __get('/backend-api/wham/rate-limit-reset-credits', h),
  ]);
  return {auth: true, usage, credits};
})()"""
)

_READY_JS = r"""(() => ({
  href: location.href,
  host: location.host,
  ready: document.readyState,
  challenge: /just a moment|attention required|verify you are human/i.test(document.title || '') ||
    !!document.querySelector('#challenge-form, #challenge-running, #cf-challenge-running'),
}))()"""

# Each card row's button is aria-labelledby="<action label id> <card title id>" and
# aria-describedby="<expiry id>"; see settings.usage.resets.* in the web client.
_LOCATE_JS = r"""((t) => {
  const txt = (id) => { const el = id ? document.getElementById(id) : null; return el ? (el.textContent || '').trim() : ''; };
  const rows = [...document.querySelectorAll('button[aria-labelledby][aria-describedby]')].map((b) => {
    const ids = (b.getAttribute('aria-labelledby') || '').split(/\s+/).filter(Boolean);
    return {b, ids, action: txt(ids[0]), title: txt(ids[1]), desc: txt(b.getAttribute('aria-describedby'))};
  }).filter((r) => r.ids.length === 2 && r.desc);
  let expected = '';
  try {
    expected = new Intl.DateTimeFormat(document.documentElement.lang || navigator.language || undefined,
      {day: 'numeric', hour: 'numeric', minute: '2-digit', month: 'short', timeZoneName: 'short'}).format(new Date(t.expiresAt));
  } catch (e) {}
  const base = {rows: rows.length, total: t.total, expected};
  const byDate = expected ? rows.filter((r) => r.desc.includes(expected)) : [];
  let row = null, matchedBy = '';
  if (byDate.length === 1) { row = byDate[0]; matchedBy = 'expiry'; }
  else if (rows.length === t.total && t.index !== null && t.index < rows.length) { row = rows[t.index]; matchedBy = 'index'; }
  if (!row) return {found: false, reason: 'no_row', ...base};
  if (t.title && row.title !== t.title) return {found: false, reason: 'title_mismatch', rowTitle: row.title, ...base};
  if (t.notLabel && row.action === t.notLabel) return {found: false, reason: 'label_unchanged', action: row.action, ...base};
  if (row.b.disabled) return {found: false, reason: 'disabled', ...base};
  row.b.scrollIntoView({block: 'center', inline: 'nearest', behavior: 'instant'});
  const r = row.b.getBoundingClientRect();
  const x = r.left + r.width / 2, y = r.top + r.height / 2;
  const hit = document.elementFromPoint(x, y);
  return {found: true, covered: !(hit && row.b.contains(hit)), matchedBy, action: row.action, title: row.title,
          desc: row.desc, x, y, ...base};
})"""

_TOASTS_JS = r"""(() => [...document.querySelectorAll('[data-sonner-toast], [role="alert"], [role="status"]')]
  .map((e) => (e.innerText || '').trim()).filter((t) => t && t.length <= 160))()"""


# ---------------------------------------------------------------------------
# Page driver
# ---------------------------------------------------------------------------


class _Page:
    def __init__(self, port: int, *, timeout: float) -> None:
        target = wait_page_target(port, prefer_host=CHATGPT_HOST, timeout=min(timeout, 25.0))
        self.session = CDPSession(str(target["webSocketDebuggerUrl"]), port, timeout=timeout)
        self._ctx_id: int | None = None

    def close(self) -> None:
        self.session.close()

    def _world(self) -> int:
        if self._ctx_id is None:
            frame_id = self.session.send("Page.getFrameTree")["frameTree"]["frame"]["id"]
            world = self.session.send("Page.createIsolatedWorld", {"frameId": frame_id, "worldName": "nebula_gpt_reset"})
            self._ctx_id = int(world["executionContextId"])
        return self._ctx_id

    def eval(self, expression: str, *, timeout: float = 30.0) -> Any:
        last = ""
        for _ in range(5):
            try:
                res = self.session.send(
                    "Runtime.evaluate",
                    {"expression": expression, "contextId": self._world(), "awaitPromise": True, "returnByValue": True},
                    timeout=timeout,
                )
            except CDPError as exc:
                if "context" not in str(exc).lower():
                    raise
                last = str(exc)
            else:
                details = res.get("exceptionDetails")
                if not details:
                    return (res.get("result") or {}).get("value")
                last = str((details.get("exception") or {}).get("description") or details.get("text") or details)
                if "context" not in last.lower() and "destroyed" not in last.lower():
                    raise ChatGPTError(f"页面脚本执行失败：{last[:300]}")
            # Navigation replaced the document (and our isolated world); recreate it.
            self._ctx_id = None
            time.sleep(0.6)
        raise ChatGPTError(f"页面执行环境反复失效：{last[:300]}")

    def wait_for(self, expression: str, until: Callable[[Any], bool], *, timeout: float, interval: float = 0.5) -> Any:
        deadline = time.monotonic() + timeout
        value: Any = None
        while True:
            try:
                value = self.eval(expression, timeout=15.0)
            except (ChatGPTError, CDPError):
                value = None
            if until(value) or time.monotonic() >= deadline:
                return value
            time.sleep(interval)

    def navigate(self, url: str, *, timeout: float) -> None:
        res = self.session.send("Page.navigate", {"url": url}, timeout=min(timeout, 45.0))
        if res.get("errorText"):
            raise ChatGPTError(f"打开 {url} 失败：{res['errorText']}（检查代理节点）", "network_error")
        self._ctx_id = None

    def wait_ready(self, *, timeout: float, path_prefix: str = "") -> None:
        def ready(v: Any) -> bool:
            return (
                isinstance(v, dict)
                and v.get("host") == CHATGPT_HOST
                and v.get("ready") == "complete"
                and not v.get("challenge")
                and urlsplit(str(v.get("href") or "")).path.startswith(path_prefix or "/")
            )

        state = self.wait_for(_READY_JS, ready, timeout=timeout)
        if ready(state):
            return
        if isinstance(state, dict) and state.get("challenge"):
            raise ChatGPTError("Cloudflare 人机验证没有自动通过，请在浏览器窗口里手动完成验证后重试", "challenge")
        href = state.get("href") if isinstance(state, dict) else "-"
        raise ChatGPTError(f"ChatGPT 页面加载超时（当前地址 {href}）", "network_error")

    def ensure_chatgpt(self, *, timeout: float) -> None:
        href = ""
        try:
            href = str(self.eval("location.href", timeout=10.0) or "")
        except (ChatGPTError, CDPError):
            pass
        if urlsplit(href).hostname != CHATGPT_HOST:
            self.navigate(CHATGPT_HOME, timeout=timeout)
        self.wait_ready(timeout=timeout)

    def click(self, x: float, y: float) -> None:
        base = {"x": x, "y": y, "pointerType": "mouse"}
        self.session.send("Input.dispatchMouseEvent", {"type": "mouseMoved", **base})
        time.sleep(0.08)
        self.session.send("Input.dispatchMouseEvent", {"type": "mousePressed", "button": "left", "buttons": 1, "clickCount": 1, **base})
        time.sleep(0.06)
        self.session.send("Input.dispatchMouseEvent", {"type": "mouseReleased", "button": "left", "buttons": 0, "clickCount": 1, **base})

def _looks_like_redeem(path: str) -> bool:
    lowered = path.lower()
    return "redeem" in lowered or "reset" in lowered or "consume" in lowered


class _RedeemWatch:
    """Follow non-GET backend requests on a session with the Network domain enabled.

    ``started`` flips as soon as a redeem-like request is sent, so the caller can
    refuse a second click even while the first request is still in flight.
    """

    _EVENTS = ("Network.requestWillBeSent", "Network.responseReceived", "Network.loadingFinished", "Network.loadingFailed")

    def __init__(self, session: CDPSession) -> None:
        self._session = session
        self._requests: dict[str, dict[str, Any]] = {}
        self.started = False

    def poll(self, timeout: float) -> dict[str, Any] | None:
        """Process events until a redeem response completes or ``timeout`` passes."""
        deadline = time.monotonic() + timeout
        while True:
            ev = self._session.wait_event(
                lambda e: e.get("method") in self._EVENTS, timeout=max(0.05, deadline - time.monotonic())
            )
            if ev is None:
                return None
            done = self._handle(ev)
            if done is not None:
                return done
            if time.monotonic() >= deadline:
                return None

    def _handle(self, ev: dict[str, Any]) -> dict[str, Any] | None:
        params = ev.get("params") or {}
        rid = str(params.get("requestId") or "")
        if ev["method"] == "Network.requestWillBeSent":
            req = params.get("request") or {}
            url = str(req.get("url") or "")
            if req.get("method", "GET") != "GET" and "/backend-api/" in url:
                path = urlsplit(url).path
                self._requests[rid] = {"method": req.get("method"), "path": path}
                self.started = self.started or _looks_like_redeem(path)
            return None
        entry = self._requests.get(rid)
        if entry is None:
            return None
        if ev["method"] == "Network.responseReceived":
            entry["status"] = (params.get("response") or {}).get("status")
            return None
        if ev["method"] == "Network.loadingFailed":
            entry["failed"] = params.get("errorText") or "loading failed"
            return entry if _looks_like_redeem(entry["path"]) else None
        try:
            body = self._session.send("Network.getResponseBody", {"requestId": rid}, timeout=10.0)
            text = body.get("body") or ""
            if body.get("base64Encoded"):
                text = base64.b64decode(text).decode("utf-8", errors="replace")
            entry["json"] = json.loads(text) if text else None
        except (CDPError, ValueError):
            entry["json"] = None
        if (isinstance(entry["json"], dict) and "code" in entry["json"]) or _looks_like_redeem(entry["path"]):
            return entry
        return None


def _read_usage(page: _Page) -> dict[str, Any]:
    raw = page.eval(_USAGE_JS, timeout=40.0) or {}
    if not raw.get("auth"):
        raise ChatGPTError("会话已失效，无法读取用量", "expired")
    usage = raw.get("usage") or {}
    credits = raw.get("credits") or {}
    if usage.get("status") != 200:
        status = int(usage.get("status") or 0)
        kind = "expired" if status == 401 else "service_error"
        raise ChatGPTError(f"读取用量失败 (HTTP {status or usage.get('error') or '-'})", kind)
    summary = summarize_usage(usage.get("json"), credits.get("json") if credits.get("status") == 200 else None)
    summary["reset_cards"]["http_status"] = credits.get("status")
    return summary


def _open(port: int, timeout: float, progress: Progress | None) -> _Page:
    if progress:
        progress("连接浏览器调试端口…")
    page = _Page(port, timeout=timeout)
    try:
        if progress:
            progress("等待 ChatGPT 页面加载…")
        page.ensure_chatgpt(timeout=timeout)
    except BaseException:
        page.close()
        raise
    return page


# ---------------------------------------------------------------------------
# Public operations
# ---------------------------------------------------------------------------


def check_session(port: int, *, timeout: float = 60.0, progress: Progress | None = None) -> dict[str, Any]:
    page = _open(port, timeout, progress)
    try:
        session = classify_session(page.eval(_SESSION_JS, timeout=30.0))
    finally:
        page.close()
    return {"action": "session", "ok": session["valid"], "status": session["status"], "message": session["message"], "session": session}


def read_usage(port: int, *, timeout: float = 60.0, progress: Progress | None = None) -> dict[str, Any]:
    page = _open(port, timeout, progress)
    try:
        session = classify_session(page.eval(_SESSION_JS, timeout=30.0))
        if not session["valid"]:
            return {"action": "usage", "ok": False, "status": session["status"], "message": session["message"], "session": session}
        if progress:
            progress("读取用量与重置卡…")
        usage = _read_usage(page)
    finally:
        page.close()
    cards = usage["reset_cards"]
    next_card = pick_card(usage)
    message = f"读取成功：{cards['usable_count']} 张可用重置卡"
    if next_card:
        message += f"，最早 {fmt_local(parse_iso(next_card['expires_at']))} 到期"
    return {"action": "usage", "ok": True, "status": "ok", "message": message, "session": session, "usage": usage}


def reset_usage(
    port: int,
    *,
    dry_run: bool = False,
    timeout: float = 90.0,
    progress: Progress | None = None,
) -> dict[str, Any]:
    """Use the nearest-expiring reset card through the usage page's own buttons."""
    page = _open(port, timeout, progress)
    try:
        session = classify_session(page.eval(_SESSION_JS, timeout=30.0))
        if not session["valid"]:
            return {"action": "reset", "ok": False, "status": session["status"], "message": session["message"], "session": session}
        before = _read_usage(page)
        card = pick_card(before)
        base = {"action": "reset", "session": session, "usage": before}
        if card is None:
            return {**base, "ok": False, "status": "no_card", "message": "没有可用（未过期）的重置卡"}
        expires = fmt_local(parse_iso(card["expires_at"]))
        target = {
            "index": card["ui_index"],
            "total": before["reset_cards"]["ui_rows"],
            "title": card["title"],
            "expiresAt": card["expires_at"],
            "notLabel": None,
        }

        if progress:
            progress(f"打开用量页，定位 {expires} 到期的重置卡…")
        page.navigate(USAGE_URL, timeout=timeout)
        page.wait_ready(timeout=timeout, path_prefix="/settings/usage")

        def located(v: Any) -> bool:
            return isinstance(v, dict) and bool(v.get("found")) and not v.get("covered")

        spot = page.wait_for(f"{_LOCATE_JS}({json.dumps(target)})", located, timeout=40.0)
        if not located(spot):
            return {
                **base,
                "ok": False,
                "status": "ui_not_found",
                "message": "用量页上没找到这张卡的「Use reset」按钮（页面结构可能变了），没有执行重置",
                "diagnostic": spot,
            }
        if dry_run:
            return {
                **base,
                "ok": True,
                "status": "dry_run",
                "message": f"演练：将使用 {expires} 到期的重置卡（已定位按钮，未点击）",
                "reset": {"card": card, "matched_by": spot.get("matchedBy")},
            }

        try:
            notices_before = set(page.eval(_TOASTS_JS, timeout=10.0) or [])
        except (ChatGPTError, CDPError, OSError):
            notices_before = set()
        try:
            page.session.send("Page.bringToFront")
        except (CDPError, OSError):
            pass
        page.session.send("Network.enable", {"maxTotalBufferSize": 4_000_000, "maxResourceBufferSize": 1_000_000})
        watch = _RedeemWatch(page.session)
        confirm: Any = None
        clicked_confirm = False
        try:
            page.session.drain_events("Network.")
            if progress:
                progress("点击「Use reset」…")
            page.click(spot["x"], spot["y"])
            target["notLabel"] = spot["action"]
            confirm = page.wait_for(f"{_LOCATE_JS}({json.dumps(target)})", located, timeout=8.0, interval=0.3)
            redeem = watch.poll(0.3)
            # Only click "Confirm" when the first click sent nothing; never risk redeeming twice.
            if redeem is None and not watch.started and located(confirm):
                if progress:
                    progress("点击「Confirm」并等待 ChatGPT 返回结果…")
                page.click(confirm["x"], confirm["y"])
                clicked_confirm = True
            if redeem is None and (clicked_confirm or watch.started):
                redeem = watch.poll(30.0)
        finally:
            try:
                page.session.send("Network.disable")
            except (CDPError, OSError):
                pass
            page.session.drain_events("Network.")

        requested = clicked_confirm or watch.started
        code = (redeem or {}).get("json", {}).get("code") if isinstance((redeem or {}).get("json"), dict) else None
        after: dict[str, Any] | None = None
        for _ in range(8 if requested and code in ("reset", None) else 1):
            try:
                after = _read_usage(page)
            except (ChatGPTError, CDPError, OSError):
                after = None
            current = next((c for c in ((after or {}).get("reset_cards") or {}).get("cards") or [] if c.get("id") == card["id"]), None)
            if after is not None and (current is None or current.get("status") != "available"):
                break
            time.sleep(1.0)
        outcome = redeem_outcome(redeem, card, before, after)
        if not requested and outcome["status"] == "unknown":
            outcome.update(
                status="ui_not_found",
                message="点了「Use reset」但按钮没有变成「Confirm」，没有执行重置",
                diagnostic=confirm,
            )
        try:
            toasts = [t for t in page.eval(_TOASTS_JS, timeout=10.0) or [] if t not in notices_before][:5]
        except (ChatGPTError, CDPError, OSError):
            toasts = []
    finally:
        page.close()

    result = {
        "action": "reset",
        "ok": outcome["ok"],
        "status": outcome["status"],
        "message": outcome["message"],
        "session": session,
        "usage": after or before,
        "reset": outcome,
    }
    if toasts:
        result["reset"]["page_messages"] = toasts
    return result


# ---------------------------------------------------------------------------
# Keep-alive: one question in a temporary (private) chat
# ---------------------------------------------------------------------------

_COMPOSER_JS = r"""(() => {
  const dialog = [...document.querySelectorAll('[role="dialog"], [role="alertdialog"]')].some((d) => {
    const r = d.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && getComputedStyle(d).visibility !== 'hidden';
  });
  const c = document.querySelector('#prompt-textarea[contenteditable="true"], form [contenteditable="true"], #prompt-textarea');
  const base = {dialog, temporary: new URLSearchParams(location.search).get('temporary-chat') === 'true',
                tz: Intl.DateTimeFormat().resolvedOptions().timeZone || '', offset: -new Date().getTimezoneOffset()};
  if (!c) return {...base, found: false};
  c.scrollIntoView({block: 'center', behavior: 'instant'});
  const r = c.getBoundingClientRect();
  return {...base, found: true, x: r.left + Math.min(40, r.width / 2), y: r.top + r.height / 2, text: c.innerText || c.value || ''};
})()"""

# Modern ChatGPT swaps the submit button for a voice button when the composer is empty,
# so detect streaming explicitly via the "Stop" button instead of relying solely on submit.
_REPLY_JS = r"""(() => {
  const nodes = document.querySelectorAll('[data-response-body], [data-message-author-role="assistant"], [data-markdown-text-style="assistant-message"]');
  const last = nodes[nodes.length - 1];
  const stopBtn = document.querySelector('button[data-testid="stop-button"], button[aria-label*="Stop" i], button[aria-label*="停止"]');
  const sendBtn = document.querySelector('button[data-testid="send-button"], #composer-submit-button, form button[type="submit"]');
  const generating = !!stopBtn;
  return {
    generating,
    submit: !!sendBtn,
    idle: !generating,
    reply: last ? (last.innerText || '').trim().slice(0, 400) : '',
  };
})()"""

_KEYS = {
    "Enter": {"key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13},
    "Escape": {"key": "Escape", "code": "Escape", "windowsVirtualKeyCode": 27, "nativeVirtualKeyCode": 27},
}


_SHIFT = {"key": "Shift", "code": "ShiftLeft", "windowsVirtualKeyCode": 16, "nativeVirtualKeyCode": 16}

_CLEAR_COMPOSER_JS = r"""(() => {
  const c = document.querySelector('#prompt-textarea[contenteditable="true"], form [contenteditable="true"], #prompt-textarea');
  if (!c) return false;
  c.focus();
  if ('value' in c && typeof c.select === 'function') {
    c.select();
    return true;
  }
  const range = document.createRange();
  range.selectNodeContents(c);
  const sel = getSelection();
  sel.removeAllRanges();
  sel.addRange(range);
  return true;
})()"""


def _press(page: _Page, name: str, *, shift: bool = False) -> None:
    key = _KEYS[name]
    mods = {"modifiers": 8} if shift else {}
    if shift:
        page.session.send("Input.dispatchKeyEvent", {"type": "keyDown", **_SHIFT, "modifiers": 8})
    down = {"type": "keyDown", **key, **mods}
    if name == "Enter":
        down.update(text="\r", unmodifiedText="\r")
    page.session.send("Input.dispatchKeyEvent", down)
    time.sleep(0.05)
    page.session.send("Input.dispatchKeyEvent", {"type": "keyUp", **key, **mods})
    if shift:
        page.session.send("Input.dispatchKeyEvent", {"type": "keyUp", **_SHIFT})


def _type_like_person(page: _Page, text: str, rng: random.Random, between: Callable[[], None] | None = None) -> None:
    """Type line by line in small chunks with uneven pauses (about 2-25 seconds in total).

    Line breaks are Shift+Enter, as a person would type them: inserting "\n" inside a
    chunk lets the editor move the caret mid-burst and scrambles the following text.
    """
    budget = min(25.0, 2.0 + len(text) * 0.04)
    pause = budget / max(1.0, len(text) / 4.0)
    for index, line in enumerate(text.split("\n")):
        if index:
            _press(page, "Enter", shift=True)
            time.sleep(rng.uniform(0.15, 0.35))
        i = 0
        while i < len(line):
            n = rng.randint(2, 6)
            page.session.send("Input.insertText", {"text": line[i : i + n]})
            i += n
            if between:
                between()
            time.sleep(max(0.02, rng.uniform(0.4, 1.6) * pause))


def _clear_composer(page: _Page) -> None:
    if page.eval(_CLEAR_COMPOSER_JS, timeout=10.0):
        page.session.send("Input.dispatchKeyEvent", {"type": "keyDown", "key": "Backspace", "code": "Backspace", "windowsVirtualKeyCode": 8})
        page.session.send("Input.dispatchKeyEvent", {"type": "keyUp", "key": "Backspace", "code": "Backspace", "windowsVirtualKeyCode": 8})


# Put the caret at the end of the composer if focus drifted (the page re-renders while it hydrates).
_FOCUS_COMPOSER_JS = r"""(() => {
  const c = document.querySelector('#prompt-textarea[contenteditable="true"], form [contenteditable="true"], #prompt-textarea');
  if (!c) return false;
  if (!c.contains(document.activeElement) && document.activeElement !== c) {
    c.focus();
    if ('value' in c && typeof c.setSelectionRange === 'function') {
      const n = String(c.value || '').length;
      c.setSelectionRange(n, n);
    } else {
      const range = document.createRange();
      range.selectNodeContents(c);
      range.collapse(false);
      const sel = getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
    }
  }
  return c.contains(document.activeElement) || document.activeElement === c;
})()"""

_SEND_READY_JS = r"""(() => {
  const b = document.querySelector('button[data-testid="send-button"], #composer-submit-button, form button[type="submit"]');
  return !!b && !b.disabled;
})()"""

# Visible modal on top of the page: its close (x) button and, for the first-visit temporary
# chat intro only, its "Continue" button. Other dialogs are never confirmed, only closed.
_DIALOG_JS = r"""(() => {
  const shown = (e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden'; };
  const d = [...document.querySelectorAll('[role="dialog"], [role="alertdialog"]')].find(shown);
  if (!d) return null;
  const center = (b) => { const r = b.getBoundingClientRect(); return {x: r.left + r.width / 2, y: r.top + r.height / 2}; };
  const buttons = [...d.querySelectorAll('button')].filter((b) => shown(b) && !b.disabled);
  const close = buttons.find((b) => /close|dismiss|关闭/i.test((b.getAttribute('aria-label') || '') + ' ' + (b.innerText || '')));
  const text = (d.innerText || '').replace(/\s+/g, ' ').trim();
  const intro = /temporary chat|临时聊天|临时对话/i.test(text);
  const primary = intro ? buttons.find((b) => b.type === 'submit') : null;
  return {text: text.slice(0, 160), close: close ? center(close) : null, primary: primary ? center(primary) : null};
})()"""


def _dismiss_dialog(page: _Page) -> None:
    """Close a modal that covers the composer: Escape first, then its own buttons."""
    _press(page, "Escape")
    time.sleep(0.7)
    info = page.eval(_DIALOG_JS, timeout=10.0)
    if not isinstance(info, dict):
        return
    target = info.get("primary") or info.get("close")
    if target:
        page.click(target["x"], target["y"])
        time.sleep(0.8)


def _ready_composer(page: _Page, *, timeout: float) -> Any:
    """Wait for the composer, closing any modal that pops up meanwhile (some appear seconds after load)."""
    deadline = time.monotonic() + timeout
    state: Any = None
    dismissals = 0
    while time.monotonic() < deadline:
        try:
            state = page.eval(_COMPOSER_JS, timeout=10.0)
        except (ChatGPTError, CDPError):
            state = None
        if isinstance(state, dict) and state.get("dialog") and dismissals < 5:
            dismissals += 1
            _dismiss_dialog(page)
            continue
        if isinstance(state, dict) and state.get("found") and not state.get("dialog"):
            return state
        time.sleep(0.5)
    return state


def _composer_problem(page: _Page, state: Any) -> tuple[str, dict[str, Any]]:
    if isinstance(state, dict) and state.get("dialog"):
        info = page.eval(_DIALOG_JS, timeout=10.0) or {}
        text = str(info.get("text") or "")
        return f"有弹窗挡住了聊天输入框，关不掉，没有发送（弹窗：{text[:40]}）", {"dialog": text[:160]}
    return "没找到聊天输入框，没有发送", {}


def _squash(text: str) -> str:
    return re.sub(r"\s+", "", text or "")


def _post_body(request: dict[str, Any]) -> Any:
    raw = request.get("postData")
    if raw is None and request.get("postDataEntries"):
        raw = b"".join(base64.b64decode(e.get("bytes") or "") for e in request["postDataEntries"]).decode("utf-8", "replace")
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None


def keepalive_verdict(*, sent_path: str | None, blocked: bool, http_status: int | None, reply: str, waited: float) -> dict[str, Any]:
    """Classify a keep-alive attempt from what the conversation request and page showed."""
    if blocked:
        return {"ok": False, "sent": False, "status": "not_temporary", "message": "页面没处在临时聊天（隐私）模式，已拦截请求，没有发送"}
    if not sent_path:
        return {"ok": False, "sent": False, "status": "not_sent", "message": "按下发送后没有发出对话请求，没有发送"}
    if http_status and http_status >= 400:
        kind = "rate_limited" if http_status == 429 else "rejected"
        return {"ok": False, "sent": False, "status": kind, "message": f"对话请求被拒绝 (HTTP {http_status})"}
    if reply:
        return {"ok": True, "sent": True, "status": "sent", "message": f"已在临时聊天发送并收到回复（{len(reply)} 字）"}
    return {"ok": True, "sent": True, "status": "sent", "message": f"已在临时聊天发送，{int(waited)} 秒内回复还没完成"}


def send_keepalive(
    port: int,
    prompt: str,
    *,
    timeout: float = 150.0,
    rng: random.Random | None = None,
    progress: Progress | None = None,
) -> dict[str, Any]:
    """Ask ``prompt`` in a temporary chat; a request without the temporary flag is blocked, never sent."""
    rng = rng or random.Random()
    page = _open(port, timeout, progress)
    try:
        session = classify_session(page.eval(_SESSION_JS, timeout=30.0))
        base = {"action": "keepalive", "prompt": prompt, "session": session, "sent": False}
        if not session["valid"]:
            return {**base, "ok": False, "status": session["status"], "message": session["message"]}

        if progress:
            progress("打开临时聊天…")
        page.navigate(TEMP_CHAT_URL, timeout=timeout)
        page.wait_ready(timeout=timeout)

        def composer_ready(v: Any) -> bool:
            return isinstance(v, dict) and bool(v.get("found")) and not v.get("dialog")

        state = _ready_composer(page, timeout=30.0)
        if not composer_ready(state):
            message, diagnostic = _composer_problem(page, state)
            return {**base, "ok": False, "status": "ui_not_found", "message": message, "diagnostic": diagnostic}
        if not state.get("temporary"):
            return {**base, "ok": False, "status": "not_temporary", "message": "临时聊天没打开，没有发送"}
        tz = {"tz_name": state.get("tz") or None, "utc_offset_min": state.get("offset")}

        # Intercept the conversation POST so only temporary-chat requests can leave the browser.
        page.session.send("Fetch.enable", {"patterns": [{"urlPattern": "*conversation*", "requestStage": "Request"}]})
        page.session.send("Network.enable", {"maxTotalBufferSize": 2_000_000})
        sent_path: str | None = None
        blocked = False
        premature = False
        http_status: int | None = None
        reply = ""
        waited = 0.0

        def on_paused(params: dict[str, Any], *, may_send: bool) -> None:
            nonlocal sent_path, blocked, premature
            req = params.get("request") or {}
            path = urlsplit(str(req.get("url") or "")).path
            rid = params.get("requestId")
            if not rid:
                return
            try:
                if req.get("method") != "POST" or not path.endswith("/conversation"):
                    page.session.send("Fetch.continueRequest", {"requestId": rid})
                elif may_send and (_post_body(req) or {}).get("history_and_training_disabled") is True:
                    page.session.send("Fetch.continueRequest", {"requestId": rid})
                    sent_path = path
                else:
                    page.session.send("Fetch.failRequest", {"requestId": rid, "errorReason": "BlockedByClient"})
                    if may_send:
                        blocked = True
                    else:
                        premature = True
            except (CDPError, OSError):
                pass

        def settle() -> None:
            # Release side requests (e.g. /prepare, /conversations) promptly; nothing may send before Enter.
            for ev in page.session.drain_events("Fetch.requestPaused"):
                on_paused(ev.get("params") or {}, may_send=False)

        def sleep_settling(seconds: float) -> None:
            end_at = time.monotonic() + max(0.0, seconds)
            while True:
                left = end_at - time.monotonic()
                if left <= 0:
                    break
                page.session.pump(min(0.15, left))
                settle()

        try:
            try:
                page.session.send("Page.bringToFront")
            except (CDPError, OSError):
                pass
            # The thread page re-renders once while it hydrates and the first-visit temporary-chat
            # intro can pop up a few seconds later; let it settle while releasing side requests.
            sleep_settling(rng.uniform(1.8, 3.2))
            state = _ready_composer(page, timeout=20.0)
            settle()
            if not composer_ready(state):
                message, diagnostic = _composer_problem(page, state)
                return {**base, **tz, "ok": False, "status": "ui_not_found", "message": message, "diagnostic": diagnostic}
            page.click(state["x"], state["y"])
            sleep_settling(rng.uniform(0.3, 0.8))
            if progress:
                progress("输入问题…")
            typed_text = ""
            for attempt in range(2):
                if attempt:
                    _ready_composer(page, timeout=15.0)  # a modal may have eaten the keystrokes
                    _clear_composer(page)
                    sleep_settling(rng.uniform(0.6, 1.2))
                page.eval(_FOCUS_COMPOSER_JS, timeout=10.0)
                _type_like_person(page, prompt, rng, between=settle)
                sleep_settling(0.4)
                if premature:
                    return {**base, **tz, "ok": False, "status": "not_sent", "message": "输入时页面提前发出了对话请求，已拦截，没有发送"}
                typed_text = str((page.eval(_COMPOSER_JS, timeout=10.0) or {}).get("text") or "")
                if _squash(typed_text) == _squash(prompt):
                    break
            else:
                return {
                    **base,
                    **tz,
                    "ok": False,
                    "status": "ui_not_found",
                    "message": "输入框里的内容和要发的问题对不上（重输一次也不对），没有发送",
                    "diagnostic": {"typed": typed_text[:300]},
                }
            sleep_settling(rng.uniform(0.5, 1.5))
            # Enter is ignored until the app has prepared the turn; release side requests while waiting.
            ready_deadline = time.monotonic() + 12.0
            while time.monotonic() < ready_deadline:
                settle()
                try:
                    if bool(page.eval(_SEND_READY_JS, timeout=10.0)):
                        break
                except (ChatGPTError, CDPError):
                    pass
                sleep_settling(0.35)
            settle()
            if progress:
                progress("发送并等待回复…")
            if not composer_ready(_ready_composer(page, timeout=10.0)):
                message, diagnostic = _composer_problem(page, page.eval(_COMPOSER_JS, timeout=10.0))
                return {**base, **tz, "ok": False, "status": "ui_not_found", "message": message, "diagnostic": diagnostic}
            page.eval(_FOCUS_COMPOSER_JS, timeout=10.0)
            _press(page, "Enter")
            presses = 1
            started = time.monotonic()
            last_poll = 0.0
            prev_reply = ""
            stable_polls = 0
            while (waited := time.monotonic() - started) < timeout:
                if not sent_path and presses < 3 and waited > presses * 7:
                    # Still unsent: press again only if our text is still sitting in the composer.
                    still = str((page.eval(_COMPOSER_JS, timeout=10.0) or {}).get("text") or "")
                    settle_events = page.session.drain_events("Fetch.requestPaused")
                    for ev in settle_events:
                        on_paused(ev.get("params") or {}, may_send=True)
                    if not sent_path and not blocked and _squash(still) == _squash(prompt):
                        page.eval(_FOCUS_COMPOSER_JS, timeout=10.0)
                        _press(page, "Enter")
                    presses += 1
                ev = page.session.wait_event(
                    lambda e: e.get("method") in ("Fetch.requestPaused", "Network.responseReceived"), timeout=0.4
                )
                if ev is not None:
                    params = ev.get("params") or {}
                    if ev["method"] == "Fetch.requestPaused":
                        on_paused(params, may_send=True)
                    elif sent_path and urlsplit(str((params.get("response") or {}).get("url") or "")).path == sent_path:
                        http_status = int((params.get("response") or {}).get("status") or 0) or None
                    continue
                if blocked or (sent_path and http_status and http_status >= 400) or (not sent_path and waited > 25):
                    break
                if waited - last_poll >= 0.8:
                    last_poll = waited
                    st = page.eval(_REPLY_JS, timeout=10.0) or {}
                    reply = str(st.get("reply") or "")
                    if reply and reply == prev_reply:
                        stable_polls += 1
                    else:
                        stable_polls = 0
                        prev_reply = reply
                    generating = bool(st.get("generating"))
                    idle = bool(st.get("idle", not generating))
                    submit_visible = bool(st.get("submit"))
                    if sent_path and reply and not generating and idle and (submit_visible or (stable_polls >= 1 and waited > 2.5)):
                        break
        finally:
            # Disabling Fetch would let paused requests through unchecked, so settle them first.
            try:
                page.session.pump(0.2)
                settle()
            except (CDPError, OSError):
                pass
            for method in ("Fetch.disable", "Network.disable"):
                try:
                    page.session.send(method)
                except (CDPError, OSError):
                    pass
            page.session.drain_events("Fetch.")
            page.session.drain_events("Network.")
    finally:
        page.close()

    verdict = keepalive_verdict(sent_path=sent_path, blocked=blocked, http_status=http_status, reply=reply, waited=waited)
    reply = re.sub(r"\s+", " ", reply).strip()
    return {**base, **tz, **verdict, "temporary": bool(sent_path), "reply": reply[:200], "http_status": http_status}
