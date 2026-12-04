"""Four-platform credential parsers, cookie builders, probe classifiers, and redactors.

Supports:
- ChatGPT (Session JSON -> ``__Secure-next-auth.session-token`` with 3800-char chunking)
- Grok (HS256 SSO JWT -> ``sso`` + ``sso-rw``)
- Claude (``sk-ant-sid...`` -> ``sessionKey``)
- Gemini (``__Secure-1PSID`` + ``__Secure-1PSIDTS`` in JSON / key=value / 2-line formats)
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import re
import time
from typing import Any


SUPPORTED_PLATFORMS: tuple[str, ...] = ("chatgpt", "grok", "claude", "gemini")

PLATFORM_META: dict[str, dict[str, str]] = {
    "chatgpt": {
        "id": "chatgpt",
        "label": "ChatGPT",
        "input_label": "Session JSON",
        "hint": "粘贴 chatgpt.com/api/auth/session 返回的完整 JSON（包含 sessionToken 与 expires）",
        "start_url": "https://chatgpt.com/",
    },
    "grok": {
        "id": "grok",
        "label": "Grok",
        "input_label": "Grok SSO (JWT)",
        "hint": "粘贴 Grok Cookie 中的 sso 值（HS256 JWT 三段式令牌）",
        "start_url": "https://grok.com/",
    },
    "claude": {
        "id": "claude",
        "label": "Claude",
        "input_label": "Claude sessionKey",
        "hint": "粘贴 Claude 网页 Cookie 中的 sessionKey（以 sk-ant-sid 开头，非 API Key）",
        "start_url": "https://claude.ai/new",
    },
    "gemini": {
        "id": "gemini",
        "label": "Gemini",
        "input_label": "Gemini 双 Cookie",
        "hint": "支持 JSON（含 __Secure-1PSID 与 __Secure-1PSIDTS）、两行 key=value 或纯值两行",
        "start_url": "https://gemini.google.com/app",
    },
}

CHATGPT_SESSION_COOKIE = "__Secure-next-auth.session-token"
CHATGPT_COOKIE_CHUNK_SIZE = 3800
CHATGPT_ACCOUNTS_CHECK_URL = "https://chatgpt.com/backend-api/accounts/check/v4-2023-04-27"
REFRESH_ACCESS_TOKEN_ERROR = "RefreshAccessTokenError"
MAX_SECRET_CHARS = 16384

_CTRL_OR_SEMI_RE = re.compile(r"[;\r\n\x00-\x1f\x7f]")
_JWT_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
_CLAUDE_KEY_RE = re.compile(r"^sk-ant-sid[A-Za-z0-9_-]+$")
_GEMINI_VAL_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_GOOGLE_SIGNIN_RE = re.compile(
    r"accounts\.google\.com/(?:v3/signin|ServiceLogin|InteractiveLogin)"
)


class TokenParseError(ValueError):
    """Raised when a platform credential fails local format validation."""


@dataclass(frozen=True)
class PlatformInjectionSpec:
    platform: str
    account_label: str
    normalized_credential: str
    fingerprint: str
    email: str
    expires_at_iso: str
    local_expiry_stale: bool
    has_access_token: bool
    access_token: str
    start_url: str
    cookie_url: str
    domain: str
    cookies: list[dict[str, Any]]
    delete_cookie_names: list[str]
    probe_url: str
    probe_expression: str
    warnings: list[str] = field(default_factory=list)

    def to_validation_dict(self) -> dict[str, Any]:
        return {
            "platform": self.platform,
            "platform_label": PLATFORM_META[self.platform]["label"],
            "valid": True,
            "label": self.account_label,
            "email": self.email,
            "expires_at": self.expires_at_iso,
            "local_expiry_stale": self.local_expiry_stale,
            "has_access_token": self.has_access_token,
            "cookie_count": len(self.cookies),
            "credential_masked": mask_credential(self.platform, self.normalized_credential),
            "warnings": list(self.warnings),
            "message": (
                "格式校验通过（本地 expires 已过期，仍可尝试上号或在线验活）"
                if self.local_expiry_stale
                else f"{PLATFORM_META[self.platform]['label']} 凭据格式校验通过"
            ),
        }


def normalize_platform(platform: str) -> str:
    cleaned = str(platform or "").strip().lower()
    if cleaned not in SUPPORTED_PLATFORMS:
        raise TokenParseError(
            f"不支持的平台: {platform!r}（仅支持 {', '.join(SUPPORTED_PLATFORMS)}）"
        )
    return cleaned


def _now_ms(now_ms: int | None = None) -> int:
    return int(now_ms) if now_ms is not None else int(time.time() * 1000)


def _sha256_hex(platform: str, value: str) -> str:
    return hashlib.sha256(f"{platform}\n{value}".encode("utf-8")).hexdigest()


def _parse_iso_to_ms(raw: Any) -> tuple[int, str]:
    if not isinstance(raw, str) or not raw.strip():
        raise TokenParseError("登录 JSON 的 expires 不是有效时间")
    text = raw.strip()
    iso_norm = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        dt = datetime.fromisoformat(iso_norm)
    except ValueError as exc:
        raise TokenParseError("登录 JSON 的 expires 不是有效时间") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    ms = int(dt.timestamp() * 1000)
    return ms, dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _decode_b64url_json(part: str) -> Any:
    if not part or not re.match(r"^[A-Za-z0-9_-]+$", part):
        raise TokenParseError("Grok SSO 格式无效")
    pad = "=" * ((4 - len(part) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode(part + pad)
        return json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise TokenParseError("Grok SSO 格式无效") from exc


def _build_probe_js(platform: str, probe_url: str) -> str:
    fetch_expr = (
        f"fetch({json.dumps(probe_url)},{{method:'GET',credentials:'include',cache:'no-store'}})"
        ".then(async (r)=>({status:r.status,text:await r.text()}))"
    )
    if platform == "gemini":
        return (
            "(function(){"
            "if(String(location.href||'').indexOf('https://accounts.google.com/')===0)"
            "{return Promise.resolve({status:401,text:''});}"
            f"return {fetch_expr};"
            "})()"
        )
    return fetch_expr


def parse_chatgpt_session_json(raw_text: str, now_ms: int | None = None) -> PlatformInjectionSpec:
    text = str(raw_text or "").strip()
    if not text:
        raise TokenParseError("请粘贴 ChatGPT Session JSON")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise TokenParseError("JSON 不是合法格式") from exc
    if not isinstance(data, dict):
        raise TokenParseError("登录 JSON 必须是对象")

    err_val = data.get("error")
    refresh_failed = isinstance(err_val, str) and err_val.strip() == REFRESH_ACCESS_TOKEN_ERROR
    has_error = (isinstance(err_val, str) and err_val.strip() != "") or (
        err_val is not None and not isinstance(err_val, str)
    )
    if has_error and not refresh_failed:
        raise TokenParseError("登录 JSON 的会话刷新失败，请重新获取")

    session_token = data.get("sessionToken")
    if not isinstance(session_token, str) or not session_token.strip():
        raise TokenParseError("登录 JSON 缺少 sessionToken")
    session_token = session_token.strip()
    if _CTRL_OR_SEMI_RE.search(session_token):
        raise TokenParseError("sessionToken 包含非法控制字符或分号")

    expires_ms, expires_iso = _parse_iso_to_ms(data.get("expires"))
    now = _now_ms(now_ms)
    local_stale = expires_ms <= now
    cookie_expires_sec = int(((now + 5 * 60 * 1000) if local_stale else expires_ms) // 1000)

    access_token = ""
    if not refresh_failed and isinstance(data.get("accessToken"), str):
        access_token = data["accessToken"].strip()

    email = ""
    user_obj = data.get("user")
    if isinstance(user_obj, dict) and isinstance(user_obj.get("email"), str):
        email = user_obj["email"].strip()

    cookies: list[dict[str, Any]] = []
    if len(session_token) <= CHATGPT_COOKIE_CHUNK_SIZE:
        cookies.append(
            {
                "name": CHATGPT_SESSION_COOKIE,
                "value": session_token,
                "url": "https://chatgpt.com/",
                "domain": ".chatgpt.com",
                "path": "/",
                "secure": True,
                "httpOnly": True,
                "sameSite": "Lax",
                "expires": cookie_expires_sec,
            }
        )
    else:
        for idx, start in enumerate(range(0, len(session_token), CHATGPT_COOKIE_CHUNK_SIZE)):
            cookies.append(
                {
                    "name": f"{CHATGPT_SESSION_COOKIE}.{idx}",
                    "value": session_token[start : start + CHATGPT_COOKIE_CHUNK_SIZE],
                    "url": "https://chatgpt.com/",
                    "domain": ".chatgpt.com",
                    "path": "/",
                    "secure": True,
                    "httpOnly": True,
                    "sameSite": "Lax",
                    "expires": cookie_expires_sec,
                }
            )

    delete_names = [CHATGPT_SESSION_COOKIE] + [f"{CHATGPT_SESSION_COOKIE}.{i}" for i in range(10)]
    warnings: list[str] = []
    if local_stale:
        warnings.append("JSON 顶层 expires 已早于当前时间（仅作本地参考，仍可尝试注入上号）")
    if refresh_failed:
        warnings.append("JSON 含 RefreshAccessTokenError，已忽略旧 accessToken，将仅凭 sessionToken 恢复登录")

    probe_url = "https://chatgpt.com/api/auth/session"
    return PlatformInjectionSpec(
        platform="chatgpt",
        account_label=email or f"ChatGPT-{_sha256_hex('chatgpt', session_token)[:8]}",
        normalized_credential=json.dumps(data, ensure_ascii=False, separators=(",", ":")),
        fingerprint=_sha256_hex("chatgpt", session_token),
        email=email,
        expires_at_iso=expires_iso,
        local_expiry_stale=local_stale,
        has_access_token=bool(access_token),
        access_token=access_token,
        start_url="https://chatgpt.com/",
        cookie_url="https://chatgpt.com/",
        domain=".chatgpt.com",
        cookies=cookies,
        delete_cookie_names=delete_names,
        probe_url=probe_url,
        probe_expression=_build_probe_js("chatgpt", probe_url),
        warnings=warnings,
    )


def parse_grok_sso(raw_text: str, now_ms: int | None = None) -> PlatformInjectionSpec:
    value = str(raw_text or "").strip()
    if not value or len(value) > MAX_SECRET_CHARS or not _JWT_RE.match(value):
        raise TokenParseError("Grok SSO 格式无效（需要有效的 HS256 JWT）")

    header_part, payload_part, _sig = value.split(".")
    header = _decode_b64url_json(header_part)
    payload = _decode_b64url_json(payload_part)
    if (
        not isinstance(header, dict)
        or header.get("alg") != "HS256"
        or not isinstance(payload, dict)
        or not isinstance(payload.get("session_id"), str)
        or not payload["session_id"].strip()
    ):
        raise TokenParseError("Grok SSO 格式无效（缺少 HS256 头或 session_id）")

    now = _now_ms(now_ms)
    expires_iso = ""
    local_stale = False
    warnings: list[str] = []

    if "exp" in payload and payload["exp"] is not None:
        try:
            exp_sec = float(payload["exp"])
        except (TypeError, ValueError) as exc:
            raise TokenParseError("Grok SSO exp 字段无效") from exc
        if exp_sec * 1000 <= now:
            raise TokenParseError("Grok SSO 已过期")
        expires_iso = datetime.fromtimestamp(exp_sec, tz=timezone.utc).isoformat().replace("+00:00", "Z")

    if "nbf" in payload and payload["nbf"] is not None:
        try:
            nbf_sec = float(payload["nbf"])
        except (TypeError, ValueError) as exc:
            raise TokenParseError("Grok SSO nbf 字段无效") from exc
        if nbf_sec * 1000 > now:
            raise TokenParseError("Grok SSO 尚未生效")

    fp = _sha256_hex("grok", value)
    session_id = payload["session_id"].strip()
    cookies = [
        {
            "name": name,
            "value": value,
            "url": "https://grok.com/",
            "domain": ".grok.com",
            "path": "/",
            "secure": True,
            "httpOnly": True,
            "sameSite": "Lax",
        }
        for name in ("sso", "sso-rw")
    ]
    probe_url = "https://grok.com/api/auth/session"
    return PlatformInjectionSpec(
        platform="grok",
        account_label=f"Grok-{session_id[:8]}",
        normalized_credential=value,
        fingerprint=fp,
        email="",
        expires_at_iso=expires_iso,
        local_expiry_stale=local_stale,
        has_access_token=False,
        access_token="",
        start_url="https://grok.com/",
        cookie_url="https://grok.com/",
        domain=".grok.com",
        cookies=cookies,
        delete_cookie_names=["sso", "sso-rw"],
        probe_url=probe_url,
        probe_expression=_build_probe_js("grok", probe_url),
        warnings=warnings,
    )


def parse_claude_session_key(raw_text: str) -> PlatformInjectionSpec:
    value = str(raw_text or "").strip()
    if not value or len(value) > MAX_SECRET_CHARS or not _CLAUDE_KEY_RE.match(value):
        raise TokenParseError("Claude sessionKey 格式无效（应以 sk-ant-sid 开头）")

    fp = _sha256_hex("claude", value)
    probe_url = "https://claude.ai/api/organizations"
    return PlatformInjectionSpec(
        platform="claude",
        account_label=f"Claude-{fp[:8]}",
        normalized_credential=value,
        fingerprint=fp,
        email="",
        expires_at_iso="",
        local_expiry_stale=False,
        has_access_token=False,
        access_token="",
        start_url="https://claude.ai/new",
        cookie_url="https://claude.ai/",
        domain=".claude.ai",
        cookies=[
            {
                "name": "sessionKey",
                "value": value,
                "url": "https://claude.ai/",
                "domain": ".claude.ai",
                "path": "/",
                "secure": True,
                "httpOnly": True,
                "sameSite": "Lax",
            }
        ],
        delete_cookie_names=["sessionKey"],
        probe_url=probe_url,
        probe_expression=_build_probe_js("claude", probe_url),
        warnings=[],
    )


def _is_valid_gemini_val(value: str) -> bool:
    return 20 <= len(value) <= 4096 and bool(_GEMINI_VAL_RE.match(value))


def parse_gemini_cookies(raw_text: str) -> PlatformInjectionSpec:
    text = str(raw_text or "").strip()
    if not text or len(text) > MAX_SECRET_CHARS:
        raise TokenParseError("Gemini Cookie 格式无效")

    pair: dict[str, str] = {}
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise TokenParseError("Gemini Cookie JSON 格式无效") from exc
        if (
            not isinstance(parsed, dict)
            or set(parsed.keys()) != {"__Secure-1PSID", "__Secure-1PSIDTS"}
        ):
            raise TokenParseError("Gemini JSON 必须仅包含 __Secure-1PSID 与 __Secure-1PSIDTS 两个字段")
        pair["__Secure-1PSID"] = str(parsed["__Secure-1PSID"] or "").strip()
        pair["__Secure-1PSIDTS"] = str(parsed["__Secure-1PSIDTS"] or "").strip()
    else:
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        if len(lines) != 2:
            raise TokenParseError("Gemini Cookie 需要两行内容（__Secure-1PSID 与 __Secure-1PSIDTS）")
        if all("=" not in line for line in lines):
            pair["__Secure-1PSID"] = lines[0]
            pair["__Secure-1PSIDTS"] = lines[1]
        else:
            for line in lines:
                if "=" not in line:
                    raise TokenParseError("Gemini Cookie key=value 格式无效")
                k, v = line.split("=", 1)
                k = k.strip()
                if k in pair:
                    raise TokenParseError(f"Gemini Cookie 存在重复键: {k}")
                pair[k] = v.strip()

    psid = pair.get("__Secure-1PSID", "").strip()
    psidts = pair.get("__Secure-1PSIDTS", "").strip()
    if not _is_valid_gemini_val(psid) or not _is_valid_gemini_val(psidts):
        raise TokenParseError("Gemini __Secure-1PSID 或 __Secure-1PSIDTS 格式无效")

    normalized = f"{psid}\n{psidts}"
    fp = _sha256_hex("gemini", normalized)
    probe_url = "https://gemini.google.com/app"
    return PlatformInjectionSpec(
        platform="gemini",
        account_label=f"Gemini-{fp[:8]}",
        normalized_credential=normalized,
        fingerprint=fp,
        email="",
        expires_at_iso="",
        local_expiry_stale=False,
        has_access_token=False,
        access_token="",
        start_url="https://gemini.google.com/app",
        cookie_url="https://gemini.google.com/",
        domain=".google.com",
        cookies=[
            {
                "name": "__Secure-1PSID",
                "value": psid,
                "url": "https://gemini.google.com/",
                "domain": ".google.com",
                "path": "/",
                "secure": True,
                "httpOnly": True,
                "sameSite": "Lax",
            },
            {
                "name": "__Secure-1PSIDTS",
                "value": psidts,
                "url": "https://gemini.google.com/",
                "domain": ".google.com",
                "path": "/",
                "secure": True,
                "httpOnly": True,
                "sameSite": "Lax",
            },
        ],
        delete_cookie_names=["__Secure-1PSID", "__Secure-1PSIDTS"],
        probe_url=probe_url,
        probe_expression=_build_probe_js("gemini", probe_url),
        warnings=[],
    )


def parse_platform_credential(
    platform: str,
    raw_text: str,
    now_ms: int | None = None,
) -> PlatformInjectionSpec:
    plat = normalize_platform(platform)
    if plat == "chatgpt":
        return parse_chatgpt_session_json(raw_text, now_ms=now_ms)
    if plat == "grok":
        return parse_grok_sso(raw_text, now_ms=now_ms)
    if plat == "claude":
        return parse_claude_session_key(raw_text)
    if plat == "gemini":
        return parse_gemini_cookies(raw_text)
    raise TokenParseError(f"不支持的平台: {platform}")


def classify_probe_response(platform: str, status_code: int, body_text: str) -> dict[str, Any]:
    plat = normalize_platform(platform)
    label = PLATFORM_META[plat]["label"]
    code = int(status_code or 0)

    if code == 401:
        return {"ok": False, "status": "invalid", "message": f"{label} 登录凭据无效或已过期 (HTTP 401)"}
    if code == 403:
        return {"ok": False, "status": "challenge", "message": f"{label} 触发额外人机验证 (HTTP 403)，请在窗口内完成验证"}
    if code == 429:
        return {"ok": False, "status": "rate_limited", "message": f"{label} 官方接口限流 (HTTP 429)"}
    if code == 408 or code >= 500:
        return {"ok": False, "status": "service_error", "message": f"{label} 官方服务暂不可用 (HTTP {code})"}

    body_json: Any = None
    if body_text:
        try:
            body_json = json.loads(body_text)
        except json.JSONDecodeError:
            body_json = None

    if plat == "chatgpt":
        if isinstance(body_json, dict):
            user_obj = body_json.get("user")
            email = user_obj.get("email", "").strip() if isinstance(user_obj, dict) and isinstance(user_obj.get("email"), str) else ""
            has_at = isinstance(body_json.get("accessToken"), str) and bool(body_json["accessToken"].strip())
            if code == 200 and (email or has_at):
                return {"ok": True, "status": "valid", "email": email, "message": "ChatGPT 会话已确认登录"}
    elif plat == "grok":
        if isinstance(body_json, dict) and body_json.get("status") == "authenticated":
            return {"ok": True, "status": "valid", "message": "Grok 会话已确认登录"}
    elif plat == "claude":
        if isinstance(body_json, list) and any(
            isinstance(item, dict) and isinstance(item.get("uuid"), str) and item["uuid"].strip()
            for item in body_json
        ):
            return {"ok": True, "status": "valid", "message": "Claude 会话已确认登录"}
    elif plat == "gemini":
        if (
            code == 200
            and isinstance(body_text, str)
            and "SNlM0e" in body_text
            and not _GOOGLE_SIGNIN_RE.search(body_text)
        ):
            return {"ok": True, "status": "valid", "message": "Gemini 会话已确认登录"}

    return {
        "ok": False,
        "status": "unchecked",
        "message": f"Cookie 已写入，但 {label} 页面尚未确认登录态（窗口已保留，可手动刷新查看）",
    }


def has_usable_chatgpt_accounts(accounts: Any) -> bool:
    if not isinstance(accounts, dict):
        return False
    for account_id, wrapper in accounts.items():
        if not str(account_id or "").strip() or not isinstance(wrapper, dict):
            continue
        account = wrapper.get("account")
        if isinstance(account, dict) and str(account.get("account_id") or "").strip() == str(account_id).strip():
            return True
    return False


def mask_credential(platform: str, raw: str) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    if platform == "chatgpt":
        try:
            data = json.loads(text)
            tok = str(data.get("sessionToken") or "")
            if len(tok) > 14:
                return f"ST:{tok[:6]}…{tok[-6:]}"
        except Exception:
            pass
    if platform == "gemini":
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if len(lines) == 2:
            a, b = lines
            return f"1PSID:{a[:6]}…{a[-4:]} / TS:{b[:6]}…{b[-4:]}"
    if len(text) > 16:
        return f"{text[:8]}…{text[-6:]}"
    return "******"


def redact_sensitive_text(text: str) -> str:
    s = str(text or "")
    s = re.sub(r"((?:https?|socks5h?)://)[^/\s:@]+:[^/\s@]+@", r"\1[已脱敏]@", s, flags=re.I)
    s = re.sub(r"(Authorization\s*:\s*Bearer\s+)([^\s\"',}]+)", r"\1[已脱敏]", s, flags=re.I)
    s = re.sub(
        r'("?\b(?:accessToken|access_token|sessionToken|session_token|sessionKey|__Secure-1PSIDTS|__Secure-1PSID)\b"?\s*[:=]\s*"?)([^\s"\',}]+)("?)',
        r"\1[已脱敏]\3",
        s,
        flags=re.I,
    )
    s = re.sub(r"\bsk-ant-sid[A-Za-z0-9_-]+", "sk-ant-sid[已脱敏]", s)
    return s
