"""Backend implementation for Nebula's ``ai_login`` Mod.

Provides:
- Four-platform credential parsing & local/proxy validation (ChatGPT, Grok, Claude, Gemini)
- Encrypted-vault SQLite account library (``{vault_root}/mods/ai_login/accounts.db``)
- One-click Cookie injection into any Nebula fingerprint-chromium profile via loopback CDP
  with optional clean-mode reopen (zero lingering ``--remote-debugging-port`` flags).
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
import threading
import time
from typing import Any

from .cdp_injector import CDPInjectionError, inject_cookies_and_verify
from .parsers import (
    CHATGPT_ACCOUNTS_CHECK_URL,
    PLATFORM_META,
    SUPPORTED_PLATFORMS,
    PlatformInjectionSpec,
    TokenParseError,
    classify_probe_response,
    has_usable_chatgpt_accounts,
    parse_platform_credential,
    redact_sensitive_text,
)
from .store import AccountVaultStore


class AILoginMod:
    """Nebula Mod instance created by :func:`create_mod`."""

    def __init__(self, context: Any) -> None:
        self._ctx = context
        self._lock = threading.RLock()
        self._store: AccountVaultStore | None = None

    # ------------------------------------------------------------------
    # Lifecycle Hooks (called by ModManager)
    # ------------------------------------------------------------------

    def on_vault_open(self, data_dir: Path | None) -> None:
        with self._lock:
            self.on_vault_close()
            if data_dir is not None:
                self._store = AccountVaultStore(Path(data_dir) / "accounts.db")

    def on_vault_close(self) -> None:
        with self._lock:
            if self._store is not None:
                self._store.close()
                self._store = None

    def on_backup(self, backup_dir: Path) -> list[str]:
        with self._lock:
            if self._store is None:
                return []
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            dest = Path(backup_dir) / f"ai_login_accounts_backup_{ts}.db"
            return [self._store.backup_to(dest)]

    def _ensure_store(self) -> AccountVaultStore:
        with self._lock:
            if self._store is None:
                data_dir = self._ctx.get_data_dir()
                self._store = AccountVaultStore(Path(data_dir) / "accounts.db")
            return self._store

    # ------------------------------------------------------------------
    # Action Dispatcher
    # ------------------------------------------------------------------

    def handle_action(self, action: str, payload: dict[str, Any]) -> Any:
        handlers = {
            "get_overview": self._act_get_overview,
            "get_profile_columns": self._act_get_profile_columns,
            "validate_token": self._act_validate_token,
            "list_accounts": self._act_list_accounts,
            "save_account": self._act_save_account,
            "update_account": self._act_update_account,
            "delete_account": self._act_delete_account,
            "check_account_online": self._act_check_account_online,
            "inject_login": self._act_inject_login,
            "quick_probe_profile": self._act_quick_probe_profile,
            "quick_inject_profile": self._act_quick_inject_profile,
            "batch_probe_bound": self._act_batch_probe_bound,
        }
        fn = handlers.get(action)
        if fn is None:
            raise ValueError(f"未知的 ai_login Mod 操作: {action!r}")
        return fn(payload)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _list_compact_profiles(self) -> list[dict[str, Any]]:
        profiles = self._ctx.list_profiles()
        compact: list[dict[str, Any]] = []
        for p in profiles:
            compact.append(
                {
                    "id": int(p["id"]),
                    "code": str(p.get("code") or ""),
                    "name": str(p.get("name") or ""),
                    "notes": str(p.get("notes") or ""),
                    "group_name": str(p.get("group_name") or ""),
                    "node_id": p.get("node_id"),
                    "node_name": str(p.get("node_name") or ""),
                    "node_country": str(p.get("node_country") or ""),
                    "local_port": p.get("local_port"),
                    "is_running": bool(p.get("is_running")),
                }
            )
        return compact

    def get_profile_columns(self, profile_ids: list[int]) -> dict[str, dict[str, Any]]:
        """Return externalized main-table ``ai_account`` cells keyed by profile_id."""
        if not self._ctx.is_vault_mounted():
            return {}
        store = self._ensure_store()
        clean_ids = [int(pid) for pid in (profile_ids or [])]
        if not clean_ids:
            return {}
        grouped = store.list_accounts_by_profile_ids(clean_ids, include_secret=False)

        status_meta = {
            "valid": ("有效", "emerald"),
            "invalid": ("失效", "rose"),
            "challenge": ("需验证", "amber"),
            "stale": ("待检", "amber"),
            "rate_limited": ("限流", "amber"),
            "network_error": ("网络异常", "rose"),
            "service_error": ("服务异常", "amber"),
            "unchecked": ("未检", "slate"),
        }
        plat_short = {
            "chatgpt": "GPT",
            "grok": "Grok",
            "claude": "Claude",
            "gemini": "Gemini",
        }

        result: dict[str, dict[str, Any]] = {}
        for pid in clean_ids:
            accs = grouped.get(pid) or []
            if not accs:
                result[str(pid)] = {
                    "ai_account": {
                        "text": "未绑定",
                        "subtext": "",
                        "badge": "",
                        "tone": "muted",
                        "title": "未绑定 AI 账号，点击「上号」进行绑定或注入",
                        "count": 0,
                    }
                }
                continue
            primary = accs[0]
            plat_code = str(primary.get("platform") or "")
            plat_lbl = plat_short.get(plat_code, plat_code.upper())
            st_key = str(primary.get("status") or "unchecked")
            st_text, st_tone = status_meta.get(st_key, ("未检", "slate"))
            acc_label = str(primary.get("label") or primary.get("email") or plat_lbl)
            extra = len(accs) - 1
            sub_parts = []
            if primary.get("notes"):
                sub_parts.append(str(primary["notes"]))
            if extra > 0:
                sub_parts.append(f"+{extra} 个账号")
            tip_lines = [f"{plat_lbl} · {acc_label} ({st_text})"]
            if primary.get("status_message"):
                tip_lines.append(str(primary["status_message"]))
            if extra > 0:
                tip_lines.append(f"该环境共绑定 {len(accs)} 个 AI 账号")
            result[str(pid)] = {
                "ai_account": {
                    "text": f"{plat_lbl} · {acc_label}",
                    "subtext": " · ".join(sub_parts),
                    "badge": st_text,
                    "tone": st_tone,
                    "title": "\n".join(tip_lines),
                    "account_id": int(primary["id"]),
                    "platform": plat_code,
                    "status": st_key,
                    "count": len(accs),
                }
            }
        return result

    def _act_get_profile_columns(self, payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
        raw_ids = payload.get("profile_ids")
        ids = [int(x) for x in raw_ids] if isinstance(raw_ids, list) else []
        return self.get_profile_columns(ids)

    def _online_verify_via_proxy(
        self,
        spec: PlatformInjectionSpec,
        profile_id: int,
        *,
        timeout: float = 15.0,
        allow_direct: bool = False,
    ) -> dict[str, Any]:
        """Verify credential online through the chosen profile's proxy (or confirmed bare gateway)."""
        route_label = "本机直连" if allow_direct else "环境代理"
        # Validate profile & gateway policy up front so policy blocks raise cleanly
        self._ctx.ensure_profile_gateway(profile_id, allow_direct=allow_direct)
        if spec.platform == "chatgpt":
            if not spec.has_access_token:
                return {
                    "ok": False,
                    "status": "unchecked",
                    "message": "Token JSON 缺少 accessToken，跳过接口验活；可直接一键注入上号由页面校验",
                }
            headers = {
                "Accept": "application/json, text/plain, */*",
                "Authorization": f"Bearer {spec.access_token}",
                "Cache-Control": "no-cache, no-store, max-age=0",
                "Pragma": "no-cache",
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
                ),
            }
            try:
                with self._ctx.create_proxy_http_client(
                    profile_id,
                    timeout=timeout,
                    allow_direct=allow_direct,
                ) as client:
                    resp = client.get(CHATGPT_ACCOUNTS_CHECK_URL, headers=headers)
            except Exception as exc:
                return {
                    "ok": False,
                    "status": "network_error",
                    "message": f"经{route_label}请求失败: {redact_sensitive_text(str(exc))}",
                }

            code = resp.status_code
            if code == 401:
                return {"ok": False, "status": "invalid", "message": "Access Token 已失效 (HTTP 401)"}
            if code == 403:
                return {
                    "ok": False,
                    "status": "challenge",
                    "message": "官方接口返回 403（可能触发风控），无法仅凭接口判定，可直接注入上号验证",
                }
            if code == 429:
                return {"ok": False, "status": "rate_limited", "message": "官方接口限流 (HTTP 429)"}
            if 300 <= code < 400 or code >= 500 or not (200 <= code < 300):
                return {"ok": False, "status": "service_error", "message": f"官方验证接口返回异常状态 (HTTP {code})"}
            try:
                data = resp.json()
            except Exception:
                return {"ok": False, "status": "service_error", "message": "官方验证接口返回非 JSON 响应"}
            if has_usable_chatgpt_accounts(data.get("accounts") if isinstance(data, dict) else None):
                return {"ok": True, "status": "valid", "message": f"Access Token {route_label}在线验活通过"}
            return {"ok": False, "status": "service_error", "message": "未返回可识别的 ChatGPT 账号结构"}

        # Grok / Claude / Gemini cookie probe through profile SOCKS5 (or confirmed bare gateway)
        cookie_header = "; ".join(f"{c['name']}={c['value']}" for c in spec.cookies)
        headers = {
            "Accept": "application/json, text/html, */*",
            "Cookie": cookie_header,
            "Cache-Control": "no-cache",
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
            ),
        }
        try:
            with self._ctx.create_proxy_http_client(
                profile_id,
                timeout=timeout,
                allow_direct=allow_direct,
            ) as client:
                resp = client.get(spec.probe_url, headers=headers)
        except Exception as exc:
            return {
                "ok": False,
                "status": "network_error",
                "message": f"经{route_label}请求失败: {redact_sensitive_text(str(exc))}",
            }
        return classify_probe_response(spec.platform, resp.status_code, resp.text)

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def _act_get_overview(self, _payload: dict[str, Any]) -> dict[str, Any]:
        store = self._ensure_store()
        return {
            "platforms": [PLATFORM_META[p] for p in SUPPORTED_PLATFORMS],
            "counts": store.count_by_platform(),
            "profiles": self._list_compact_profiles(),
        }

    def _act_validate_token(self, payload: dict[str, Any]) -> dict[str, Any]:
        platform = str(payload.get("platform") or "")
        credential = str(payload.get("credential") or "")
        spec = parse_platform_credential(platform, credential)
        res = spec.to_validation_dict()

        if bool(payload.get("online_check")):
            raw_pid = payload.get("profile_id")
            if raw_pid in (None, ""):
                raise ValueError("在线验活请先选择一个目标 Nebula 指纹环境")
            allow_direct = bool(payload.get("allow_direct", False))
            online = self._online_verify_via_proxy(
                spec,
                int(raw_pid),
                allow_direct=allow_direct,
            )
            res["online"] = online
        return res

    def _act_list_accounts(self, payload: dict[str, Any]) -> dict[str, Any]:
        store = self._ensure_store()
        items = store.list_accounts(
            platform=str(payload.get("platform") or ""),
            search=str(payload.get("search") or ""),
            status=str(payload.get("status") or ""),
        )
        return {
            "items": items,
            "counts": store.count_by_platform(),
        }

    def _act_save_account(self, payload: dict[str, Any]) -> dict[str, Any]:
        store = self._ensure_store()
        platform = str(payload.get("platform") or "")
        credential = str(payload.get("credential") or "")
        spec = parse_platform_credential(platform, credential)

        custom_label = str(payload.get("label") or "").strip()
        notes = str(payload.get("notes") or "").strip()
        raw_pid = payload.get("bound_profile_id")
        bound_profile_id = int(raw_pid) if raw_pid not in (None, "") else None

        status = str(payload.get("status") or ("stale" if spec.local_expiry_stale else "unchecked"))
        status_message = str(payload.get("status_message") or spec.to_validation_dict()["message"])

        saved = store.upsert_account(
            platform=spec.platform,
            label=custom_label or spec.account_label,
            email=spec.email,
            credential_fingerprint=spec.fingerprint,
            credential_raw=spec.normalized_credential,
            expires_at=spec.expires_at_iso,
            status=status,
            status_message=status_message,
            bound_profile_id=bound_profile_id,
            notes=notes,
        )
        return {
            "account": saved,
            "counts": store.count_by_platform(),
        }

    def _act_update_account(self, payload: dict[str, Any]) -> dict[str, Any]:
        store = self._ensure_store()
        if payload.get("account_id") in (None, ""):
            raise ValueError("缺少 account_id")
        account_id = int(payload["account_id"])
        kwargs: dict[str, Any] = {}
        if "label" in payload:
            kwargs["label"] = str(payload.get("label") or "")
        if "notes" in payload:
            kwargs["notes"] = str(payload.get("notes") or "")
        if "bound_profile_id" in payload:
            kwargs["bound_profile_id"] = payload.get("bound_profile_id")
        updated = store.update_account(account_id, **kwargs)
        return {"account": updated}

    def _act_delete_account(self, payload: dict[str, Any]) -> dict[str, Any]:
        store = self._ensure_store()
        if payload.get("account_id") in (None, ""):
            raise ValueError("缺少 account_id")
        deleted = store.delete_account(int(payload["account_id"]))
        if not deleted:
            raise ValueError(f"账号不存在: id={payload['account_id']}")
        return {"deleted": True, "counts": store.count_by_platform()}

    def _act_check_account_online(self, payload: dict[str, Any]) -> dict[str, Any]:
        store = self._ensure_store()
        if payload.get("account_id") in (None, ""):
            raise ValueError("缺少 account_id")
        account_id = int(payload["account_id"])
        account = store.get_account(account_id, include_secret=True)
        if account is None:
            raise ValueError(f"账号不存在: id={account_id}")

        raw_pid = payload.get("profile_id")
        if raw_pid in (None, ""):
            raw_pid = account.get("bound_profile_id")
        if raw_pid in (None, ""):
            raise ValueError("请先为该账号绑定或选择一个 Nebula 环境后再在线验活")

        allow_direct = bool(payload.get("allow_direct", False))
        spec = parse_platform_credential(str(account["platform"]), str(account["credential_raw"]))
        online = self._online_verify_via_proxy(
            spec,
            int(raw_pid),
            allow_direct=allow_direct,
        )
        updated = store.update_account(
            account_id,
            status=str(online.get("status") or "unchecked"),
            status_message=str(online.get("message") or ""),
            touch_checked=True,
        )
        return {"account": updated, "online": online}

    def _act_inject_login(self, payload: dict[str, Any]) -> dict[str, Any]:
        store = self._ensure_store()
        account_id: int | None = None
        if payload.get("account_id") not in (None, ""):
            account_id = int(payload["account_id"])
            account = store.get_account(account_id, include_secret=True)
            if account is None:
                raise ValueError(f"账号不存在: id={account_id}")
            platform = str(account["platform"])
            credential = str(account["credential_raw"])
            raw_pid = payload.get("profile_id")
            if raw_pid in (None, ""):
                raw_pid = account.get("bound_profile_id")
        else:
            platform = str(payload.get("platform") or "")
            credential = str(payload.get("credential") or "")
            raw_pid = payload.get("profile_id")

        if raw_pid in (None, ""):
            raise ValueError("请选择要注入上号的 Nebula 指纹环境")
        profile_id = int(raw_pid)

        try:
            spec = parse_platform_credential(platform, credential)
        except TokenParseError as exc:
            raise ValueError(str(exc)) from exc

        force_restart = bool(payload.get("force_restart_if_running", False))
        clean_reopen = bool(payload.get("clean_reopen", True))
        verify_in_page = bool(payload.get("verify_in_page", True))
        save_to_vault = bool(payload.get("save_to_vault", False))
        allow_direct = bool(payload.get("allow_direct", False))

        # 1. Check running conflict BEFORE mutating temporary gateway state
        existing_prof = self._ctx.get_profile(profile_id)
        if existing_prof is None:
            raise ValueError(f"环境不存在: id={profile_id}")
        if existing_prof.get("node_id") is None and not allow_direct:
            raise RuntimeError(f"环境 {existing_prof.get('code') or profile_id} 尚未绑定代理节点，禁止直连")

        if self._ctx.is_profile_running(profile_id):
            if not force_restart:
                raise RuntimeError(
                    f"环境 {existing_prof.get('code') or profile_id} 正在运行中，"
                    "请先关闭该窗口或勾选「若环境运行中则先重启」"
                )
            self._ctx.stop_profile(profile_id, keep_direct_gateway=allow_direct)
            time.sleep(0.35)

        # 2. Verify profile proxy & gateway (or start simulated bare gateway when allow_direct=True)
        profile = self._ctx.ensure_profile_gateway(profile_id, allow_direct=allow_direct)
        is_direct_mode = bool(profile.get("node_id") is None and allow_direct)

        # 3. Launch with loopback-only CDP port
        launch_info = self._ctx.launch_profile_with_cdp(
            profile_id,
            start_url="about:blank",
            allow_direct=allow_direct,
        )
        cdp_port = int(launch_info["cdp_port"])

        try:
            inject_res = inject_cookies_and_verify(
                cdp_port,
                spec,
                verify_in_page=verify_in_page,
            )
        except CDPInjectionError as exc:
            try:
                self._ctx.stop_profile(profile_id, keep_direct_gateway=False)
            except Exception:
                pass
            raise RuntimeError(redact_sensitive_text(str(exc))) from exc

        probe = inject_res.get("probe") or {}
        reopened_clean = False
        final_pid = launch_info.get("pid")

        # 4. Optional clean-mode reopen (removes --remote-debugging-port completely)
        if clean_reopen:
            time.sleep(0.4)
            self._ctx.stop_profile(profile_id, keep_direct_gateway=is_direct_mode)
            time.sleep(0.3)
            clean_launch = self._ctx.launch_profile(
                profile_id,
                start_url=spec.start_url,
                allow_direct=allow_direct,
            )
            reopened_clean = True
            final_pid = clean_launch.get("pid")

        # 5. Update or save account record inside Vault
        probe_status = str(probe.get("status") or "unchecked")
        probe_msg = str(probe.get("message") or "Cookie 注入完成")
        discovered_email = str(probe.get("email") or spec.email or "")

        saved_account: dict[str, Any] | None = None
        if account_id is not None:
            saved_account = store.update_account(
                account_id,
                status=probe_status,
                status_message=probe_msg,
                email=discovered_email or None,
                bound_profile_id=profile_id,
                touch_login=True,
                touch_checked=verify_in_page,
            )
        elif save_to_vault:
            custom_label = str(payload.get("label") or "").strip()
            notes = str(payload.get("notes") or "").strip()
            saved_account = store.upsert_account(
                platform=spec.platform,
                label=custom_label or discovered_email or spec.account_label,
                email=discovered_email,
                credential_fingerprint=spec.fingerprint,
                credential_raw=spec.normalized_credential,
                expires_at=spec.expires_at_iso,
                status=probe_status,
                status_message=probe_msg,
                bound_profile_id=profile_id,
                notes=notes,
            )
            saved_account = store.update_account(
                int(saved_account["id"]),
                touch_login=True,
                touch_checked=verify_in_page,
            )

        return {
            "platform": spec.platform,
            "profile_id": profile_id,
            "profile_code": str(profile.get("code") or ""),
            "pid": final_pid,
            "direct_mode": is_direct_mode,
            "injected_cookies": int(inject_res.get("injected_cookies") or len(spec.cookies)),
            "start_url": spec.start_url,
            "reopened_clean": reopened_clean,
            "probe": probe,
            "account": saved_account,
            "counts": store.count_by_platform(),
        }

    def _act_quick_probe_profile(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Externalized main-table row action: online-probe the bound AI account for a profile."""
        raw_pid = payload.get("profile_id")
        if raw_pid in (None, ""):
            raise ValueError("缺少 profile_id")
        profile_id = int(raw_pid)
        store = self._ensure_store()
        bound = store.list_accounts_by_profile_ids([profile_id], include_secret=False).get(profile_id) or []
        if not bound:
            return {
                "ok": False,
                "needs_binding": True,
                "open_modal": True,
                "profile_id": profile_id,
                "message": "该环境尚未绑定 AI 账号，请先在 AI 上号面板中绑定或保存账号",
            }
        primary = bound[0]
        res = self._act_check_account_online(
            {
                "account_id": int(primary["id"]),
                "profile_id": profile_id,
                "allow_direct": bool(payload.get("allow_direct", False)),
            }
        )
        online = res.get("online") or {}
        return {
            "ok": bool(online.get("ok")),
            "profile_id": profile_id,
            "account": res.get("account"),
            "online": online,
            "message": f"{primary.get('label') or primary.get('platform')}: {online.get('message') or '验活完成'}",
        }

    def _act_quick_inject_profile(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Externalized main-table row action: one-click inject the bound AI account for a profile."""
        raw_pid = payload.get("profile_id")
        if raw_pid in (None, ""):
            raise ValueError("缺少 profile_id")
        profile_id = int(raw_pid)
        store = self._ensure_store()
        bound = store.list_accounts_by_profile_ids([profile_id], include_secret=False).get(profile_id) or []
        if not bound:
            return {
                "ok": False,
                "needs_binding": True,
                "open_modal": True,
                "profile_id": profile_id,
                "message": "该环境尚未绑定 AI 账号，已为你打开 AI 上号面板进行绑定",
            }
        primary = bound[0]
        res = self._act_inject_login(
            {
                "account_id": int(primary["id"]),
                "profile_id": profile_id,
                "clean_reopen": bool(payload.get("clean_reopen", True)),
                "verify_in_page": bool(payload.get("verify_in_page", True)),
                "force_restart_if_running": bool(payload.get("force_restart_if_running", True)),
                "allow_direct": bool(payload.get("allow_direct", False)),
            }
        )
        probe = res.get("probe") or {}
        return {
            **res,
            "ok": bool(probe.get("ok", True)),
            "message": f"[{res.get('profile_code') or profile_id}] {probe.get('message') or 'Cookie 注入完成'}",
        }

    def _act_batch_probe_bound(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Externalized toolbar action: online-probe all bound AI accounts via their profile proxies."""
        store = self._ensure_store()
        raw_ids = payload.get("profile_ids")
        filter_ids = [int(x) for x in raw_ids] if isinstance(raw_ids, list) and raw_ids else None
        grouped = store.list_accounts_by_profile_ids(filter_ids, include_secret=False)
        profiles_by_id = {int(p["id"]): p for p in self._ctx.list_profiles()}

        total = 0
        valid = 0
        invalid = 0
        skipped = 0
        failed = 0
        details: list[dict[str, Any]] = []

        for pid, accs in grouped.items():
            if not accs:
                continue
            prof = profiles_by_id.get(pid)
            primary = accs[0]
            total += 1
            if prof is None or prof.get("node_id") is None:
                skipped += 1
                details.append(
                    {
                        "profile_id": pid,
                        "account_id": int(primary["id"]),
                        "status": "skipped",
                        "message": "环境未绑定代理节点（批量验活已自动跳过，防止本机直连）",
                    }
                )
                continue
            try:
                res = self._act_check_account_online(
                    {
                        "account_id": int(primary["id"]),
                        "profile_id": pid,
                        "allow_direct": False,
                    }
                )
                online = res.get("online") or {}
                if online.get("ok"):
                    valid += 1
                elif online.get("status") == "invalid":
                    invalid += 1
                else:
                    failed += 1
                details.append(
                    {
                        "profile_id": pid,
                        "account_id": int(primary["id"]),
                        "status": str(online.get("status") or "unchecked"),
                        "message": str(online.get("message") or ""),
                    }
                )
            except Exception as exc:
                failed += 1
                details.append(
                    {
                        "profile_id": pid,
                        "account_id": int(primary["id"]),
                        "status": "error",
                        "message": redact_sensitive_text(str(exc)),
                    }
                )

        if total == 0:
            msg = "当前没有已绑定环境的 AI 账号可验活"
        else:
            msg = f"批量验活完成：共 {total} 个（有效 {valid} / 失效 {invalid} / 异常 {failed} / 跳过无代理 {skipped}）"
        return {
            "ok": failed == 0 and invalid == 0,
            "total": total,
            "valid": valid,
            "invalid": invalid,
            "failed": failed,
            "skipped": skipped,
            "message": msg,
            "details": details,
        }


def create_mod(context: Any) -> AILoginMod:
    """Entry point discovered by Nebula's :class:`ModManager`."""
    return AILoginMod(context)
