"""Nebula Mod backend: ChatGPT session check, usage / reset cards, one-click reset, and keep-alive.

Each action opens the chosen profile with a loopback CDP port (or reuses one this Mod
opened earlier), runs the operation from :mod:`chatgpt`, and records the latest result
per profile in the vault so the panel can show every account's state at a glance.
While the vault is open, a background thread sends keep-alive questions in temporary
chats on a randomized per-account schedule (see :mod:`keepalive`).
"""

from __future__ import annotations

import json
import random
import shutil
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import chatgpt, keepalive, prompts
from .cdp import CDPError, is_alive

RESULTS_FILE = "results.json"
KEEPALIVE_FILE = "keepalive.json"
TICK_SECONDS = 45.0
STARTUP_DELAY_SECONDS = 30.0


class _ProfileMissingError(ValueError):
    status = "profile_missing"


class _UnboundNodeError(RuntimeError):
    status = "no_node"


def _parse_profile_id(value: Any) -> int:
    if value in (None, "") or isinstance(value, bool):
        raise ValueError("缺少 profile_id")
    try:
        pid = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"无效的 profile_id: {value!r}") from exc
    if pid <= 0:
        raise ValueError(f"无效的 profile_id: {value!r}")
    return pid


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class _KeepaliveThread(threading.Thread):
    def __init__(self, mod: "GptResetMod") -> None:
        super().__init__(name="gpt_reset-keepalive", daemon=True)
        self._mod = mod
        self.stop_event = threading.Event()

    def run(self) -> None:
        if self.stop_event.wait(STARTUP_DELAY_SECONDS):
            return
        while not self.stop_event.is_set():
            try:
                self._mod._keepalive_tick(self.stop_event)
            except Exception as exc:  # noqa: BLE001 - one bad tick must not kill the scheduler
                self._mod._last_tick_error = f"{_now_iso()} {exc}"
            self.stop_event.wait(TICK_SECONDS)


class GptResetMod:
    def __init__(self, context: Any) -> None:
        self._ctx = context
        self._lock = threading.RLock()
        self._ka_lock = threading.RLock()
        self._busy: set[int] = set()
        # CDP ports of browsers this Mod launched and left open, keyed by profile id.
        self._cdp_ports: dict[int, int] = {}
        self._data_dir: Path | None = None
        self._rng = random.Random()
        self._thread: _KeepaliveThread | None = None
        self._last_tick_error = ""

    # -- lifecycle -------------------------------------------------------

    def on_vault_open(self, data_dir: Path | None) -> None:
        with self._lock:
            self._data_dir = Path(data_dir) if data_dir is not None else None
            if self._data_dir is not None and (self._thread is None or not self._thread.is_alive()):
                self._thread = _KeepaliveThread(self)
                self._thread.start()

    def on_vault_close(self) -> None:
        # Stop the scheduler thread cleanly and drop stale vault/CDP references.
        with self._lock:
            thread = self._thread
            if thread is not None:
                thread.stop_event.set()
                self._thread = None
            self._cdp_ports.clear()
            self._data_dir = None
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=2.0)

    def on_backup(self, backup_dir: Path) -> list[str]:
        with self._lock:
            data_dir = self._data_dir
        if data_dir is None or not data_dir.is_dir():
            return []
        dest_dir = Path(backup_dir)
        dest_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        backed_up: list[str] = []
        with self._lock, self._ka_lock:
            for filename in (RESULTS_FILE, KEEPALIVE_FILE):
                src = data_dir / filename
                if not src.is_file():
                    continue
                dest = dest_dir / f"gpt_reset_{src.stem}_{ts}{src.suffix}"
                shutil.copy2(src, dest)
                backed_up.append(str(dest))
        return backed_up

    # -- dispatcher ------------------------------------------------------

    def handle_action(self, action: str, payload: dict[str, Any]) -> Any:
        payload = payload or {}
        direct: dict[str, Callable[[], Any]] = {
            "overview": self._overview,
            "ka_state": self._ka_public_state,
            "ka_config": lambda: self._ka_set_config(payload),
            "ka_toggle": lambda: self._ka_toggle(payload),
            "ka_run": lambda: self._keepalive_run(_parse_profile_id(payload.get("profile_id")), payload),
        }
        if action in direct:
            return direct[action]()
        ops: dict[str, Callable[[int, dict[str, Any]], dict[str, Any]]] = {
            "session": lambda port, _p: chatgpt.check_session(port),
            "usage": lambda port, _p: chatgpt.read_usage(port),
            "reset": lambda port, p: chatgpt.reset_usage(port, dry_run=bool(p.get("dry_run"))),
        }
        op = ops.get(action)
        if op is None:
            raise ValueError(f"未知的 gpt_reset 操作: {action!r}")
        return self._run(action, payload, op)

    # -- results store ---------------------------------------------------

    def _data_path(self, name: str) -> Path:
        with self._lock:
            if self._data_dir is None:
                self._data_dir = Path(self._ctx.get_data_dir())
            return self._data_dir / name

    def _load_results(self) -> dict[str, Any]:
        try:
            data = json.loads(self._data_path(RESULTS_FILE).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        profiles = data.get("profiles") if isinstance(data, dict) else None
        return profiles if isinstance(profiles, dict) else {}

    def _save_result(self, profile_id: int, result: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            results = self._load_results()
            entry = results.get(str(profile_id)) or {}
            entry["last"] = {
                "action": result.get("action"),
                "ok": bool(result.get("ok")),
                "status": result.get("status"),
                "message": result.get("message"),
                "at": _now_iso(),
            }
            if result.get("session"):
                entry["session"] = result["session"]
            if result.get("usage"):
                entry["usage"] = result["usage"]
            if result.get("action") == "reset" and result.get("status") != "dry_run":
                entry["last_reset"] = entry["last"]
            results[str(profile_id)] = entry
            path = self._data_path(RESULTS_FILE)
            keepalive.atomic_write_text(
                path,
                json.dumps({"version": 1, "profiles": results}, ensure_ascii=False),
            )
            return entry

    # -- actions ---------------------------------------------------------

    def _overview(self) -> dict[str, Any]:
        profiles = [
            {
                "id": int(p["id"]),
                "code": str(p.get("code") or ""),
                "name": str(p.get("name") or ""),
                "notes": str(p.get("notes") or ""),
                "group_name": str(p.get("group_name") or ""),
                "node_id": p.get("node_id"),
                "node_name": str(p.get("node_name") or ""),
                "timezone": str(p.get("timezone") or ""),
                "is_running": bool(p.get("is_running")),
            }
            for p in self._ctx.list_profiles()
        ]
        with self._lock:
            busy = sorted(self._busy)
        return {"profiles": profiles, "results": self._load_results(), "busy": busy}

    def _run(
        self,
        action: str,
        payload: dict[str, Any],
        op: Callable[[int, dict[str, Any]], dict[str, Any]],
    ) -> dict[str, Any]:
        profile_id = _parse_profile_id(payload.get("profile_id"))
        with self._lock:
            if profile_id in self._busy:
                raise RuntimeError("这个环境正在执行其他操作，请稍候")
            self._busy.add(profile_id)
        try:
            prof = self._ctx.get_profile(profile_id)
            if prof is None:
                raise _ProfileMissingError(f"环境不存在: id={profile_id}")
            code = str(prof.get("code") or profile_id)
            try:
                if prof.get("node_id") is None and not payload.get("allow_direct"):
                    raise _UnboundNodeError(f"环境 {code} 没有绑定代理节点，已阻止本机直连")
                port, owned, restarted = self._acquire_browser(profile_id, prof, payload)
            except Exception as exc:
                # Record why nothing ran so the panel row shows it, then let the host report it.
                self._save_result(
                    profile_id,
                    {"action": action, "ok": False, "status": getattr(exc, "status", "error"), "message": str(exc)},
                )
                raise
            try:
                result = op(port, payload)
            except (chatgpt.ChatGPTError, CDPError, OSError) as exc:
                result = {"action": action, "ok": False, "status": getattr(exc, "status", "error"), "message": str(exc)}
            finally:
                browser_note = self._release_browser(profile_id, payload, owned=owned, restarted=restarted)
            result["action"] = action
            entry = self._save_result(profile_id, result)
            return {
                "profile_id": profile_id,
                "profile_code": code,
                "result": result,
                "entry": entry,
                "browser_note": browser_note,
            }
        finally:
            with self._lock:
                self._busy.discard(profile_id)

    # -- keep-alive ------------------------------------------------------

    def _profile_offset(self, profile_id: int, entry: dict[str, Any]) -> int:
        prof = self._ctx.get_profile(profile_id) or {}
        return keepalive.resolve_offset(prof.get("timezone") or entry.get("tz_name"), entry.get("utc_offset_min"))

    def _ka_public_state(self) -> dict[str, Any]:
        with self._ka_lock:
            state = keepalive.load_state(self._data_path(KEEPALIVE_FILE))
        try:
            live_ids = {str(int(p["id"])) for p in self._ctx.list_profiles()}
        except Exception:  # noqa: BLE001 - fallback if profile listing is temporarily unavailable
            live_ids = None
        upcoming_items: list[tuple[float, str]] = []
        for pid, entry in state["profiles"].items():
            if not entry.get("enabled") or not entry.get("next_run_at"):
                continue
            if live_ids is not None and str(pid) not in live_ids:
                continue
            ts = keepalive.parse_ts(entry.get("next_run_at"))
            if ts is not None:
                upcoming_items.append((ts, pid))
        upcoming_items.sort()
        thread = self._thread
        return {
            "config": state["config"],
            "profiles": {pid: keepalive.public_profile_state(e) for pid, e in state["profiles"].items()},
            "log": list(reversed(state["log"][-80:])),
            "scheduler": {
                "alive": bool(thread and thread.is_alive()),
                "last_error": self._last_tick_error,
                "next": (
                    {"profile_id": int(upcoming_items[0][1]), "at": keepalive.iso(upcoming_items[0][0])}
                    if upcoming_items
                    else None
                ),
            },
            "bank_size": len(prompts.load_bank()),
            "natural_size": len(prompts.NATURAL_EN) + len(prompts.NATURAL_ZH),
        }

    def _ka_set_config(self, payload: dict[str, Any]) -> dict[str, Any]:
        cfg = keepalive.normalize_config(payload.get("config") or payload)
        with self._ka_lock:
            path = self._data_path(KEEPALIVE_FILE)
            state = keepalive.load_state(path)
            state["config"] = cfg
            now = time.time()
            max_ahead = now + cfg["max_hours"] * 3600
            for pid, entry in state["profiles"].items():
                if not entry.get("enabled"):
                    continue
                offset = self._profile_offset(int(pid), entry)
                cur_ts = keepalive.parse_ts(entry.get("next_run_at"))
                if cur_ts is None:
                    entry["next_run_at"] = keepalive.iso(keepalive.schedule_first(now, cfg, offset, self._rng))
                elif cur_ts > max_ahead:
                    entry["next_run_at"] = keepalive.iso(keepalive.schedule_next(now, cfg, offset, self._rng))
                elif not keepalive.is_in_active_window(cur_ts, offset, cfg):
                    base_ts = max(cur_ts, now + 60.0)
                    entry["next_run_at"] = keepalive.iso(keepalive.align_to_window(base_ts, offset, cfg, self._rng))
            keepalive.save_state(path, state)
        return self._ka_public_state()

    def _ka_toggle(self, payload: dict[str, Any]) -> dict[str, Any]:
        profile_id = _parse_profile_id(payload.get("profile_id"))
        enabled = bool(payload.get("enabled"))
        with self._ka_lock:
            path = self._data_path(KEEPALIVE_FILE)
            state = keepalive.load_state(path)
            entry = state["profiles"].setdefault(str(profile_id), {})
            entry["enabled"] = enabled
            if payload.get("utc_offset_min") is not None and entry.get("utc_offset_min") is None:
                entry["utc_offset_min"] = int(payload["utc_offset_min"])  # computed by the panel via Intl
            entry["next_run_at"] = (
                keepalive.iso(keepalive.schedule_first(time.time(), state["config"], self._profile_offset(profile_id, entry), self._rng))
                if enabled
                else None
            )
            keepalive.save_state(path, state)
        return self._ka_public_state()

    def _keepalive_tick(self, stop_event: threading.Event) -> None:
        if stop_event.is_set() or not self._ctx.is_vault_mounted():
            return
        with self._ka_lock:
            if stop_event.is_set() or not self._ctx.is_vault_mounted():
                return
            path = self._data_path(KEEPALIVE_FILE)
            state = keepalive.load_state(path)
            cfg = state["config"]
            if not cfg["enabled"]:
                return
            now = time.time()
            due: list[tuple[float, str]] = []
            for pid, entry in state["profiles"].items():
                ts = keepalive.parse_ts(entry.get("next_run_at"))
                if entry.get("enabled") and ts is not None and ts <= now:
                    due.append((ts, pid))
            if not due:
                return
            due.sort()
            if len(due) > 1:
                # A backlog (e.g. Nebula was closed): run the oldest now, spread the rest out.
                for _, pid in due[1:]:
                    entry = state["profiles"][pid]
                    later = now + self._rng.uniform(5, 40) * 60
                    entry["next_run_at"] = keepalive.iso(keepalive.align_to_window(later, self._profile_offset(int(pid), entry), cfg, self._rng))
                keepalive.save_state(path, state)
        if not stop_event.is_set() and self._ctx.is_vault_mounted():
            self._keepalive_run(int(due[0][1]), {"scheduled": True})

    def _keepalive_run(self, profile_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        if profile_id <= 0:
            raise ValueError("缺少 profile_id")
        scheduled = bool(payload.get("scheduled"))
        path = self._data_path(KEEPALIVE_FILE)
        with self._ka_lock:
            state = keepalive.load_state(path)
            entry = state["profiles"].get(str(profile_id)) or {}
            pick = prompts.pick_prompt(self._rng, used=entry.get("used") or (), custom=state["config"]["custom_prompts"])
        run_payload: dict[str, Any] = {"profile_id": profile_id, "close_after": True, "force_restart": False, "allow_direct": False}
        if not scheduled:
            run_payload.update({k: payload[k] for k in ("close_after", "force_restart", "allow_direct") if k in payload})
        browser_note = ""
        try:
            res = self._run("keepalive", run_payload, lambda port, _p: chatgpt.send_keepalive(port, pick["text"], rng=self._rng))
            result, browser_note = res["result"], res.get("browser_note", "")
        except Exception as exc:  # noqa: BLE001 - logged below and retried on the schedule
            result = {
                "action": "keepalive",
                "ok": False,
                "status": getattr(exc, "status", "error"),
                "message": str(exc),
                "sent": False,
            }

        if not self._ctx.is_vault_mounted():
            return {"profile_id": profile_id, "result": result, "browser_note": browser_note}

        now = time.time()
        prof = self._ctx.get_profile(profile_id) or {}
        with self._ka_lock:
            state = keepalive.load_state(path)
            cfg = state["config"]
            entry = state["profiles"].setdefault(str(profile_id), {"enabled": False})
            if result.get("utc_offset_min") is not None:
                entry["utc_offset_min"] = int(result["utc_offset_min"])
                entry["tz_name"] = result.get("tz_name")
            if result.get("sent"):
                entry["used"] = (list(entry.get("used") or []) + [pick["key"]])[-keepalive.MAX_USED :]
            last = {
                "at": keepalive.iso(now),
                "ok": bool(result.get("ok")),
                "status": result.get("status"),
                "message": result.get("message"),
                "prompt": pick["text"][:240],
                "reply": str(result.get("reply") or "")[:200],
                "lang": pick["lang"],
                "source": pick["source"],
                "manual": not scheduled,
            }
            entry["last_run_at"], entry["last"] = last["at"], last
            if result.get("status") == "profile_missing":
                entry["enabled"] = False
                entry["next_run_at"] = None
            elif entry.get("enabled"):
                offset = keepalive.resolve_offset(prof.get("timezone") or entry.get("tz_name"), entry.get("utc_offset_min"))
                retry = not result.get("ok") and result.get("status") in keepalive.RETRY_SOON
                nxt = (keepalive.schedule_retry if retry else keepalive.schedule_next)(now, cfg, offset, self._rng)
                entry["next_run_at"] = keepalive.iso(nxt)
            state["log"].append({**last, "profile_id": profile_id, "code": str(prof.get("code") or profile_id)})
            keepalive.save_state(path, state)
        return {"profile_id": profile_id, "result": result, "browser_note": browser_note, "state": self._ka_public_state()}

    # -- browser lifecycle -----------------------------------------------

    def _acquire_browser(self, profile_id: int, prof: dict[str, Any], payload: dict[str, Any]) -> tuple[int, bool, bool]:
        """Return ``(cdp_port, owned_by_mod, restarted_user_window)``."""
        allow_direct = bool(payload.get("allow_direct"))
        code = str(prof.get("code") or profile_id)
        restarted = False
        if self._ctx.is_profile_running(profile_id):
            own_port = self._cdp_ports.get(profile_id)
            if own_port and is_alive(own_port):
                return own_port, True, False
            foreign_port = prof.get("cdp_port")
            if foreign_port and is_alive(int(foreign_port)):
                return int(foreign_port), False, False
            if not payload.get("force_restart"):
                raise RuntimeError(
                    f"环境 {code} 的窗口已经打开（没有调试端口）。请先关掉这个窗口，或勾选「窗口已打开时重启接管」"
                )
            self._ctx.stop_profile(profile_id, keep_direct_gateway=allow_direct)
            restarted = True
            time.sleep(0.5)
        self._cdp_ports.pop(profile_id, None)
        self._ctx.ensure_profile_gateway(profile_id, allow_direct=allow_direct)
        info = self._ctx.launch_profile_with_cdp(profile_id, start_url=chatgpt.CHATGPT_HOME, allow_direct=allow_direct)
        port = int(info["cdp_port"])
        self._cdp_ports[profile_id] = port
        return port, True, restarted

    def _release_browser(
        self,
        profile_id: int,
        payload: dict[str, Any],
        *,
        owned: bool,
        restarted: bool,
    ) -> str:
        """Close (or restore) the browser after an action; failures are reported, not raised."""
        if not owned:
            return ""
        close_after = payload.get("close_after", True) is not False
        if not (close_after or restarted):
            return "浏览器保持打开（带调试端口），下次操作会直接复用"
        allow_direct = bool(payload.get("allow_direct"))
        try:
            self._cdp_ports.pop(profile_id, None)
            self._ctx.stop_profile(profile_id, keep_direct_gateway=allow_direct and restarted)
            if restarted:
                # The user had this window open before; bring it back without a debug port.
                time.sleep(0.3)
                self._ctx.launch_profile(profile_id, start_url=chatgpt.CHATGPT_HOME, allow_direct=allow_direct)
                return "已按纯净模式重新打开原来的窗口"
            return "浏览器已关闭"
        except Exception as exc:  # noqa: BLE001 - host errors vary; surface them to the panel
            return f"关闭/恢复浏览器失败：{exc}"


def create_mod(context: Any) -> GptResetMod:
    return GptResetMod(context)
