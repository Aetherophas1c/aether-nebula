"""Keep-alive schedule maths and the persisted keep-alive state of the gpt_reset Mod.

Each enabled account gets its next visit at a random point ``min_hours``..``max_hours``
after the previous one, restricted to an active daytime window in the account's own
timezone (the profile's fingerprint timezone), so visits look like a person's.
"""

from __future__ import annotations

import json
import os
import random
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_CONFIG: dict[str, Any] = {
    "enabled": False,
    "min_hours": 24.0,
    "max_hours": 48.0,
    "active_start": "09:00",
    "active_end": "22:30",
    "custom_prompts": [],
}
MAX_USED = 5000
MAX_LOG = 300
MAX_CUSTOM = 500

# Failures worth a quick retry (30-90 min); anything else waits for the normal interval.
RETRY_SOON = {"error", "network_error", "service_error", "challenge", "rate_limited", "not_sent", "ui_not_found"}


def parse_hhmm(text: Any) -> int:
    parts = str(text or "").strip().split(":")
    if len(parts) != 2 or not all(p.isdigit() for p in parts):
        raise ValueError(f"时间格式应为 HH:MM：{text!r}")
    hours, minutes = int(parts[0]), int(parts[1])
    if not (0 <= hours < 24 and 0 <= minutes < 60):
        raise ValueError(f"时间超出范围：{text!r}")
    return hours * 60 + minutes


def fmt_hhmm(minutes: int) -> str:
    return f"{minutes // 60:02d}:{minutes % 60:02d}"


def normalize_config(raw: dict[str, Any] | None) -> dict[str, Any]:
    cfg = dict(DEFAULT_CONFIG)
    cfg.update({k: v for k, v in (raw or {}).items() if k in DEFAULT_CONFIG})
    min_h, max_h = float(cfg["min_hours"]), float(cfg["max_hours"])
    if not (1.0 <= min_h <= max_h <= 336.0):
        raise ValueError("保活间隔需要满足 1 ≤ 最短 ≤ 最长 ≤ 336 小时")
    start, end = parse_hhmm(cfg["active_start"]), parse_hhmm(cfg["active_end"])
    if start == end:
        raise ValueError("活跃时段的开始和结束不能相同")
    custom = cfg["custom_prompts"]
    if isinstance(custom, str):
        custom = custom.splitlines()
    custom = [str(c).strip()[:2000] for c in custom if str(c).strip()][:MAX_CUSTOM]
    return {
        "enabled": bool(cfg["enabled"]),
        "min_hours": min_h,
        "max_hours": max_h,
        "active_start": fmt_hhmm(start),
        "active_end": fmt_hhmm(end),
        "custom_prompts": custom,
    }


# ---------------------------------------------------------------------------
# Scheduling
# ---------------------------------------------------------------------------


def in_window(minute_of_day: int, start: int, end: int) -> bool:
    if start < end:
        return start <= minute_of_day < end
    return minute_of_day >= start or minute_of_day < end  # window crosses midnight


def _local_minute(ts: float, offset_min: int) -> int:
    return int((ts + offset_min * 60) // 60) % 1440


def is_in_active_window(ts: float, offset_min: int, cfg: dict[str, Any]) -> bool:
    start, end = parse_hhmm(cfg["active_start"]), parse_hhmm(cfg["active_end"])
    return in_window(_local_minute(ts, offset_min), start, end)


def align_to_window(ts: float, offset_min: int, cfg: dict[str, Any], rng: random.Random) -> float:
    """Keep ``ts`` if it falls in the active window; otherwise move it shortly after the next opening."""
    start, end = parse_hhmm(cfg["active_start"]), parse_hhmm(cfg["active_end"])
    minute = _local_minute(ts, offset_min)
    if in_window(minute, start, end):
        return ts
    window_len = (end - start) % 1440 or 1440
    jitter_min = rng.uniform(0, min(90.0, window_len / 2))
    seconds_into_minute = (ts + offset_min * 60) % 60
    return ts - seconds_into_minute + ((start - minute) % 1440 + jitter_min) * 60


def _pick_in_window(now: float, lo_s: float, hi_s: float, offset_min: int, cfg: dict[str, Any], rng: random.Random) -> float:
    start, end = parse_hhmm(cfg["active_start"]), parse_hhmm(cfg["active_end"])
    for _ in range(64):  # rejection sampling keeps the gap inside [lo, hi] whenever the window allows
        ts = now + rng.uniform(lo_s, hi_s)
        if in_window(_local_minute(ts, offset_min), start, end):
            return ts
    return align_to_window(now + rng.uniform(lo_s, hi_s), offset_min, cfg, rng)


def schedule_next(now: float, cfg: dict[str, Any], offset_min: int, rng: random.Random) -> float:
    return _pick_in_window(now, cfg["min_hours"] * 3600, cfg["max_hours"] * 3600, offset_min, cfg, rng)


def schedule_first(now: float, cfg: dict[str, Any], offset_min: int, rng: random.Random) -> float:
    return _pick_in_window(now, 10 * 60, 120 * 60, offset_min, cfg, rng)


def schedule_retry(now: float, cfg: dict[str, Any], offset_min: int, rng: random.Random) -> float:
    return _pick_in_window(now, 30 * 60, 90 * 60, offset_min, cfg, rng)


def resolve_offset(tz_name: str | None, recorded: int | None, now: float | None = None) -> int:
    """UTC offset (minutes) of the profile's timezone, falling back to what the browser last reported."""
    now = time.time() if now is None else now
    if tz_name:
        try:
            from zoneinfo import ZoneInfo

            delta = datetime.fromtimestamp(now, ZoneInfo(tz_name)).utcoffset()
            if delta is not None:
                return int(delta.total_seconds() // 60)
        except Exception:  # noqa: BLE001 - frozen runtimes often lack tzdata
            pass
    if recorded is not None:
        return int(recorded)
    delta = datetime.fromtimestamp(now).astimezone().utcoffset()
    return int(delta.total_seconds() // 60) if delta else 0


def iso(ts: float | None) -> str | None:
    if ts is None:
        return None
    try:
        return datetime.fromtimestamp(float(ts), timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    except (OSError, OverflowError, ValueError, TypeError):
        return None


def parse_ts(value: Any) -> float | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Persisted state & atomic file I/O
# ---------------------------------------------------------------------------


def atomic_write_text(path: Path, text: str) -> None:
    """Write ``text`` atomically with a unique temp file and Windows lock retry."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        last_err: OSError | None = None
        for attempt in range(5):
            try:
                os.replace(tmp, path)
                return
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.04 * (attempt + 1))
        if last_err is not None:
            raise last_err
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def empty_state() -> dict[str, Any]:
    return {"version": 1, "config": dict(DEFAULT_CONFIG), "profiles": {}, "log": []}


def load_state(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return empty_state()
    if not isinstance(data, dict):
        return empty_state()
    state = empty_state()
    try:
        state["config"] = normalize_config(data.get("config"))
    except ValueError:
        pass
    if isinstance(data.get("profiles"), dict):
        state["profiles"] = data["profiles"]
    if isinstance(data.get("log"), list):
        state["log"] = data["log"][-MAX_LOG:]
    return state


def save_state(path: Path, state: dict[str, Any]) -> None:
    state["log"] = state.get("log", [])[-MAX_LOG:]
    atomic_write_text(path, json.dumps(state, ensure_ascii=False))


def public_profile_state(entry: dict[str, Any]) -> dict[str, Any]:
    """What the panel needs; the used-question list stays on disk."""
    out = {k: entry.get(k) for k in ("enabled", "next_run_at", "last_run_at", "last", "tz_name", "utc_offset_min")}
    out["used_count"] = len(entry.get("used") or [])
    return out
