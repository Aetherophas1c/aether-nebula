"""Thread-safe SQLite account vault for the ``ai_login`` Mod.

Stored exclusively inside ``{vault_root}/mods/ai_login/accounts.db`` so all
saved credentials remain strictly inside Nebula's encrypted Vault and are never
written to ``C:\\`` / ``%APPDATA%``.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import threading
from typing import Any

from .parsers import mask_credential, normalize_platform


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class AccountVaultStore:
    """SQLite persistence for ChatGPT / Grok / Claude / Gemini credentials."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._init_schema()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS ai_accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                platform TEXT NOT NULL,
                label TEXT NOT NULL,
                email TEXT NOT NULL DEFAULT '',
                credential_fingerprint TEXT NOT NULL,
                credential_raw TEXT NOT NULL,
                expires_at TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'unchecked',
                status_message TEXT NOT NULL DEFAULT '',
                bound_profile_id INTEGER DEFAULT NULL,
                notes TEXT NOT NULL DEFAULT '',
                last_checked_at TEXT DEFAULT NULL,
                last_login_at TEXT DEFAULT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_ai_accounts_plat_fp
                ON ai_accounts (platform, credential_fingerprint);
            CREATE INDEX IF NOT EXISTS idx_ai_accounts_platform
                ON ai_accounts (platform);
            """
        )
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass

    def _format_row(self, row: sqlite3.Row, *, include_secret: bool = False) -> dict[str, Any]:
        item = dict(row)
        raw = str(item.get("credential_raw") or "")
        item["credential_masked"] = mask_credential(str(item.get("platform") or ""), raw)
        if not include_secret:
            item.pop("credential_raw", None)
        return item

    def list_accounts(
        self,
        *,
        platform: str = "",
        search: str = "",
        status: str = "",
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if platform and platform.strip().lower() != "all":
            clauses.append("platform = ?")
            params.append(normalize_platform(platform))
        if status and status.strip().lower() != "all":
            clauses.append("status = ?")
            params.append(status.strip().lower())
        if search and search.strip():
            kw = f"%{search.strip()}%"
            clauses.append("(label LIKE ? OR email LIKE ? OR notes LIKE ?)")
            params.extend([kw, kw, kw])

        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT * FROM ai_accounts{where} ORDER BY updated_at DESC, id DESC"
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            return [self._format_row(r, include_secret=False) for r in rows]

    def list_accounts_by_profile_ids(
        self,
        profile_ids: list[int] | None = None,
        *,
        include_secret: bool = False,
    ) -> dict[int, list[dict[str, Any]]]:
        """Return accounts grouped by ``bound_profile_id`` (most recently updated first)."""
        with self._lock:
            if profile_ids is not None:
                clean_ids = sorted({int(pid) for pid in profile_ids})
                if not clean_ids:
                    return {}
                placeholders = ", ".join("?" for _ in clean_ids)
                rows = self._conn.execute(
                    f"""
                    SELECT * FROM ai_accounts
                    WHERE bound_profile_id IN ({placeholders})
                    ORDER BY updated_at DESC, id DESC
                    """,
                    clean_ids,
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT * FROM ai_accounts
                    WHERE bound_profile_id IS NOT NULL
                    ORDER BY updated_at DESC, id DESC
                    """
                ).fetchall()
            grouped: dict[int, list[dict[str, Any]]] = {}
            for r in rows:
                pid = r["bound_profile_id"]
                if pid is None:
                    continue
                grouped.setdefault(int(pid), []).append(
                    self._format_row(r, include_secret=include_secret)
                )
            return grouped

    def count_by_platform(self) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT platform, COUNT(*) AS cnt FROM ai_accounts GROUP BY platform"
            ).fetchall()
            counts = {"chatgpt": 0, "grok": 0, "claude": 0, "gemini": 0}
            for r in rows:
                counts[str(r["platform"])] = int(r["cnt"])
            counts["total"] = sum(counts.values())
            return counts

    def get_account(self, account_id: int, *, include_secret: bool = False) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM ai_accounts WHERE id = ?",
                (int(account_id),),
            ).fetchone()
            return self._format_row(row, include_secret=include_secret) if row is not None else None

    def upsert_account(
        self,
        *,
        platform: str,
        label: str,
        email: str,
        credential_fingerprint: str,
        credential_raw: str,
        expires_at: str = "",
        status: str = "unchecked",
        status_message: str = "",
        bound_profile_id: int | None = None,
        notes: str = "",
    ) -> dict[str, Any]:
        plat = normalize_platform(platform)
        now = _utc_now()
        with self._lock:
            # For ChatGPT with email, deduplicate by (chatgpt, lower(email)) first so new tokens refresh the existing entry
            existing = None
            if plat == "chatgpt" and email.strip():
                existing = self._conn.execute(
                    "SELECT * FROM ai_accounts WHERE platform = 'chatgpt' AND LOWER(email) = LOWER(?)",
                    (email.strip(),),
                ).fetchone()
            if existing is None:
                existing = self._conn.execute(
                    "SELECT * FROM ai_accounts WHERE platform = ? AND credential_fingerprint = ?",
                    (plat, credential_fingerprint),
                ).fetchone()

            if existing is not None:
                acc_id = int(existing["id"])
                eff_label = label.strip() or str(existing["label"])
                eff_notes = notes if notes != "" else str(existing["notes"])
                eff_profile = (
                    bound_profile_id if bound_profile_id is not None else existing["bound_profile_id"]
                )
                self._conn.execute(
                    """
                    UPDATE ai_accounts
                    SET label = ?, email = ?, credential_fingerprint = ?, credential_raw = ?,
                        expires_at = ?, status = ?, status_message = ?, bound_profile_id = ?,
                        notes = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        eff_label,
                        email.strip(),
                        credential_fingerprint,
                        credential_raw,
                        expires_at,
                        status,
                        status_message,
                        eff_profile,
                        eff_notes,
                        now,
                        acc_id,
                    ),
                )
                self._conn.commit()
                updated = self.get_account(acc_id, include_secret=False)
                assert updated is not None
                return updated

            cur = self._conn.execute(
                """
                INSERT INTO ai_accounts (
                    platform, label, email, credential_fingerprint, credential_raw,
                    expires_at, status, status_message, bound_profile_id, notes,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    plat,
                    label.strip() or plat.upper(),
                    email.strip(),
                    credential_fingerprint,
                    credential_raw,
                    expires_at,
                    status,
                    status_message,
                    bound_profile_id,
                    notes.strip(),
                    now,
                    now,
                ),
            )
            self._conn.commit()
            created = self.get_account(int(cur.lastrowid), include_secret=False)
            assert created is not None
            return created

    def update_account(
        self,
        account_id: int,
        *,
        label: str | None = None,
        notes: str | None = None,
        bound_profile_id: Any = ...,
        status: str | None = None,
        status_message: str | None = None,
        email: str | None = None,
        touch_checked: bool = False,
        touch_login: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            existing = self._conn.execute(
                "SELECT * FROM ai_accounts WHERE id = ?",
                (int(account_id),),
            ).fetchone()
            if existing is None:
                raise ValueError(f"账号不存在: id={account_id}")

            now = _utc_now()
            fields: list[str] = ["updated_at = ?"]
            params: list[Any] = [now]

            if label is not None and label.strip():
                fields.append("label = ?")
                params.append(label.strip())
            if notes is not None:
                fields.append("notes = ?")
                params.append(notes.strip())
            if bound_profile_id is not ...:
                fields.append("bound_profile_id = ?")
                params.append(int(bound_profile_id) if bound_profile_id not in (None, "") else None)
            if status is not None:
                fields.append("status = ?")
                params.append(status.strip().lower())
            if status_message is not None:
                fields.append("status_message = ?")
                params.append(status_message)
            if email is not None and email.strip():
                fields.append("email = ?")
                params.append(email.strip())
            if touch_checked:
                fields.append("last_checked_at = ?")
                params.append(now)
            if touch_login:
                fields.append("last_login_at = ?")
                params.append(now)

            params.append(int(account_id))
            self._conn.execute(
                f"UPDATE ai_accounts SET {', '.join(fields)} WHERE id = ?",
                params,
            )
            self._conn.commit()
            updated = self.get_account(int(account_id), include_secret=False)
            assert updated is not None
            return updated

    def delete_account(self, account_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM ai_accounts WHERE id = ?",
                (int(account_id),),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def backup_to(self, dest_path: Path) -> str:
        dest = Path(dest_path).resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            dst_conn = sqlite3.connect(str(dest))
            try:
                self._conn.backup(dst_conn)
            finally:
                dst_conn.close()
        return str(dest)
